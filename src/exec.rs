//! In-environment execution: commands inside containers, files in and out of
//! the workspace.
//!
//! [`ExecRunner`] is the bollard wrapper the orchestrator (for toolset setup
//! commands and connection-info injection) and the HTTP API (for
//! `POST /v0/envs/:id/exec` and `POST /v0/envs/:id/files`) share:
//!
//! - [`ExecRunner::run`] executes a command and streams its output as
//!   [`ExecEvent`]s — `stdout` and `stderr` chunks followed by one `exit`
//!   event — exactly what the API sends as NDJSON, one event per line;
//! - [`ExecRunner::run_collect`] runs a command and collects stdout/stderr
//!   and the exit code (setup commands, tests);
//! - [`ExecRunner::copy_in`] and [`ExecRunner::copy_out`] move files between
//!   the daemon and the environment workspace as in-memory tar archives
//!   (the container engine's native archive format).

use futures::StreamExt;
use serde::Deserialize;
use serde::Serialize;
use std::io::Read;
use utoipa::ToSchema;

use crate::SharedResult;

/// One streamed event of a running command, the NDJSON wire format of
/// `POST /v0/envs/:id/exec`: `{"type":"stdout","text":"..."}` chunks and a
/// final `{"type":"exit","code":0}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecEvent {
    /// A chunk of standard output.
    Stdout {
        /// The output chunk, decoded as UTF-8 with losses marked.
        text: String,
    },
    /// A chunk of standard error.
    Stderr {
        /// The output chunk, decoded as UTF-8 with losses marked.
        text: String,
    },
    /// The command finished; this is always the last event of a stream.
    Exit {
        /// The command's exit code.
        code: i32,
    },
}

/// The collected outcome of one command: streams joined, exit code included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    /// The command's exit code.
    pub exit_code: i32,
    /// Everything the command wrote to stdout.
    pub stdout: Vec<u8>,
    /// Everything the command wrote to stderr.
    pub stderr: Vec<u8>,
}

/// How long to poll one exec instance for its exit code.
const WAIT_EXIT_POLL: std::time::Duration = std::time::Duration::from_millis(100);
/// How long one command may run before it is considered hung (no exit).
const WAIT_EXIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(3600);

/// The exec/file runner: a bollard client plus the helpers around it.
#[derive(Clone)]
pub struct ExecRunner {
    docker: bollard::Docker,
}

impl ExecRunner {
    /// Wraps one bollard client.
    #[must_use]
    pub fn new(docker: bollard::Docker) -> Self {
        ExecRunner { docker }
    }
}

/// A started exec instance: the explicit boundary between "nothing ran"
/// (start failed — retrying is safe) and "the command may be running"
/// (from here on, a failure leaves the outcome unknown). The idempotence
/// layer ([`crate::ops`]) classifies failures on either side differently,
/// so the boundary is part of the API.
pub struct StartedExec {
    /// The engine's exec instance id.
    exec_id: String,
    /// The attached output stream.
    output: std::pin::Pin<
        Box<
            dyn futures::Stream<
                    Item = Result<bollard::container::LogOutput, bollard::errors::Error>,
                > + Send,
        >,
    >,
}

impl ExecRunner {
    /// Starts a command in a container without streaming it yet: the
    /// returned [`StartedExec`] is pumped to completion by
    /// [`ExecRunner::pump`]. An error here means the command never ran.
    ///
    /// # Errors
    ///
    /// Returns an error when the exec instance cannot be created or
    /// started — nothing has executed.
    pub async fn start(
        &self,
        container: &str,
        cmd: Vec<String>,
        working_dir: Option<&str>,
    ) -> SharedResult<StartedExec> {
        use bollard::exec::CreateExecOptions;
        use bollard::exec::StartExecOptions;

        let exec = self
            .docker
            .create_exec(
                container,
                CreateExecOptions::<String> {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(cmd),
                    working_dir: working_dir.map(Into::into),
                    ..CreateExecOptions::default()
                },
            )
            .await
            .map_err(|e| format!("failed to create the exec instance in {container}: {e}"))?;

        let started = self
            .docker
            .start_exec(&exec.id, Some(StartExecOptions::default()))
            .await
            .map_err(|e| format!("failed to start the exec instance in {container}: {e}"))?;

        let bollard::exec::StartExecResults::Attached { output, .. } = started else {
            return Err(
                format!("the exec instance in {container} detached instead of streaming").into(),
            );
        };
        Ok(StartedExec {
            exec_id: exec.id,
            output,
        })
    }

    /// Streams a started exec to its end: `stdout`/`stderr` events as the
    /// output arrives, then one final `exit` event. A failure here leaves
    /// the command's outcome unknown — it started, and nothing can prove
    /// how far it went.
    ///
    /// # Errors
    ///
    /// Returns an error when the output stream or the exit-code poll
    /// fails; output streamed before the error still reached the sink.
    pub async fn pump(
        &self,
        mut started: StartedExec,
        sink: tokio::sync::mpsc::Sender<ExecEvent>,
    ) -> SharedResult<()> {
        while let Some(chunk) = started.output.next().await {
            let chunk = chunk.map_err(|e| format!("failed to read exec output: {e}"))?;
            let event = match chunk {
                bollard::container::LogOutput::StdOut { message } => ExecEvent::Stdout {
                    text: String::from_utf8_lossy(&message).into_owned(),
                },
                bollard::container::LogOutput::StdErr { message } => ExecEvent::Stderr {
                    text: String::from_utf8_lossy(&message).into_owned(),
                },
                // console arrives only in TTY mode, which this runner never sets
                bollard::container::LogOutput::Console { message } => ExecEvent::Stdout {
                    text: String::from_utf8_lossy(&message).into_owned(),
                },
                bollard::container::LogOutput::StdIn { .. } => continue,
            };
            if sink.send(event).await.is_err() {
                // the consumer went away (client disconnected): stop early
                return Ok(());
            }
        }

        let exit_code = self.wait_exit(&started.exec_id).await?;
        let _ = sink.send(ExecEvent::Exit { code: exit_code }).await;
        Ok(())
    }

    /// Runs a command in a container and streams its output through `sink`:
    /// `stdout`/`stderr` events as the output arrives, then one final `exit`
    /// event. The sink sees the exit event exactly once when the command
    /// started successfully. `working_dir` is the command's directory inside
    /// the container (the workspace is the natural default; the container
    /// itself deliberately carries no working dir — see the orchestrator).
    ///
    /// # Errors
    ///
    /// Returns an error when the exec instance cannot be created or started;
    /// output streamed before such an error still reached the sink.
    pub async fn run(
        &self,
        container: &str,
        cmd: Vec<String>,
        working_dir: Option<&str>,
        sink: tokio::sync::mpsc::Sender<ExecEvent>,
    ) -> SharedResult<()> {
        let started = self.start(container, cmd, working_dir).await?;
        self.pump(started, sink).await
    }

    /// Runs a command in the container's workspace and collects its streams
    /// and exit code.
    ///
    /// # Errors
    ///
    /// Returns an error when the command cannot start; a nonzero exit code
    /// is *not* an error (check [`ExecOutcome::exit_code`]).
    pub async fn run_collect(
        &self,
        container: &str,
        cmd: Vec<String>,
    ) -> SharedResult<ExecOutcome> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ExecEvent>(64);
        let runner = self.clone();
        let container = container.to_string();
        let handle = tokio::spawn(async move {
            runner
                .run(
                    &container,
                    cmd,
                    Some(crate::orchestrator::WORKSPACE_PATH),
                    tx,
                )
                .await
        });
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        while let Some(event) = rx.recv().await {
            match event {
                ExecEvent::Stdout { text } => stdout.extend_from_slice(text.as_bytes()),
                ExecEvent::Stderr { text } => stderr.extend_from_slice(text.as_bytes()),
                ExecEvent::Exit { code } => exit_code = Some(code),
            }
        }
        handle
            .await
            .map_err(|e| format!("the exec task failed: {e}"))??;
        Ok(ExecOutcome {
            exit_code: exit_code.unwrap_or(-1),
            stdout,
            stderr,
        })
    }

    /// Polls one exec instance until it finishes and returns its exit code.
    async fn wait_exit(&self, exec_id: &str) -> SharedResult<i32> {
        let deadline = tokio::time::Instant::now() + WAIT_EXIT_LIMIT;
        loop {
            let inspect = self
                .docker
                .inspect_exec(exec_id)
                .await
                .map_err(|e| format!("failed to inspect the exec instance {exec_id}: {e}"))?;
            if !inspect.running.unwrap_or(false) {
                return Ok(inspect.exit_code.unwrap_or(-1) as i32);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "the command did not finish within {}s",
                    WAIT_EXIT_LIMIT.as_secs()
                )
                .into());
            }
            tokio::time::sleep(WAIT_EXIT_POLL).await;
        }
    }

    /// Copies files into the environment workspace: each
    /// `(relative path, contents)` pair lands under `/workspace`.
    ///
    /// # Errors
    ///
    /// Returns an error when a path escapes the workspace (absolute paths and
    /// `..` are rejected) or the archive upload fails.
    pub async fn copy_in(&self, container: &str, files: Vec<WorkspaceFile>) -> SharedResult<usize> {
        let archive = tar_of(&files)?;
        self.upload_workspace(container, &archive, crate::orchestrator::WORKSPACE_PATH)
            .await?;
        Ok(files.len())
    }

    /// Copies files out of the environment workspace: every regular file
    /// under the given relative paths is read back.
    ///
    /// # Errors
    ///
    /// Returns an error when a path escapes the workspace or the download
    /// fails; a missing workspace path errors with the engine's message.
    pub async fn copy_out(
        &self,
        container: &str,
        paths: Vec<String>,
    ) -> SharedResult<Vec<WorkspaceFile>> {
        use bollard::query_parameters::DownloadFromContainerOptionsBuilder;

        let mut files = Vec::new();
        for path in paths {
            let relative = safe_relative(&path)?;
            let full = format!("{}/{}", crate::orchestrator::WORKSPACE_PATH, relative);
            let stream = self.docker.download_from_container(
                container,
                Some(
                    DownloadFromContainerOptionsBuilder::default()
                        .path(&full)
                        .build(),
                ),
            );
            let mut archive: Vec<u8> = Vec::new();
            let mut stream = Box::pin(stream);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk
                    .map_err(|e| format!("failed to download {full} from {container}: {e}"))?;
                archive.extend_from_slice(&chunk);
            }
            files.extend(read_tar(&archive, &relative)?);
        }
        Ok(files)
    }

    /// Uploads one tar archive into a container at `path` (the connection
    /// info lands in the workspace this way).
    ///
    /// # Errors
    ///
    /// Returns an error when the upload fails.
    pub async fn upload_workspace(
        &self,
        container: &str,
        archive: &[u8],
        path: &str,
    ) -> SharedResult<()> {
        use bollard::query_parameters::UploadToContainerOptionsBuilder;

        self.docker
            .upload_to_container(
                container,
                Some(
                    UploadToContainerOptionsBuilder::default()
                        .path(path)
                        .build(),
                ),
                bollard::body_full(bytes::Bytes::from(archive.to_vec())),
            )
            .await
            .map_err(|e| format!("failed to upload into {container} at {path}: {e}"))?;
        Ok(())
    }
}

/// One file of the workspace, path relative to `/workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFile {
    /// Path relative to the workspace root, POSIX separators, no leading `/`.
    pub path: String,
    /// The file contents, standard transmission encoding per the API
    /// (base64 in the HTTP API).
    pub contents: Vec<u8>,
}

/// Builds the connection-info archive the orchestrator injects into the
/// workspace: `.aioverload/services.json` and `.aioverload/services.env`.
///
/// # Errors
///
/// Returns an error when the archive cannot be written (I/O or invalid
/// entry names — never for the well-known names here).
pub fn info_tar(services_json: &[u8], services_env: &[u8]) -> SharedResult<Vec<u8>> {
    tar_of(&[
        WorkspaceFile {
            path: format!(
                "{}/{}",
                crate::orchestrator::INFO_DIR,
                crate::orchestrator::SERVICES_JSON
            ),
            contents: services_json.to_vec(),
        },
        WorkspaceFile {
            path: format!(
                "{}/{}",
                crate::orchestrator::INFO_DIR,
                crate::orchestrator::SERVICES_ENV
            ),
            contents: services_env.to_vec(),
        },
    ])
}

/// Builds one in-memory tar archive from workspace files.
///
/// # Errors
///
/// Returns an error when a path escapes the workspace or the archive cannot
/// be written.
pub fn tar_of(files: &[WorkspaceFile]) -> SharedResult<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    for file in files {
        let relative = safe_relative(&file.path)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(file.contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, &relative, std::io::Cursor::new(&file.contents))
            .map_err(|e| format!("failed to archive `{}`: {e}", file.path))?;
    }
    builder
        .into_inner()
        .map_err(|e| format!("failed to finish the archive: {e}").into())
}

/// Reads every regular file out of one downloaded archive, mapping entry
/// names back to workspace-relative paths. The engine's archive names its
/// entries relative to the *parent* of the requested path: a directory
/// request yields `dir/...` entries (already workspace-relative), a file
/// request yields the bare file name (prefixed with the requested parent
/// here).
fn read_tar(archive: &[u8], requested: &str) -> SharedResult<Vec<WorkspaceFile>> {
    let parent_of_requested = requested
        .rsplit_once('/')
        .map(|(parent, _)| format!("{parent}/"))
        .unwrap_or_default();
    let mut reader = tar::Archive::new(archive);
    let mut files = Vec::new();
    for entry in reader
        .entries()
        .map_err(|e| format!("failed to read the downloaded archive for {requested}: {e}"))?
    {
        let mut entry =
            entry.map_err(|e| format!("failed to read one archive entry of {requested}: {e}"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry
            .path()
            .map_err(|e| format!("failed to read one archive entry path of {requested}: {e}"))?
            .to_string_lossy()
            .trim_start_matches('/')
            .to_string();
        // directory requests keep their own prefix; file requests carry
        // only the basename and get the requested parent re-attached
        let path = if name.starts_with(&parent_of_requested) || name == requested {
            name
        } else {
            format!("{parent_of_requested}{name}")
        };
        let mut contents = Vec::new();
        entry
            .read_to_end(&mut contents)
            .map_err(|e| format!("failed to read the file `{path}` out of {requested}: {e}"))?;
        files.push(WorkspaceFile { path, contents });
    }
    Ok(files)
}

/// Validates one workspace-relative path: relative (no leading `/`),
/// non-empty, with no empty segments and no `..` — traversal out of the
/// workspace is refused.
///
/// # Errors
///
/// Returns one clear error naming the offending path.
pub fn safe_relative(path: &str) -> SharedResult<String> {
    let invalid = |why: &str| format!("invalid workspace path `{path}`: {why}");
    if path.starts_with('/') {
        return Err(invalid("paths are relative to the workspace root").into());
    }
    if path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "..")
    {
        return Err(invalid("empty segments and `..` are not allowed").into());
    }
    if path.is_empty() {
        return Err(invalid("it is empty").into());
    }
    Ok(path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_to_ndjson_lines() {
        let stdout = serde_json::to_string(&ExecEvent::Stdout {
            text: "hello".into(),
        })
        .unwrap();
        assert_eq!(stdout, r#"{"type":"stdout","text":"hello"}"#);
        let exit = serde_json::to_string(&ExecEvent::Exit { code: 3 }).unwrap();
        assert_eq!(exit, r#"{"type":"exit","code":3}"#);
        let parsed: ExecEvent = serde_json::from_str(&exit).unwrap();
        assert_eq!(parsed, ExecEvent::Exit { code: 3 });
    }

    #[test]
    fn workspace_paths_are_validated() {
        assert_eq!(safe_relative("notes/a.txt").unwrap(), "notes/a.txt");
        for bad in ["", "/etc/passwd", "a//b", "a/../b", "..", "/"] {
            let err = safe_relative(bad).unwrap_err().to_string();
            assert!(err.contains(bad) || bad.is_empty(), "error names it: {err}");
        }
    }

    #[test]
    fn tar_roundtrip_of_workspace_files() {
        let files = vec![
            WorkspaceFile {
                path: "notes/a.txt".into(),
                contents: b"alpha".to_vec(),
            },
            WorkspaceFile {
                path: "notes/deeper/b.txt".into(),
                contents: b"beta".to_vec(),
            },
        ];
        let archive = tar_of(&files).unwrap();
        // the engine strips the download prefix; simulate with the same prefix
        let read = read_tar(&archive, "").unwrap();
        assert_eq!(read, files);
    }

    #[test]
    fn tar_rejects_escaping_paths() {
        let bad = WorkspaceFile {
            path: "../escape".into(),
            contents: Vec::new(),
        };
        assert!(tar_of(&[bad]).is_err());
    }

    #[test]
    fn info_tar_carries_the_two_well_known_files() {
        let archive = info_tar(b"[]", b"KEY=value\n").unwrap();
        let files = read_tar(&archive, "").unwrap();
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [".aioverload/services.json", ".aioverload/services.env"]
        );
        assert_eq!(files[0].contents, b"[]");
        assert_eq!(files[1].contents, b"KEY=value\n");
    }
}
