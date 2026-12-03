//! The idempotent operations layer (ADR-0013, ADR-0016): every mutating
//! environment operation — create, exec, files, destroy — executed exactly
//! once per caller-supplied id, durably, whatever the face.
//!
//! This is the seam both faces call: the HTTP handlers today, the NATS
//! command face next (a JetStream redelivery is just another begin with the
//! same id). The layer owns the begin/complete protocol against
//! [`Store`] and drives the
//! [`Orchestrator`]; it never trusts a
//! payload identity — the ids arrive verified from the face.
//!
//! The honesty rules:
//!
//! - **completed is terminal**: the stored result replays verbatim, the
//!   effect never re-runs;
//! - **transient failures retry**: a redelivery takes the command over and
//!   re-runs it — only failures that provably had no effect (the exec
//!   never started, a transient engine error) are classified transient;
//! - **unknown outcomes are terminal**: a command lost mid-flight (crash,
//!   lease expiry, a broken stream after the start) is never silently
//!   re-run — re-running could double the effect — its stored error says
//!   so, and the caller retries under a new id;
//! - **get-or-create tells the truth**: a replayed create verifies the
//!   environment still exists on the engine; a vanished one (swept,
//!   destroyed outside the API) frees the id for a fresh creation.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use aioverload_shared::tracing;

use crate::exec::{ExecEvent, ExecOutcome, WorkspaceFile};
use crate::manifest::Manifest;
use crate::orchestrator::{EnvRecord, EnvStatus, Orchestrator, WORKSPACE_PATH, vanished};
use crate::store::{BeginCommand, BeginCreate, Store};

/// How long a crashed creation blocks its id before a redelivery takes it
/// over (creations finish in seconds to a few minutes, image pulls
/// included).
const CREATE_LEASE: Duration = Duration::from_secs(900);
/// How long a crashed exec blocks its command id before reconciliation —
/// deliberately past the runner's own one-hour hung-command limit, so a
/// live command is never reconciled under its executor.
const EXEC_LEASE: Duration = Duration::from_secs(5400);
/// The lease of the file commands.
const FILES_LEASE: Duration = Duration::from_secs(900);
/// The lease of the destroy command.
const DESTROY_LEASE: Duration = Duration::from_secs(900);

/// How the operation concluded: executed by this call, or replayed from
/// the store. Faces use it to stay honest (no duplicate lifecycle events,
/// an accurate status code).
#[derive(Debug, Clone, PartialEq)]
pub enum OpOutcome<T> {
    /// This call performed the effect.
    Executed(T),
    /// The effect happened before (or elsewhere); this is the stored
    /// result, verbatim.
    Replayed(T),
}

impl<T> OpOutcome<T> {
    /// The value, whichever way it arrived.
    #[must_use]
    pub fn into_inner(self) -> T {
        match self {
            OpOutcome::Executed(value) | OpOutcome::Replayed(value) => value,
        }
    }

    /// Whether this call performed the effect.
    #[must_use]
    pub fn was_executed(&self) -> bool {
        matches!(self, OpOutcome::Executed(_))
    }
}

/// The operation error, shaped for both faces: the HTTP layer maps it to a
/// status code, the command face will map it to a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsError {
    /// No environment with this id exists (`404`).
    NotFound(String),
    /// The id exists with different content (`409`).
    Conflict(String),
    /// Another instance is executing this id right now (`409`, retryable
    /// by redelivery).
    InProgress(String),
    /// The operation failed; transient failures are retryable under the
    /// same id, terminal ones replay this same error (`500`).
    Failed(String),
}

impl std::fmt::Display for OpsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpsError::NotFound(message)
            | OpsError::Conflict(message)
            | OpsError::InProgress(message)
            | OpsError::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for OpsError {}

/// Maps a store failure to the internal error it is.
fn internal(error: impl std::fmt::Display) -> OpsError {
    OpsError::Failed(format!("the idempotence store failed: {error}"))
}

/// Classifies an engine error that happened before any effect: unknown
/// environments are terminal (a redelivery would find the same absence),
/// anything else is transient and retryable.
fn pre_effect_error(message: String) -> (bool, OpsError) {
    if message.contains("no such environment") {
        (false, OpsError::NotFound(message))
    } else {
        (true, OpsError::Failed(message))
    }
}

/// The canonical hash of a manifest: the get-or-create identity of its
/// content. Public for reconciliation tooling (and the tests that seed
/// crashed creators).
#[must_use]
pub fn manifest_hash(manifest: &Manifest) -> String {
    let manifest_json = serde_json::to_value(manifest).unwrap_or_default();
    sha256_hex(&serde_json::to_vec(&manifest_json).unwrap_or_default())
}

/// The sha256 hex of some canonical bytes.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// The canonical hash of one command request: same id with a different
/// kind, resource or payload is a conflict, and this is what proves it.
fn request_hash(kind: &str, env_id: Uuid, payload: &serde_json::Value) -> String {
    let canonical = serde_json::json!({
        "kind": kind,
        "env_id": env_id,
        "payload": payload,
    });
    sha256_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// The stored form of an exec result: the exact streams and exit code the
/// caller saw, replayed verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredExec {
    /// The command's exit code.
    exit_code: i32,
    /// Everything the command wrote to stdout, base64.
    stdout_b64: String,
    /// Everything the command wrote to stderr, base64.
    stderr_b64: String,
}

impl StoredExec {
    /// Captures a collected outcome.
    fn from_outcome(outcome: &ExecOutcome) -> Self {
        StoredExec {
            exit_code: outcome.exit_code,
            stdout_b64: BASE64.encode(&outcome.stdout),
            stderr_b64: BASE64.encode(&outcome.stderr),
        }
    }

    /// Rebuilds the outcome for replay.
    fn to_outcome(&self) -> Result<ExecOutcome, OpsError> {
        let decode = |field: &str, value: &str| {
            BASE64
                .decode(value)
                .map_err(|e| OpsError::Failed(format!("the stored exec {field} is corrupt: {e}")))
        };
        Ok(ExecOutcome {
            exit_code: self.exit_code,
            stdout: decode("stdout", &self.stdout_b64)?,
            stderr: decode("stderr", &self.stderr_b64)?,
        })
    }
}

/// Streams a replayed outcome into the live sink, in the same event shape
/// a fresh run produces.
async fn emit_outcome(live: &Option<tokio::sync::mpsc::Sender<ExecEvent>>, outcome: &ExecOutcome) {
    let Some(live) = live else { return };
    if !outcome.stdout.is_empty() {
        let _ = live
            .send(ExecEvent::Stdout {
                text: String::from_utf8_lossy(&outcome.stdout).into_owned(),
            })
            .await;
    }
    if !outcome.stderr.is_empty() {
        let _ = live
            .send(ExecEvent::Stderr {
                text: String::from_utf8_lossy(&outcome.stderr).into_owned(),
            })
            .await;
    }
    let _ = live
        .send(ExecEvent::Exit {
            code: outcome.exit_code,
        })
        .await;
}

/// Creates (or gets) an environment. `env_id` is the caller's id — absent,
/// one is generated and the call is a plain creation. Same id with the
/// same manifest and owner replays the stored record; different content is
/// a conflict; a creation in flight elsewhere reports `InProgress`; a
/// crashed creation is reconciled against the engine (adopted when it
/// completed, destroyed and recreated when partial) before this call
/// returns.
///
/// # Errors
///
/// [`OpsError::Conflict`] on content mismatch, [`OpsError::InProgress`]
/// while another instance creates, [`OpsError::Failed`] on creation or
/// store failure.
pub async fn create_env(
    store: &Store,
    orchestrator: &Orchestrator,
    manifest: &Manifest,
    creator: Uuid,
    env_id: Option<Uuid>,
) -> Result<OpOutcome<EnvRecord>, OpsError> {
    let env_id = env_id.unwrap_or_else(Uuid::now_v7);
    // the get-or-create row never persists a secret: a bridge spec's env
    // carries the deployment's credentials, so the stored manifest is the
    // redacted copy (ADR-0019 — the API key plaintext is never persisted
    // anywhere). The conflict hash stays over the full manifest, so
    // get-or-create identity is unaffected; nothing ever reads the stored
    // manifest back (replays answer the stored record, reconciliations
    // re-plan from the caller's manifest).
    let stored_manifest = match &manifest.bridge {
        Some(bridge) => Manifest {
            bridge: Some(bridge.redacted()),
            ..manifest.clone()
        },
        None => manifest.clone(),
    };
    let manifest_json = serde_json::to_value(&stored_manifest)
        .map_err(|e| internal(format_args!("manifest: {e}")))?;
    let manifest_hash = manifest_hash(manifest);
    // the loop runs at most twice: a replay whose environment vanished from
    // the engine frees the id and the begin runs once more, fresh
    for _ in 0..2 {
        match store
            .begin_create(
                env_id,
                creator,
                &manifest_json,
                &manifest_hash,
                CREATE_LEASE,
            )
            .await
            .map_err(internal)?
        {
            BeginCreate::Conflict => {
                return Err(OpsError::Conflict(format!(
                    "environment {env_id} already exists with a different manifest or owner"
                )));
            }
            BeginCreate::InProgress => {
                return Err(OpsError::InProgress(format!(
                    "environment {env_id} is being created by another instance; retry"
                )));
            }
            BeginCreate::Replay(record) => {
                // get-or-create tells the truth: the stored record replays
                // only while the engine still has the environment — and
                // only a genuine not-found proves it gone. A transient
                // engine error frees nothing and recreates nothing, and a
                // list-based miss is confirmed by an exact-name lookup
                // before the id is freed (the list index lags creations).
                match orchestrator.inspect_env(env_id).await {
                    Ok(_) => {
                        let record: EnvRecord = serde_json::from_value(record)
                            .map_err(|e| internal(format_args!("stored record: {e}")))?;
                        return Ok(OpOutcome::Replayed(record));
                    }
                    Err(e) if !vanished(&e.to_string()) => {
                        return Err(OpsError::Failed(format!(
                            "the environment {env_id} cannot be verified on the engine right now: {e}"
                        )));
                    }
                    Err(_) => {
                        if orchestrator.env_exists(env_id).await.map_err(internal)? {
                            return Err(OpsError::Failed(format!(
                                "the environment {env_id} looked gone to a listing but its \
                                 network exists; retry"
                            )));
                        }
                        tracing::info!(
                            %env_id,
                            "the stored environment vanished from the engine; freeing the id"
                        );
                        store.delete_env(env_id).await.map_err(internal)?;
                    }
                }
            }
            BeginCreate::FreshAfterCrash => {
                // the previous creator crashed: the engine may hold a
                // complete environment (adopt it), a partial one, or
                // nothing — and an engine that cannot answer right now
                // proves none of these, so nothing is touched
                match orchestrator.inspect_env(env_id).await {
                    Ok(record) if record.status == EnvStatus::Ready => {
                        let record_json = serde_json::to_value(&record)
                            .map_err(|e| internal(format_args!("record: {e}")))?;
                        store
                            .complete_create(env_id, &record_json)
                            .await
                            .map_err(internal)?;
                        tracing::info!(%env_id, "adopted the environment a crashed creator completed");
                        return Ok(OpOutcome::Replayed(record));
                    }
                    Ok(_) => {
                        // the engine answers and the environment is
                        // partial: clean it, then create
                        if let Err(e) = orchestrator.destroy_env(env_id).await {
                            store
                                .fail_create(env_id, &e.to_string())
                                .await
                                .map_err(internal)?;
                            return Err(OpsError::Failed(format!(
                                "reconciling the crashed creation of {env_id} failed: {e}"
                            )));
                        }
                        let record =
                            create_fresh(store, orchestrator, manifest, creator, env_id).await?;
                        return Ok(OpOutcome::Executed(record));
                    }
                    Err(e) if vanished(&e.to_string()) => {
                        // no containers per the listing — but the list
                        // index lags creations: only an exact-name miss
                        // proves there is nothing to adopt
                        if orchestrator.env_exists(env_id).await.map_err(internal)? {
                            let message = format!(
                                "the crashed creation of {env_id} looked gone to a listing \
                                 but its network exists; retry"
                            );
                            store
                                .fail_create(env_id, &message)
                                .await
                                .map_err(internal)?;
                            return Err(OpsError::Failed(message));
                        }
                        // possibly containerless leftovers (network,
                        // volume): destroy cleans them and is a no-op on
                        // nothing
                        if let Err(e) = orchestrator.destroy_env(env_id).await
                            && !vanished(&e.to_string())
                        {
                            store
                                .fail_create(env_id, &e.to_string())
                                .await
                                .map_err(internal)?;
                            return Err(OpsError::Failed(format!(
                                "reconciling the crashed creation of {env_id} failed: {e}"
                            )));
                        }
                        let record =
                            create_fresh(store, orchestrator, manifest, creator, env_id).await?;
                        return Ok(OpOutcome::Executed(record));
                    }
                    Err(e) => {
                        // the engine cannot answer: touch nothing, stay
                        // retryable
                        let message = format!(
                            "the crashed creation of {env_id} cannot be reconciled \
                             while the engine is unreachable: {e}"
                        );
                        store
                            .fail_create(env_id, &message)
                            .await
                            .map_err(internal)?;
                        return Err(OpsError::Failed(message));
                    }
                }
            }
            BeginCreate::Fresh => {
                let record = create_fresh(store, orchestrator, manifest, creator, env_id).await?;
                return Ok(OpOutcome::Executed(record));
            }
        }
    }
    Err(OpsError::Failed(format!(
        "the creation of {env_id} did not settle"
    )))
}

/// The engine half of a claimed creation: materialize, then store the
/// record; a failure is recorded as retryable.
async fn create_fresh(
    store: &Store,
    orchestrator: &Orchestrator,
    manifest: &Manifest,
    creator: Uuid,
    env_id: Uuid,
) -> Result<EnvRecord, OpsError> {
    match orchestrator
        .create_env_with_id(manifest, creator, env_id)
        .await
    {
        Ok(record) => {
            let record_json =
                serde_json::to_value(&record).map_err(|e| internal(format_args!("record: {e}")))?;
            store
                .complete_create(env_id, &record_json)
                .await
                .map_err(internal)?;
            Ok(record)
        }
        Err(e) => {
            let message = e.to_string();
            // materialize already destroyed the partial environment; the
            // failure is recorded so a redelivery may take over and retry
            store
                .fail_create(env_id, &message)
                .await
                .map_err(internal)?;
            Err(OpsError::Failed(message))
        }
    }
}

/// The begin half of an exec: everything that can fail before a single
/// byte streams, decided synchronously so the face can answer with a real
/// status code (the HTTP handler maps it, the command face will reply it).
#[derive(Debug)]
pub enum ExecPlan {
    /// The command ran already: the stored outcome, to stream as-is.
    Replay(ExecOutcome),
    /// This caller owns the execution: run it with [`run_fresh`].
    Fresh(FreshExec),
}

/// A claimed, not-yet-started execution. The split from [`begin_exec`] is
/// the streaming seam: the face decides its response from the begin, then
/// runs the command while streaming.
pub struct FreshExec {
    /// The store the completion lands in.
    store: Store,
    /// The claimed command id.
    command_id: Uuid,
    /// The runner cloned off the orchestrator.
    runner: crate::exec::ExecRunner,
    /// The primary container the command runs in.
    container: String,
    /// The command and its arguments.
    cmd: Vec<String>,
    /// The resolved working directory.
    working_dir: String,
}

impl std::fmt::Debug for FreshExec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreshExec")
            .field("command_id", &self.command_id)
            .field("container", &self.container)
            .field("cmd", &self.cmd)
            .field("working_dir", &self.working_dir)
            .finish_non_exhaustive()
    }
}

/// Executes a claimed command: streams through `live` as it runs, stores
/// the outcome for replay, and keeps the honesty rules — a start failure
/// is retryable (nothing ran), a mid-flight loss is terminal (the outcome
/// is unknown).
///
/// # Errors
///
/// [`OpsError::Failed`] on start, mid-flight loss, or store failure.
pub async fn run_fresh(
    fresh: FreshExec,
    live: Option<tokio::sync::mpsc::Sender<ExecEvent>>,
) -> Result<ExecOutcome, OpsError> {
    let FreshExec {
        store,
        command_id,
        runner,
        container,
        cmd,
        working_dir,
    } = fresh;
    let started = match runner.start(&container, cmd, Some(&working_dir)).await {
        Ok(started) => started,
        Err(e) => {
            let message = e.to_string();
            store
                .fail_command(command_id, true, &message)
                .await
                .map_err(internal)?;
            return Err(OpsError::Failed(message));
        }
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ExecEvent>(64);
    // the collector never drops its receiver early, so the pump always runs
    // the command to completion; the live sink is best-effort on top — a
    // disconnected client does not stop an idempotent command
    let collector = tokio::spawn(async move {
        let mut outcome = ExecOutcome {
            exit_code: -1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        while let Some(event) = rx.recv().await {
            match &event {
                ExecEvent::Stdout { text } => outcome.stdout.extend_from_slice(text.as_bytes()),
                ExecEvent::Stderr { text } => outcome.stderr.extend_from_slice(text.as_bytes()),
                ExecEvent::Exit { code } => outcome.exit_code = *code,
            }
            if let Some(live) = &live {
                let _ = live.send(event).await;
            }
        }
        outcome
    });
    let pumped = runner.pump(started, tx).await;
    let outcome = collector
        .await
        .map_err(|e| internal(format_args!("the exec collector failed: {e}")))?;
    if let Err(e) = pumped {
        let message = format!(
            "the command was lost mid-execution and its outcome is unknown — \
             retry with a new command id: {e}"
        );
        store
            .fail_command(command_id, false, &message)
            .await
            .map_err(internal)?;
        return Err(OpsError::Failed(message));
    }
    let stored = serde_json::to_value(StoredExec::from_outcome(&outcome))
        .map_err(|e| internal(format_args!("exec result: {e}")))?;
    store
        .complete_command(command_id, &stored)
        .await
        .map_err(internal)?;
    Ok(outcome)
}

/// Begins an exec, exactly once per `command_id`: the replay, the conflict,
/// the in-progress report or the claimed execution — before anything
/// streams.
///
/// # Errors
///
/// [`OpsError::NotFound`] on unknown environments, [`OpsError::Conflict`]
/// on payload mismatch, [`OpsError::InProgress`] while another instance
/// runs the command, [`OpsError::Failed`] otherwise.
pub async fn begin_exec(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Uuid,
    cmd: Vec<String>,
    working_dir: Option<String>,
) -> Result<ExecPlan, OpsError> {
    let working_dir = working_dir.unwrap_or_else(|| WORKSPACE_PATH.to_string());
    let hash = request_hash(
        "exec",
        env_id,
        &serde_json::json!({ "cmd": cmd, "working_dir": working_dir }),
    );
    match store
        .begin_command(command_id, env_id, "exec", &hash, EXEC_LEASE)
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Replay(result) => {
            let stored: StoredExec = serde_json::from_value(result)
                .map_err(|e| internal(format_args!("stored exec result: {e}")))?;
            Ok(ExecPlan::Replay(stored.to_outcome()?))
        }
        BeginCommand::Fresh => match orchestrator.primary_container(env_id).await {
            Ok(container) => Ok(ExecPlan::Fresh(FreshExec {
                store: store.clone(),
                command_id,
                runner: orchestrator.exec().clone(),
                container,
                cmd,
                working_dir,
            })),
            Err(e) => {
                let (transient, error) = pre_effect_error(e.to_string());
                store
                    .fail_command(command_id, transient, &error.to_string())
                    .await
                    .map_err(internal)?;
                Err(error)
            }
        },
    }
}

/// Executes a command in the environment's primary container, exactly once
/// per `command_id` — the non-streaming convenience over [`begin_exec`] +
/// [`run_fresh`]. The live sink receives the output as it streams (from
/// the engine on a fresh run, from the store on a replay) and the
/// collected outcome is stored for verbatim replay.
///
/// # Errors
///
/// Same shape as [`begin_exec`].
pub async fn exec(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Uuid,
    cmd: Vec<String>,
    working_dir: Option<String>,
    live: Option<tokio::sync::mpsc::Sender<ExecEvent>>,
) -> Result<OpOutcome<ExecOutcome>, OpsError> {
    match begin_exec(store, orchestrator, env_id, command_id, cmd, working_dir).await? {
        ExecPlan::Replay(outcome) => {
            emit_outcome(&live, &outcome).await;
            Ok(OpOutcome::Replayed(outcome))
        }
        ExecPlan::Fresh(fresh) => Ok(OpOutcome::Executed(run_fresh(fresh, live).await?)),
    }
}

/// The stored form of a file-copy result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredCopyIn {
    /// How many files landed in the workspace.
    copied: usize,
}

/// The stored form of a file-read result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredCopyOut {
    /// The files, base64-encoded.
    files: Vec<StoredFile>,
}

/// One stored file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredFile {
    /// Workspace-relative path.
    path: String,
    /// The contents, base64.
    content_b64: String,
}

/// Copies files into the workspace, exactly once per `command_id`. The
/// same payload re-uploaded could not double anything (identical bytes
/// overwrite identically), but the journal still replays instead of
/// re-uploading — a replayed copy never overwrites what the environment
/// did to the file since.
///
/// # Errors
///
/// Same shape as [`exec`].
pub async fn copy_in(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Uuid,
    files: Vec<WorkspaceFile>,
) -> Result<OpOutcome<usize>, OpsError> {
    let payload = serde_json::json!({
        "files": files
            .iter()
            .map(|file| serde_json::json!({
                "path": file.path,
                "content_b64": BASE64.encode(&file.contents),
            }))
            .collect::<Vec<_>>(),
    });
    let hash = request_hash("copy_in", env_id, &payload);
    match store
        .begin_command(command_id, env_id, "copy_in", &hash, FILES_LEASE)
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Replay(result) => {
            let stored: StoredCopyIn = serde_json::from_value(result)
                .map_err(|e| internal(format_args!("stored copy result: {e}")))?;
            Ok(OpOutcome::Replayed(stored.copied))
        }
        BeginCommand::Fresh => {
            let container = match orchestrator.primary_container(env_id).await {
                Ok(container) => container,
                Err(e) => {
                    let (transient, error) = pre_effect_error(e.to_string());
                    store
                        .fail_command(command_id, transient, &error.to_string())
                        .await
                        .map_err(internal)?;
                    return Err(error);
                }
            };
            match orchestrator.exec().copy_in(&container, files).await {
                Ok(copied) => {
                    let stored = serde_json::to_value(StoredCopyIn { copied })
                        .map_err(|e| internal(format_args!("copy result: {e}")))?;
                    store
                        .complete_command(command_id, &stored)
                        .await
                        .map_err(internal)?;
                    Ok(OpOutcome::Executed(copied))
                }
                Err(e) => {
                    // an upload of identical bytes re-runs identically:
                    // copy failures are retryable
                    let message = e.to_string();
                    store
                        .fail_command(command_id, true, &message)
                        .await
                        .map_err(internal)?;
                    Err(OpsError::Failed(message))
                }
            }
        }
    }
}

/// Reads files out of the workspace, exactly once per `command_id`: the
/// stored read replays even if the environment changed the files since —
/// the caller sees what its command saw.
///
/// # Errors
///
/// Same shape as [`exec`].
pub async fn copy_out(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Uuid,
    paths: Vec<String>,
) -> Result<OpOutcome<Vec<WorkspaceFile>>, OpsError> {
    let hash = request_hash("copy_out", env_id, &serde_json::json!({ "paths": paths }));
    match store
        .begin_command(command_id, env_id, "copy_out", &hash, FILES_LEASE)
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Replay(result) => {
            let stored: StoredCopyOut = serde_json::from_value(result)
                .map_err(|e| internal(format_args!("stored copy result: {e}")))?;
            let mut files = Vec::with_capacity(stored.files.len());
            for file in stored.files {
                let contents = BASE64.decode(&file.content_b64).map_err(|e| {
                    OpsError::Failed(format!("the stored file `{}` is corrupt: {e}", file.path))
                })?;
                files.push(WorkspaceFile {
                    path: file.path,
                    contents,
                });
            }
            Ok(OpOutcome::Replayed(files))
        }
        BeginCommand::Fresh => {
            let container = match orchestrator.primary_container(env_id).await {
                Ok(container) => container,
                Err(e) => {
                    let (transient, error) = pre_effect_error(e.to_string());
                    store
                        .fail_command(command_id, transient, &error.to_string())
                        .await
                        .map_err(internal)?;
                    return Err(error);
                }
            };
            match orchestrator.exec().copy_out(&container, paths).await {
                Ok(files) => {
                    let stored = serde_json::to_value(StoredCopyOut {
                        files: files
                            .iter()
                            .map(|file| StoredFile {
                                path: file.path.clone(),
                                content_b64: BASE64.encode(&file.contents),
                            })
                            .collect(),
                    })
                    .map_err(|e| internal(format_args!("copy result: {e}")))?;
                    store
                        .complete_command(command_id, &stored)
                        .await
                        .map_err(internal)?;
                    Ok(OpOutcome::Executed(files))
                }
                Err(e) => {
                    // reads have no effect: always retryable
                    let message = e.to_string();
                    store
                        .fail_command(command_id, true, &message)
                        .await
                        .map_err(internal)?;
                    Err(OpsError::Failed(message))
                }
            }
        }
    }
}

/// Destroys an environment, exactly once per `command_id`. Without a
/// command id the destroy is the plain pre-idempotence call (still
/// cleaning the get-or-create row). `404` means already gone, whichever
/// way the caller arrives: a replayed destroy reports the success it
/// recorded, a fresh destroy of a missing environment reports `NotFound`,
/// and both stay true on redelivery.
///
/// # Errors
///
/// [`OpsError::NotFound`] when the environment is already gone,
/// [`OpsError::Conflict`] on id mismatch, [`OpsError::InProgress`] while
/// another instance destroys, [`OpsError::Failed`] otherwise (partial
/// destroys are retryable).
pub async fn destroy(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Option<Uuid>,
) -> Result<OpOutcome<()>, OpsError> {
    let Some(command_id) = command_id else {
        return match orchestrator.destroy_env(env_id).await {
            Ok(()) => {
                if let Err(e) = store.delete_env(env_id).await {
                    tracing::warn!(%env_id, error = %e, "cleaning the creation row failed");
                }
                Ok(OpOutcome::Executed(()))
            }
            Err(e) => {
                let message = e.to_string();
                if message.contains("no such environment") {
                    if let Err(e) = store.delete_env(env_id).await {
                        tracing::warn!(%env_id, error = %e, "cleaning the creation row failed");
                    }
                    Err(OpsError::NotFound(message))
                } else {
                    Err(OpsError::Failed(message))
                }
            }
        };
    };
    let hash = request_hash("destroy", env_id, &serde_json::Value::Null);
    match store
        .begin_command(command_id, env_id, "destroy", &hash, DESTROY_LEASE)
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::Replay(_) => Ok(OpOutcome::Replayed(())),
        BeginCommand::ReplayFailure(error) => {
            if error.contains("no such environment") {
                Err(OpsError::NotFound(error))
            } else {
                Err(OpsError::Failed(error))
            }
        }
        BeginCommand::Fresh => match orchestrator.destroy_env(env_id).await {
            Ok(()) => {
                store
                    .complete_command(command_id, &serde_json::json!({ "destroyed": true }))
                    .await
                    .map_err(internal)?;
                store.delete_env(env_id).await.map_err(internal)?;
                Ok(OpOutcome::Executed(()))
            }
            Err(e) => {
                let message = e.to_string();
                if message.contains("no such environment") {
                    // terminal: a redelivery replays the same 404
                    store
                        .fail_command(command_id, false, &message)
                        .await
                        .map_err(internal)?;
                    store.delete_env(env_id).await.map_err(internal)?;
                    Err(OpsError::NotFound(message))
                } else {
                    // a partial destroy is retryable — the sweep's own rule
                    store
                        .fail_command(command_id, true, &message)
                        .await
                        .map_err(internal)?;
                    Err(OpsError::Failed(message))
                }
            }
        },
    }
}
