//! Agent sandbox for AiOverload: container environments for agents, driven by
//! declarative manifests, isolation by default.
//!
//! Everything an environment is arrives as data: a [`manifest::Manifest`]
//! (toolsets, attached services, resource limits, network policy), resolved
//! against the [`toolsets`] and [`services`] catalogs — catalogs are data
//! too, built-ins plus configured entries, never code. The
//! [`orchestrator`] turns a manifest into isolated containers through
//! bollard (Docker or Podman): an internal no-egress network, a shared
//! workspace volume, one container per toolset and per attached service,
//! every container carrying the full [`isolation`] envelope — non-root,
//! read-only root filesystem, CPU/memory/pid limits, never privileged.
//!
//! The daemon binary serves the seven-route environment API
//! ([`http`]), publishes lifecycle events on the backbone ([`events`]), and
//! publishes the OpenAPI contract ([`openapi`]) every route's
//! action/resource declaration rides on — the same wire format the IAM
//! guard and policy generator consume.
//!
//! # Quickstart
//!
//! Start the daemon (every route requires a platform token from the iam
//! service; see the [`guard`] module for the wiring):
//!
//! ```text
//! aioverload-sandbox --config sandbox.toml
//! ```
//!
//! Drive it through the client library — the surface the launcher, harness
//! and bridge see:
//!
//! ```no_run
//! # use aioverload_sandbox::{SandboxClient, SharedResult};
//! # use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
//! # async fn demo() -> SharedResult<()> {
//! // the token comes from the iam service's token exchange
//! let client = SandboxClient::with_bearer_token("http://127.0.0.1:8900", "v4.public...")?;
//!
//! let record = client.create_env(&Manifest {
//!     name: "demo".into(),
//!     owner: "launcher".into(),
//!     toolsets: vec!["python-uv".into()],
//!     toolset_env: Default::default(),
//!     services: vec!["postgres".into()],
//!     limits: ResourceLimits::default(),
//!     network: NetworkPolicy::default(),
//!     bridge: None,
//! }).await?;
//!
//! // run a command inside, collect its output and exit code
//! let outcome = client.exec(record.env_id, vec!["uv".into(), "--version".into()]).await?;
//! assert_eq!(outcome.exit_code, 0);
//!
//! // copy a file into the workspace, read it back
//! client.copy_in(record.env_id, vec![aioverload_sandbox::http::FilePayload {
//!     path: "notes/hello.txt".into(),
//!     content_base64: "aGVsbG8=".into(),
//! }]).await?;
//! let files = client.copy_out(record.env_id, vec!["notes/hello.txt".into()]).await?;
//!
//! client.destroy_env(record.env_id).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Telemetry
//!
//! This crate is instrumented with the `tracing` re-exported by
//! [`aioverload_shared`] and never installs a subscriber itself: the daemon
//! binary calls [`aioverload_shared::init`] at startup, and this crate's
//! spans (`sandbox.create_env`, `sandbox.destroy_env`, ...) flow into it.
//!
//! Errors follow the shared convention: `SharedResult<T>` — plain
//! `Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client;
pub mod commands;
pub mod events;
pub mod exec;
pub mod guard;
pub mod http;
pub mod isolation;
pub mod manifest;
pub mod openapi;
pub mod ops;
pub mod orchestrator;
pub mod services;
pub mod store;
pub mod toolsets;

pub use aioverload_shared::SharedResult;

/// The client library for the sandbox daemon: the seven-route environment
/// API from the caller's side.
///
/// The launcher, harness and bridge only ever see this surface (plus the
/// manifest types). [`SandboxClient::exec`] collects a command's output and
/// exit code; the NDJSON event stream behind it is
/// [`SandboxClient::exec_events`].
#[derive(Debug, Clone)]
pub struct SandboxClient {
    base: reqwest::Url,
    http: reqwest::Client,
}

impl SandboxClient {
    /// A client for a daemon at `base_url` (e.g. `http://127.0.0.1:8900`).
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid.
    pub fn new(base_url: &str) -> SharedResult<Self> {
        Self::with_headers(base_url, reqwest::Client::builder())
    }

    /// A client that presents the platform bearer token on every call —
    /// the form the launcher, harness and bridge use, since every route
    /// but the public infrastructure ones requires one.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the token cannot travel
    /// in an `Authorization` header.
    pub fn with_bearer_token(base_url: &str, token: &str) -> SharedResult<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| format!("the bearer token cannot travel in a header: {e}"))?;
        headers.insert(reqwest::header::AUTHORIZATION, value);
        Self::with_headers(
            base_url,
            reqwest::Client::builder().default_headers(headers),
        )
    }

    /// Builds the client from a URL and a configured HTTP builder.
    fn with_headers(base_url: &str, builder: reqwest::ClientBuilder) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(base_url)
            .map_err(|e| format!("invalid sandbox daemon URL `{base_url}`: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("invalid sandbox daemon URL `{base_url}`"))?
            .pop_if_empty();
        let http = builder
            .build()
            .map_err(|e| format!("failed to build the HTTP client: {e}"))?;
        Ok(SandboxClient { base, http })
    }

    /// The underlying HTTP client, for the few calls the typed methods do
    /// not cover (the OpenAPI document, health probes).
    #[must_use]
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// The daemon base URL the client talks to.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    fn url(&self, segments: &[&str]) -> SharedResult<reqwest::Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the daemon URL has no path segments".to_string())?
            .extend(segments.iter().copied());
        Ok(url)
    }

    /// The collected outcome of one command: same shape as
    /// [`exec::ExecOutcome`], filled from the streamed events.
    async fn response(&self, request: reqwest::RequestBuilder) -> SharedResult<reqwest::Response> {
        let response = request
            .send()
            .await
            .map_err(|e| format!("request to the sandbox daemon failed: {e}"))?;
        check_status(response).await
    }

    /// Creates an environment from a manifest and waits until it is ready.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon rejects the manifest (validation,
    /// unknown catalog ids, unimplemented egress) or creation fails.
    pub async fn create_env(
        &self,
        manifest: &manifest::Manifest,
    ) -> SharedResult<orchestrator::EnvRecord> {
        let url = self.url(&["v0", "envs"])?;
        let response = self.response(self.http.post(url).json(manifest)).await?;
        parse_body(response).await
    }

    /// Get-or-create with a caller-chosen id: the same id with the same
    /// manifest replays the stored record (`200`), different content is a
    /// `409` — redelivery-safe creation.
    ///
    /// # Errors
    ///
    /// Returns an error on conflict, rejection, or creation failure.
    pub async fn create_env_with_id(
        &self,
        manifest: &manifest::Manifest,
        env_id: uuid::Uuid,
    ) -> SharedResult<orchestrator::EnvRecord> {
        let mut url = self.url(&["v0", "envs"])?;
        url.query_pairs_mut()
            .append_pair("env_id", &env_id.to_string());
        let response = self.response(self.http.post(url).json(manifest)).await?;
        parse_body(response).await
    }

    /// Lists every environment.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon cannot answer.
    pub async fn list_envs(&self) -> SharedResult<Vec<orchestrator::EnvSummary>> {
        let url = self.url(&["v0", "envs"])?;
        let response = self.response(self.http.get(url)).await?;
        parse_body(response).await
    }

    /// Reads one environment.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists.
    pub async fn get_env(&self, env_id: uuid::Uuid) -> SharedResult<orchestrator::EnvRecord> {
        let url = self.url(&["v0", "envs", &env_id.to_string()])?;
        let response = self.response(self.http.get(url)).await?;
        parse_body(response).await
    }

    /// Runs a command in the environment's primary container and collects
    /// its output and exit code.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists or the
    /// daemon fails; a nonzero exit code is *not* an error (check
    /// [`exec::ExecOutcome::exit_code`]).
    pub async fn exec(
        &self,
        env_id: uuid::Uuid,
        cmd: Vec<String>,
    ) -> SharedResult<exec::ExecOutcome> {
        let events = self.exec_events(env_id, cmd).await?;
        let mut outcome = exec::ExecOutcome {
            exit_code: -1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        for event in events {
            match event {
                exec::ExecEvent::Stdout { text } => {
                    outcome.stdout.extend_from_slice(text.as_bytes())
                }
                exec::ExecEvent::Stderr { text } => {
                    outcome.stderr.extend_from_slice(text.as_bytes())
                }
                exec::ExecEvent::Exit { code } => outcome.exit_code = code,
            }
        }
        Ok(outcome)
    }

    /// Runs a command and returns every streamed event, exit included — the
    /// streaming form of [`SandboxClient::exec`].
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists or the
    /// daemon fails.
    pub async fn exec_events(
        &self,
        env_id: uuid::Uuid,
        cmd: Vec<String>,
    ) -> SharedResult<Vec<exec::ExecEvent>> {
        self.exec_events_with_id(env_id, cmd, None).await
    }

    /// The idempotent exec: with a `command_id`, the command runs exactly
    /// once — a redelivery replays the stored events instead of
    /// re-executing.
    ///
    /// # Errors
    ///
    /// Returns an error on unknown environments, command-id conflicts, or
    /// daemon failure.
    pub async fn exec_events_with_id(
        &self,
        env_id: uuid::Uuid,
        cmd: Vec<String>,
        command_id: Option<uuid::Uuid>,
    ) -> SharedResult<Vec<exec::ExecEvent>> {
        let url = self.url(&["v0", "envs", &env_id.to_string(), "exec"])?;
        let response = self
            .response(self.http.post(url).json(&http::ExecRequest {
                cmd,
                working_dir: None,
                command_id,
            }))
            .await?;
        let body = response
            .text()
            .await
            .map_err(|e| format!("failed to read the exec stream: {e}"))?;
        let mut events = Vec::new();
        for line in body.lines().filter(|line| !line.trim().is_empty()) {
            let event: exec::ExecEvent = serde_json::from_str(line)
                .map_err(|e| format!("malformed exec stream line `{line}`: {e}"))?;
            events.push(event);
        }
        Ok(events)
    }

    /// Copies files into the environment workspace.
    ///
    /// # Errors
    ///
    /// Returns an error when a path escapes the workspace or the daemon
    /// fails.
    pub async fn copy_in(
        &self,
        env_id: uuid::Uuid,
        files: Vec<http::FilePayload>,
    ) -> SharedResult<usize> {
        self.copy_in_with_id(env_id, files, None).await
    }

    /// The idempotent copy-in: with a `command_id`, the copy runs exactly
    /// once — a redelivery replays the stored count instead of re-copying.
    ///
    /// # Errors
    ///
    /// Returns an error on path escapes, command-id conflicts, or daemon
    /// failure.
    pub async fn copy_in_with_id(
        &self,
        env_id: uuid::Uuid,
        files: Vec<http::FilePayload>,
        command_id: Option<uuid::Uuid>,
    ) -> SharedResult<usize> {
        let url = self.url(&["v0", "envs", &env_id.to_string(), "files"])?;
        let response = self
            .response(self.http.post(url).json(&http::CopyFilesRequest {
                direction: http::CopyDirection::In,
                files,
                paths: Vec::new(),
                command_id,
            }))
            .await?;
        let reply: http::CopyFilesResponse = parse_body(response).await?;
        Ok(reply.copied.unwrap_or(0))
    }

    /// Copies files out of the environment workspace.
    ///
    /// # Errors
    ///
    /// Returns an error when a path escapes the workspace or the daemon
    /// fails.
    pub async fn copy_out(
        &self,
        env_id: uuid::Uuid,
        paths: Vec<String>,
    ) -> SharedResult<Vec<http::FilePayload>> {
        self.copy_out_with_id(env_id, paths, None).await
    }

    /// The idempotent copy-out: with a `command_id`, a redelivery replays
    /// the stored read — even if the environment changed the files since.
    ///
    /// # Errors
    ///
    /// Returns an error on unknown environments, command-id conflicts, or
    /// daemon failure.
    pub async fn copy_out_with_id(
        &self,
        env_id: uuid::Uuid,
        paths: Vec<String>,
        command_id: Option<uuid::Uuid>,
    ) -> SharedResult<Vec<http::FilePayload>> {
        let url = self.url(&["v0", "envs", &env_id.to_string(), "files"])?;
        let response = self
            .response(self.http.post(url).json(&http::CopyFilesRequest {
                direction: http::CopyDirection::Out,
                files: Vec::new(),
                paths,
                command_id,
            }))
            .await?;
        let reply: http::CopyFilesResponse = parse_body(response).await?;
        Ok(reply.files)
    }

    /// Destroys an environment: network, containers and volumes.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists.
    pub async fn destroy_env(&self, env_id: uuid::Uuid) -> SharedResult<()> {
        let url = self.url(&["v0", "envs", &env_id.to_string()])?;
        self.response(self.http.delete(url)).await?;
        Ok(())
    }

    /// The idempotent destroy: a redelivery of the same `command_id`
    /// replays the recorded success; a `404` always means already gone.
    ///
    /// # Errors
    ///
    /// Returns an error on unknown environments (already gone), command-id
    /// conflicts, or daemon failure.
    pub async fn destroy_env_with_id(
        &self,
        env_id: uuid::Uuid,
        command_id: uuid::Uuid,
    ) -> SharedResult<()> {
        let mut url = self.url(&["v0", "envs", &env_id.to_string()])?;
        url.query_pairs_mut()
            .append_pair("command_id", &command_id.to_string());
        self.response(self.http.delete(url)).await?;
        Ok(())
    }

    /// Lists the toolset catalog with its pinned versions.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon cannot answer.
    pub async fn toolsets(&self) -> SharedResult<Vec<toolsets::ToolsetEntry>> {
        let url = self.url(&["v0", "toolsets"])?;
        let response = self.response(self.http.get(url)).await?;
        parse_body(response).await
    }
}

/// Checks one response: non-2xx statuses become errors carrying the
/// daemon's message.
async fn check_status(response: reqwest::Response) -> SharedResult<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    let message = serde_json::from_str::<http::ErrorDto>(&body)
        .map(|error| error.error)
        .unwrap_or(body);
    Err(format!("the sandbox daemon returned {status}: {message}").into())
}

/// Parses one response body as `T`, mapping failures to clear errors.
async fn parse_body<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> SharedResult<T> {
    response
        .json()
        .await
        .map_err(|e| format!("malformed response from the sandbox daemon: {e}").into())
}

/// Layered configuration of the sandbox daemon:
/// struct defaults <- config file <- `SANDBOX_` env vars <- `--set`,
/// through [`aioverload_shared::config`].
pub mod config {
    use aioverload_shared::SharedResult;
    use serde::{Deserialize, Serialize};

    use crate::services::ServiceEntry;
    use crate::toolsets::ToolsetEntry;

    /// Default bind address of the daemon.
    pub const DEFAULT_BIND: &str = "127.0.0.1:8900";
    /// Default garbage-collection age, in seconds (one day).
    pub const DEFAULT_GC_MAX_AGE_SECS: u64 = 86_400;
    /// Default garbage-collection interval, in seconds (one hour).
    pub const DEFAULT_GC_INTERVAL_SECS: u64 = 3_600;
    /// Default iam read connect timeout, in milliseconds (two seconds).
    pub const DEFAULT_IAM_CONNECT_TIMEOUT_MS: u64 = 2_000;
    /// Default iam read timeout, in milliseconds (five seconds).
    pub const DEFAULT_IAM_TIMEOUT_MS: u64 = 5_000;

    /// The daemon's full configuration.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct SandboxConfig {
        /// Where the daemon serves the environment API.
        #[serde(default)]
        pub http: HttpConfig,
        /// The event backbone the lifecycle events publish on; absent
        /// means the daemon runs without NATS.
        #[serde(default)]
        pub events: EventsConfig,
        /// The idempotence store: get-or-create and the command journal.
        #[serde(default)]
        pub db: DbConfig,
        /// Garbage collection of abandoned environments.
        #[serde(default)]
        pub gc: GcConfig,
        /// The guard settings: the iam API and the token public key.
        #[serde(default)]
        pub guard: GuardConfig,
        /// The NATS command face: guarded, idempotent environment commands.
        #[serde(default)]
        pub commands: CommandsConfig,
        /// Catalog entries layered on top of the built-ins (merged by id).
        #[serde(default)]
        pub catalogs: CatalogConfig,
    }

    /// The NATS command face configuration: the durable stream and the one
    /// consumer group every instance shares (ADR-0016: one group per
    /// command subject, ever).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CommandsConfig {
        /// Whether the daemon serves the command face.
        #[serde(default = "default_commands_enabled")]
        pub enabled: bool,
        /// The JetStream stream carrying the durable commands (WorkQueue).
        #[serde(default = "default_commands_stream")]
        pub stream: String,
        /// The durable pull consumer name, shared by every instance.
        #[serde(default = "default_commands_group")]
        pub durable: String,
    }

    /// Field default: the command face serves by default.
    fn default_commands_enabled() -> bool {
        true
    }

    /// Field default: [`crate::commands::DEFAULT_STREAM`].
    fn default_commands_stream() -> String {
        crate::commands::DEFAULT_STREAM.to_string()
    }

    /// Field default: [`crate::commands::DEFAULT_GROUP`].
    fn default_commands_group() -> String {
        crate::commands::DEFAULT_GROUP.to_string()
    }

    impl Default for CommandsConfig {
        fn default() -> Self {
            CommandsConfig {
                enabled: default_commands_enabled(),
                stream: default_commands_stream(),
                durable: default_commands_group(),
            }
        }
    }

    /// The idempotence store's database.
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct DbConfig {
        /// The connection URL, e.g. `postgres://user:pass@host:5432/sandbox`.
        #[serde(default)]
        pub url: String,
    }

    impl std::fmt::Debug for DbConfig {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // the URL may carry credentials: never print them
            f.debug_struct("DbConfig")
                .field("url", &"(redacted)")
                .finish()
        }
    }

    /// Where the daemon serves.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct HttpConfig {
        /// Bind address, `IP:PORT`.
        #[serde(default = "default_bind")]
        pub bind: String,
    }

    /// Field default: [`DEFAULT_BIND`].
    fn default_bind() -> String {
        DEFAULT_BIND.to_string()
    }

    /// The event backbone configuration.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct EventsConfig {
        /// NATS URL, e.g. `nats://127.0.0.1:4222`; `None` disables
        /// lifecycle publishing (the daemon still works).
        #[serde(default)]
        pub nats_url: Option<String>,
    }

    /// Garbage collection of abandoned environments (label-based sweep).
    /// The daemon sweeps once at startup, then every `interval_secs`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct GcConfig {
        /// Environments older than this are destroyed by the sweep, in
        /// seconds.
        #[serde(default = "default_gc_max_age")]
        pub max_age_secs: u64,
        /// How often the sweep runs, in seconds; `0` disables it (the
        /// startup sweep included).
        #[serde(default = "default_gc_interval")]
        pub interval_secs: u64,
    }

    /// Field default: [`DEFAULT_GC_MAX_AGE_SECS`].
    fn default_gc_max_age() -> u64 {
        DEFAULT_GC_MAX_AGE_SECS
    }

    /// Field default: [`DEFAULT_GC_INTERVAL_SECS`].
    fn default_gc_interval() -> u64 {
        DEFAULT_GC_INTERVAL_SECS
    }

    impl Default for GcConfig {
        fn default() -> Self {
            GcConfig {
                max_age_secs: DEFAULT_GC_MAX_AGE_SECS,
                interval_secs: DEFAULT_GC_INTERVAL_SECS,
            }
        }
    }

    /// The guard configuration: the platform identity this service
    /// verifies tokens and reads fresh principals against.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct GuardConfig {
        /// The iam API base URL, e.g. `http://127.0.0.1:8080` — fresh
        /// principal data is read from it with the caller's own token.
        #[serde(default)]
        pub iam_url: String,
        /// The platform's token verification key: iam's
        /// `token.signing_public_key` (base64). The signing secret never
        /// leaves iam; this service verifies with the public half only.
        #[serde(default)]
        pub token_public_key: String,
        /// Connect timeout for the per-request iam principal read, in
        /// milliseconds ([`DEFAULT_IAM_CONNECT_TIMEOUT_MS`], two seconds).
        /// A hung iam fails fast — the read errors, the guard fails
        /// closed with `503` — instead of stalling the request forever.
        #[serde(default = "default_iam_connect_timeout_ms")]
        pub iam_connect_timeout_ms: u64,
        /// Total timeout for the per-request iam principal read, in
        /// milliseconds ([`DEFAULT_IAM_TIMEOUT_MS`], five seconds).
        #[serde(default = "default_iam_timeout_ms")]
        pub iam_timeout_ms: u64,
    }

    /// Field default: [`DEFAULT_IAM_CONNECT_TIMEOUT_MS`].
    fn default_iam_connect_timeout_ms() -> u64 {
        DEFAULT_IAM_CONNECT_TIMEOUT_MS
    }

    /// Field default: [`DEFAULT_IAM_TIMEOUT_MS`].
    fn default_iam_timeout_ms() -> u64 {
        DEFAULT_IAM_TIMEOUT_MS
    }

    /// Catalog entries layered on top of the built-ins.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct CatalogConfig {
        /// Custom toolset entries (or overrides of built-ins, merged by id).
        #[serde(default)]
        pub toolsets: Vec<ToolsetEntry>,
        /// Custom service entries (or overrides of built-ins, merged by id).
        #[serde(default)]
        pub services: Vec<ServiceEntry>,
    }

    impl SandboxConfig {
        /// Loads the daemon configuration the shared way: defaults <- config
        /// file (`--config`, `.toml` or `.json`) <- `SANDBOX_` env vars <-
        /// `--set` overrides.
        ///
        /// # Errors
        ///
        /// Returns an error when a config file is missing or malformed, or
        /// an override targets a key this struct does not have.
        pub fn load(
            file: Option<&std::path::Path>,
            overrides: &[(String, String)],
        ) -> SharedResult<Self> {
            aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
                file,
                env_prefix: "SANDBOX_",
                overrides,
            })
        }

        /// Validates the assembled configuration: the guard is not
        /// optional, so its inputs are not either.
        ///
        /// # Errors
        ///
        /// Returns one clear error naming the missing piece: the event
        /// bus (the audit trail), the iam URL, or the token public key.
        pub fn validate(&self) -> SharedResult<()> {
            if self.events.nats_url.is_none() {
                return Err(
                    "events.nats_url is required: the guard's audit trail travels on the event bus, and an allow that cannot be audited is withdrawn"
                        .into(),
                );
            }
            if self.db.url.trim().is_empty() {
                return Err(
                    "db.url is required: idempotence is durable or it is nothing — the get-or-create record and the command journal live in Postgres"
                        .into(),
                );
            }
            if self.guard.iam_url.trim().is_empty() {
                return Err(
                    "guard.iam_url is required: fresh principals are read from the iam API".into(),
                );
            }
            if self.guard.token_public_key.trim().is_empty() {
                return Err(
                    "guard.token_public_key is required: tokens are verified against iam's public key"
                        .into(),
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_needs_a_valid_base_url() {
        assert!(SandboxClient::new("http://127.0.0.1:8900").is_ok());
        assert!(SandboxClient::new("not a url").is_err());
    }

    #[test]
    fn client_urls_join_paths_without_double_slashes() {
        let client = SandboxClient::new("http://127.0.0.1:8900/").unwrap();
        let url = client
            .url(&["v0", "envs", "00000000-0000-7000-8000-000000000000"])
            .unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:8900/v0/envs/00000000-0000-7000-8000-000000000000"
        );
    }

    #[test]
    fn daemon_status_errors_carry_the_daemons_message() {
        let body = serde_json::to_string(&http::ErrorDto {
            error: "the manifest name `demo_` is invalid".into(),
        })
        .unwrap();
        let message = serde_json::from_str::<http::ErrorDto>(&body)
            .map(|error| error.error)
            .unwrap_or_default();
        assert_eq!(message, "the manifest name `demo_` is invalid");
    }
}
