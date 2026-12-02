//! The environment API: seven routes, every one declaring its action/resource
//! contract, all behind the guard.
//!
//! # The routes (v0, unstable)
//!
//! | Method   | Path                   | Operation        | Action                    |
//! |----------|------------------------|------------------|---------------------------|
//! | `POST`   | `/v0/envs`             | `create_env`     | `sandbox.envs.create`     |
//! | `GET`    | `/v0/envs`             | `list_envs`      | `sandbox.envs.list`       |
//! | `GET`    | `/v0/envs/{id}`        | `read_env`       | `sandbox.envs.read`        |
//! | `POST`   | `/v0/envs/{id}/exec`   | `exec_env`       | `sandbox.envs.exec`        |
//! | `POST`   | `/v0/envs/{id}/files`  | `copy_files`     | `sandbox.envs.files`       |
//! | `DELETE` | `/v0/envs/{id}`        | `destroy_env`    | `sandbox.envs.destroy`     |
//! | `GET`    | `/v0/toolsets`         | `list_toolsets`  | `sandbox.toolsets.list`    |
//!
//! # The action/resource contract
//!
//! Every route carries its route contract
//! ([`aioverload_iam::guard::RouteContract`]) as the `x-aioverload-contract`
//! extension of its OpenAPI annotation (see [`crate::openapi`]) — the same
//! wire format the IAM policy generator and guard consume. A route without a
//! contract is a build-time mistake: [`crate::openapi::contracts`] fails, the
//! daemon refuses to start, and the runtime guard denies the request.
//!
//! # The guard
//!
//! Every request passes [`crate::guard::guard_middleware`] — the
//! consumer-side wiring of the real iam guard, assembled from this
//! service's own contracts ([`crate::openapi::contracts`], parsed into
//! iam's types) and the committed Cedar baseline. Deny by default, audit
//! everything, fail closed: see [`crate::guard`] for how a service that
//! is not the iam server mounts the platform guard, and what that means
//! for tokens, fresh roles and the audit trail.

use std::sync::Arc;

use aioverload_iam::authorizer::Authenticated;
use aioverload_shared::tracing;
use axum::Json;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;

use axum::Router;
use axum::extract::Query;
use axum::routing::get;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use serde::Serialize;
use utoipa::ToSchema;

use uuid::Uuid;

use crate::events::EnvEvents;
use crate::exec::ExecEvent;
use crate::exec::WorkspaceFile;
use crate::manifest::Manifest;
use crate::ops;
use crate::orchestrator::EnvRecord;
use crate::orchestrator::EnvSummary;
use crate::orchestrator::Orchestrator;
use crate::store::Store;
use crate::toolsets::ToolsetEntry;

/// The shared API error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response: unknown environments are `404`,
/// idempotence conflicts and in-flight duplicates are `409`, everything
/// else `500` with the message.
#[derive(Debug)]
pub enum ApiError {
    /// No environment with this id exists.
    NotFound(String),
    /// The id exists with different content, or another instance is
    /// executing it right now.
    Conflict(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::NotFound(message) => {
                (StatusCode::NOT_FOUND, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Conflict(message) => {
                (StatusCode::CONFLICT, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Internal(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorDto { error: message }),
            )
                .into_response(),
        }
    }
}

impl From<ops::OpsError> for ApiError {
    fn from(error: ops::OpsError) -> Self {
        match error {
            ops::OpsError::NotFound(message) => ApiError::NotFound(message),
            ops::OpsError::Conflict(message) | ops::OpsError::InProgress(message) => {
                ApiError::Conflict(message)
            }
            ops::OpsError::Failed(message) => ApiError::Internal(message),
        }
    }
}

/// Maps one orchestrator error to an API error.
///
/// Unknown environments (the orchestrator's clear prefix) become `404`s;
/// everything else is an internal error carrying the message.
pub fn map_error(error: Box<dyn std::error::Error + Send + Sync>) -> ApiError {
    let message = error.to_string();
    if message.contains("no such environment") {
        ApiError::NotFound(message)
    } else {
        ApiError::Internal(message)
    }
}

/// The state every route handler works with.
pub struct AppState {
    /// The orchestrator driving the engine.
    pub orchestrator: Orchestrator,
    /// The lifecycle publisher.
    pub events: EnvEvents,
    /// The durable idempotence store: get-or-create and the command
    /// journal, shared by every face.
    pub store: Store,
}

impl AppState {
    /// Assembles the state.
    #[must_use]
    pub fn new(orchestrator: Orchestrator, events: EnvEvents, store: Store) -> Self {
        AppState {
            orchestrator,
            events,
            store,
        }
    }
}

/// The full API router: the seven guarded routes plus the public
/// infrastructure routes, behind the real guard.
pub fn router(state: Arc<AppState>, guard: Arc<crate::guard::GuardState>) -> Router {
    router_with_extra(state, guard, Router::new())
}

/// [`router`] with extra routes grafted in *before* the guard layer — the
/// test seam proving that an undeclared route is denied no matter where it
/// was mounted. Handlers of the extra router take the same state.
pub fn router_with_extra(
    state: Arc<AppState>,
    guard: Arc<crate::guard::GuardState>,
    extra: Router<Arc<AppState>>,
) -> Router {
    Router::new()
        .route("/v0/envs", post(create_env).get(list_envs))
        .route("/v0/envs/{id}", get(read_env).delete(destroy_env))
        .route("/v0/envs/{id}/exec", post(exec_env))
        .route("/v0/envs/{id}/files", post(copy_files))
        .route("/v0/toolsets", get(list_toolsets))
        .route("/openapi.json", get(crate::openapi::serve))
        .route("/healthz", get(healthz))
        .merge(extra)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::guard::guard_middleware,
        ))
}

/// `GET /healthz`: the daemon answers.
async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// The parsed `:id` path parameter: a `404` on malformed ids.
fn env_id(raw: String) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&raw)
        .map_err(|e| ApiError::NotFound(format!("no such environment: {raw} ({e})")))
}

/// The create query: the caller's idempotency id (ADR-0016 — creation ids
/// are caller-generated so get-or-create can bind them durably).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CreateEnvParams {
    /// The caller-chosen environment id; absent, the daemon generates one
    /// and the call is a plain creation.
    #[serde(default)]
    pub env_id: Option<Uuid>,
}

/// Creates an environment from a manifest.
///
/// With `?env_id=`, the creation is get-or-create: the same id with the
/// same manifest and owner replays the stored record (`200`), different
/// content is a `409`, and a redelivery while the creation is in flight
/// elsewhere is a `409` too — retry it.
#[utoipa::path(
    post,
    path = "/v0/envs",
    operation_id = "create_env",
    tag = "envs",
    params(CreateEnvParams),
    request_body = Manifest,
    responses(
        (status = 201, description = "The environment was created and is ready", body = EnvRecord),
        (status = 200, description = "Get-or-create replay: the environment already existed, its stored record returns verbatim", body = EnvRecord),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The id exists with a different manifest or owner, or its creation is in flight on another instance", body = ErrorDto),
        (status = 500, description = "Creation failed; the partial environment was destroyed", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.create",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "literal", "id": "new"}},
            // plan.json: "principals with sandbox.envs.create" — the
            // closest iam's vocabulary gets is empty conditions: any
            // authenticated principal may create (owning what it creates).
            // self_resource must stay false: the create resource id is the
            // literal "new", so a self condition would render as
            // `resource.id == principal.id` and never match.
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn create_env(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Query(params): Query<CreateEnvParams>,
    Json(manifest): Json<Manifest>,
) -> Result<(StatusCode, Json<EnvRecord>), ApiError> {
    // The environment's platform owner is its creator — the principal
    // the guard verified (for a delegated agent, the substituted
    // delegator: an environment an agent creates belongs to the
    // principal it acts for). Recorded on every resource's labels,
    // named by the attribute resolver at decision time.
    let outcome = ops::create_env(
        &state.store,
        &state.orchestrator,
        &manifest,
        caller.id,
        params.env_id,
    )
    .await
    .map_err(ApiError::from)?;
    let status = if outcome.was_executed() {
        let record = outcome.into_inner();
        state.events.created(&record).await;
        state.events.ready(&record).await;
        return Ok((StatusCode::CREATED, Json(record)));
    } else {
        StatusCode::OK
    };
    Ok((status, Json(outcome.into_inner())))
}

/// Lists running environments with owners and status.
#[utoipa::path(
    get,
    path = "/v0/envs",
    operation_id = "list_envs",
    tag = "envs",
    responses(
        (status = 200, description = "Every environment, from the engine's labels", body = [EnvSummary]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.list",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn list_envs(State(state): State<Arc<AppState>>) -> Result<Json<Vec<EnvSummary>>, ApiError> {
    let envs = state.orchestrator.list_envs().await.map_err(map_error)?;
    Ok(Json(envs))
}

/// Reads one environment: containers, services, connection info.
#[utoipa::path(
    get,
    path = "/v0/envs/{id}",
    operation_id = "read_env",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    responses(
        (status = 200, description = "The environment", body = EnvRecord),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.read",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn read_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<EnvRecord>, ApiError> {
    let id = env_id(id)?;
    let record = state
        .orchestrator
        .inspect_env(id)
        .await
        .map_err(map_error)?;
    Ok(Json(record))
}

/// Destroys an environment: network, containers and volumes.
///
/// With `?command_id=`, the destroy is idempotent: a redelivery replays
/// the recorded success (`204`); without one it is the plain destroy. A
/// `404` always means already gone.
#[utoipa::path(
    delete,
    path = "/v0/envs/{id}",
    operation_id = "destroy_env",
    tag = "envs",
    params(
        ("id" = Uuid, Path, description = "The environment id"),
        DestroyEnvParams,
    ),
    responses(
        (status = 204, description = "The environment is destroyed; nothing is left behind (replayed verbatim on redelivery)",),
        (status = 404, description = "No environment with this id — already gone", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the destroy is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.destroy",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn destroy_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<DestroyEnvParams>,
) -> Result<StatusCode, ApiError> {
    let id = env_id(id)?;
    let outcome = ops::destroy(&state.store, &state.orchestrator, id, params.command_id)
        .await
        .map_err(ApiError::from)?;
    if outcome.was_executed() {
        state.events.destroyed(id, "destroyed by the API").await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The destroy query: the caller's idempotency id.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DestroyEnvParams {
    /// The caller's command id; absent, the destroy is not journaled.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The exec request: the command, where it runs, and the caller's
/// idempotency id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    /// The command and its arguments, e.g. `["uv", "--version"]`.
    pub cmd: Vec<String>,
    /// Working directory inside the container; defaults to the workspace.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// The caller's command id: with it, the exec runs exactly once — a
    /// redelivery replays the stored output instead of re-executing.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// Executes a command in the environment's primary container and streams
/// its output back as NDJSON (one [`ExecEvent`] per line, ending with the
/// `exit` event).
#[utoipa::path(
    post,
    path = "/v0/envs/{id}/exec",
    operation_id = "exec_env",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    request_body = ExecRequest,
    responses(
        (status = 200, description = "The output stream: one ExecEvent JSON object per line — on a redelivered command_id, the stored output verbatim", content_type = "application/x-ndjson"),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the command is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.exec",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn exec_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<ExecRequest>,
) -> Result<Response, ApiError> {
    let id = env_id(id)?;
    if request.cmd.is_empty() {
        return Err(ApiError::Internal("the command must not be empty".into()));
    }
    let Some(command_id) = request.command_id else {
        // the pre-idempotence path: stream directly, nothing journaled
        let container = state
            .orchestrator
            .primary_container(id)
            .await
            .map_err(map_error)?;
        let (sender, receiver) = tokio::sync::mpsc::channel::<ExecEvent>(64);
        let runner = state.orchestrator.exec().clone();
        let working_dir = request
            .working_dir
            .unwrap_or_else(|| crate::orchestrator::WORKSPACE_PATH.to_string());
        tokio::spawn(async move {
            if let Err(e) = runner
                .run(&container, request.cmd, Some(&working_dir), sender.clone())
                .await
            {
                tracing::warn!(error = %e, "the exec stream failed mid-flight");
                let _ = sender.send(ExecEvent::Exit { code: -1 }).await;
            }
        });
        return Ok(ndjson_response(receiver));
    };

    // the idempotent path: everything that can fail before the first byte
    // is decided here, so the statuses are real
    let (sender, receiver) = tokio::sync::mpsc::channel::<ExecEvent>(64);
    match ops::begin_exec(
        &state.store,
        &state.orchestrator,
        id,
        command_id,
        request.cmd,
        request.working_dir,
    )
    .await
    .map_err(ApiError::from)?
    {
        ops::ExecPlan::Replay(outcome) => {
            tokio::spawn(async move {
                if !outcome.stdout.is_empty() {
                    let _ = sender
                        .send(ExecEvent::Stdout {
                            text: String::from_utf8_lossy(&outcome.stdout).into_owned(),
                        })
                        .await;
                }
                if !outcome.stderr.is_empty() {
                    let _ = sender
                        .send(ExecEvent::Stderr {
                            text: String::from_utf8_lossy(&outcome.stderr).into_owned(),
                        })
                        .await;
                }
                let _ = sender
                    .send(ExecEvent::Exit {
                        code: outcome.exit_code,
                    })
                    .await;
            });
        }
        ops::ExecPlan::Fresh(fresh) => {
            tokio::spawn(async move {
                if let Err(e) = ops::run_fresh(fresh, Some(sender.clone())).await {
                    tracing::warn!(error = %e, "the idempotent exec failed mid-flight");
                    let _ = sender.send(ExecEvent::Exit { code: -1 }).await;
                }
            });
        }
    }
    Ok(ndjson_response(receiver))
}

/// The NDJSON streaming response of an exec: one [`ExecEvent`] per line.
fn ndjson_response(receiver: tokio::sync::mpsc::Receiver<ExecEvent>) -> Response {
    let stream = futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|event| {
            let mut line = serde_json::to_vec(&event).unwrap_or_default();
            line.push(b'\n');
            (Ok::<Vec<u8>, std::io::Error>(line), receiver)
        })
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// The direction of a file copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CopyDirection {
    /// Into the environment workspace.
    In,
    /// Out of the environment workspace.
    Out,
}

/// One file, base64-encoded for the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FilePayload {
    /// Path relative to the workspace root.
    pub path: String,
    /// The file contents, base64-encoded.
    pub content_base64: String,
}

/// The file-copy request: direction plus the files (in) or paths (out),
/// and the caller's idempotency id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyFilesRequest {
    /// Which way the files travel.
    pub direction: CopyDirection,
    /// For `in`: the files to copy into the workspace.
    #[serde(default)]
    pub files: Vec<FilePayload>,
    /// For `out`: the workspace-relative paths to read back.
    #[serde(default)]
    pub paths: Vec<String>,
    /// The caller's command id: with it, the copy runs exactly once — a
    /// redelivery replays the stored result instead of re-copying.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The file-copy response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyFilesResponse {
    /// For `in`: how many files landed in the workspace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copied: Option<usize>,
    /// For `out`: the files read back from the workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FilePayload>,
}

/// Copies files in or out of the environment workspace.
#[utoipa::path(
    post,
    path = "/v0/envs/{id}/files",
    operation_id = "copy_files",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    request_body = CopyFilesRequest,
    responses(
        (status = 200, description = "The copy result — on a redelivered command_id, the stored result verbatim", body = CopyFilesResponse),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the copy is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.files",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn copy_files(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<CopyFilesRequest>,
) -> Result<Json<CopyFilesResponse>, ApiError> {
    let id = env_id(id)?;
    match request.direction {
        CopyDirection::In => {
            let mut files = Vec::with_capacity(request.files.len());
            for file in &request.files {
                let contents = BASE64.decode(&file.content_base64).map_err(|e| {
                    ApiError::Internal(format!("invalid base64 for `{}`: {e}", file.path))
                })?;
                files.push(WorkspaceFile {
                    path: file.path.clone(),
                    contents,
                });
            }
            let copied = match request.command_id {
                Some(command_id) => {
                    ops::copy_in(&state.store, &state.orchestrator, id, command_id, files)
                        .await
                        .map_err(ApiError::from)?
                        .into_inner()
                }
                None => {
                    let container = state
                        .orchestrator
                        .primary_container(id)
                        .await
                        .map_err(map_error)?;
                    state
                        .orchestrator
                        .exec()
                        .copy_in(&container, files)
                        .await
                        .map_err(map_error)?
                }
            };
            Ok(Json(CopyFilesResponse {
                copied: Some(copied),
                files: Vec::new(),
            }))
        }
        CopyDirection::Out => {
            let files = match request.command_id {
                Some(command_id) => ops::copy_out(
                    &state.store,
                    &state.orchestrator,
                    id,
                    command_id,
                    request.paths,
                )
                .await
                .map_err(ApiError::from)?
                .into_inner(),
                None => {
                    let container = state
                        .orchestrator
                        .primary_container(id)
                        .await
                        .map_err(map_error)?;
                    state
                        .orchestrator
                        .exec()
                        .copy_out(&container, request.paths)
                        .await
                        .map_err(map_error)?
                }
            };
            Ok(Json(CopyFilesResponse {
                copied: None,
                files: files
                    .into_iter()
                    .map(|file| FilePayload {
                        path: file.path,
                        content_base64: BASE64.encode(file.contents),
                    })
                    .collect(),
            }))
        }
    }
}

/// Lists built-in and configured toolsets with their pinned versions.
#[utoipa::path(
    get,
    path = "/v0/toolsets",
    operation_id = "list_toolsets",
    tag = "toolsets",
    responses(
        (status = 200, description = "The toolset catalog", body = [ToolsetEntry]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.toolsets.list",
            "access": "signed_in",
            "resource": {"kind": "SandboxToolset", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn list_toolsets(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ToolsetEntry>>, ApiError> {
    let (toolsets, _) = state.orchestrator.catalogs();
    Ok(Json(toolsets.entries().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_errors_map_not_found_by_message() {
        let not_found = map_error("no such environment: 0000".into());
        assert!(matches!(not_found, ApiError::NotFound(_)));
        let internal = map_error("failed to create the network".into());
        assert!(matches!(internal, ApiError::Internal(_)));
    }

    #[test]
    fn file_payloads_base64_roundtrip_through_the_wire() {
        let payload = FilePayload {
            path: "a.txt".into(),
            content_base64: BASE64.encode(b"hello"),
        };
        let json = serde_json::to_string(&payload).unwrap();
        let parsed: FilePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(BASE64.decode(parsed.content_base64).unwrap(), b"hello");
    }
}
