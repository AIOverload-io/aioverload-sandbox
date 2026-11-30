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
//! Every route carries its [`RouteContract`] as the `x-aioverload-contract`
//! extension of its OpenAPI annotation (see [`crate::openapi`]) — the same
//! wire format the IAM policy generator and guard consume. A route without a
//! contract is a build-time mistake: [`crate::openapi::contracts`] fails, the
//! daemon refuses to start, and the runtime guard denies the request.
//!
//! # The guard seam (temporary, deny by default)
//!
//! `aioverload-iam` is being built in parallel and is not available yet, so
//! [`guard_middleware`] is the **temporary seam** that holds its place:
//!
//! - **Deny all by default.** Without the dev bypass every request except
//!   the public infrastructure routes ([`PUBLIC_ROUTES`]: the OpenAPI
//!   document and the health probe) is refused with `403` — even routes with
//!   a declared contract. No authentication exists yet, so nothing is
//!   allowed. This is the same deny-by-default contract the real guard
//!   implements.
//! - **Dev bypass, never default.** [`GuardSeam::with_dev_bypass`] (wired to
//!   `--dev-bypass-guard` / the `guard.dev_bypass` config option) lets local
//!   tests exercise the routes; the daemon logs it at `ERROR` level as
//!   `UNSAFE` on startup, and the seam logs every bypassed request.
//!
//! ## How the integration round replaces the seam
//!
//! The seam exists so the IAM round is a *drop-in*: the middleware has the
//! same shape as `aioverload_iam::guard::guard_middleware`
//! (`axum::middleware::from_fn_with_state(state, middleware_fn)` over
//! `Arc<Guard>`), and [`RouteContract`] serializes to exactly the wire
//! format of `aioverload_iam::guard::RouteContract`. The round:
//!
//! 1. adds the `aioverload-iam` dependency and builds
//!    `Arc<aioverload_iam::guard::Guard>` from the *same* contracts
//!    ([`crate::openapi::contracts`] output parses into it unchanged);
//! 2. swaps
//!    `from_fn_with_state(seam, crate::http::guard_middleware)` for
//!    `from_fn_with_state(guard, aioverload_iam::guard::guard_middleware)`;
//! 3. deletes [`GuardSeam`], [`guard_middleware`], the bypass flag and this
//!    section.
//!
//! Routes, contracts, the OpenAPI document and the client library stay
//! untouched.

use std::sync::Arc;

use aioverload_shared::tracing;
use axum::Json;
use axum::extract::Path;
use axum::extract::Request;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header;
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::response::Response;

use axum::Router;
use axum::routing::get;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use serde::Serialize;
use utoipa::ToSchema;

use uuid::Uuid;

use crate::SharedResult;
use crate::events::EnvEvents;
use crate::exec::ExecEvent;
use crate::exec::ExecRunner;
use crate::exec::WorkspaceFile;
use crate::manifest::Manifest;
use crate::orchestrator::EnvRecord;
use crate::orchestrator::EnvSummary;
use crate::orchestrator::Orchestrator;
use crate::toolsets::ToolsetEntry;

/// How a route may be accessed — the same wire values as the IAM guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Public: reachable before any authentication exists.
    Public,
    /// Signed-in: requires a valid bearer token and an allow from Cedar.
    SignedIn,
}

/// Where the resource id of a route's contract comes from — the same wire
/// format as the IAM guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "from")]
pub enum ResourceSelector {
    /// A fixed id, e.g. `all` for collections or `new` for creations.
    Literal {
        /// The fixed resource id.
        id: String,
    },
    /// A path parameter of the route template.
    PathParam {
        /// The parameter name in the path template.
        name: String,
    },
    /// An optional query parameter; absent means the caller itself.
    QueryParam {
        /// The query parameter name.
        name: String,
    },
    /// The authenticated caller's own principal id.
    Caller,
}

/// The resource of a route's contract: its Cedar entity type and where its
/// id comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSpec {
    /// The Cedar entity type id, e.g. `SandboxEnv`, `SandboxToolset` — a valid
    /// Cedar identifier: entity type ids must not contain `/`.
    pub kind: String,
    /// Where the resource id comes from.
    pub selector: ResourceSelector,
}

/// Who a route is for, as the policy generator turns it into Cedar
/// conditions — the same wire format as the IAM guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Who {
    /// Roles that grant access; any of them suffices.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether the principal itself may act when it is the resource (the
    /// resource id equals the caller's id).
    #[serde(default)]
    pub self_resource: bool,
}

/// The action/resource contract a route declares with its OpenAPI
/// annotation: `action` (what), `resource` (on what), `access` and `who`
/// (who, with whom). Wire-compatible with
/// `aioverload_iam::guard::RouteContract` so the integration round swaps the
/// seam for the real guard with no contract changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteContract {
    /// The HTTP method, e.g. `GET` — filled from the OpenAPI operation when
    /// parsed out of the document, so the extension itself omits it.
    #[serde(default)]
    pub method: String,
    /// The path template in OpenAPI syntax, e.g. `/v0/envs/{id}` — filled
    /// from the OpenAPI operation.
    #[serde(default)]
    pub path: String,
    /// Stable operation id, e.g. `create_env` — filled from the OpenAPI
    /// operation.
    #[serde(default)]
    pub operation_id: String,
    /// The action id, e.g. `sandbox.envs.create`.
    pub action: String,
    /// The resource of the contract.
    pub resource: ResourceSpec,
    /// The access mode.
    pub access: Access,
    /// Who the route is for.
    pub who: Who,
}

impl RouteContract {
    /// The audit name of the route: `METHOD path`.
    #[must_use]
    pub fn route_name(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

/// The public infrastructure routes reachable without a contract — the same
/// concept as the IAM guard's public list: the OpenAPI document and the
/// health probe. Everything else denies.
pub const PUBLIC_ROUTES: &[(&str, &str)] = &[("GET", "/openapi.json"), ("GET", "/healthz")];

/// The temporary guard seam: deny-all until the IAM round replaces it.
///
/// See the module documentation for the exact replacement recipe.
#[derive(Debug, Clone)]
pub struct GuardSeam {
    /// The declared route contracts — kept so the deny-all message can name
    /// the action it refuses, and as proof the seam resolves exactly what
    /// the real guard will.
    pub contracts: Arc<[RouteContract]>,
    /// The dev bypass: never default, loudly logged as UNSAFE.
    bypass: bool,
}

impl GuardSeam {
    /// The deny-all seam for production (until IAM lands): everything
    /// refuses.
    #[must_use]
    pub fn deny_all(contracts: Arc<[RouteContract]>) -> Self {
        GuardSeam {
            contracts,
            bypass: false,
        }
    }

    /// The seam with the dev bypass active — for local tests only, loudly
    /// logged as UNSAFE, never the default.
    #[must_use]
    pub fn with_dev_bypass(contracts: Arc<[RouteContract]>) -> Self {
        GuardSeam {
            contracts,
            bypass: true,
        }
    }

    /// Whether the dev bypass is active.
    #[must_use]
    pub fn bypassed(&self) -> bool {
        self.bypass
    }

    /// Resolves `(method, path)` to the declared contract, with the concrete
    /// path parameters — the same matching the IAM guard performs.
    #[must_use]
    pub fn resolve(
        &self,
        method: &str,
        path: &str,
    ) -> Option<(&RouteContract, std::collections::BTreeMap<String, String>)> {
        for contract in self.contracts.iter() {
            if !contract.method.eq_ignore_ascii_case(method) {
                continue;
            }
            if let Some(params) = match_template(&contract.path, path) {
                return Some((contract, params));
            }
        }
        None
    }
}

/// Matches a concrete path against an OpenAPI-style template, collecting the
/// `{param}` segments; `None` on any mismatch.
fn match_template(
    template: &str,
    path: &str,
) -> Option<std::collections::BTreeMap<String, String>> {
    let mut params = std::collections::BTreeMap::new();
    let mut template_segments = template.trim_matches('/').split('/');
    let mut path_segments = path.trim_matches('/').split('/');
    loop {
        match (template_segments.next(), path_segments.next()) {
            (None, None) => return Some(params),
            (Some(template_segment), Some(path_segment)) => {
                if let Some(name) = template_segment
                    .strip_prefix('{')
                    .and_then(|segment| segment.strip_suffix('}'))
                {
                    if path_segment.is_empty() {
                        return None;
                    }
                    params.insert(name.to_string(), path_segment.to_string());
                } else if template_segment != path_segment {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// The temporary guard middleware: deny-all until the IAM round lands.
///
/// Wire it exactly like the real guard:
///
/// ```no_run
/// # use std::sync::Arc;
/// # use aioverload_sandbox::http::{GuardSeam, guard_middleware, RouteContract};
/// # async fn demo(contracts: Arc<[RouteContract]>) -> axum::Router {
/// let seam = GuardSeam::deny_all(contracts);
/// let router = axum::Router::new()
///     // ...routes...
///     .layer(axum::middleware::from_fn_with_state(Arc::new(seam), guard_middleware));
/// # router
/// # }
/// ```
pub async fn guard_middleware(
    State(seam): State<Arc<GuardSeam>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_string();

    if PUBLIC_ROUTES.iter().any(|(public_method, public_path)| {
        public_method.eq_ignore_ascii_case(&method) && *public_path == path
    }) {
        return next.run(request).await;
    }

    let Some((contract, _)) = seam.resolve(&method, &path) else {
        tracing::warn!(
            method = %method,
            path = %path,
            "denied: no action/resource contract is declared for the route (undeclared routes are denied)"
        );
        return denied(
            StatusCode::FORBIDDEN,
            format!(
                "no action/resource contract is declared for {method} {path}; undeclared routes are denied"
            ),
        );
    };

    if seam.bypassed() {
        tracing::warn!(
            method = %method,
            path = %path,
            action = %contract.action,
            "UNSAFE: request allowed by the guard dev bypass — never enable it in production"
        );
        return next.run(request).await;
    }

    tracing::warn!(
        method = %method,
        path = %path,
        action = %contract.action,
        "denied by the temporary deny-all guard seam: the IAM guard is not wired yet (see README)"
    );
    denied(
        StatusCode::FORBIDDEN,
        format!(
            "the action `{}` on {} is denied: the IAM guard is not wired yet, so the temporary guard seam refuses everything",
            contract.action,
            contract.route_name()
        ),
    )
}

/// One `403` with the shared error body.
fn denied(status: StatusCode, reason: String) -> Response {
    (status, Json(ErrorDto { error: reason })).into_response()
}

/// The shared API error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response: unknown environments are `404`,
/// everything else `500` with the message.
#[derive(Debug)]
pub enum ApiError {
    /// No environment with this id exists.
    NotFound(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::NotFound(message) => {
                (StatusCode::NOT_FOUND, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Internal(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorDto { error: message }),
            )
                .into_response(),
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
}

impl AppState {
    /// Assembles the state.
    #[must_use]
    pub fn new(orchestrator: Orchestrator, events: EnvEvents) -> Self {
        AppState {
            orchestrator,
            events,
        }
    }
}

/// The full API router: the seven guarded routes plus the public
/// infrastructure routes, behind the guard seam.
pub fn router(state: Arc<AppState>, guard: Arc<GuardSeam>) -> Router {
    Router::new()
        .route("/v0/envs", post(create_env).get(list_envs))
        .route("/v0/envs/{id}", get(read_env).delete(destroy_env))
        .route("/v0/envs/{id}/exec", post(exec_env))
        .route("/v0/envs/{id}/files", post(copy_files))
        .route("/v0/toolsets", get(list_toolsets))
        .route("/openapi.json", get(crate::openapi::serve))
        .route("/healthz", get(healthz))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            guard_middleware,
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

/// Creates an environment from a manifest.
#[utoipa::path(
    post,
    path = "/v0/envs",
    operation_id = "create_env",
    tag = "envs",
    request_body = Manifest,
    responses(
        (status = 201, description = "The environment was created and is ready", body = EnvRecord),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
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
    Json(manifest): Json<Manifest>,
) -> Result<(StatusCode, Json<EnvRecord>), ApiError> {
    let record = state
        .orchestrator
        .create_env(&manifest)
        .await
        .map_err(map_error)?;
    state.events.created(&record).await;
    state.events.ready(&record).await;
    Ok((StatusCode::CREATED, Json(record)))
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
            "who": {"roles": ["org-admin"], "self_resource": false}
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
#[utoipa::path(
    delete,
    path = "/v0/envs/{id}",
    operation_id = "destroy_env",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    responses(
        (status = 204, description = "The environment is destroyed; nothing is left behind"),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.destroy",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn destroy_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let id = env_id(id)?;
    state
        .orchestrator
        .destroy_env(id)
        .await
        .map_err(map_error)?;
    state.events.destroyed(id, "destroyed by the API").await;
    Ok(StatusCode::NO_CONTENT)
}

/// The exec request: the command and where it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    /// The command and its arguments, e.g. `["uv", "--version"]`.
    pub cmd: Vec<String>,
    /// Working directory inside the container; defaults to the workspace.
    #[serde(default)]
    pub working_dir: Option<String>,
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
        (status = 200, description = "The output stream: one ExecEvent JSON object per line", content_type = "application/x-ndjson"),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.exec",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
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
    let container = state
        .orchestrator
        .primary_container(id)
        .await
        .map_err(map_error)?;

    let (sender, receiver) = tokio::sync::mpsc::channel::<ExecEvent>(64);
    let runner = state.orchestrator.exec().clone();
    let cmd = request.cmd;
    let working_dir = request
        .working_dir
        .unwrap_or_else(|| crate::orchestrator::WORKSPACE_PATH.to_string());
    tokio::spawn(async move {
        if let Err(e) = runner
            .run(&container, cmd, Some(&working_dir), sender.clone())
            .await
        {
            tracing::warn!(error = %e, "the exec stream failed mid-flight");
            let _ = sender.send(ExecEvent::Exit { code: -1 }).await;
        }
    });

    let stream = futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|event| {
            let mut line = serde_json::to_vec(&event).unwrap_or_default();
            line.push(b'\n');
            (Ok::<Vec<u8>, std::io::Error>(line), receiver)
        })
    });
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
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

/// The file-copy request: direction plus the files (in) or paths (out).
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
        (status = 200, description = "The copy result", body = CopyFilesResponse),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.files",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn copy_files(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<CopyFilesRequest>,
) -> Result<Json<CopyFilesResponse>, ApiError> {
    let id = env_id(id)?;
    let container = state
        .orchestrator
        .primary_container(id)
        .await
        .map_err(map_error)?;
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
            let copied = state
                .orchestrator
                .exec()
                .copy_in(&container, files)
                .await
                .map_err(map_error)?;
            Ok(Json(CopyFilesResponse {
                copied: Some(copied),
                files: Vec::new(),
            }))
        }
        CopyDirection::Out => {
            let files = state
                .orchestrator
                .exec()
                .copy_out(&container, request.paths)
                .await
                .map_err(map_error)?;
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

/// The exec runner convenience used by tests: run a command, collect output.
///
/// # Errors
///
/// Returns an error when the command cannot start.
pub async fn run_collected(
    runner: &ExecRunner,
    container: &str,
    cmd: Vec<String>,
) -> SharedResult<crate::exec::ExecOutcome> {
    runner.run_collect(container, cmd).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contracts() -> Arc<[RouteContract]> {
        crate::openapi::contracts().unwrap().into()
    }

    #[test]
    fn the_seam_resolves_every_declared_route() {
        let seam = GuardSeam::deny_all(contracts());
        for (method, path, action) in [
            ("POST", "/v0/envs", "sandbox.envs.create"),
            ("GET", "/v0/envs", "sandbox.envs.list"),
            (
                "GET",
                "/v0/envs/00000000-0000-7000-8000-000000000000",
                "sandbox.envs.read",
            ),
            (
                "POST",
                "/v0/envs/00000000-0000-7000-8000-000000000000/exec",
                "sandbox.envs.exec",
            ),
            (
                "POST",
                "/v0/envs/00000000-0000-7000-8000-000000000000/files",
                "sandbox.envs.files",
            ),
            (
                "DELETE",
                "/v0/envs/00000000-0000-7000-8000-000000000000",
                "sandbox.envs.destroy",
            ),
            ("GET", "/v0/toolsets", "sandbox.toolsets.list"),
        ] {
            let (contract, params) = seam
                .resolve(method, path)
                .unwrap_or_else(|| panic!("the seam must resolve {method} {path}"));
            assert_eq!(contract.action, action, "{method} {path}");
            if contract.path.contains("{id}") {
                assert_eq!(
                    params.get("id").map(String::as_str),
                    Some("00000000-0000-7000-8000-000000000000")
                );
            }
        }
        assert!(seam.resolve("PUT", "/v0/envs").is_none());
        assert!(seam.resolve("GET", "/nowhere").is_none());
    }

    #[test]
    fn the_seam_is_deny_all_by_default_and_bypassed_only_explicitly() {
        let seam = GuardSeam::deny_all(contracts());
        assert!(!seam.bypassed(), "the default is deny-all");
        let bypassed = GuardSeam::with_dev_bypass(contracts());
        assert!(bypassed.bypassed());
    }

    #[test]
    fn templates_match_paths_and_collect_params() {
        let mut params = match_template("/v0/envs/{id}/exec", "/v0/envs/abc-123/exec").unwrap();
        assert_eq!(params.remove("id").as_deref(), Some("abc-123"));
        assert!(match_template("/v0/envs/{id}", "/v0/envs").is_none());
        assert!(match_template("/v0/envs", "/v0/envs/extra").is_none());
        assert!(match_template("/v0/envs/{id}", "/v0/envs/").is_none());
    }

    #[test]
    fn the_contract_wire_format_matches_the_iam_guard() {
        let raw = r#"{
            "method": "POST",
            "path": "/v0/envs",
            "operation_id": "create_env",
            "action": "sandbox.envs.create",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "literal", "id": "new"}},
            "access": "signed_in",
            "who": {"roles": [], "self_resource": false}
        }"#;
        let contract: RouteContract = serde_json::from_str(raw).unwrap();
        assert_eq!(contract.action, "sandbox.envs.create");
        assert_eq!(contract.access, Access::SignedIn);
        assert_eq!(
            contract.resource.selector,
            ResourceSelector::Literal {
                id: "new".to_string()
            }
        );
        assert_eq!(
            serde_json::to_value(&contract).unwrap(),
            serde_json::from_str::<serde_json::Value>(raw).unwrap()
        );
    }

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
