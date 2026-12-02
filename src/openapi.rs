//! The sandbox OpenAPI contract: the environment API as one document.
//!
//! Assembled from the route annotations ([`utoipa`]), served at
//! `/openapi.json`, committed as the CI baseline (`contracts/openapi.json`,
//! regenerated with `UPDATE_CONTRACTS=1 cargo test`) — and the carrier of
//! each route's action/resource contract through the
//! [`CONTRACT_EXTENSION`] the policy generator consumes.
//!
//! The document is the single source of truth for three consumers:
//!
//! - the **guard** ([`crate::guard`]), whose registry resolves
//!   `(method, path)` to the contract — [`contracts`] fails when any
//!   operation misses its contract, which is why the daemon refuses to
//!   start without one;
//! - the **policy generator**, which turns the contracts into the Cedar
//!   schema and baseline policies;
//! - external **tooling**, which reads the same public document.

use std::path::Path;

use aioverload_shared::SharedResult;
use axum::response::IntoResponse;
use utoipa::OpenApi;

use crate::http;

/// The extension key carrying each route's action/resource contract.
pub const CONTRACT_EXTENSION: &str = "x-aioverload-contract";

/// Where the committed baseline lives, relative to the workspace root.
pub const BASELINE_PATH: &str = "contracts/openapi.json";

/// The assembled OpenAPI document of the sandbox API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "AiOverload Sandbox",
        version = "0.1.0",
        description = "Agent environments: declarative manifests, toolset and service catalogs as data, isolation by default. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::create_env,
        http::list_envs,
        http::read_env,
        http::exec_env,
        http::copy_files,
        http::destroy_env,
        http::list_toolsets,
    ),
    components(schemas(
        crate::manifest::Manifest,
        crate::manifest::ServiceRequest,
        crate::manifest::ResourceLimits,
        crate::manifest::NetworkPolicy,
        crate::orchestrator::EnvRecord,
        crate::orchestrator::EnvStatus,
        crate::orchestrator::EnvSummary,
        crate::orchestrator::NetworkInfo,
        crate::orchestrator::EnvContainer,
        crate::orchestrator::EnvService,
        crate::services::ConnectionInfo,
        crate::services::GeneratedCredentials,
        crate::exec::ExecEvent,
        crate::exec::WorkspaceFile,
        http::ExecRequest,
        http::CopyDirection,
        http::CopyFilesRequest,
        http::CopyFilesResponse,
        http::FilePayload,
        http::ErrorDto,
        crate::toolsets::ToolsetEntry,
    )),
    tags(
        (name = "envs", description = "Create, list, inspect, exec, file copy and destroy environments"),
        (name = "toolsets", description = "The toolset catalog as data"),
    )
)]
pub struct ApiDoc;

/// The OpenAPI document.
#[must_use]
pub fn api_doc() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// The OpenAPI document as JSON.
///
/// # Errors
///
/// Returns an error when serialization fails (cannot fail for this
/// document).
pub fn api_doc_json() -> SharedResult<serde_json::Value> {
    serde_json::to_value(api_doc())
        .map_err(|e| format!("failed to serialize the OpenAPI document: {e}").into())
}

/// The `GET /openapi.json` handler: the document, pretty-printed.
pub async fn serve() -> axum::response::Response {
    match api_doc_json().map(|doc| serde_json::to_string_pretty(&doc)) {
        // infallible for this document, but a broken document must not 500
        // without saying why
        Ok(Ok(body)) => (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        _ => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "failed to serialize the OpenAPI document",
        )
            .into_response(),
    }
}

/// Parses every route's action/resource contract out of the document — the
/// single source of truth the guard and the policy generator share.
///
/// The contract is *mandatory*: an operation without the
/// [`CONTRACT_EXTENSION`] is a build-time mistake and errors here, which is
/// why the daemon refuses to start when this fails.
///
/// # Errors
///
/// Returns an error when the document has no paths, an operation misses its
/// contract extension, a contract is malformed, or an operation carries no
/// operation id.
pub fn contracts() -> SharedResult<Vec<aioverload_iam::guard::RouteContract>> {
    parse_contracts()
}

/// Parses every operation's contract extension into `T`, filling the
/// method, path and operation id from the operation's position in the
/// document, and refusing anything incomplete.
fn parse_contracts<T: serde::de::DeserializeOwned + serde::Serialize>() -> SharedResult<Vec<T>> {
    let doc = api_doc_json()?;
    let paths = doc
        .get("paths")
        .and_then(|paths| paths.as_object())
        .ok_or_else(|| "the OpenAPI document has no paths".to_string())?;
    let mut contracts = Vec::new();
    for (path, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
        for (method, operation) in operations {
            if !matches!(
                method.as_str(),
                "get" | "put" | "post" | "delete" | "patch" | "options" | "head" | "trace"
            ) {
                continue;
            }
            let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                return Err(format!(
                    "the route {method} {path} declares no {CONTRACT_EXTENSION}; undeclared routes are denied, so declare the contract or remove the route"
                )
                .into());
            };
            let mut contract: T = serde_json::from_value(extension.clone()).map_err(|e| {
                format!("the {CONTRACT_EXTENSION} of {method} {path} is malformed: {e}")
            })?;
            fill_positional(&mut contract, method, path, operation)?;
            contracts.push(contract);
        }
    }
    Ok(contracts)
}

/// Fills a contract's positional fields from its operation. iam's guard
/// fills the same fields from the same document position.
fn fill_positional<T: serde::Serialize + serde::de::DeserializeOwned>(
    contract: &mut T,
    method: &str,
    path: &str,
    operation: &serde_json::Value,
) -> SharedResult<()> {
    let mut value = serde_json::to_value(&*contract)
        .map_err(|e| format!("the contract of {method} {path} cannot be re-serialized: {e}"))?;
    let Some(object) = value.as_object_mut() else {
        return Err(format!("the contract of {method} {path} is not an object").into());
    };
    object.insert("method".into(), method.to_ascii_uppercase().into());
    object.insert("path".into(), path.into());
    let operation_id = operation
        .get("operationId")
        .and_then(|id| id.as_str())
        .ok_or_else(|| format!("the route {method} {path} declares no operation id"))?
        .to_string();
    object.insert("operation_id".into(), operation_id.into());
    *contract = serde_json::from_value(value)
        .map_err(|e| format!("the contract of {method} {path} cannot be re-parsed: {e}"))?;
    Ok(())
}

/// The startup check: every route declares a complete contract, and the
/// seven planned v0 routes are all present. The daemon refuses to serve
/// without it.
///
/// # Errors
///
/// Returns an error naming the first missing or incomplete route.
pub fn check() -> SharedResult<()> {
    let contracts = contracts()?;
    let expected = [
        ("POST", "/v0/envs", "sandbox.envs.create"),
        ("GET", "/v0/envs", "sandbox.envs.list"),
        ("GET", "/v0/envs/{id}", "sandbox.envs.read"),
        ("POST", "/v0/envs/{id}/exec", "sandbox.envs.exec"),
        ("POST", "/v0/envs/{id}/files", "sandbox.envs.files"),
        ("DELETE", "/v0/envs/{id}", "sandbox.envs.destroy"),
        ("GET", "/v0/toolsets", "sandbox.toolsets.list"),
    ];
    if contracts.len() != expected.len() {
        return Err(format!(
            "the API declares {} contracts, expected {}",
            contracts.len(),
            expected.len()
        )
        .into());
    }
    for (method, path, action) in expected {
        let found = contracts.iter().any(|contract| {
            contract.method == method && contract.path == path && contract.action == action
        });
        if !found {
            return Err(
                format!("the API is missing the contract for {method} {path} ({action})").into(),
            );
        }
    }
    Ok(())
}

/// Writes the committed baseline document.
///
/// # Errors
///
/// Returns an error when the directory or the file cannot be written.
pub fn write_baseline(workspace_root: &Path) -> SharedResult<()> {
    let path = workspace_root.join(BASELINE_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&path, serde_json::to_string_pretty(&api_doc_json()?)?)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The workspace root from `CARGO_MANIFEST_DIR`, for the drift test.
    fn workspace_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn every_route_declares_a_complete_contract() -> SharedResult<()> {
        let contracts = contracts()?;
        assert_eq!(contracts.len(), 7, "the seven planned v0 routes");
        for contract in &contracts {
            assert!(!contract.action.is_empty(), "{:?}", contract.route_name());
            assert!(!contract.resource.kind.is_empty());
            assert!(!contract.operation_id.is_empty());
            assert_eq!(contract.access, aioverload_iam::guard::Access::SignedIn);
        }
        check()?;
        Ok(())
    }

    #[test]
    fn contracts_carry_the_expected_actions_and_resources() {
        let contracts = contracts().unwrap();
        let find = |action: &str| {
            contracts
                .iter()
                .find(|contract| contract.action == action)
                .unwrap_or_else(|| panic!("the contract for {action} is missing"))
        };
        assert_eq!(
            find("sandbox.envs.read").resource.selector,
            aioverload_iam::guard::ResourceSelector::PathParam {
                name: "id".to_string()
            }
        );
        assert_eq!(find("sandbox.envs.read").resource.kind, "SandboxEnv");
        assert_eq!(
            find("sandbox.envs.list").resource.selector,
            aioverload_iam::guard::ResourceSelector::Literal {
                id: "all".to_string()
            }
        );
        // any authenticated principal may create — empty conditions, and
        // never a self condition (the create resource id is the literal
        // "new", so self would render `resource.id == principal.id`)
        assert!(!find("sandbox.envs.create").who.self_resource);
        assert_eq!(find("sandbox.envs.create").who.roles, Vec::<String>::new());
        assert_eq!(
            find("sandbox.envs.list").who.roles,
            vec!["org-admin".to_string()]
        );
        assert_eq!(
            find("sandbox.envs.read").who.roles,
            vec!["org-admin".to_string()]
        );
        // interim 2 lifted: the per-request env routes gate on the
        // resolved owner (the creator) or an admin; the collection
        // routes never do (create stays authenticated — the recorded
        // scope-gating deviation; list stays org-admin — the plan's
        // permanent shape)
        for gated in [
            "sandbox.envs.read",
            "sandbox.envs.exec",
            "sandbox.envs.files",
            "sandbox.envs.destroy",
        ] {
            assert!(find(gated).who.owner, "{gated} gates on the owner");
        }
        for plain in [
            "sandbox.envs.create",
            "sandbox.envs.list",
            "sandbox.toolsets.list",
        ] {
            assert!(!find(plain).who.owner, "{plain} never resolves attributes");
        }
        assert_eq!(
            find("sandbox.toolsets.list").resource.kind,
            "SandboxToolset"
        );
    }

    /// The guard-contract fixture is iam's own committed contract: iam's
    /// committed OpenAPI document and this service's committed baseline
    /// both parse through iam's RouteContract type — drift in either repo
    /// fails here, not in production. The sibling checkout sits next to
    /// this repository (CI's test job fetches it; locally it must sit
    /// side by side for `cargo test` — the git dependency alone does not
    /// provide the file).
    #[test]
    fn the_contract_fixture_is_iam_s_committed_artifact() -> SharedResult<()> {
        let iam_doc = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../aioverload-iam/contracts/openapi.json");
        let raw = std::fs::read_to_string(&iam_doc)
            .map_err(|e| format!("iam's committed contract is missing: {e}"))?;
        let doc: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("iam's committed contract is malformed: {e}"))?;
        let paths = doc
            .get("paths")
            .and_then(|paths| paths.as_object())
            .ok_or_else(|| "iam's committed contract has no paths".to_string())?;
        let mut iam_contracts = Vec::new();
        for (path, item) in paths {
            for (method, operation) in item.as_object().into_iter().flatten() {
                let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                    continue;
                };
                let mut contract: aioverload_iam::guard::RouteContract =
                    serde_json::from_value(extension.clone())
                        .map_err(|e| format!("iam's own contract fails its own type: {e}"))?;
                contract.method = method.to_ascii_uppercase();
                contract.path = path.clone();
                iam_contracts.push(contract);
            }
        }
        assert!(
            !iam_contracts.is_empty(),
            "iam's committed document carries contracts"
        );
        for contract in &iam_contracts {
            assert!(!contract.action.is_empty());
        }

        // this service's committed baseline parses through the same type
        let baseline = std::fs::read_to_string(workspace_root().join(BASELINE_PATH))
            .map_err(|e| format!("the committed baseline is missing: {e}"))?;
        let baseline: serde_json::Value = serde_json::from_str(&baseline)
            .map_err(|e| format!("the committed baseline is malformed: {e}"))?;
        let mut mine = Vec::new();
        for (path, item) in baseline
            .get("paths")
            .and_then(|paths| paths.as_object())
            .into_iter()
            .flatten()
        {
            for (method, operation) in item.as_object().into_iter().flatten() {
                let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                    continue;
                };
                let mut contract: aioverload_iam::guard::RouteContract =
                    serde_json::from_value(extension.clone()).map_err(|e| {
                        format!("the committed baseline drifted from iam's wire format: {e}")
                    })?;
                contract.method = method.to_ascii_uppercase();
                contract.path = path.clone();
                mine.push(contract);
            }
        }
        assert_eq!(mine.len(), 7, "the seven routes parse through iam's type");
        Ok(())
    }

    #[test]
    fn the_committed_baseline_matches_the_routes() -> SharedResult<()> {
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            write_baseline(&workspace_root())?;
            return Ok(());
        }
        let baseline = std::fs::read_to_string(workspace_root().join(BASELINE_PATH))
            .map_err(|e| format!("the committed baseline is missing: {e}"))?;
        let baseline: serde_json::Value =
            serde_json::from_str(&baseline).map_err(|e| format!("malformed baseline: {e}"))?;
        let doc = api_doc_json()?;
        assert_eq!(
            doc, baseline,
            "the OpenAPI document drifted from contracts/openapi.json — regenerate with UPDATE_CONTRACTS=1 cargo test, or version the change (v0)"
        );
        Ok(())
    }

    #[test]
    fn the_document_serves_as_json() {
        let doc = api_doc_json().unwrap();
        let paths = doc
            .get("paths")
            .and_then(|p| p.as_object())
            .cloned()
            .unwrap();
        assert_eq!(paths.len(), 5, "five path templates cover the seven routes");
        assert!(paths.contains_key("/v0/envs"));
        assert!(paths.contains_key("/v0/envs/{id}"));
        assert!(paths.contains_key("/v0/toolsets"));
        let doc_title = doc
            .pointer("/info/title")
            .and_then(|t| t.as_str())
            .unwrap_or_default();
        assert_eq!(doc_title, "AiOverload Sandbox");
    }
}
