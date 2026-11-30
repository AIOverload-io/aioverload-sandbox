//! Environment API tests, over a real ephemeral server and real Docker.
//!
//! Two things are proven here:
//!
//! 1. **the deny-all default**: without the dev bypass, every API route
//!    refuses with `403` — the IAM guard does not exist yet, so nothing is
//!    allowed; only the public infrastructure routes (`/openapi.json`,
//!    `/healthz`) answer;
//! 2. **the full roundtrip with the dev bypass** (tests only, loudly
//!    logged as UNSAFE): create, list, inspect, exec, file copy in/out,
//!    destroy, toolsets — through [`SandboxClient`], the surface the
//!    launcher, harness and bridge will use.

use std::sync::Arc;

use aioverload_sandbox::SandboxClient;
use aioverload_sandbox::events::EnvEvents;
use aioverload_sandbox::http::AppState;
use aioverload_sandbox::http::GuardSeam;
use aioverload_sandbox::manifest::Manifest;
use aioverload_sandbox::manifest::NetworkPolicy;
use aioverload_sandbox::manifest::ResourceLimits;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;
use base64::Engine;

/// Asserts one API call was refused by the deny-all seam.
async fn assert_denied<T>(route: &str, result: aioverload_sandbox::SharedResult<T>) {
    let message = match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("{route} must be denied, but it succeeded"),
    };
    assert!(
        message.contains("403"),
        "{route} must be denied with 403: {message}"
    );
    assert!(
        message.contains("IAM guard is not wired yet"),
        "{route} refusal must explain the seam: {message}"
    );
}

/// Serves the API on an ephemeral port with the given guard; returns the
/// client pointing at it plus the server task join handle.
async fn serve(
    guard: GuardSeam,
) -> aioverload_sandbox::SharedResult<(SandboxClient, tokio::task::JoinHandle<()>)> {
    let orchestrator =
        Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
    let state = Arc::new(AppState::new(orchestrator, EnvEvents::disabled()));
    let router = aioverload_sandbox::http::router(state, Arc::new(guard));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let client = SandboxClient::new(&format!("http://{addr}"))?;
    Ok((client, server))
}

/// The guard contracts the seam resolves (the real thing the IAM round will
/// consume).
fn contracts() -> Arc<[aioverload_sandbox::http::RouteContract]> {
    aioverload_sandbox::openapi::contracts()
        .unwrap_or_else(|e| panic!("every route must declare its contract: {e}"))
        .into()
}

/// The manifest used by the API roundtrip: the smallest fast toolset.
fn api_manifest(name: &str) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "api-tests".into(),
        toolsets: vec!["shell".into()],
        services: vec![],
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 256,
            pids: 128,
        },
        network: NetworkPolicy::default(),
    }
}

/// Without the dev bypass, every one of the seven API routes refuses with
/// `403` — deny by default — and the two public infrastructure routes
/// answer.
#[tokio::test]
async fn deny_all_refuses_every_route_without_the_dev_bypass()
-> aioverload_sandbox::SharedResult<()> {
    let (client, _server) = serve(GuardSeam::deny_all(contracts())).await?;
    let id = uuid::Uuid::now_v7();

    // all seven planned v0 routes refuse, named action included
    assert_denied(
        "create_env",
        client.create_env(&api_manifest("api-denied")).await,
    )
    .await;
    assert_denied("list_envs", client.list_envs().await).await;
    assert_denied("get_env", client.get_env(id).await).await;
    assert_denied("exec_env", client.exec(id, vec!["true".into()]).await).await;
    assert_denied("copy_files", client.copy_in(id, vec![]).await).await;
    assert_denied("destroy_env", client.destroy_env(id).await).await;
    assert_denied("list_toolsets", client.toolsets().await).await;

    // the public infrastructure routes answer
    let openapi_response = client
        .http()
        .get(
            client
                .base()
                .join("openapi.json")
                .map_err(|e| format!("bad url: {e}"))?,
        )
        .send()
        .await
        .map_err(|e| format!("the openapi route failed: {e}"))?;
    let openapi_status = openapi_response.status();
    let openapi_text = openapi_response
        .text()
        .await
        .map_err(|e| format!("the openapi body failed: {e}"))?;
    println!("OPENAPI STATUS: {openapi_status} BODY: {openapi_text}");
    let openapi: serde_json::Value = serde_json::from_str(&openapi_text).map_err(|e| {
        format!("the openapi document is malformed: {e} ({openapi_status}): {openapi_text}")
    })?;
    assert_eq!(
        openapi.pointer("/info/title").and_then(|t| t.as_str()),
        Some("AiOverload Sandbox")
    );
    let health = client
        .http()
        .get(
            client
                .base()
                .join("healthz")
                .map_err(|e| format!("bad url: {e}"))?,
        )
        .send()
        .await
        .map_err(|e| format!("the health route failed: {e}"))?;
    assert!(health.status().is_success());
    Ok(())
}

/// The full roundtrip with the dev bypass active: create, list, inspect,
/// exec, file copy in and out, destroy — plus the toolset catalog.
#[tokio::test]
async fn dev_bypass_roundtrips_the_whole_api() -> aioverload_sandbox::SharedResult<()> {
    let (client, _server) = serve(GuardSeam::with_dev_bypass(contracts())).await?;

    // the catalog answers, with the pinned built-in entries
    let toolsets = client.toolsets().await?;
    assert!(
        toolsets
            .iter()
            .any(|entry| entry.id == "shell" && entry.image == "busybox:1.37.0"),
        "the catalog lists pinned built-ins: {toolsets:?}"
    );

    // create
    let record = client.create_env(&api_manifest("api-roundtrip")).await?;
    assert_eq!(record.name, "api-roundtrip");
    assert_eq!(record.owner, "api-tests");
    assert_eq!(
        record.status,
        aioverload_sandbox::orchestrator::EnvStatus::Ready
    );
    assert!(record.network.internal);
    assert_eq!(record.toolsets.len(), 1);
    assert_eq!(record.toolsets[0].toolset, "shell");

    // list finds it
    let listed = client.list_envs().await?;
    let summary = listed
        .iter()
        .find(|env| env.env_id == record.env_id)
        .unwrap_or_else(|| panic!("the created environment must be listed: {listed:?}"));
    assert_eq!(summary.name, "api-roundtrip");
    assert_eq!(summary.owner, "api-tests");
    assert_eq!(summary.toolsets, vec!["shell".to_string()]);

    // inspect matches
    let inspected = client.get_env(record.env_id).await?;
    assert_eq!(inspected.env_id, record.env_id);
    assert_eq!(inspected.primary_container, record.primary_container);

    // exec streams NDJSON back: stdout, stderr and the exit event
    let outcome = client
        .exec(
            record.env_id,
            vec!["sh".into(), "-c".into(), "echo hi; echo err 1>&2".into()],
        )
        .await?;
    assert_eq!(outcome.exit_code, 0);
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("hi"));
    assert!(String::from_utf8_lossy(&outcome.stderr).contains("err"));
    let failed = client
        .exec(
            record.env_id,
            vec!["sh".into(), "-c".into(), "exit 3".into()],
        )
        .await?;
    assert_eq!(
        failed.exit_code, 3,
        "a nonzero exit is a value, not an error"
    );

    // files: in, verify inside, out
    let payload = aioverload_sandbox::http::FilePayload {
        path: "notes/hello.txt".into(),
        content_base64: base64::engine::general_purpose::STANDARD.encode(b"hello api"),
    };
    let copied = client.copy_in(record.env_id, vec![payload]).await?;
    assert_eq!(copied, 1);
    let check = client
        .exec(
            record.env_id,
            vec!["cat".into(), "/workspace/notes/hello.txt".into()],
        )
        .await?;
    assert_eq!(check.exit_code, 0);
    assert!(String::from_utf8_lossy(&check.stdout).contains("hello api"));

    let files = client
        .copy_out(record.env_id, vec!["notes/hello.txt".into()])
        .await?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "notes/hello.txt");
    let contents = base64::engine::general_purpose::STANDARD
        .decode(&files[0].content_base64)
        .map_err(|e| format!("the copied file must be base64: {e}"))?;
    assert_eq!(contents, b"hello api".to_vec());

    // an unknown environment is a clear 404, not an internal error
    let unknown = client.get_env(uuid::Uuid::now_v7()).await.unwrap_err();
    assert!(
        unknown.to_string().contains("no such environment"),
        "{unknown}"
    );

    // destroy, and the API forgets the environment
    client.destroy_env(record.env_id).await?;
    let listed = client.list_envs().await?;
    assert!(
        listed.iter().all(|env| env.env_id != record.env_id),
        "the destroyed environment is gone: {listed:?}"
    );
    let gone = client.get_env(record.env_id).await.unwrap_err();
    assert!(gone.to_string().contains("no such environment"));
    Ok(())
}

/// A manifest the daemon rejects answers with the validation error.
#[tokio::test]
async fn invalid_manifests_are_rejected_cleanly() -> aioverload_sandbox::SharedResult<()> {
    let (client, _server) = serve(GuardSeam::with_dev_bypass(contracts())).await?;
    let mut bad = api_manifest("bad_name");
    bad.name = "bad_name".into();
    let error = client.create_env(&bad).await.unwrap_err();
    assert!(
        error.to_string().contains("bad_name"),
        "the validation error names the field: {error}"
    );
    Ok(())
}
