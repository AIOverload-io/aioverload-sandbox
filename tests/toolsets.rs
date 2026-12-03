//! Toolset integration tests: real python-uv and node environments on real
//! Docker, real commands inside them — and the isolation envelope verified
//! on the containers the engine actually created.
//!
//! These tests drive the same path the daemon drives:
//! [`Orchestrator::create_env`] through bollard (no testcontainers — the
//! sandbox *is* the container driver). Leftover environments from failing
//! runs are swept by the garbage collector (see `tests/services.rs`):
//! every resource is labeled.

use aioverload_sandbox::manifest::Manifest;
use aioverload_sandbox::manifest::NetworkPolicy;
use aioverload_sandbox::manifest::ResourceLimits;
use aioverload_sandbox::orchestrator::EnvStatus;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;
use uuid::Uuid;

/// Connects the orchestrator to the local engine.
async fn orchestrator() -> aioverload_sandbox::SharedResult<Orchestrator> {
    Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await
}

/// A minimal manifest for one toolset.
fn manifest(name: &str, toolset: &str) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "toolset-tests".into(),
        toolsets: vec![toolset.into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 512,
            pids: 256,
        },
        network: NetworkPolicy::default(),
        bridge: None,
    }
}

/// Asserts the full isolation envelope on one *actually created* container,
/// read back through `docker inspect`.
fn assert_isolation(inspect: &bollard::models::ContainerInspectResponse) {
    let name = inspect
        .name
        .as_deref()
        .unwrap_or_default()
        .trim_start_matches('/');
    let config = inspect
        .config
        .as_ref()
        .unwrap_or_else(|| panic!("{}: no config on inspect", name));
    let user = config.user.clone().unwrap_or_default();
    assert!(
        user != "root" && user != "0" && !user.is_empty(),
        "{name}: the container must run as a non-root user, got {user:?}"
    );
    let host = inspect
        .host_config
        .as_ref()
        .unwrap_or_else(|| panic!("{}: no host config on inspect", name));
    assert_eq!(
        host.readonly_rootfs,
        Some(true),
        "{name}: the root filesystem must be read-only"
    );
    assert_ne!(
        host.privileged,
        Some(true),
        "{name}: the container must never be privileged"
    );
    assert!(
        host.cap_drop
            .as_ref()
            .is_some_and(|caps| caps.iter().any(|cap| cap == "ALL")),
        "{name}: all capabilities must be dropped"
    );
    assert!(
        host.cap_add.as_ref().is_none_or(|caps| caps.is_empty()),
        "{name}: no capabilities may be added"
    );
    assert!(
        host.security_opt
            .as_ref()
            .is_some_and(|opts| opts.iter().any(|opt| opt == "no-new-privileges")),
        "{name}: no-new-privileges must be set"
    );
    assert!(
        host.pids_limit.unwrap_or(0) > 0,
        "{name}: a pid limit must be set"
    );
    assert!(
        host.memory.unwrap_or(0) > 0,
        "{name}: a memory limit must be set"
    );
    assert!(
        host.nano_cpus.unwrap_or(0) > 0,
        "{name}: a CPU limit must be set"
    );
    let tmpfs = host.tmpfs.clone().unwrap_or_default();
    assert!(
        tmpfs
            .get("/tmp")
            .is_some_and(|options| options.contains("noexec")),
        "{name}: /tmp must be a noexec tmpfs"
    );
}

/// Builds a real python-uv environment, runs `uv --version` in it, and
/// verifies isolation on the created container.
#[tokio::test]
async fn python_uv_environment_runs_uv() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("toolset-python-uv", "python-uv"), Uuid::now_v7())
        .await?;

    assert_eq!(record.status, EnvStatus::Ready);
    assert!(record.network.internal, "no egress by default");
    assert_eq!(record.toolsets.len(), 1);
    assert_eq!(record.toolsets[0].toolset, "python-uv");
    assert_eq!(
        record.workspace_volume,
        format!("aioverload-ws-{}", record.env_id.simple())
    );

    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["uv".into(), "--version".into()],
        )
        .await?;
    assert_eq!(outcome.exit_code, 0, "uv must run in its environment");
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    assert!(stdout.contains("uv 0.9.30"), "uv answered: {stdout}");

    // the workspace is the shared volume, writable by the toolset user
    let workspace = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["ls".into(), "-ld".into(), "/workspace".into()],
        )
        .await?;
    assert_eq!(workspace.exit_code, 0);
    let listing = String::from_utf8_lossy(&workspace.stdout);
    assert!(
        listing.contains("rwx") && listing.contains('t'),
        "the workspace must be world-writable with the sticky bit after the bootstrap: {listing}"
    );

    let inspect = orchestrator
        .docker()
        .inspect_container(&record.primary_container, None)
        .await?;
    assert_isolation(&inspect);

    // the workspace is writable by the non-root toolset user
    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec![
                "sh".into(),
                "-c".into(),
                "echo scratch > /workspace/note.txt && cat /workspace/note.txt".into(),
            ],
        )
        .await?;
    assert_eq!(
        outcome.exit_code,
        0,
        "the workspace must be writable: {:?}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("scratch"));

    orchestrator.destroy_env(record.env_id).await?;
    Ok(())
}

/// Builds a real node environment and runs `node --version` in it.
#[tokio::test]
async fn node_environment_runs_node() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("toolset-node", "node"), Uuid::now_v7())
        .await?;

    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["node".into(), "--version".into()],
        )
        .await?;
    assert_eq!(outcome.exit_code, 0, "node must run in its environment");
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("v22."));

    let inspect = orchestrator
        .docker()
        .inspect_container(&record.primary_container, None)
        .await?;
    assert_isolation(&inspect);
    let user = inspect
        .config
        .as_ref()
        .and_then(|config| config.user.clone());
    assert_eq!(
        user.as_deref(),
        Some("1000"),
        "node runs as the image's node user"
    );

    orchestrator.destroy_env(record.env_id).await?;
    Ok(())
}

/// A toolset with setup commands runs them inside the freshly created
/// container, before the environment is ready.
#[tokio::test]
async fn setup_commands_run_in_the_new_environment() -> aioverload_sandbox::SharedResult<()> {
    let mut shell = aioverload_sandbox::toolsets::SHELL.to_entry();
    shell.setup_commands = vec!["echo ready > /workspace/setup-ran.txt".into()];
    let orchestrator = Orchestrator::connect(
        ToolsetCatalog::with_extras(vec![shell]).unwrap(),
        ServiceCatalog::builtins(),
    )
    .await?;
    let record = orchestrator
        .create_env(&manifest("toolset-setup", "shell"), Uuid::now_v7())
        .await?;

    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["cat".into(), "/workspace/setup-ran.txt".into()],
        )
        .await?;
    assert_eq!(
        outcome.exit_code,
        0,
        "the setup command must have run: {:?}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("ready"));

    // the successful environment must not outlive the test either
    orchestrator.destroy_env(record.env_id).await?;
    let envs = orchestrator.list_envs().await?;
    assert!(
        envs.iter().all(|env| env.env_id != record.env_id),
        "the setup-commands environment is destroyed with the test"
    );

    // a failing setup command must fail creation and clean up after itself
    let mut broken = aioverload_sandbox::toolsets::SHELL.to_entry();
    broken.id = "broken".into();
    broken.setup_commands = vec!["exit 7".into()];
    let orchestrator = Orchestrator::connect(
        ToolsetCatalog::with_extras(vec![broken]).unwrap(),
        ServiceCatalog::builtins(),
    )
    .await?;
    let err = orchestrator
        .create_env(&manifest("toolset-broken-setup", "broken"), Uuid::now_v7())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("setup command"),
        "a failing setup command surfaces: {err}"
    );
    let envs = orchestrator.list_envs().await?;
    assert!(
        envs.iter().all(|env| env.name != "toolset-broken-setup"),
        "the failed environment is cleaned up"
    );
    Ok(())
}

/// The default network is engine-enforced no-egress: an outbound TCP connect
/// from inside the environment fails.
#[tokio::test]
async fn environments_have_no_egress_by_default() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("toolset-no-egress", "python-uv"), Uuid::now_v7())
        .await?;

    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec![
                "python".into(),
                "-c".into(),
                "import socket; socket.create_connection(('1.1.1.1', 443), timeout=2)".into(),
            ],
        )
        .await?;
    assert_ne!(outcome.exit_code, 0, "an outbound connect must fail");
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert!(
        stderr.to_lowercase().contains("unreachable")
            || stderr.to_lowercase().contains("timed out")
            || stderr.to_lowercase().contains("timeout"),
        "the engine refuses the egress: {stderr}"
    );

    orchestrator.destroy_env(record.env_id).await?;
    Ok(())
}

/// A manifest asking for selective egress is refused loudly (v0: deny by
/// default, never fail open).
#[tokio::test]
async fn selective_egress_is_refused_loudly() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let mut manifest = manifest("toolset-egress", "shell");
    manifest.network.allowed_hosts = vec!["pypi.org".into()];
    let err = orchestrator
        .create_env(&manifest, Uuid::now_v7())
        .await
        .unwrap_err();
    let message = err.to_string();
    assert!(message.contains("selective egress"), "{message}");
    assert!(message.contains("pypi.org"), "{message}");
    Ok(())
}

/// Unknown toolsets never reach the engine: the manifest fails to plan.
#[tokio::test]
async fn unknown_toolsets_are_rejected_before_any_engine_call()
-> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let err = orchestrator
        .create_env(&manifest("toolset-unknown", "cobol"), Uuid::now_v7())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("cobol"));
    Ok(())
}

/// The suite-end sweep: residue from crashed or killed runs must not
/// accumulate on the engine. The threshold (15 minutes) is far above the
/// lifetime of any environment in this suite, so the sweep never touches
/// the young environments of a parallel test — the assertion pins that.
#[tokio::test]
async fn the_suite_sweep_spares_young_environments() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("toolset-sweep-guard", "shell"), Uuid::now_v7())
        .await?;
    let swept = orchestrator
        .gc_sweep(std::time::Duration::from_secs(900))
        .await?;
    assert!(
        !swept.contains(&record.env_id),
        "a live young environment is never swept"
    );
    orchestrator.destroy_env(record.env_id).await?;
    Ok(())
}
