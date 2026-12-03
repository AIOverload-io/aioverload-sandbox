//! Garbage-collection integration tests against a real engine: an
//! abandoned environment is reclaimed without leaking a container, a
//! network or a volume; a fresh environment survives; foreign (unlabeled)
//! resources are never touched; a leftover volume alone is still found;
//! and a stuck destroy is reported honestly, never counted as done.
//!
//! The sweep is engine-global by design — it selects by label, not by
//! name — so the tests serialize on one lock: two sweeping tests must
//! never overlap.

use std::collections::HashMap;
use std::time::Duration;

use bollard::models::ContainerCreateBody;
use bollard::models::HostConfig;
use bollard::models::NetworkCreateRequest;
use bollard::models::VolumeCreateRequest;
use bollard::query_parameters::CreateContainerOptionsBuilder;
use bollard::query_parameters::ListContainersOptionsBuilder;
use bollard::query_parameters::ListVolumesOptionsBuilder;
use bollard::query_parameters::RemoveContainerOptionsBuilder;
use bollard::query_parameters::RemoveVolumeOptionsBuilder;
use uuid::Uuid;

use aioverload_sandbox::SharedResult;
use aioverload_sandbox::isolation;
use aioverload_sandbox::manifest::Manifest;
use aioverload_sandbox::manifest::NetworkPolicy;
use aioverload_sandbox::manifest::ResourceLimits;
use aioverload_sandbox::orchestrator::BOOTSTRAP_IMAGE;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;

/// Serializes the tests: the sweep is engine-global (it selects by label),
/// so two tests sweeping at once would destroy each other's fixtures.
static SWEEP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Connects the orchestrator to the local engine.
async fn orchestrator() -> SharedResult<Orchestrator> {
    Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await
}

/// A cheap manifest: one shell toolset, no service.
fn manifest(name: &str) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "gc-tests".into(),
        toolsets: vec!["shell".into()],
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

/// The sandbox labels of one environment, as the orchestrator writes them.
fn env_labels(env_id: Uuid, created: i64) -> HashMap<String, String> {
    HashMap::from([
        (isolation::LABEL_MANAGED.into(), "true".into()),
        (isolation::LABEL_ENV.into(), env_id.to_string()),
        (isolation::LABEL_CREATED.into(), created.to_string()),
    ])
}

/// The names of every container carrying one environment's label.
async fn containers_of(orchestrator: &Orchestrator, env_id: Uuid) -> SharedResult<Vec<String>> {
    let mut filters = HashMap::new();
    filters.insert("label", vec![format!("{}={env_id}", isolation::LABEL_ENV)]);
    let containers = orchestrator
        .docker()
        .list_containers(Some(
            ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&filters)
                .build(),
        ))
        .await?;
    Ok(containers
        .iter()
        .filter_map(|summary| summary.names.clone())
        .flatten()
        .collect())
}

/// Whether a volume with this exact name exists.
async fn volume_exists(orchestrator: &Orchestrator, name: &str) -> SharedResult<bool> {
    let volumes = orchestrator
        .docker()
        .list_volumes(Some(ListVolumesOptionsBuilder::default().build()))
        .await?;
    Ok(volumes
        .volumes
        .unwrap_or_default()
        .iter()
        .any(|volume| volume.name == name))
}

/// Whether a network with this exact name exists.
async fn network_exists(orchestrator: &Orchestrator, name: &str) -> SharedResult<bool> {
    let networks = orchestrator.docker().list_networks(None).await?;
    Ok(networks
        .iter()
        .any(|network| network.name.as_deref() == Some(name)))
}

/// An abandoned environment (the daemon was down past the retention) is
/// found by label alone and destroyed whole: no container, no network and
/// no volume of it survives the sweep.
#[tokio::test]
async fn an_abandoned_env_is_reclaimed_without_leaks() -> SharedResult<()> {
    let _guard = SWEEP_LOCK.lock().await;
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("gc-abandoned"), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;

    // a zero retention makes every managed environment abandoned
    let destroyed = orchestrator.gc_sweep(Duration::ZERO).await?;
    assert!(
        destroyed.contains(&env_id),
        "the abandoned environment is swept, got {destroyed:?}"
    );

    assert!(
        containers_of(&orchestrator, env_id).await?.is_empty(),
        "no container of the swept environment survives"
    );
    assert!(
        !volume_exists(&orchestrator, &record.workspace_volume).await?,
        "the workspace volume is gone"
    );
    assert!(
        !network_exists(&orchestrator, &record.network.name).await?,
        "the environment network is gone"
    );
    Ok(())
}

/// A fresh, active environment is not abandoned: a sweep with a real
/// retention leaves it alone.
#[tokio::test]
async fn a_fresh_env_survives_the_sweep() -> SharedResult<()> {
    let _guard = SWEEP_LOCK.lock().await;
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("gc-fresh"), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;

    let destroyed = orchestrator.gc_sweep(Duration::from_secs(3600)).await?;
    assert!(
        !destroyed.contains(&env_id),
        "a recent environment is not abandoned"
    );
    let listed = orchestrator.list_envs().await?;
    assert!(
        listed.iter().any(|env| env.env_id == env_id),
        "the fresh environment is still listed"
    );

    orchestrator.destroy_env(env_id).await?;
    Ok(())
}

/// Foreign resources — no sandbox labels, one with a lookalike name and an
/// unrelated label, one network carrying an env id and an ancient creation
/// label but *not* the managed label — survive the most aggressive sweep
/// there is: selection is by the full sandbox label set, never by names.
#[tokio::test]
async fn foreign_resources_are_never_touched() -> SharedResult<()> {
    let _guard = SWEEP_LOCK.lock().await;
    let orchestrator = orchestrator().await?;
    let docker = orchestrator.docker();
    let hex = Uuid::now_v7().simple().to_string();

    let container = format!("gc-foreign-{hex}");
    docker
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&container)
                    .build(),
            ),
            ContainerCreateBody {
                image: Some(BOOTSTRAP_IMAGE.into()),
                cmd: Some(vec!["tail".into(), "-f".into(), "/dev/null".into()]),
                labels: Some(HashMap::from([(
                    "com.example.unrelated".to_string(),
                    "true".to_string(),
                )])),
                ..ContainerCreateBody::default()
            },
        )
        .await?;
    docker.start_container(&container, None).await?;
    let volume = format!("gc-foreign-vol-{hex}");
    docker
        .create_volume(VolumeCreateRequest {
            name: Some(volume.clone()),
            ..VolumeCreateRequest::default()
        })
        .await?;
    let network = format!("gc-foreign-net-{hex}");
    docker
        .create_network(NetworkCreateRequest {
            name: network.clone(),
            ..NetworkCreateRequest::default()
        })
        .await?;
    // a lookalike network: named exactly like an environment network and
    // carrying the env and creation labels, but not the managed label —
    // it is not the sandbox's to take
    let lookalike = Uuid::now_v7();
    let lookalike_network = format!("aioverload-net-{}", lookalike.simple());
    docker
        .create_network(NetworkCreateRequest {
            name: lookalike_network.clone(),
            labels: Some(HashMap::from([
                (isolation::LABEL_ENV.into(), lookalike.to_string()),
                (isolation::LABEL_CREATED.into(), "1".to_string()),
            ])),
            ..NetworkCreateRequest::default()
        })
        .await?;

    orchestrator.gc_sweep(Duration::ZERO).await?;

    // probe first, clean up unconditionally, assert after: a failing sweep
    // must not also leak the fixtures
    let container_alive = docker.inspect_container(&container, None).await.is_ok();
    let volume_alive = volume_exists(&orchestrator, &volume).await?;
    let network_alive = network_exists(&orchestrator, &network).await?;
    let lookalike_alive = network_exists(&orchestrator, &lookalike_network).await?;
    docker
        .remove_container(
            &container,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await?;
    docker
        .remove_volume(&volume, Some(RemoveVolumeOptionsBuilder::default().build()))
        .await?;
    docker.remove_network(&network).await?;
    docker.remove_network(&lookalike_network).await?;

    assert!(container_alive, "the foreign container survives the sweep");
    assert!(volume_alive, "the foreign volume survives the sweep");
    assert!(network_alive, "the foreign network survives the sweep");
    assert!(
        lookalike_alive,
        "a network without the managed label is not the sweep's to take"
    );
    Ok(())
}

/// A crashed daemon's remnant — only a labeled volume is left, its
/// containers and network long gone — is still discovered and reclaimed:
/// leftovers cannot leak forever.
#[tokio::test]
async fn a_leftover_volume_alone_is_reclaimed() -> SharedResult<()> {
    let _guard = SWEEP_LOCK.lock().await;
    let orchestrator = orchestrator().await?;
    let env_id = Uuid::now_v7();
    let volume = format!("aioverload-ws-{}", env_id.simple());
    orchestrator
        .docker()
        .create_volume(VolumeCreateRequest {
            name: Some(volume.clone()),
            // created at the epoch: older than any retention
            labels: Some(env_labels(env_id, 1)),
            ..VolumeCreateRequest::default()
        })
        .await?;

    let destroyed = orchestrator.gc_sweep(Duration::from_secs(60)).await?;
    assert!(
        destroyed.contains(&env_id),
        "the leftover volume's environment is swept, got {destroyed:?}"
    );
    assert!(
        !volume_exists(&orchestrator, &volume).await?,
        "the leftover volume is gone"
    );
    Ok(())
}

/// A destroy that cannot remove everything (here: a foreign container
/// squats the workspace volume) is an honest error, and the sweep does not
/// count the environment as destroyed; once the volume is free, the retry
/// destroys the environment whole.
#[tokio::test]
async fn a_stuck_destroy_is_an_honest_error_and_the_retry_succeeds() -> SharedResult<()> {
    let _guard = SWEEP_LOCK.lock().await;
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("gc-stuck"), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;
    let docker = orchestrator.docker();

    let squatter = format!("gc-squatter-{}", env_id.simple());
    docker
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&squatter)
                    .build(),
            ),
            ContainerCreateBody {
                image: Some(BOOTSTRAP_IMAGE.into()),
                cmd: Some(vec!["tail".into(), "-f".into(), "/dev/null".into()]),
                host_config: Some(HostConfig {
                    binds: Some(vec![format!("{}:/mnt", record.workspace_volume)]),
                    ..HostConfig::default()
                }),
                ..ContainerCreateBody::default()
            },
        )
        .await?;
    docker.start_container(&squatter, None).await?;

    let err = orchestrator.destroy_env(env_id).await.unwrap_err();
    assert!(
        err.to_string().contains("partially destroyed"),
        "the stuck destroy is reported, not swallowed: {err}"
    );
    assert!(
        err.to_string().contains(&record.workspace_volume),
        "the stuck volume is named: {err}"
    );

    let destroyed = orchestrator.gc_sweep(Duration::ZERO).await?;
    assert!(
        !destroyed.contains(&env_id),
        "a partially destroyed environment is not reported destroyed"
    );

    // free the volume: the retry succeeds and leaves nothing behind
    docker
        .remove_container(
            &squatter,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await?;
    orchestrator.destroy_env(env_id).await?;
    assert!(
        !volume_exists(&orchestrator, &record.workspace_volume).await?,
        "the retried destroy removes the stuck volume"
    );
    assert!(
        containers_of(&orchestrator, env_id).await?.is_empty(),
        "the retried destroy leaves no container"
    );
    Ok(())
}
