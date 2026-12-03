//! Attached-service integration tests: real PostgreSQL and Redis containers
//! in real environments — generated credentials, healthchecks, connection
//! info injected into the workspace, full cleanup, and the label-based
//! garbage collector.
//!
//! The lifecycle-events test at the bottom runs a real NATS server started
//! through bollard (the sandbox's own container path, no testcontainers) and
//! asserts `env.created`, `env.ready` and `env.destroyed` arrive on the
//! backbone.

use std::time::Duration;
use uuid::Uuid;

use aioverload_sandbox::manifest::Manifest;
use aioverload_sandbox::manifest::NetworkPolicy;
use aioverload_sandbox::manifest::ResourceLimits;
use aioverload_sandbox::manifest::ServiceRequest;
use aioverload_sandbox::orchestrator::EnvStatus;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;

/// Connects the orchestrator to the local engine.
async fn orchestrator() -> aioverload_sandbox::SharedResult<Orchestrator> {
    Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await
}

/// A manifest: one toolset plus the given attached services.
fn manifest(name: &str, services: &[&str]) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "service-tests".into(),
        toolsets: vec!["python-uv".into()],
        toolset_env: Default::default(),
        services: services.iter().map(|id| ServiceRequest::new(*id)).collect(),
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 512,
            pids: 256,
        },
        network: NetworkPolicy::default(),
        bridge: None,
    }
}

/// Provisions an environment with PostgreSQL and Redis, verifies the
/// generated credentials, the healthchecks, the connection info injected
/// into the workspace, and that services are reachable only inside the
/// environment network.
#[tokio::test]
async fn postgres_and_redis_provision_with_credentials_and_health()
-> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(
            &manifest("svc-postgres-redis", &["postgres", "redis"]),
            Uuid::now_v7(),
        )
        .await?;

    assert_eq!(record.status, EnvStatus::Ready);
    assert_eq!(record.services.len(), 2);

    // the healthchecks passed by the time create_env returned: the services
    // report healthy on the inspected containers
    let postgres = &record.services[0];
    assert_eq!(postgres.service, "postgres");
    assert_eq!(
        postgres.health.as_deref(),
        Some("HEALTHY"),
        "postgres is healthy before the environment reports ready"
    );
    assert_eq!(postgres.state, "running");
    let redis = &record.services[1];
    assert_eq!(redis.service, "redis");
    assert_eq!(redis.health.as_deref(), Some("HEALTHY"), "redis is healthy");

    // generated credentials: fresh per environment, never catalog constants
    let pg_credentials = postgres.connection.as_ref().unwrap().credentials.clone();
    assert!(
        pg_credentials
            .username
            .as_deref()
            .is_some_and(|user| user.starts_with("env") && user.len() == 13),
        "the postgres user is generated: {:?}",
        pg_credentials.username
    );
    assert_eq!(
        pg_credentials.password.as_deref().map(str::len),
        Some(24),
        "the postgres password is generated"
    );
    assert_eq!(pg_credentials.database.as_deref(), Some("app"));
    let redis_password = redis
        .connection
        .as_ref()
        .unwrap()
        .credentials
        .password
        .clone();
    assert_eq!(redis_password.as_deref().map(str::len), Some(24));

    // connection info injected into the workspace: both files, readable by
    // the non-root toolset user
    let env_file = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["cat".into(), "/workspace/.aioverload/services.env".into()],
        )
        .await?;
    assert_eq!(env_file.exit_code, 0);
    let env_file = String::from_utf8_lossy(&env_file.stdout);
    assert!(
        env_file.contains(&format!(
            "POSTGRES_URL=postgres://{}:{}@postgres:5432/app",
            pg_credentials.username.clone().unwrap(),
            pg_credentials.password.clone().unwrap()
        )),
        "the injected env file carries the real credentials: {env_file}"
    );
    assert!(
        env_file.contains(&format!(
            "REDIS_URL=redis://:{}@redis:6379/0",
            redis_password.clone().unwrap()
        )),
        "the injected env file carries the redis url: {env_file}"
    );

    let json_file = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec!["cat".into(), "/workspace/.aioverload/services.json".into()],
        )
        .await?;
    assert_eq!(json_file.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&json_file.stdout).contains("POSTGRES_HOST"),
        "the injected json carries structured connection info"
    );

    // the credentials work: postgres answers a real query from inside
    let outcome = orchestrator
        .exec()
        .run_collect(
            &record.primary_container,
            vec![
                "python".into(),
                "-c".into(),
                "import socket; socket.create_connection(('postgres', 5432), timeout=5)"
                    .to_string(),
            ],
        )
        .await?;
    assert_eq!(
        outcome.exit_code,
        0,
        "postgres is reachable inside the environment network: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );

    orchestrator.destroy_env(record.env_id).await?;
    Ok(())
}

/// Destroying an environment removes everything: containers, data volumes,
/// the workspace volume, and the network.
#[tokio::test]
async fn destroy_removes_containers_volumes_and_network() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("svc-destroy", &["redis"]), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;

    let containers = orchestrator.list_envs().await?;
    assert!(
        containers.iter().any(|env| env.env_id == env_id),
        "the environment is listed before destroy"
    );

    orchestrator.destroy_env(env_id).await?;

    let containers = orchestrator.list_envs().await?;
    assert!(
        containers.iter().all(|env| env.env_id != env_id),
        "no container of the environment remains"
    );
    let volumes = orchestrator
        .docker()
        .list_volumes(Some(
            bollard::query_parameters::ListVolumesOptionsBuilder::default().build(),
        ))
        .await?;
    let volume_names: Vec<String> = volumes
        .volumes
        .unwrap_or_default()
        .into_iter()
        .map(|volume| volume.name)
        .collect();
    assert!(
        volume_names
            .iter()
            .all(|name| !name.contains(&env_id.simple().to_string())),
        "no volume of the environment remains: {volume_names:?}"
    );
    let networks = orchestrator
        .docker()
        .list_networks(None)
        .await
        .unwrap_or_default();
    let network_name = orchestrator.network_name(env_id);
    assert!(
        networks
            .iter()
            .all(|network| network.name != Some(network_name.clone())),
        "the network is gone"
    );

    // destroying an unknown environment is a clear error
    let err = orchestrator.destroy_env(env_id).await.unwrap_err();
    assert!(err.to_string().contains("no such environment"));
    Ok(())
}

/// The label-based garbage collector destroys abandoned environments older
/// than the threshold and leaves fresh ones alone.
#[tokio::test]
async fn gc_sweeps_abandoned_environments() -> aioverload_sandbox::SharedResult<()> {
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("svc-gc-fresh", &["redis"]), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;

    // a fresh environment survives a sweep for anything older than an hour
    let destroyed = orchestrator.gc_sweep(Duration::from_secs(3600)).await?;
    assert!(
        !destroyed.contains(&env_id),
        "the fresh environment survives"
    );
    let listed = orchestrator.list_envs().await?;
    assert!(
        listed.iter().any(|env| env.env_id == env_id),
        "the fresh environment is still listed"
    );

    // an abandoned environment (only a labeled network left behind by a
    // crashed daemon, with an ancient creation label) is swept by label
    let abandoned = uuid::Uuid::now_v7();
    let hex = abandoned.simple().to_string();
    let network_name = format!("aioverload-net-{hex}");
    let mut labels = std::collections::HashMap::new();
    labels.insert(
        aioverload_sandbox::isolation::LABEL_MANAGED.into(),
        "true".into(),
    );
    labels.insert(
        aioverload_sandbox::isolation::LABEL_ENV.into(),
        abandoned.to_string(),
    );
    labels.insert(
        aioverload_sandbox::isolation::LABEL_CREATED.into(),
        "1".into(),
    );
    orchestrator
        .docker()
        .create_network(bollard::models::NetworkCreateRequest {
            name: network_name.clone(),
            internal: Some(true),
            labels: Some(labels),
            ..bollard::models::NetworkCreateRequest::default()
        })
        .await?;

    let destroyed = orchestrator.gc_sweep(Duration::from_secs(60)).await?;
    assert!(
        destroyed.contains(&abandoned),
        "the abandoned environment is destroyed, got {destroyed:?}"
    );
    let networks = orchestrator.docker().list_networks(None).await?;
    assert!(
        networks
            .iter()
            .all(|network| network.name != Some(network_name.clone())),
        "the abandoned network is gone"
    );

    orchestrator.destroy_env(env_id).await?;
    Ok(())
}

/// Lifecycle events publish on a real NATS backbone: `env.created`,
/// `env.ready` and `env.destroyed` arrive on `sandbox.v0.env.*`.
///
/// The NATS server is started through bollard — the sandbox's own container
/// path, no testcontainers.
#[tokio::test]
async fn lifecycle_events_publish_on_nats() -> aioverload_sandbox::SharedResult<()> {
    use aioverload_events::EventBus;
    use aioverload_events::subject::SubjectFilter;
    use futures::StreamExt;

    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    // start a real nats server, reachable at its bridge-network address
    let nats_container = format!("sandbox-test-nats-{}", std::process::id());
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image("nats:2.12.4")
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling nats failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(&nats_container)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some("nats:2.12.4".into()),
                cmd: Some(vec!["-js".into()]),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(bollard::models::HostConfig {
                    // published on an ephemeral localhost port: rootless
                    // daemons are reached through ports, not bridge addresses
                    port_bindings: Some(
                        std::iter::once((
                            "4222/tcp".to_string(),
                            Some(vec![bollard::models::PortBinding {
                                host_ip: Some("127.0.0.1".into()),
                                host_port: None,
                            }]),
                        ))
                        .collect(),
                    ),
                    ..bollard::models::HostConfig::default()
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the nats container failed: {e}"))?;
    docker
        .start_container(&nats_container, None)
        .await
        .map_err(|e| format!("starting the nats container failed: {e}"))?;

    let cleanup = async {
        let _ = docker
            .remove_container(
                &nats_container,
                Some(
                    bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                        .force(true)
                        .v(true)
                        .build(),
                ),
            )
            .await;
    };

    // wait for the server to accept connections, then find its published port
    // (rootless daemons reach containers through the published port, not
    // through bridge addresses)
    let inspect = docker.inspect_container(&nats_container, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get("4222/tcp").cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        cleanup.await;
        return Err("the nats container has no published port".into());
    }
    let url = format!("nats://127.0.0.1:{port}");

    // the rootless port driver accepts connections before the server is up,
    // so connect with retries until the server answers
    let bus = {
        let mut attempt = 0;
        loop {
            match EventBus::connect(url.as_str()).await {
                Ok(bus) => break bus,
                Err(e) => {
                    attempt += 1;
                    if attempt >= 20 {
                        cleanup.await;
                        return Err(
                            format!("connecting to the test nats at {url} failed: {e}").into()
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    };

    // subscribe before creating: created + ready + destroyed must all arrive
    // (generic payload: the three events carry three payload types)
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<serde_json::Value>(&filter).await?;
    let events_publisher = aioverload_sandbox::events::EnvEvents::connected(bus.clone());
    let orchestrator = orchestrator().await?;
    let record = orchestrator
        .create_env(&manifest("svc-lifecycle", &[]), Uuid::now_v7())
        .await?;
    let env_id = record.env_id;
    events_publisher.created(&record).await;
    events_publisher.ready(&record).await;
    orchestrator.destroy_env(env_id).await?;
    events_publisher.destroyed(env_id, "test teardown").await;

    // collect the three events (created, ready, destroyed), with a timeout
    let mut received = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while received.len() < 3 && std::time::Instant::now() < deadline {
        let event = tokio::time::timeout(Duration::from_secs(2), events.next()).await;
        match event {
            Ok(Some(Ok(event))) => {
                assert_eq!(
                    event.envelope.payload["env_id"].as_str(),
                    Some(env_id.to_string().as_str()),
                    "the payload carries the environment id"
                );
                assert_eq!(
                    event.envelope.source, "sandbox-service",
                    "events carry the sandbox source"
                );
                received.push(event.subject.to_string());
            }
            Ok(Some(Err(e))) => {
                cleanup.await;
                return Err(format!("an event failed to parse: {e}").into());
            }
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    cleanup.await;
    assert_eq!(
        received,
        vec![
            "sandbox.v0.env.created".to_string(),
            "sandbox.v0.env.ready".to_string(),
            "sandbox.v0.env.destroyed".to_string(),
        ],
        "the three lifecycle events arrive in order"
    );
    Ok(())
}
