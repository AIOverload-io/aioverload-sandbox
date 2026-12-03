//! The real thing: the guarded sandbox against the real iam.
//!
//! Postgres and NATS run as real containers (through bollard — the
//! sandbox's own container path; testcontainers needs an older bollard),
//! the iam server boots in process exactly the way its own API tests
//! boot it (migrations, contracts to Cedar, the bootstrap admin, the
//! audit subscriber), and the sandbox daemon serves its guarded router
//! over the same bus. Then real tokens decide:
//!
//! - the org-admin creates, lists, inspects, execs (a real `uv
//!   --version` in a real environment), copies files and destroys;
//! - a plain authenticated principal owns what it creates: the full
//!   owner loop (create, read, exec, files) over its own environment,
//!   a third principal denied on it and audited, and the collection
//!   list still org-admin;
//! - a delegated agent with a verified chain exercises the delegator's
//!   authority: it creates (so the delegator owns), reads, execs and
//!   copies on the environment, with the allow naming the agent, the
//!   delegator and the delegation record — and every broken chain
//!   (a foreign agent's delegation, exceeded scopes, revocation,
//!   expiry, an unreachable iam) denies fail-closed;
//! - an undeclared route grafts to `403`, a missing token to `401`, and
//!   the public infrastructure routes answer without any token;
//! - every allow and every deny lands on the audit trail — asserted
//!   through iam's own `GET /v0/audit`, where its subscriber persisted
//!   this service's events off the bus.
//!
//! No dev bypass exists anywhere; the only way through a route is a
//! platform token minted by iam's exchange.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;

use aioverload_sandbox::SandboxClient;
use aioverload_sandbox::events::EnvEvents;
use aioverload_sandbox::guard;
use aioverload_sandbox::http::AppState;
use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One started container: its engine name and the localhost port
/// something is published on.
struct Container {
    /// The container name, for cleanup.
    name: String,
    /// The published port, as text.
    port: String,
}

/// Starts one image with one published container port, bound to
/// 127.0.0.1 on an ephemeral host port (the rootless engine is reached
/// through published ports, not bridge addresses).
async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
) -> TestResult<Container> {
    use bollard::models::{ContainerCreateBody, HostConfig, PortBinding};
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(image)
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling {image} failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            ContainerCreateBody {
                image: Some(image.into()),
                env: Some(env),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(HostConfig {
                    port_bindings: Some(
                        std::iter::once((
                            container_port.to_string(),
                            Some(vec![PortBinding {
                                host_ip: Some("127.0.0.1".into()),
                                host_port: None,
                            }]),
                        ))
                        .collect(),
                    ),
                    ..HostConfig::default()
                }),
                ..ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the {image} container failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the {image} container failed: {e}"))?;
    let inspect = docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting the {image} container failed: {e}"))?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        return Err(format!("the {image} container has no published port").into());
    }
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// Removes one test container, best effort.
async fn remove_container(docker: &bollard::Docker, name: &str) {
    let _ = docker
        .remove_container(
            name,
            Some(
                bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                    .force(true)
                    .v(true)
                    .build(),
            ),
        )
        .await;
}

/// A platform bearer token with the principal it speaks for.
struct Token {
    /// The opaque PASETO token.
    token: String,
    /// The principal id.
    principal_id: Uuid,
}

/// The whole stack under test: iam over real Postgres and NATS, the
/// sandbox daemon over the same NATS and the real engine, and the
/// containers holding it up.
struct Stack {
    /// The iam API base URL.
    iam_base: String,
    /// The bootstrap admin's token.
    admin: Token,
    /// The daemon's base URL.
    sandbox_base: String,
    /// The engine client, for container cleanup.
    docker: bollard::Docker,
    /// The containers, for cleanup.
    containers: Vec<Container>,
    /// The daemon's server task.
    daemon: tokio::task::JoinHandle<TestResult<()>>,
    /// The iam server task.
    iam_server: tokio::task::JoinHandle<TestResult<()>>,
    /// The environments the test created, for teardown.
    envs: Vec<Uuid>,
    /// The platform signing authority the iam server was booted with —
    /// the test harness holds it the way iam's own tests do, to mint
    /// chain-broken tokens that still verify (the daemon holds only the
    /// public half; production never signs here).
    authority: Arc<aioverload_iam::TokenAuthority>,
    /// The test Postgres URL, for delegation surgery (revocation and
    /// expiry mid-life, the way an operator would).
    db_url: String,
}

impl Stack {
    /// Exchanges credentials for a real token through iam's own door.
    async fn exchange_password(&self, username: &str, password: &str) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await?;
        if !status.is_success() {
            return Err(format!("the exchange for `{username}` failed: {status} {body}").into());
        }
        Ok(Token {
            token: body["token"].as_str().expect("the token").to_string(),
            principal_id: body["principal_id"]
                .as_str()
                .expect("the principal id")
                .parse()?,
        })
    }

    /// A sandbox client presenting one token on every call.
    fn client(&self, token: &Token) -> TestResult<SandboxClient> {
        SandboxClient::with_bearer_token(&self.sandbox_base, &token.token)
    }

    /// Destroys the environments the test created and removes the
    /// containers — the stack leaves nothing behind.
    async fn teardown(mut self) -> TestResult<()> {
        // the admin destroys every environment the test created
        let admin = self.client(&self.admin)?;
        for env_id in self.envs.drain(..) {
            let _ = admin.destroy_env(env_id).await;
        }
        self.daemon.abort();
        self.iam_server.abort();
        for container in &self.containers {
            remove_container(&self.docker, &container.name).await;
        }
        Ok(())
    }
}

/// The whole guarded platform: Postgres, NATS, the iam server, the
/// sandbox daemon — and the matrix of real decisions over real tokens.
#[tokio::test]
async fn the_real_guard_decides_over_real_tokens() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    // boot, then decide, then tear down — on every path, so a failed
    // assertion leaves nothing behind on the engine
    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started).await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = scenario(&mut stack).await;
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    Ok(())
}

/// Boots the whole stack: Postgres and NATS as real containers, the iam
/// server in process over them, the guarded sandbox daemon over the same
/// bus — every started container is pushed into `started`, so a boot
/// failure lets the caller clean up.
async fn boot_stack(docker: &bollard::Docker, started: &mut Vec<Container>) -> TestResult<Stack> {
    // unique per boot: several tests of this binary boot stacks
    // concurrently, and the container names must never collide
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let postgres = start_container(
        docker,
        &format!("sandbox-guard-pg-{run}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
    )
    .await?;
    started.push(postgres);
    let nats = start_container(
        docker,
        &format!("sandbox-guard-nats-{run}"),
        "nats:2.12.4",
        "4222/tcp",
        vec![],
    )
    .await?;
    started.push(nats);
    let db_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        started[0].port
    );
    let nats_url = format!("nats://127.0.0.1:{}", started[1].port);

    // the sandbox's own database in the same Postgres container: one
    // migration history per database, so the idempotence store never
    // collides with iam's tables. Postgres resets connections while it
    // initializes: retry the first real connection instead of sleeping a
    // guessed delay.
    let mut last = String::new();
    let mut root_pool = None;
    for _ in 0..60 {
        match sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&db_url)
            .await
        {
            Ok(pool) => {
                root_pool = Some(pool);
                break;
            }
            Err(e) => {
                last = e.to_string();
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    let root_pool =
        root_pool.ok_or_else(|| format!("Postgres never accepted a connection: {last}"))?;
    sqlx::query("CREATE DATABASE sandbox_guard")
        .execute(&root_pool)
        .await?;
    root_pool.close().await;
    let sandbox_store = aioverload_sandbox::store::Store::connect_and_migrate(&format!(
        "postgres://postgres:postgres@127.0.0.1:{}/sandbox_guard",
        started[0].port
    ))
    .await?;

    // --- the iam server, exactly the way its own api tests boot it -----
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, SERVICE_NAME, ServerAudit};

    let pool = {
        // the rootless port driver accepts connections before Postgres
        // is ready, so connect with retries
        let mut attempt = 0;
        loop {
            attempt += 1;
            match aioverload_iam_server::db::connect(&db_url).await {
                Ok(pool) => break pool,
                Err(_not_ready_yet) if attempt < 30 => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    return Err(format!("connecting to the test Postgres failed: {e}").into());
                }
            }
        }
    };
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    // the platform signing pair: the iam service gets both halves, the
    // sandbox gets only the public one — the deployment ceremony
    let authority = aioverload_iam::TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 100;
    config.nats.url = Some(nats_url.clone());
    config.validate()?;

    let publisher = aioverload_iam::audit::AuditPublisher::new(
        aioverload_events::EventBus::connect(nats_url.as_str()).await?,
        SERVICE_NAME,
    );
    let tokens = Arc::new(authority);
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), Some(publisher)));
    let state = Arc::new(IamState::new(
        config,
        store.pool().clone(),
        tokens.clone(),
        policies,
        audit,
    ));

    // contracts -> Cedar schema + policies -> Postgres -> the store
    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    // the day-one bootstrap admin, the way the binary does it
    let admin_password = "guard-test-admin".to_string();
    if !state.store.has_org_admin().await? {
        let hash = state.hasher.hash(&admin_password)?;
        let id = Uuid::now_v7();
        state
            .store
            .create_principal(id, "human", "admin", false, Some(&hash), None)
            .await?;
        state
            .store
            .grant_roles(id, &["org-admin".to_string()])
            .await?;
    }
    // iam persists every OTHER service's audit events off the bus —
    // this service's decisions land on iam's queryable trail through it
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    let iam_router = aioverload_iam_server::router(state.clone())?;
    let iam_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let iam_addr = iam_listener.local_addr()?;
    let iam_server = tokio::spawn(async move {
        axum::serve(
            iam_listener,
            iam_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the iam server failed: {e}"))?;
        Ok(())
    });
    let iam_base = format!("http://{iam_addr}");

    // --- the sandbox daemon, the guarded router over the same bus -----
    let bus = aioverload_events::EventBus::connect(nats_url.as_str()).await?;
    let events = EnvEvents::connected(bus.clone());
    let orchestrator = Orchestrator::connect(
        ToolsetCatalog::with_extras(Vec::new())?,
        ServiceCatalog::with_extras(Vec::new())?,
    )
    .await?;

    let (schema, policies) = guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus, guard::SERVICE),
    );
    let guard_state = Arc::new(
        guard::GuardState::new(
            aioverload_sandbox::openapi::contracts()?,
            guard::TokenVerifier::from_public_key(&signing_public)?,
            guard::IamPrincipalSource::new(
                &iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
            guard::IamDelegationSource::new(
                &iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
            authorizer,
            audit,
            guard::public_routes(),
        )
        .attributes(Some(Arc::new(orchestrator.clone()))),
    );

    // the undeclared graft: mounted on the guarded router, denied by the
    // guard before any handler logic — the anti-bypass proof
    let graft = axum::Router::<Arc<AppState>>::new()
        .route("/v0/undeclared", axum::routing::get(|| async { "never" }));
    let app_state = Arc::new(AppState::new(orchestrator.clone(), events, sandbox_store));
    let sandbox_router = aioverload_sandbox::http::router_with_extra(app_state, guard_state, graft);
    let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let daemon_addr = daemon_listener.local_addr()?;
    let daemon = tokio::spawn(async move {
        axum::serve(
            daemon_listener,
            sandbox_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the sandbox daemon failed: {e}"))?;
        Ok(())
    });
    let sandbox_base = format!("http://{daemon_addr}");

    let mut stack = Stack {
        iam_base: iam_base.clone(),
        admin: Token {
            token: String::new(),
            principal_id: Uuid::nil(),
        },
        sandbox_base: sandbox_base.clone(),
        docker: docker.clone(),
        containers: std::mem::take(started),
        daemon,
        iam_server,
        envs: Vec::new(),
        authority: tokens.clone(),
        db_url: db_url.clone(),
    };
    stack.admin = stack.exchange_password("admin", &admin_password).await?;
    Ok(stack)
}

/// The matrix of real decisions over real tokens, with every allow and
/// deny asserted on the audit trail.
async fn scenario(stack: &mut Stack) -> TestResult<()> {
    let iam_base = stack.iam_base.clone();
    let sandbox_base = stack.sandbox_base.clone();

    // the plain principal: created by the admin, signs in, holds no roles
    let plain_password = "guard-test-alice".to_string();
    let create = reqwest::Client::new()
        .post(format!("{iam_base}/v0/principals"))
        .bearer_auth(&stack.admin.token)
        .json(&json!({
            "kind": "human",
            "name": "alice",
            "password": plain_password,
            "roles": [],
            "scopes": [],
        }))
        .send()
        .await?;
    assert_eq!(
        create.status(),
        201,
        "the admin creates the plain principal: {}",
        create.text().await?
    );
    let created: Value = create.json().await?;
    let _plain_id: Uuid = created["id"].as_str().expect("the id").parse()?;
    let plain = stack.exchange_password("alice", &plain_password).await?;

    // --- the matrix, over real tokens ---------------------------------
    let admin_client = stack.client(&stack.admin)?;
    let plain_client = stack.client(&plain)?;

    // public infrastructure answers without any token
    let anonymous = SandboxClient::new(&sandbox_base)?;
    let doc = anonymous
        .http()
        .get(format!("{sandbox_base}/openapi.json"))
        .send()
        .await?;
    assert_eq!(doc.status(), 200, "the OpenAPI document is public");
    let health = anonymous
        .http()
        .get(format!("{sandbox_base}/healthz"))
        .send()
        .await?;
    assert_eq!(health.status(), 200, "the health probe is public");
    // ...and every declared route refuses an unauthenticated call
    let response = anonymous
        .http()
        .get(format!("{sandbox_base}/v0/envs"))
        .send()
        .await?;
    assert_eq!(response.status(), 401, "no token means no entry");

    // the org-admin: create, list, inspect, exec, files, destroy
    let manifest = Manifest {
        name: "guard-matrix".into(),
        owner: "integration-test".into(),
        toolsets: vec!["python-uv".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
        bridge: None,
    };
    let record = admin_client.create_env(&manifest).await?;
    stack.envs.push(record.env_id);

    let listed = admin_client.list_envs().await?;
    assert!(
        listed.iter().any(|env| env.env_id == record.env_id),
        "the admin sees the environment in the list"
    );
    let inspected = admin_client.get_env(record.env_id).await?;
    assert_eq!(inspected.env_id, record.env_id);

    // a real command in a real environment
    let outcome = admin_client
        .exec(record.env_id, vec!["uv".into(), "--version".into()])
        .await?;
    assert_eq!(
        outcome.exit_code,
        0,
        "uv runs inside the guarded environment: {:?}",
        String::from_utf8_lossy(&outcome.stderr)
    );

    // files in and out
    admin_client
        .copy_in(
            record.env_id,
            vec![aioverload_sandbox::http::FilePayload {
                path: "notes/hello.txt".into(),
                content_base64: base64::engine::general_purpose::STANDARD.encode(b"guarded"),
            }],
        )
        .await?;
    let files = admin_client
        .copy_out(record.env_id, vec!["notes/hello.txt".into()])
        .await?;
    assert_eq!(files.len(), 1);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&files[0].content_base64)
            .expect("the payload decodes"),
        b"guarded"
    );

    // an invalid manifest is rejected cleanly after the allow: the error
    // names the problem and nothing is created
    let mut broken = manifest.clone();
    broken.name = "Bad_Name".into();
    let response = admin_client
        .http()
        .post(format!("{sandbox_base}/v0/envs"))
        .json(&broken)
        .send()
        .await?;
    assert!(
        !response.status().is_success(),
        "a bad manifest is rejected: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .expect("the error message")
            .contains("Bad_Name"),
        "the rejection names the problem: {body}"
    );
    let listed = admin_client.list_envs().await?;
    assert!(
        listed.iter().all(|env| env.name != "Bad_Name"),
        "the rejected manifest created nothing"
    );

    // the plain principal owns what it creates: the full owner loop —
    // create, read, exec (a real command in its real environment),
    // files in and out — over its own environment, no admin anywhere
    let plain_manifest = Manifest {
        name: "guard-plain".into(),
        owner: "integration-test".into(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
        bridge: None,
    };
    let plain_record = plain_client.create_env(&plain_manifest).await?;
    stack.envs.push(plain_record.env_id);
    let toolsets = plain_client.toolsets().await?;
    assert!(!toolsets.is_empty(), "the plain principal lists toolsets");

    let inspected = plain_client.get_env(plain_record.env_id).await?;
    assert_eq!(inspected.env_id, plain_record.env_id);
    let outcome = plain_client
        .exec(plain_record.env_id, vec!["echo".into(), "owned".into()])
        .await?;
    assert_eq!(outcome.exit_code, 0, "the owner execs in its own env");
    assert_eq!(String::from_utf8_lossy(&outcome.stdout).trim(), "owned");
    plain_client
        .copy_in(
            plain_record.env_id,
            vec![aioverload_sandbox::http::FilePayload {
                path: "notes/owner.txt".into(),
                content_base64: base64::engine::general_purpose::STANDARD.encode(b"mine"),
            }],
        )
        .await?;
    let files = plain_client
        .copy_out(plain_record.env_id, vec!["notes/owner.txt".into()])
        .await?;
    assert_eq!(files.len(), 1, "the owner copies files out");

    // ...but the collection list stays org-admin — the plan's permanent
    // shape for a listing route
    let response = plain_client
        .http()
        .get(format!("{sandbox_base}/v0/envs"))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "listing every environment stays org-admin: {}",
        response.text().await?
    );

    // a third principal is denied on the owner's environment — and the
    // denial lands on the audit trail
    let stranger_password = "guard-test-stranger".to_string();
    let create_stranger = reqwest::Client::new()
        .post(format!("{iam_base}/v0/principals"))
        .bearer_auth(&stack.admin.token)
        .json(&json!({
            "kind": "human",
            "name": "stranger",
            "password": stranger_password,
            "roles": [],
            "scopes": [],
        }))
        .send()
        .await?;
    assert_eq!(
        create_stranger.status(),
        201,
        "the admin creates the stranger: {}",
        create_stranger.text().await?
    );
    let stranger = stack
        .exchange_password("stranger", &stranger_password)
        .await?;
    let stranger_client = stack.client(&stranger)?;
    for denied in [
        "GET /v0/envs/{id}",
        "POST /v0/envs/{id}/exec",
        "POST /v0/envs/{id}/files",
        "DELETE /v0/envs/{id}",
    ] {
        let response = match denied {
            "GET /v0/envs/{id}" => {
                stranger_client
                    .http()
                    .get(format!("{sandbox_base}/v0/envs/{}", plain_record.env_id))
                    .send()
                    .await?
            }
            "POST /v0/envs/{id}/exec" => {
                stranger_client
                    .http()
                    .post(format!(
                        "{sandbox_base}/v0/envs/{}/exec",
                        plain_record.env_id
                    ))
                    .json(&aioverload_sandbox::http::ExecRequest {
                        cmd: vec!["true".into()],
                        working_dir: None,
                        command_id: None,
                    })
                    .send()
                    .await?
            }
            "POST /v0/envs/{id}/files" => {
                stranger_client
                    .http()
                    .post(format!(
                        "{sandbox_base}/v0/envs/{}/files",
                        plain_record.env_id
                    ))
                    .json(&json!({ "files": [] }))
                    .send()
                    .await?
            }
            _ => {
                stranger_client
                    .http()
                    .delete(format!("{sandbox_base}/v0/envs/{}", plain_record.env_id))
                    .send()
                    .await?
            }
        };
        assert_eq!(
            response.status(),
            403,
            "{denied} denies a third principal on the owner's environment: {}",
            response.text().await?
        );
    }

    // the undeclared graft denies even the org-admin
    let response = admin_client
        .http()
        .get(format!("{sandbox_base}/v0/undeclared"))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "an undeclared route is denied no matter where it was mounted"
    );

    // a foreign token: signed by another authority, refused at the door
    let foreign_authority = aioverload_iam::TokenAuthority::generate()?;
    let foreign = foreign_authority
        .issue(aioverload_iam::token::TokenRequest {
            audience: None,
            payload_hash: None,
            subject: stack.admin.principal_id,
            kind: aioverload_iam::principal::PrincipalKind::Human,
            scopes: &[],
            on_behalf_of: None,
            ttl: Duration::from_secs(60),
        })?
        .token;
    let response = reqwest::Client::new()
        .get(format!("{sandbox_base}/v0/envs"))
        .bearer_auth(&foreign)
        .send()
        .await?;
    assert_eq!(response.status(), 401, "a foreign token fails verification");

    // a delegated agent token: minted through iam's real delegation flow
    // (a proper scope subset) — the chain now verifies, so the decision
    // runs on the substituted delegator; list stays org-admin and roles
    // never ride a chain, so the agent is denied by the policy, and the
    // denial names the delegation record
    let delegator_password = "guard-test-delegator".to_string();
    let create_delegator = reqwest::Client::new()
        .post(format!("{iam_base}/v0/principals"))
        .bearer_auth(&stack.admin.token)
        .json(&json!({
            "kind": "human",
            "name": "delegator",
            "password": delegator_password,
            "roles": [],
            "scopes": ["events.sandbox", "events.agent"],
        }))
        .send()
        .await?;
    assert_eq!(
        create_delegator.status(),
        201,
        "the admin creates the delegator: {}",
        create_delegator.text().await?
    );
    let delegator = stack
        .exchange_password("delegator", &delegator_password)
        .await?;
    let mint = reqwest::Client::new()
        .post(format!("{iam_base}/v0/delegations"))
        .bearer_auth(&delegator.token)
        .json(&json!({
            "agent_name": "guard-agent",
            "scopes": ["events.sandbox"],
            "ttl_seconds": 300,
        }))
        .send()
        .await?;
    assert_eq!(
        mint.status(),
        201,
        "iam mints the delegation: {}",
        mint.text().await?
    );
    let minted: Value = mint.json().await?;
    let agent_token = minted["token"]
        .as_str()
        .expect("the agent token")
        .to_string();
    assert!(
        minted["delegation_id"].as_str().is_some(),
        "the minted delegation carries its record id"
    );
    let response = reqwest::Client::new()
        .get(format!("{sandbox_base}/v0/envs"))
        .bearer_auth(&agent_token)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(
        status, 403,
        "a chain-valid agent token still cannot list: roles are never delegated: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("no policy permits")),
        "the denial is the policy deny, not a chain failure: {body}"
    );

    // --- the audit trail, through iam's own query ---------------------
    // iam's subscriber persists this service's events off the bus; the
    // trail must show the allows and the denies with their actions
    let mut trail = Vec::new();
    for attempt in 0..20 {
        trail.clear();
        for kind in ["allow", "deny"] {
            let response = reqwest::Client::new()
                .get(format!("{iam_base}/v0/audit?kind={kind}&limit=500"))
                .bearer_auth(&stack.admin.token)
                .send()
                .await?;
            assert_eq!(response.status(), 200, "the admin may query the trail");
            let page: Value = response.json().await?;
            for entry in page["entries"].as_array().into_iter().flatten() {
                trail.push((
                    kind.to_string(),
                    entry["action"].as_str().unwrap_or_default().to_string(),
                    entry["source"].as_str().unwrap_or_default().to_string(),
                ));
            }
        }
        let sandbox_events = trail
            .iter()
            .filter(|(_, _, source)| source == guard::SERVICE)
            .count();
        if sandbox_events >= 12 || attempt == 19 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let sandbox_allows: Vec<&str> = trail
        .iter()
        .filter(|(kind, _, source)| kind == "allow" && source == guard::SERVICE)
        .map(|(_, action, _)| action.as_str())
        .collect();
    let sandbox_denies: Vec<&str> = trail
        .iter()
        .filter(|(kind, _, source)| kind == "deny" && source == guard::SERVICE)
        .map(|(_, action, _)| action.as_str())
        .collect();
    for expected in [
        "sandbox.envs.create",
        "sandbox.envs.list",
        "sandbox.envs.read",
        "sandbox.envs.exec",
        "sandbox.envs.files",
        "sandbox.toolsets.list",
    ] {
        assert!(
            sandbox_allows.contains(&expected),
            "the trail shows the allow for {expected}; got {sandbox_allows:?}"
        );
    }
    for expected in [
        "sandbox.envs.list",
        "sandbox.envs.read",
        "sandbox.envs.exec",
        "sandbox.envs.destroy",
        "iam.route.undeclared",
        "iam.route.authentication",
    ] {
        assert!(
            sandbox_denies.contains(&expected),
            "the trail shows the deny for {expected}; got {sandbox_denies:?}"
        );
    }
    // the delegated-agent denial lands on the trail with its reason —
    // query iam's page for the raw entries. It is the last event this
    // service published, so the trail poll above can break before iam's
    // subscriber persisted it: poll here too instead of querying once.
    {
        let mut named = false;
        for _ in 0..20 {
            let response = reqwest::Client::new()
                .get(format!("{iam_base}/v0/audit?kind=deny&limit=500"))
                .bearer_auth(&stack.admin.token)
                .send()
                .await?;
            let page: Value = response.json().await?;
            named = page["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|entry| {
                    entry["source"].as_str() == Some(guard::SERVICE)
                        && entry["action"].as_str() == Some("sandbox.envs.list")
                        && entry["reason"]
                            .as_str()
                            .is_some_and(|reason| reason.contains("no policy permits"))
                        && entry["context"]["delegation_id"]
                            .as_str()
                            .is_some_and(|id| id == minted["delegation_id"].as_str().unwrap_or(""))
                });
            if named {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(
            named,
            "the trail carries the delegated list deny with the delegation record it rode"
        );
    }
    // --- the delegated agent's ownership loop (the design point) ------
    // the chain-valid agent now exercises the delegator's authority on
    // owner-gated routes: it creates, reads, execs, copies and destroys
    // — and the environment belongs to the delegator, so the loop closes
    // through the resolver, not through any admin
    let agent_id: Uuid = minted["agent_id"].as_str().expect("the agent id").parse()?;
    let delegation_id: Uuid = minted["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    let agent_token = Token {
        token: minted["token"]
            .as_str()
            .expect("the agent token")
            .to_string(),
        principal_id: agent_id,
    };
    let agent_client = stack.client(&agent_token)?;
    let delegator_client = stack.client(&delegator)?;
    let agent_manifest = Manifest {
        name: "guard-delegated".into(),
        owner: "integration-test".into(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
        bridge: None,
    };
    let agent_record = agent_client.create_env(&agent_manifest).await?;
    stack.envs.push(agent_record.env_id);

    let inspected = agent_client.get_env(agent_record.env_id).await?;
    assert_eq!(
        inspected.env_id, agent_record.env_id,
        "the agent reads the delegator's env"
    );
    let outcome = agent_client
        .exec(agent_record.env_id, vec!["echo".into(), "delegated".into()])
        .await?;
    assert_eq!(
        outcome.exit_code, 0,
        "the agent execs in the delegator's env"
    );
    assert_eq!(String::from_utf8_lossy(&outcome.stdout).trim(), "delegated");
    agent_client
        .copy_in(
            agent_record.env_id,
            vec![aioverload_sandbox::http::FilePayload {
                path: "notes/delegated.txt".into(),
                content_base64: base64::engine::general_purpose::STANDARD.encode(b"via chain"),
            }],
        )
        .await?;
    let files = agent_client
        .copy_out(agent_record.env_id, vec!["notes/delegated.txt".into()])
        .await?;
    assert_eq!(files.len(), 1, "the agent copies files through the chain");

    // the delegator owns what its agent created: bob reads the same
    // environment with his own token
    let delegator_own = delegator_client.get_env(agent_record.env_id).await?;
    assert_eq!(
        delegator_own.env_id, agent_record.env_id,
        "the delegator owns what its agent created"
    );
    // ...and a stranger is denied on it, like on any owner's environment
    let response = stranger_client
        .http()
        .get(format!("{sandbox_base}/v0/envs/{}", agent_record.env_id))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "a stranger is denied on the delegator's environment"
    );

    // the trail: the agent's owner-gated allows name the agent as the
    // principal, the delegator as the actor, and the delegation record
    let response = reqwest::Client::new()
        .get(format!("{iam_base}/v0/audit?kind=allow&limit=500"))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let page: Value = response.json().await?;
    let named_allow = page["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|entry| {
            entry["source"].as_str() == Some(guard::SERVICE)
                && entry["action"].as_str() == Some("sandbox.envs.exec")
                && entry["principal_id"].as_str() == Some(agent_id.to_string().as_str())
                && entry["context"]["actor_id"].as_str()
                    == Some(delegator.principal_id.to_string().as_str())
                && entry["context"]["delegation_id"].as_str()
                    == Some(delegation_id.to_string().as_str())
        });
    assert!(
        named_allow,
        "the agent's exec names the agent, the delegator and the delegation record"
    );

    // a fresh delegation for a second agent, then expiry mid-life
    let mint_b = reqwest::Client::new()
        .post(format!("{iam_base}/v0/delegations"))
        .bearer_auth(&delegator.token)
        .json(&json!({
            "agent_name": "guard-agent-b",
            "scopes": ["events.sandbox"],
            "ttl_seconds": 300,
        }))
        .send()
        .await?;
    assert_eq!(mint_b.status(), 201, "iam mints the second delegation");
    let minted_b: Value = mint_b.json().await?;
    let agent_b_id: Uuid = minted_b["agent_id"]
        .as_str()
        .expect("the agent id")
        .parse()?;
    let delegation_b_id: Uuid = minted_b["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    // a token minted for a different agent than its delegation names —
    // signed by the platform pair, so verification passes and only the
    // chain check catches it
    let mismatched = stack
        .authority
        .issue(aioverload_iam::token::TokenRequest {
            audience: None,
            payload_hash: None,
            subject: agent_b_id,
            kind: aioverload_iam::principal::PrincipalKind::Agent,
            scopes: &["events.sandbox".to_string()],
            on_behalf_of: Some(aioverload_iam::Actor {
                id: delegator.principal_id,
                kind: aioverload_iam::principal::PrincipalKind::Human,
                delegation_id: Some(delegation_id),
            }),
            ttl: Duration::from_secs(60),
        })?
        .token;
    let response = reqwest::Client::new()
        .get(format!("{sandbox_base}/v0/toolsets"))
        .bearer_auth(&mismatched)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    // iam's own introspection contract refuses first: the caller is not
    // a party of the delegation it claims, so the read is denied at
    // iam's door and the sandbox fails closed. (The sandbox's own
    // agent-match check fires when the record is readable — the
    // decision table proves it; through iam, the parties-only owner
    // gate is the earlier, stronger check.)
    assert_eq!(
        status, 503,
        "a token whose agent is not its delegation's agent denies: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("refused the delegation read")),
        "the refusal names what iam refused: {body}"
    );

    // a token claiming scopes beyond its delegation — same story
    let overscoped = stack
        .authority
        .issue(aioverload_iam::token::TokenRequest {
            audience: None,
            payload_hash: None,
            subject: agent_id,
            kind: aioverload_iam::principal::PrincipalKind::Agent,
            scopes: &["events.sandbox".to_string(), "events.audit".to_string()],
            on_behalf_of: Some(aioverload_iam::Actor {
                id: delegator.principal_id,
                kind: aioverload_iam::principal::PrincipalKind::Human,
                delegation_id: Some(delegation_id),
            }),
            ttl: Duration::from_secs(60),
        })?
        .token;
    let response = reqwest::Client::new()
        .get(format!("{sandbox_base}/v0/toolsets"))
        .bearer_auth(&overscoped)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(
        status, 403,
        "a token claiming more than its delegation grants denies: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("scopes exceed")),
        "the denial names the scope violation: {body}"
    );

    // --- the chain breaking, one failure at a time -------------------
    // revocation mid-life: the same token, denied on its next use
    let pool = sqlx::postgres::PgPool::connect(&stack.db_url).await?;
    let rows = sqlx::query("UPDATE delegations SET revoked_at = now() WHERE id = $1")
        .bind(delegation_id)
        .execute(&pool)
        .await?;
    assert_eq!(rows.rows_affected(), 1, "the delegation row exists");
    let response = agent_client
        .http()
        .get(format!("{sandbox_base}/v0/envs/{}", agent_record.env_id))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    // revoked mid-life: iam's own guard denies the broken chain at its
    // door, so the agent's freshness reads are refused and the sandbox
    // fails closed — never a pass. (The sandbox's own chain check names
    // the revocation when the record is still readable — the decision
    // table proves that path; here the refusal happens one guard
    // earlier.)
    assert_eq!(status, 503, "a revoked delegation denies the agent: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("fails closed")),
        "the refusal names the fail-closed path: {body}"
    );

    // expired mid-life, after the mismatch and overscope proofs used
    // the live second delegation
    let rows = sqlx::query(
        "UPDATE delegations SET expires_at = now() - interval '5 seconds' WHERE id = $1",
    )
    .bind(delegation_b_id)
    .execute(&pool)
    .await?;
    assert_eq!(rows.rows_affected(), 1, "the second delegation row exists");
    let response = reqwest::Client::new()
        .get(format!("{sandbox_base}/v0/toolsets"))
        .bearer_auth(minted_b["token"].as_str().expect("the token"))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    // expired mid-life: the same double denial — iam refuses the
    // broken chain's freshness reads, the sandbox fails closed
    assert_eq!(
        status, 503,
        "an expired delegation denies the agent: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("fails closed")),
        "the refusal names the fail-closed path: {body}"
    );

    // the admin destroys what the test created, through the API
    for env_id in stack.envs.clone() {
        admin_client.destroy_env(env_id).await?;
    }
    stack.envs.clear();

    // --- iam unreachable: the guard fails closed ---------------------
    // the principal read cannot even happen, so every guarded request
    // degrades to 503 — an honest, retryable outage signal
    stack.iam_server.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let response = plain_client
        .http()
        .get(format!("{sandbox_base}/v0/envs/{}", plain_record.env_id))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(
        status, 503,
        "an unreachable iam fails closed per request: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|reason| reason.contains("fails closed")),
        "the denial names the fail-closed path: {body}"
    );

    // iam's own decisions are on the same trail: the guard's
    // principal reads (the sandbox's freshness calls) are iam allows
    let iam_principal_reads = trail
        .iter()
        .filter(|(kind, action, _)| kind == "allow" && action == "iam.principal.read")
        .count();
    assert!(
        iam_principal_reads > 0,
        "the sandbox's freshness reads are audited by iam itself"
    );

    Ok(())
}

/// The HTTP face accepts a secret-bearing bridge spec — the documented
/// ADR-0013 synchronous exception (ADR-0019): the deployment group is
/// realized through the guarded route, and neither the response body nor
/// the record carries a secret value. The credential in this fixture is a
/// generated, test-only value — never a real secret.
#[tokio::test]
async fn the_http_face_accepts_a_secret_bearing_bridge_spec() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started).await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = http_bridge_scenario(&mut stack).await;
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    Ok(())
}

/// The bridge-spec acceptance scenario: POST the manifest, read the group
/// back from the engine, exercise the environment.
async fn http_bridge_scenario(stack: &mut Stack) -> TestResult<()> {
    let env_id = Uuid::now_v7();
    let manifest = Manifest {
        name: "guard-bridge".into(),
        owner: "integration-test".into(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
        bridge: Some(aioverload_sandbox::manifest::BridgeSpec {
            image: aioverload_sandbox::toolsets::PYTHON_UV.image.into(),
            command: vec![
                "python3".into(),
                "-m".into(),
                "http.server".into(),
                "9000".into(),
            ],
            env: std::collections::BTreeMap::from([(
                "NATS_URL".to_string(),
                "nats://bridge:test-only-fake@nats:4222".to_string(),
            )]),
        }),
    };
    // the raw response body, so what the face returns is inspected verbatim
    let response = reqwest::Client::new()
        .post(format!("{}/v0/envs?env_id={env_id}", stack.sandbox_base))
        .bearer_auth(&stack.admin.token)
        .json(&manifest)
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    assert_eq!(
        status, 201,
        "the HTTP face accepts the secret-bearing spec: {body}"
    );
    assert!(
        !body.contains("test-only-fake"),
        "the response never carries the secret: {body}"
    );
    let record: aioverload_sandbox::orchestrator::EnvRecord = serde_json::from_str(&body)?;
    stack.envs.push(record.env_id);

    // the bridge container exists, labeled into the group, on both networks
    let mut filters = std::collections::HashMap::new();
    filters.insert(
        "label",
        vec![aioverload_sandbox::isolation::LABEL_MANAGED.to_string()],
    );
    let containers = stack
        .docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&filters)
                .build(),
        ))
        .await?;
    let bridge = containers
        .iter()
        .find(|summary| {
            let labels = summary.labels.clone().unwrap_or_default();
            labels.get(aioverload_sandbox::isolation::LABEL_ENV) == Some(&env_id.to_string())
                && labels
                    .get(aioverload_sandbox::isolation::LABEL_ROLE)
                    .map(String::as_str)
                    == Some(aioverload_sandbox::isolation::ROLE_BRIDGE)
        })
        .and_then(|summary| summary.names.clone())
        .and_then(|names| names.first().cloned())
        .map(|name| name.trim_start_matches('/').to_string())
        .expect("the bridge container is realized");
    let inspect = stack.docker.inspect_container(&bridge, None).await?;
    let mut networks: Vec<String> = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.clone())
        .map(|networks| networks.into_keys().collect())
        .unwrap_or_default();
    networks.sort();
    assert_eq!(
        networks.len(),
        2,
        "the bridge is dual-homed (environment + bus): {networks:?}"
    );

    // the environment itself works through the guarded routes
    let admin = stack.client(&stack.admin)?;
    let outcome = admin.exec(record.env_id, vec!["true".into()]).await?;
    assert_eq!(outcome.exit_code, 0, "the agent environment execs");
    Ok(())
}
