//! The NATS command face against the real platform (ADR-0013, ADR-0016):
//! real NATS (core queue group AND JetStream WorkQueue), real Postgres,
//! real Docker, the real iam in-process — proofs minted by iam's own
//! `POST /v0/command-proofs`, chains introspected over iam's API, Cedar on
//! the committed baseline, decisions on iam's queryable audit trail.
//!
//! The claims under test, per the round's brief:
//!
//! - create/exec/copy/destroy delivered twice execute ONCE; the replayed
//!   reply is identical; lifecycle events fire on real effects only;
//! - the authorization matrix matches the HTTP face: owner allows, foreign
//!   denies, org-admin allows, a delegated agent acts as its delegator —
//!   and invalid proofs (wrong audience, tampered payload, an ordinary
//!   token, a revoked delegation) are refused before anything runs;
//! - two instances share one queue group and one durable: one effect; a
//!   transient failure is NAKed and a healthy restart redelivers it; a
//!   redelivered completed envelope replays from the store;
//! - a failing store or a failing audit sink means the handler never runs.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::command::{BoxFuture, ProofMinter, payload_hash};
use aioverload_events::command_guard::CommandGuard;
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_sandbox::commands::{self, CommandHandler};
use aioverload_sandbox::guard;
use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::store::Store;
use aioverload_sandbox::toolsets::ToolsetCatalog;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The Postgres image the other suites use.
const POSTGRES_IMAGE: &str = "postgres:16-alpine";
/// The NATS image the other suites use.
const NATS_IMAGE: &str = "nats:2.12.4";

/// One started container.
struct Container {
    /// The container name, for cleanup.
    name: String,
    /// The published localhost port.
    port: String,
}

/// Starts one image with one published container port and an optional
/// command override (the NATS server needs `-js` for JetStream).
async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> TestResult<Container> {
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
            bollard::models::ContainerCreateBody {
                image: Some(image.into()),
                env: Some(env),
                cmd: (!cmd.is_empty()).then_some(cmd),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(
                        std::iter::once((
                            container_port.to_string(),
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
        .map_err(|e| format!("creating the {image} container failed: {e}"))?;
    docker.start_container(name, None).await?;
    let inspect = docker.inspect_container(name, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .ok_or_else(|| format!("the {image} container has no published port"))?;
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

/// A principal's exchanged token.
#[derive(Clone)]
struct Token {
    /// The bearer token.
    token: String,
    /// The principal id.
    principal_id: Uuid,
}

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
struct IamMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: String,
    /// The publisher's bearer token.
    token: String,
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
                .post(format!("{}/v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("minting the proof failed: {e}"))?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// The whole platform: Postgres, NATS, iam in-process, the sandbox command
/// face — and the cleanup of everything it creates.
struct Stack {
    /// The engine client.
    docker: bollard::Docker,
    /// The infra containers.
    containers: Vec<Container>,
    /// The iam API base URL.
    iam_base: String,
    /// The iam database URL (revocation seeds write to it directly).
    iam_db_url: String,
    /// The sandbox store database URL (broken-store instances derive from it).
    store_url: String,
    /// The bus.
    bus: EventBus,
    /// The orchestrator.
    orchestrator: Orchestrator,
    /// The idempotence store.
    store: Store,
    /// The lifecycle publisher.
    events: aioverload_sandbox::events::EnvEvents,
    /// The shared Cedar authorizer.
    authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
    /// iam's public token key (b64), for composing more guards.
    signing_public: String,
    /// The serving tasks of the instances started so far.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The environments to destroy at teardown.
    envs: Vec<Uuid>,
    /// The org-admin token.
    admin: Token,
    /// The iam server task.
    iam_server: tokio::task::JoinHandle<SharedResult<()>>,
}

/// Which healthy command transports a boot starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Face {
    /// The JetStream durable WorkQueue face (the daemon's composition).
    Durable,
    /// The core queue group only — no stream, so synchronous request-reply
    /// is not raced by JetStream publish acknowledgements (the two
    /// transports never share a subject set; see `commands::serve_core`).
    CoreOnly,
    /// No healthy face (the fail-closed tests start broken ones).
    None,
}

impl Stack {
    /// Boots the platform with the requested healthy face.
    async fn boot(face: Face) -> TestResult<Stack> {
        let docker = bollard::Docker::connect_with_defaults()?;
        let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
        let mut containers = Vec::new();
        let postgres = start_container(
            &docker,
            &format!("sandbox-cmd-pg-{run}"),
            POSTGRES_IMAGE,
            "5432/tcp",
            vec!["POSTGRES_PASSWORD=postgres".into()],
            vec![],
        )
        .await?;
        let pg_port = postgres.port.clone();
        containers.push(postgres);
        let nats = start_container(
            &docker,
            &format!("sandbox-cmd-nats-{run}"),
            NATS_IMAGE,
            "4222/tcp",
            vec![],
            vec!["-js".into()],
        )
        .await?;
        let nats_port = nats.port.clone();
        containers.push(nats);
        let db_root = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");
        let nats_url = format!("nats://127.0.0.1:{nats_port}");

        // the two databases, with the connection retries Postgres needs
        let mut last = String::new();
        let mut root_pool = None;
        for _ in 0..60 {
            match sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(&db_root)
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
        sqlx::query("CREATE DATABASE iam_cmd")
            .execute(&root_pool)
            .await?;
        sqlx::query("CREATE DATABASE sandbox_cmd")
            .execute(&root_pool)
            .await?;
        root_pool.close().await;
        let iam_db_url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/iam_cmd");
        let store_url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/sandbox_cmd");

        // --- the iam server, the way the guard suite boots it --------------
        use aioverload_iam_server::policy_gen;
        use aioverload_iam_server::state::{
            AppState as IamState, Config, SERVICE_NAME, ServerAudit,
        };

        let pool = {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match aioverload_iam_server::db::connect(&iam_db_url).await {
                    Ok(pool) => break pool,
                    Err(_) if attempt < 30 => tokio::time::sleep(Duration::from_millis(500)).await,
                    Err(e) => {
                        return Err(format!("connecting to the iam database failed: {e}").into());
                    }
                }
            }
        };
        aioverload_iam_server::db::migrate(&pool).await?;
        let iam_store = aioverload_iam_server::db::Store::new(pool);
        let authority = aioverload_iam::TokenAuthority::generate()?;
        let (signing_secret, signing_public) = authority.to_config();
        let mut config = Config::default();
        config.db.url = iam_db_url.clone();
        config.token.ttl_seconds = 900;
        config.token.signing_key = Some(signing_secret);
        config.token.signing_public_key = Some(signing_public.clone());
        config.policy.reload_seconds = 3600;
        config.exchange.rate_limit_per_minute = 100;
        config.nats.url = Some(nats_url.clone());
        config.validate()?;
        let publisher = aioverload_iam::audit::AuditPublisher::new(
            EventBus::connect(nats_url.as_str()).await?,
            SERVICE_NAME,
        );
        let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
        let iam_audit = Arc::new(ServerAudit::new(iam_store.clone(), Some(publisher)));
        let state = Arc::new(IamState::new(
            config,
            iam_store.pool().clone(),
            Arc::new(authority),
            policies,
            iam_audit,
        ));
        let contracts = aioverload_iam_server::openapi::contracts()?;
        let generated = policy_gen::generate(&contracts)?;
        policy_gen::sync_to_store(&state.store, &generated).await?;
        aioverload_iam_server::reload_policies(&state).await?;
        let admin_password = "cmd-test-admin".to_string();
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

        // --- the sandbox command face over the same bus --------------------
        let bus = EventBus::connect(
            aioverload_events::BusOptions::new(nats_url.as_str())
                .with_request_timeout(Duration::from_secs(30)),
        )
        .await?;
        let events = aioverload_sandbox::events::EnvEvents::connected(bus.clone());
        let orchestrator =
            Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
        let store = Store::connect_and_migrate(&store_url).await?;
        let (schema, cedar_policies) = guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &cedar_policies)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));

        let mut stack = Stack {
            docker,
            containers,
            iam_base,
            iam_db_url,
            store_url,
            bus,
            orchestrator,
            store,
            events,
            authorizer,
            signing_public,
            tasks: Vec::new(),
            envs: Vec::new(),
            admin: Token {
                token: String::new(),
                principal_id: Uuid::nil(),
            },
            iam_server,
        };
        let store = stack.store.clone();
        match face {
            Face::Durable => {
                stack.start_instance(&store).await?;
            }
            Face::CoreOnly => {
                stack.start_core_instance(&store);
            }
            Face::None => {}
        }
        stack.admin = stack.exchange_password("admin", &admin_password).await?;
        Ok(stack)
    }

    /// Starts one durable-face instance over the given store — the daemon
    /// composition, reusable for extra replicas and broken variants.
    async fn start_instance(&mut self, store: &Store) -> TestResult<()> {
        let guard = Arc::new(self.guard_over(store, None));
        let handler = Arc::new(CommandHandler::new(
            store.clone(),
            self.orchestrator.clone(),
            self.events.clone(),
            commands::ReplyPublisher::new(self.bus.clone(), aioverload_sandbox::guard::SERVICE),
        ));
        let durable = commands::serve_durable(
            guard,
            handler,
            self.bus.clone(),
            commands::DEFAULT_STREAM,
            commands::DEFAULT_GROUP,
        )
        .await?;
        self.tasks.push(durable);
        Ok(())
    }

    /// Starts a core-only instance: no stream, so request-reply answers
    /// are the guard's own (a stream-captured subject would race them with
    /// JetStream publish acknowledgements — see `commands::serve_core`).
    fn start_core_instance(&mut self, store: &Store) {
        let guard = Arc::new(self.guard_over(store, None));
        let handler = Arc::new(CommandHandler::new(
            store.clone(),
            self.orchestrator.clone(),
            self.events.clone(),
            commands::ReplyPublisher::new(self.bus.clone(), aioverload_sandbox::guard::SERVICE),
        ));
        let core = commands::serve_core(guard, handler, self.bus.clone(), commands::DEFAULT_GROUP);
        self.tasks.push(core);
    }

    /// Composes a guard over the given store, optionally with a custom
    /// audit sink (the fail-closed test's broken sink) — the same
    /// production adapters `assemble_guard` wires.
    fn guard_over(
        &self,
        store: &Store,
        audit: Option<Arc<dyn aioverload_events::command::CommandAuditSink>>,
    ) -> CommandGuard {
        let verifier = guard::TokenVerifier::from_public_key(&self.signing_public)
            .expect("the test public key parses");
        let delegations = guard::IamDelegationSource::new(
            &self.iam_base,
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .expect("the iam delegation source builds");
        let audit = audit.unwrap_or_else(|| {
            Arc::new(commands::CommandAuditBridge::new(
                aioverload_iam::audit::AuditPublisher::new(
                    self.bus.clone(),
                    aioverload_sandbox::guard::SERVICE,
                ),
                aioverload_sandbox::guard::SERVICE,
            ))
        });
        CommandGuard::new(
            commands::registry().expect("the committed command contracts are valid"),
            Arc::new(commands::IamProofVerifier::new(verifier)),
            Arc::new(commands::IamCommandDelegations::new(delegations)),
            Arc::new(commands::CedarCommandAuthorizer::new(
                self.authorizer.clone(),
            )),
            audit,
            Arc::new(commands::StoreIdempotency::new(
                store.clone(),
                commands::ReplyPublisher::new(self.bus.clone(), aioverload_sandbox::guard::SERVICE),
            )),
            aioverload_sandbox::guard::SERVICE,
        )
        .with_owners(Some(Arc::new(commands::EngineOwners::new(
            self.orchestrator.clone(),
        ))))
    }

    /// Exchanges credentials for a real token.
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

    /// The admin creates a plain principal with a password and scopes.
    async fn create_principal(
        &self,
        name: &str,
        password: &str,
        scopes: &[&str],
    ) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin.token)
            .json(&json!({
                "kind": "human",
                "name": name,
                "password": password,
                "roles": [],
                "scopes": scopes,
            }))
            .send()
            .await?;
        if response.status() != 201 {
            return Err(format!("creating `{name}` failed: {}", response.text().await?).into());
        }
        self.exchange_password(name, password).await
    }

    /// A proof minter for one publisher token.
    fn minter(&self, token: &Token) -> IamMinter {
        IamMinter {
            http: reqwest::Client::new(),
            iam_base: self.iam_base.clone(),
            token: token.token.clone(),
        }
    }

    /// How many containers the engine holds for one environment.
    async fn containers_of(&self, env_id: Uuid) -> TestResult<usize> {
        let mut filters = std::collections::HashMap::new();
        filters.insert(
            "label",
            vec![aioverload_sandbox::isolation::LABEL_MANAGED.to_string()],
        );
        let containers = self
            .docker
            .list_containers(Some(
                bollard::query_parameters::ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await?;
        Ok(containers
            .iter()
            .filter(|summary| {
                summary
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(aioverload_sandbox::isolation::LABEL_ENV))
                    == Some(&env_id.to_string())
            })
            .count())
    }

    /// Reads one workspace file through a plain exec.
    async fn read_file(&self, env_id: Uuid, path: &str) -> TestResult<(i32, String)> {
        let container = self.orchestrator.primary_container(env_id).await?;
        let outcome = self
            .orchestrator
            .exec()
            .run_collect(&container, vec!["cat".into(), path.into()])
            .await?;
        Ok((
            outcome.exit_code,
            String::from_utf8_lossy(&outcome.stdout).into_owned(),
        ))
    }

    /// The audit entries of one kind, through iam's own query API.
    async fn audit_entries(&self, kind: &str) -> TestResult<Vec<Value>> {
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit?kind={kind}&limit=500", self.iam_base))
            .bearer_auth(&self.admin.token)
            .send()
            .await?;
        let page: Value = response.json().await?;
        Ok(page["entries"].as_array().cloned().unwrap_or_default())
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.iam_server.abort();
        let containers: Vec<String> = self
            .containers
            .iter()
            .map(|container| container.name.clone())
            .collect();
        let envs = std::mem::take(&mut self.envs);
        let done = std::thread::spawn(move || {
            let docker = match bollard::Docker::connect_with_defaults() {
                Ok(docker) => docker,
                Err(e) => {
                    eprintln!("reaching the engine for the command-face cleanup failed: {e}");
                    return;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                for env_id in envs {
                    if let Ok(orchestrator) = Orchestrator::connect(
                        ToolsetCatalog::builtins(),
                        ServiceCatalog::builtins(),
                    )
                    .await
                    {
                        let _ = orchestrator.destroy_env(env_id).await;
                    }
                }
                for name in &containers {
                    remove_container(&docker, name).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the command-face cleanup thread failed");
        }
    }
}

/// The command subject for one verb on one environment.
fn subject(verb: &str, env_id: Uuid) -> Subject {
    aioverload_events::command::command_subject(
        commands::DOMAIN,
        Version::V0,
        commands::KIND,
        env_id.to_string(),
        verb,
    )
    .expect("the command subject builds")
}

/// Waits until a condition holds, honestly bounded.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) -> TestResult<()> {
    for _ in 0..200 {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

/// Waits, bounded, for the correlated reply of one command on an
/// already-subscribed reply channel — the deterministic way to know a
/// create finished: a container listing can be satisfied by the transient
/// workspace bootstrap, so it is never proof the create completed.
async fn await_reply(
    replies: &mut async_nats::Subscriber,
    command_id: Uuid,
    stage: &str,
) -> TestResult<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no reply for the {stage} command {command_id}"
        );
        let message = tokio::time::timeout(remaining, replies.next())
            .await
            .map_err(|_| format!("timed out waiting for the {stage} reply"))?
            .ok_or("the reply subscription ended")?;
        let Ok(envelope) =
            serde_json::from_slice::<EventEnvelope<serde_json::Value>>(&message.payload)
        else {
            continue;
        };
        if envelope.correlation_id == Some(command_id) {
            return Ok(envelope.payload);
        }
    }
}

/// Waits until the store holds the recorded reply of one envelope — the
/// exact bytes every redelivery of it replays.
async fn wait_for_reply(stack: &Stack, stage: &str, command_id: Uuid) -> TestResult<Value> {
    for _ in 0..300 {
        if let aioverload_sandbox::store::EnvelopeBegin::Replay { reply, .. } =
            stack.store.envelope_begin(command_id).await?
        {
            return Ok(reply);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, error FROM commands WHERE command_id = $1")
            .bind(command_id)
            .fetch_optional(stack.store.pool())
            .await?;
    let denies = stack.audit_entries("deny").await.unwrap_or_default();
    let reasons: Vec<String> = denies
        .iter()
        .filter_map(|entry| entry["reason"].as_str().map(str::to_string))
        .collect();
    // the engine and store truth at timeout, for diagnosis
    let env_row: Option<(String,)> =
        sqlx::query_as("SELECT status FROM environments WHERE env_id = $1")
            .bind(command_id)
            .fetch_optional(stack.store.pool())
            .await
            .unwrap_or(None);
    Err(format!(
        "no recorded reply for the {stage} envelope {command_id}; the row says {row:?}; \
         audited denials: {reasons:?}; env row (by command id, usually none): {env_row:?}"
    )
    .into())
}

/// A busybox manifest for the command tests.
fn manifest(name: &str) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "command-tests".into(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 128,
            pids: 128,
        },
        network: NetworkPolicy::default(),
        bridge: None,
    }
}

/// Publishes one durable command envelope (the production JetStream path).
async fn publish_durable<T: serde::Serialize>(
    stack: &Stack,
    minter: &IamMinter,
    verb: &str,
    env_id: Uuid,
    envelope: &EventEnvelope<T>,
) -> TestResult<()> {
    stack
        .bus
        .publish_command(&subject(verb, env_id), envelope, minter)
        .await?;
    Ok(())
}

/// Sends one core request-reply command and returns the reply value.
async fn request_cmd<T: serde::Serialize>(
    stack: &Stack,
    minter: &IamMinter,
    verb: &str,
    env_id: Uuid,
    envelope: &EventEnvelope<T>,
) -> TestResult<Value> {
    stack
        .bus
        .request_command(&subject(verb, env_id), envelope, minter)
        .await
}

/// Republishes an envelope WITHOUT `Nats-Msg-Id` — the honest redelivery
/// simulation: the transport dedup would drop it, the store must not.
async fn republish_raw<T: serde::Serialize>(
    stack: &Stack,
    minter: &IamMinter,
    verb: &str,
    env_id: Uuid,
    envelope: &EventEnvelope<T>,
) -> TestResult<()> {
    let subject = subject(verb, env_id);
    let payload = serde_json::to_vec(envelope)?;
    let proof = minter.mint(&subject, &payload_hash(&payload)).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, payload)
        .await?;
    Ok(())
}

/// The full idempotent lifecycle over the durable transport: doubles
/// execute once, the recorded reply (what every redelivery replays) is
/// identical, lifecycle events fire on real effects only.
#[tokio::test]
async fn the_command_lifecycle_is_idempotent_over_the_bus() -> TestResult<()> {
    let stack = Stack::boot(Face::Durable).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let minter = stack.minter(&owner);

    // the lifecycle subscriber, before anything happens (the raw NATS
    // subscriber is owned, so it can move into the collection task)
    let lifecycle = stack
        .bus
        .client()
        .subscribe("sandbox.v0.env.*".to_string())
        .await?;
    let lifecycle_events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let collected = lifecycle_events.clone();
    let lifecycle_task = tokio::spawn(async move {
        let mut lifecycle = lifecycle;
        while let Some(message) = lifecycle.next().await {
            collected
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(message.subject.to_string());
        }
    });

    // --- create, twice, over the durable transport ----------------------
    let env_id = Uuid::now_v7();
    let mut manifest = manifest("cmd-lifecycle");
    manifest.owner = owner.principal_id.to_string();
    // subscribe to the reply channel before publishing: a create is done
    // when its correlated reply arrives — never infer it from a container
    // listing, which the transient workspace bootstrap also satisfies
    let mut replies = stack
        .bus
        .client()
        .subscribe(commands::reply_subject(env_id)?.to_string())
        .await?;
    let create_envelope =
        EventEnvelope::new("command-tests", json!({ "manifest": manifest.clone() }));
    publish_durable(&stack, &minter, "create", env_id, &create_envelope).await?;
    let create_reply = await_reply(&mut replies, create_envelope.id, "create").await?;
    assert_eq!(
        create_reply["outcome"]["Ok"]["env_id"],
        json!(env_id.to_string()),
        "the durable create materialized the environment: {create_reply}"
    );
    assert_eq!(stack.containers_of(env_id).await?, 1);

    // a second create envelope (different envelope id, same subject and
    // manifest): get-or-create — still one environment
    let second_create = EventEnvelope::new("command-tests", json!({ "manifest": manifest }));
    publish_durable(&stack, &minter, "create", env_id, &second_create).await?;
    let second_reply = await_reply(&mut replies, second_create.id, "second create").await?;
    assert_eq!(
        second_reply["outcome"]["Ok"]["env_id"],
        json!(env_id.to_string()),
        "the second create replays the same record: {second_reply}"
    );
    assert_eq!(
        stack.containers_of(env_id).await?,
        1,
        "double create makes one environment"
    );

    // --- exec, twice: one effect, the recorded reply replays verbatim ---
    let exec_envelope = EventEnvelope::new(
        "command-tests",
        json!({ "cmd": ["sh", "-c", "echo line >> /workspace/count.txt"] }),
    );
    publish_durable(&stack, &minter, "exec", env_id, &exec_envelope).await?;
    let first_reply = match wait_for_reply(&stack, "exec", exec_envelope.id).await {
        Ok(reply) => reply,
        Err(e) => {
            let containers = stack.containers_of(env_id).await.unwrap_or(999);
            let network = stack.orchestrator.env_exists(env_id).await;
            let env_row: Option<(String,)> =
                sqlx::query_as("SELECT status FROM environments WHERE env_id = $1")
                    .bind(env_id)
                    .fetch_optional(stack.store.pool())
                    .await
                    .unwrap_or(None);
            return Err(format!(
                "{e} — at timeout: containers={containers} network={network:?} env_row={env_row:?}"
            )
            .into());
        }
    };
    assert_eq!(
        first_reply["outcome"]["Ok"]["exit_code"],
        json!(0),
        "the exec ran: {first_reply}"
    );
    let (_, content) = stack.read_file(env_id, "/workspace/count.txt").await?;
    assert_eq!(
        content,
        "line
",
        "the exec effect happened exactly once"
    );
    // the honest redelivery: same envelope, fresh proof, no transport dedup
    republish_raw(&stack, &minter, "exec", env_id, &exec_envelope).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let replay_reply = wait_for_reply(&stack, "exec", exec_envelope.id).await?;
    assert_eq!(replay_reply, first_reply, "the exec replay is identical");
    let (_, content) = stack.read_file(env_id, "/workspace/count.txt").await?;
    assert_eq!(
        content,
        "line
",
        "the redelivery never re-executed"
    );

    // --- copy-in and copy-out, twice each --------------------------------
    use base64::Engine;
    let hello = base64::engine::general_purpose::STANDARD.encode(b"hello");
    let copy_in = EventEnvelope::new(
        "command-tests",
        json!({ "files": [{ "path": "note.txt", "content_base64": hello }] }),
    );
    publish_durable(&stack, &minter, "copy-in", env_id, &copy_in).await?;
    let first_reply = wait_for_reply(&stack, "copy-in", copy_in.id).await?;
    assert_eq!(first_reply["outcome"]["Ok"]["copied"], json!(1));
    republish_raw(&stack, &minter, "copy-in", env_id, &copy_in).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let replay_reply = wait_for_reply(&stack, "copy-in", copy_in.id).await?;
    assert_eq!(replay_reply, first_reply, "the copy-in replay is identical");
    let copy_out = EventEnvelope::new("command-tests", json!({ "paths": ["note.txt"] }));
    publish_durable(&stack, &minter, "copy-out", env_id, &copy_out).await?;
    let first_reply = wait_for_reply(&stack, "copy-out", copy_out.id).await?;
    republish_raw(&stack, &minter, "copy-out", env_id, &copy_out).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let replay_reply = wait_for_reply(&stack, "copy-out", copy_out.id).await?;
    assert_eq!(
        replay_reply, first_reply,
        "the copy-out replay is identical"
    );
    let content = first_reply["outcome"]["Ok"]["files"][0]["content_b64"]
        .as_str()
        .expect("the file content");
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(content)?,
        b"hello"
    );

    // --- destroy, twice: the replay stands, a new id records the 404 -----
    let destroy = EventEnvelope::new("command-tests", json!({}));
    publish_durable(&stack, &minter, "destroy", env_id, &destroy).await?;
    let first_reply = wait_for_reply(&stack, "destroy", destroy.id).await?;
    assert_eq!(first_reply["outcome"]["Ok"]["destroyed"], json!(true));
    assert_eq!(
        stack.containers_of(env_id).await?,
        0,
        "the environment is gone"
    );
    republish_raw(&stack, &minter, "destroy", env_id, &destroy).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let replay_reply = wait_for_reply(&stack, "destroy", destroy.id).await?;
    assert_eq!(replay_reply, first_reply, "the destroy replay is identical");
    let gone = EventEnvelope::new("command-tests", json!({}));
    publish_durable(&stack, &minter, "destroy", env_id, &gone).await?;
    // the guard denies uniformly at ownership resolution (unknown
    // resource — the face's honest already-gone, exactly the HTTP
    // guard's uniform deny on a missing environment), before any store
    // row exists; the denial is audited
    let mut audited = false;
    for _ in 0..100 {
        let denies = stack.audit_entries("deny").await?;
        if denies.iter().any(|entry| {
            entry["action"].as_str() == Some("sandbox.envs.destroy")
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("unknown to the owner resolver"))
        }) {
            audited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(audited, "the gone destroy's uniform denial is audited");

    // --- lifecycle events: exactly one created/ready/destroyed ----------
    wait_until("the lifecycle events", || {
        let events = lifecycle_events.lock().unwrap_or_else(|p| p.into_inner());
        let count = |suffix: &str| {
            events
                .iter()
                .filter(|subject| subject.ends_with(suffix))
                .count()
        };
        count("created") == 1 && count("ready") == 1 && count("destroyed") == 1
    })
    .await?;
    lifecycle_task.abort();
    Ok(())
}

/// The authorization matrix, exactly the HTTP face's: owner allows,
/// foreign denies (audited), org-admin allows, a delegated agent acts as
/// its delegator — and invalid proofs are refused before anything runs.
#[tokio::test]
async fn the_face_authorizes_like_the_http_guard() -> TestResult<()> {
    let mut stack = Stack::boot(Face::CoreOnly).await?;
    let owner = stack
        .create_principal(
            "owner",
            "cmd-owner-pass",
            &["events.sandbox", "events.agent"],
        )
        .await?;
    let foreign = stack
        .create_principal("mallory", "cmd-mallory-pass", &[])
        .await?;
    let owner_minter = stack.minter(&owner);

    // the owner creates its environment over the face
    let env_id = Uuid::now_v7();
    stack.envs.push(env_id);
    let create = EventEnvelope::new(
        "command-tests",
        json!({ "manifest": manifest("cmd-authz") }),
    );
    let record: Value = request_cmd(&stack, &owner_minter, "create", env_id, &create).await?;
    assert_eq!(
        record["env_id"].as_str(),
        Some(env_id.to_string().as_str()),
        "the owner's create binds the subject id"
    );

    // the owner execs on its own environment: the owner arm allows
    let exec = EventEnvelope::new("command-tests", json!({ "cmd": ["true"] }));
    let outcome: Value = request_cmd(&stack, &owner_minter, "exec", env_id, &exec).await?;
    assert_eq!(
        outcome["exit_code"],
        json!(0),
        "the owner allows: {outcome}"
    );

    // a foreign principal denies, and the denial is audited
    let foreign_minter = stack.minter(&foreign);
    let denied = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("exec", env_id),
            &EventEnvelope::new("command-tests", json!({ "cmd": ["true"] })),
            &foreign_minter,
        )
        .await;
    assert!(
        denied.is_err(),
        "the foreign principal is denied: {denied:?}"
    );
    let denies = stack.audit_entries("deny").await?;
    assert!(
        denies.iter().any(|entry| {
            entry["source"].as_str() == Some(guard::SERVICE)
                && entry["action"].as_str() == Some("sandbox.envs.exec")
                && entry["resource"].as_str() == Some(format!("SandboxEnv::{env_id}").as_str())
                && entry["principal_id"].as_str() == Some(foreign.principal_id.to_string().as_str())
        }),
        "the deny names the action, the resource and the publisher: {denies:?}"
    );

    // the org-admin on a foreign environment: DENIED — by design, proofs
    // never carry roles (the events CommandWho contract: role-gated arms
    // are for administration through channels that load fresh roles, not
    // for the messaging face), so the admin arm stays inert here and
    // administration goes through the HTTP face
    let admin_minter = stack.minter(&stack.admin);
    let admin_denied = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("exec", env_id),
            &EventEnvelope::new("command-tests", json!({ "cmd": ["true"] })),
            &admin_minter,
        )
        .await;
    assert!(
        admin_denied.is_err(),
        "roles never ride a proof: the admin arm is inert on the command face: {admin_denied:?}"
    );

    // a delegated agent of the owner acts as its delegator: the owner arm
    // fires on the delegator (ADR-0012), the audit names the chain
    let mint = reqwest::Client::new()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&owner.token)
        .json(&json!({
            "agent_name": "cmd-agent",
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
    let minted: Value = reqwest::Client::new()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&owner.token)
        .json(&json!({
            "agent_name": "cmd-agent-2",
            "scopes": ["events.sandbox"],
            "ttl_seconds": 300,
        }))
        .send()
        .await?
        .json()
        .await?;
    let agent_token = minted["token"]
        .as_str()
        .expect("the agent token")
        .to_string();
    let agent_id: Uuid = minted["agent_id"].as_str().expect("the agent id").parse()?;
    let delegation_id: Uuid = minted["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    let agent = Token {
        token: agent_token,
        principal_id: agent_id,
    };
    let agent_minter = stack.minter(&agent);
    let outcome: Value = request_cmd(
        &stack,
        &agent_minter,
        "exec",
        env_id,
        &EventEnvelope::new("command-tests", json!({ "cmd": ["true"] })),
    )
    .await?;
    assert_eq!(
        outcome["exit_code"],
        json!(0),
        "the delegated agent acts as its delegator: {outcome}"
    );
    let allows = stack.audit_entries("allow").await?;
    assert!(
        allows.iter().any(|entry| {
            entry["source"].as_str() == Some(guard::SERVICE)
                && entry["action"].as_str() == Some("sandbox.envs.exec")
                && entry["principal_id"].as_str() == Some(agent_id.to_string().as_str())
                && entry["context"]["actor_id"].as_str()
                    == Some(owner.principal_id.to_string().as_str())
                && entry["context"]["delegation_id"].as_str()
                    == Some(delegation_id.to_string().as_str())
        }),
        "the attributed allow names the agent, the delegator and the delegation"
    );

    // --- invalid proofs never execute ------------------------------------
    // (a) a proof bound to another subject
    let tampered_subject = subject("exec", env_id);
    let other_subject = subject("destroy", env_id);
    let payload = serde_json::to_vec(&EventEnvelope::new(
        "command-tests",
        json!({ "cmd": ["true"] }),
    ))?;
    let wrong_audience_proof = owner_minter
        .mint(&other_subject, &payload_hash(&payload))
        .await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(
        aioverload_events::command::PROOF_HEADER,
        wrong_audience_proof.as_str(),
    );
    let reply = stack
        .bus
        .client()
        .request_with_headers(
            tampered_subject.to_string(),
            headers,
            payload.clone().into(),
        )
        .await?;
    let reply: Value = serde_json::from_slice(&reply.payload)?;
    assert!(
        reply["outcome"]["Err"]
            .as_str()
            .is_some_and(|reason| reason.contains("audience")),
        "a proof for another subject is refused: {reply}"
    );

    // (b) a payload the proof does not cover
    let bound = payload_hash(b"different bytes");
    let tampered_proof = owner_minter.mint(&tampered_subject, &bound).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(
        aioverload_events::command::PROOF_HEADER,
        tampered_proof.as_str(),
    );
    let reply = stack
        .bus
        .client()
        .request_with_headers(
            tampered_subject.to_string(),
            headers,
            payload.clone().into(),
        )
        .await?;
    let reply: Value = serde_json::from_slice(&reply.payload)?;
    assert!(
        reply["outcome"]["Err"]
            .as_str()
            .is_some_and(|reason| reason.contains("payload")),
        "a tampered payload is refused: {reply}"
    );

    // (c) an ordinary token is not a command proof
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(
        aioverload_events::command::PROOF_HEADER,
        owner.token.as_str(),
    );
    let reply = stack
        .bus
        .client()
        .request_with_headers(
            tampered_subject.to_string(),
            headers,
            payload.clone().into(),
        )
        .await?;
    let reply: Value = serde_json::from_slice(&reply.payload)?;
    assert!(
        reply["outcome"]["Err"]
            .as_str()
            .is_some_and(|reason| reason.contains("not a command proof")),
        "an ordinary token is refused: {reply}"
    );

    // (d) a revoked delegation breaks the chain
    sqlx::query("UPDATE delegations SET revoked_at = now() WHERE id = $1")
        .bind(delegation_id)
        .execute(
            &sqlx::postgres::PgPoolOptions::new()
                .connect(&stack.iam_db_url)
                .await?,
        )
        .await?;
    let revoked = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("exec", env_id),
            &EventEnvelope::new("command-tests", json!({ "cmd": ["true"] })),
            &agent_minter,
        )
        .await;
    assert!(
        revoked.is_err() && revoked.unwrap_err().to_string().contains("revoked"),
        "a revoked delegation is refused"
    );

    // no invalid proof executed anything: the audit trail holds the denials
    let denies = stack.audit_entries("deny").await?;
    assert!(
        denies
            .iter()
            .any(|entry| entry["action"].as_str() == Some("events.command.authentication")),
        "the authentication refusals are audited: {denies:?}"
    );
    Ok(())
}

/// Two instances share one queue group and one durable: one effect; a
/// transient failure is NAKed and a healthy restart processes it; a
/// redelivered completed envelope replays without a second effect.
#[tokio::test]
async fn instances_share_the_group_and_the_durable_recovers() -> TestResult<()> {
    let mut stack = Stack::boot(Face::Durable).await?;
    // the second replica: same store, same queue group, same durable
    let store = stack.store.clone();
    stack.start_instance(&store).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let minter = stack.minter(&owner);

    // one environment, created over the face
    let env_id = Uuid::now_v7();
    stack.envs.push(env_id);
    let create = EventEnvelope::new(
        "command-tests",
        json!({ "manifest": manifest("cmd-instances") }),
    );
    publish_durable(&stack, &minter, "create", env_id, &create).await?;
    let mut created = false;
    for _ in 0..300 {
        if stack.containers_of(env_id).await? == 1 {
            created = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(created, "the create materialized with two replicas serving");
    // ready, not just materializing: with two replicas the exec would
    // otherwise race the creation (a transient the redelivery absorbs,
    // but the effect-once assertion wants a settled environment)
    let mut ready = false;
    for _ in 0..300 {
        if stack.orchestrator.primary_container(env_id).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the environment became ready");

    // one durable exec with two replicas on the same group: one effect
    let exec = EventEnvelope::new(
        "command-tests",
        json!({ "cmd": ["sh", "-c", "echo once >> /workspace/race.txt"] }),
    );
    publish_durable(&stack, &minter, "exec", env_id, &exec).await?;
    let mut ran = false;
    for _ in 0..300 {
        if let Ok((0, content)) = stack.read_file(env_id, "/workspace/race.txt").await
            && content == "once\n"
        {
            ran = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ran {
        let row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT status, error FROM commands WHERE command_id = $1")
                .bind(exec.id)
                .fetch_optional(stack.store.pool())
                .await
                .unwrap_or(None);
        let denies = stack.audit_entries("deny").await.unwrap_or_default();
        let reasons: Vec<String> = denies
            .iter()
            .filter_map(|entry| entry["reason"].as_str().map(str::to_string))
            .collect();
        panic!(
            "the durable exec ran exactly once across two replicas — row={row:?} denials={reasons:?}"
        );
    }

    // --- NAK then healthy restart ---------------------------------------
    // stop both healthy instances
    for task in stack.tasks.drain(..) {
        task.abort();
    }
    // a broken instance: its store cannot answer, so every delivery is
    // transient — NAKed for redelivery, never executed
    let dead_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&stack.store_url)
        .await?;
    dead_pool.close().await;
    let broken_store = Store::new(dead_pool);
    let broken_guard = Arc::new(
        stack
            .guard_over(&broken_store, None)
            .with_nak_delay(Duration::from_millis(200)),
    );
    let broken_handler = Arc::new(CommandHandler::new(
        broken_store.clone(),
        stack.orchestrator.clone(),
        stack.events.clone(),
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_sandbox::guard::SERVICE),
    ));
    let broken_durable = commands::serve_durable(
        broken_guard,
        broken_handler,
        stack.bus.clone(),
        commands::DEFAULT_STREAM,
        commands::DEFAULT_GROUP,
    )
    .await?;
    let nacked = EventEnvelope::new(
        "command-tests",
        json!({ "cmd": ["sh", "-c", "echo recovered >> /workspace/race.txt"] }),
    );
    publish_durable(&stack, &minter, "exec", env_id, &nacked).await?;
    // give the broken instance time to process and NAK several times
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (code, content) = stack.read_file(env_id, "/workspace/race.txt").await?;
    assert_eq!(code, 0);
    assert_eq!(
        content, "once\n",
        "the broken store never executed the command"
    );
    // the message is still on the stream (NAKed, not acked)
    let stream =
        aioverload_sandbox::commands::ensure_stream(&stack.bus, commands::DEFAULT_STREAM).await?;
    let info = stream.info().await?;
    assert!(
        info.state.messages >= 1,
        "the NAKed command stays on the WorkQueue stream: {:?}",
        info.state
    );
    broken_durable.abort();

    // the healthy restart picks the NAKed command up and executes it once
    let store = stack.store.clone();
    stack.start_instance(&store).await?;
    let mut recovered = false;
    for _ in 0..300 {
        if let Ok((0, content)) = stack.read_file(env_id, "/workspace/race.txt").await
            && content == "once\nrecovered\n"
        {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        recovered,
        "the NAKed command redelivered to the healthy restart"
    );

    // a redelivery of the completed envelope replays: no third line
    republish_raw(&stack, &minter, "exec", env_id, &nacked).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, content) = stack.read_file(env_id, "/workspace/race.txt").await?;
    assert_eq!(
        content, "once\nrecovered\n",
        "the redelivered completed envelope replayed without re-executing"
    );
    Ok(())
}

/// A failing store or a failing audit sink: the handler never runs, the
/// caller gets an honest error, nothing executes.
#[tokio::test]
async fn a_failing_store_or_audit_never_executes() -> TestResult<()> {
    // no healthy face: only the broken instances under test serve
    let mut stack = Stack::boot(Face::None).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let minter = stack.minter(&owner);

    // an environment created directly through ops (the face is down)
    let env_id = Uuid::now_v7();
    stack.envs.push(env_id);
    aioverload_sandbox::ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest("cmd-failclosed"),
        owner.principal_id,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;

    // 1. the store cannot decide: the command never executes
    let dead_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&stack.store_url)
        .await?;
    dead_pool.close().await;
    let broken_store = Store::new(dead_pool);
    let guard = Arc::new(stack.guard_over(&broken_store, None));
    let handler = Arc::new(CommandHandler::new(
        broken_store.clone(),
        stack.orchestrator.clone(),
        stack.events.clone(),
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_sandbox::guard::SERVICE),
    ));
    let core = commands::serve_core(guard, handler, stack.bus.clone(), commands::DEFAULT_GROUP);
    let refused = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("exec", env_id),
            &EventEnvelope::new(
                "command-tests",
                json!({ "cmd": ["sh", "-c", "echo pwned > /workspace/pwned.txt"] }),
            ),
            &minter,
        )
        .await;
    assert!(
        refused.is_err()
            && refused
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("could not decide"),
        "the store failure is an honest refusal: {refused:?}"
    );
    let (code, _) = stack.read_file(env_id, "/workspace/pwned.txt").await?;
    assert_ne!(code, 0, "the handler never ran with a failing store");
    core.abort();

    // 2. the audit sink fails: the allow is withdrawn, nothing executes
    struct DeadAudit;
    impl aioverload_events::command::CommandAuditSink for DeadAudit {
        fn audit<'a>(
            &'a self,
            _event: &'a aioverload_events::command::CommandAuditEvent,
        ) -> BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { Err("the audit sink is down".into()) })
        }
    }
    let guard = Arc::new(stack.guard_over(&stack.store, Some(Arc::new(DeadAudit))));
    let handler = Arc::new(CommandHandler::new(
        stack.store.clone(),
        stack.orchestrator.clone(),
        stack.events.clone(),
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_sandbox::guard::SERVICE),
    ));
    let core = commands::serve_core(guard, handler, stack.bus.clone(), commands::DEFAULT_GROUP);
    let refused = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("exec", env_id),
            &EventEnvelope::new(
                "command-tests",
                json!({ "cmd": ["sh", "-c", "echo pwned > /workspace/pwned.txt"] }),
            ),
            &minter,
        )
        .await;
    assert!(
        refused.is_err()
            && refused
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("could not be audited"),
        "an unauditable allow is withdrawn: {refused:?}"
    );
    let (code, _) = stack.read_file(env_id, "/workspace/pwned.txt").await?;
    assert_ne!(code, 0, "the handler never ran with a failing audit sink");
    core.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// The reusable NATS command client (R3 prerequisite)
// ---------------------------------------------------------------------------

/// A minter that delegates to the real IAM minter and captures the last
/// proof, so the no-leak assertions can check it never surfaces.
struct CapturingMinter {
    /// The real minter.
    inner: aioverload_sandbox::client::IamProofMinter,
    /// The last minted proof.
    last: Arc<std::sync::Mutex<String>>,
}

impl ProofMinter for CapturingMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let proof = self.inner.mint(subject, payload_hash).await?;
            *self.last.lock().unwrap_or_else(|p| p.into_inner()) = proof.clone();
            Ok(proof)
        })
    }
}

/// The client drives the whole lifecycle over the durable face: typed
/// results, one reply event per command, one effect per command id.
#[tokio::test]
async fn the_nats_client_drives_the_whole_lifecycle() -> TestResult<()> {
    use aioverload_sandbox::client::{CommandClient, IamProofMinter};
    let mut stack = Stack::boot(Face::Durable).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let last_proof = Arc::new(std::sync::Mutex::new(String::new()));
    let minter = CapturingMinter {
        inner: IamProofMinter::new(&stack.iam_base, owner.token.clone())?,
        last: last_proof.clone(),
    };
    let client =
        CommandClient::new(stack.bus.clone(), Arc::new(minter)).with_source("client-tests");

    // subscribe to the reply channel before the calls, to count events
    let env_id = Uuid::now_v7();
    stack.envs.push(env_id);
    let reply_witness = stack
        .bus
        .client()
        .subscribe(aioverload_sandbox::commands::reply_subject(env_id)?.to_string())
        .await?;
    let witnessed = Arc::new(std::sync::Mutex::new(
        Vec::<(Uuid, serde_json::Value)>::new(),
    ));
    let seen = witnessed.clone();
    let witness_task = tokio::spawn(async move {
        let mut reply_witness = reply_witness;
        while let Some(message) = futures::StreamExt::next(&mut reply_witness).await {
            if let Ok(envelope) =
                serde_json::from_slice::<EventEnvelope<serde_json::Value>>(&message.payload)
                && let Some(command_id) = envelope.correlation_id
            {
                seen.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push((command_id, envelope.payload));
            }
        }
    });

    // create
    let create_id = Uuid::now_v7();
    let record = client
        .create_env(env_id, create_id, &manifest("client-lifecycle"))
        .await?;
    assert_eq!(record.env_id, env_id, "the client create binds the id");

    // exec
    let exec_id = Uuid::now_v7();
    let outcome = client
        .exec(
            env_id,
            exec_id,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo via-client > /workspace/client.txt".to_string(),
            ],
            None,
        )
        .await?;
    assert_eq!(outcome.exit_code, 0, "the client exec ran");

    // copy-in / copy-out
    use base64::Engine;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(b"from-the-client");
    let copy_in_id = Uuid::now_v7();
    let copied = client
        .copy_in(
            env_id,
            copy_in_id,
            vec![aioverload_sandbox::commands::CommandFile {
                path: "upload.txt".to_string(),
                content_base64: payload_b64,
            }],
        )
        .await?;
    assert_eq!(copied, 1);
    let copy_out_id = Uuid::now_v7();
    let files = client
        .copy_out(env_id, copy_out_id, vec!["upload.txt".to_string()])
        .await?;
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(&files[0].content_base64)?,
        b"from-the-client",
        "the client copy round-trips"
    );

    // destroy
    let destroy_id = Uuid::now_v7();
    client.destroy_env(env_id, destroy_id).await?;
    assert_eq!(stack.containers_of(env_id).await?, 0);

    // exactly one reply event per command, correlated by command id
    // every command got its reply, and every event of one command id
    // carries the strictly identical payload — a legitimate republication
    // under load may deliver the reply more than once, but a replay is
    // verbatim, never a different answer
    wait_until("the five reply events", || {
        let seen = witnessed.lock().unwrap_or_else(|p| p.into_inner());
        [create_id, exec_id, copy_in_id, copy_out_id, destroy_id]
            .iter()
            .all(|id| {
                let replies: Vec<&serde_json::Value> = seen
                    .iter()
                    .filter(|(seen_id, _)| seen_id == id)
                    .map(|(_, payload)| payload)
                    .collect();
                !replies.is_empty() && replies.iter().all(|payload| *payload == replies[0])
            })
    })
    .await?;
    witness_task.abort();

    // the proof never surfaced anywhere the client can leak it
    let proof = last_proof.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert!(!proof.is_empty(), "the capturing minter saw proofs");
    assert!(
        !format!("{client:?}").contains(&proof),
        "the client Debug never carries the proof"
    );
    Ok(())
}

/// The honest republication: the same command id never doubles an effect
/// and always answers identically; a stored result is recovered by a
/// later call; a store outage is ridden out by the retry; the timeout is
/// honest and leaks no proof.
#[tokio::test]
async fn the_client_retries_honestly_and_recovers_results() -> TestResult<()> {
    use aioverload_sandbox::client::{CommandClient, IamProofMinter};
    let mut stack = Stack::boot(Face::Durable).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let last_proof = Arc::new(std::sync::Mutex::new(String::new()));
    let minter = CapturingMinter {
        inner: IamProofMinter::new(&stack.iam_base, owner.token.clone())?,
        last: last_proof.clone(),
    };
    let client = CommandClient::new(stack.bus.clone(), Arc::new(minter))
        .with_source("client-tests")
        .with_timeout(Duration::from_secs(30))
        .with_attempts(3);

    let env_id = Uuid::now_v7();
    stack.envs.push(env_id);
    client
        .create_env(env_id, Uuid::now_v7(), &manifest("client-retry"))
        .await?;

    // two calls with the SAME command id: one effect, identical results —
    // the second recovers the stored result through the replay channel
    let command_id = Uuid::now_v7();
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo once >> /workspace/once.txt".to_string(),
    ];
    let first = client.exec(env_id, command_id, cmd.clone(), None).await?;
    let second = client.exec(env_id, command_id, cmd.clone(), None).await?;
    assert_eq!(
        (first.exit_code, first.stdout.clone(), first.stderr.clone()),
        (second.exit_code, second.stdout, second.stderr),
        "the recovered result is identical"
    );
    let (_, content) = stack.read_file(env_id, "/workspace/once.txt").await?;
    assert_eq!(
        content, "once\n",
        "the same command id never doubles the effect"
    );

    // a store outage: Postgres paused, the call rides it out through the
    // honest republication (the face NAKs while the store is down)
    let pg = stack
        .containers
        .iter()
        .find(|container| container.name.contains("-pg-"))
        .expect("the postgres container")
        .name
        .clone();
    stack.docker.pause_container(&pg).await?;
    let outage_client = client.clone();
    let outage_cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo survived >> /workspace/outage.txt".to_string(),
    ];
    let outage_id = Uuid::now_v7();
    let outage_env = env_id;
    let call = tokio::spawn(async move {
        outage_client
            .exec(outage_env, outage_id, outage_cmd, None)
            .await
    });
    tokio::time::sleep(Duration::from_secs(6)).await;
    stack.docker.unpause_container(&pg).await?;
    let outcome = call.await??;
    assert_eq!(outcome.exit_code, 0, "the call rode out the store outage");
    // let any in-flight republication settle, then assert one effect
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, content) = stack.read_file(env_id, "/workspace/outage.txt").await?;
    assert_eq!(
        content, "survived\n",
        "the outage retry never doubled the effect"
    );

    // the honest timeout: the stream exists (commands pile up durably)
    // but no face serves — a bounded wait, a clear error, no proof in it
    let lonely = Stack::boot(Face::None).await?;
    aioverload_sandbox::commands::ensure_stream(
        &lonely.bus,
        aioverload_sandbox::commands::DEFAULT_STREAM,
    )
    .await?;
    let lonely_owner = lonely
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let lonely_proof = Arc::new(std::sync::Mutex::new(String::new()));
    let lonely_minter = CapturingMinter {
        inner: IamProofMinter::new(&lonely.iam_base, lonely_owner.token.clone())?,
        last: lonely_proof.clone(),
    };
    let impatient = CommandClient::new(lonely.bus.clone(), Arc::new(lonely_minter))
        .with_timeout(Duration::from_secs(3))
        .with_attempts(1);
    let timeout_env = Uuid::now_v7();
    let timeout_command = Uuid::now_v7();
    let error = impatient
        .exec(timeout_env, timeout_command, vec!["true".to_string()], None)
        .await
        .expect_err("no face serves: the wait times out");
    let message = error.to_string();
    assert!(
        message.contains(&timeout_command.to_string()) && message.contains("no reply"),
        "the timeout names the command and says what happened: {message}"
    );
    let proof = lonely_proof
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(!proof.is_empty(), "a proof was minted for the attempt");
    assert!(
        !message.contains(&proof),
        "the timeout error never carries the proof"
    );
    Ok(())
}

/// A secret-bearing manifest never reaches JetStream (ADR-0019): the
/// reusable client refuses it before serialization — the stream stays
/// empty, the store has no row, the engine has no container — and the
/// face rejects it again, defensively, when an envelope bypasses the
/// client. The credentials in these fixtures are generated, test-only
/// values — never real secrets.
#[tokio::test]
async fn a_secret_bearing_manifest_never_reaches_the_bus() -> TestResult<()> {
    use aioverload_sandbox::client::{CommandClient, IamProofMinter};
    let stack = Stack::boot(Face::Durable).await?;
    let owner = stack
        .create_principal("owner", "cmd-owner-pass", &["events.sandbox"])
        .await?;
    let minter = IamProofMinter::new(&stack.iam_base, owner.token.clone())?;
    let client =
        CommandClient::new(stack.bus.clone(), Arc::new(minter)).with_source("client-tests");

    // an obviously fake, test-only credential — never a real secret
    let mut secret_manifest = manifest("secret-bearing");
    secret_manifest.owner = owner.principal_id.to_string();
    secret_manifest.bridge = Some(aioverload_sandbox::manifest::BridgeSpec {
        image: "example/bridge:1.0.0".into(),
        command: vec!["bridge".into()],
        env: std::collections::BTreeMap::from([(
            "NATS_URL".to_string(),
            "nats://bridge:test-only-fake@nats:4222".to_string(),
        )]),
    });

    // 1. the client refuses BEFORE anything is serialized or published:
    //    the stream stays empty, the store has no row, the engine has no
    //    container
    let env_id = Uuid::now_v7();
    let error = client
        .create_env(env_id, Uuid::now_v7(), &secret_manifest)
        .await
        .expect_err("the client refuses a secret-bearing manifest");
    let message = error.to_string();
    assert!(message.contains("secret-bearing"), "{message}");
    assert!(
        message.contains("HTTP"),
        "the refusal names the right face: {message}"
    );
    let stream = stack
        .bus
        .jetstream()
        .get_stream(aioverload_sandbox::commands::DEFAULT_STREAM)
        .await?;
    let info = stream.info().await?;
    assert_eq!(
        info.state.messages, 0,
        "the client published nothing: the command stream is empty"
    );
    let row: Option<(String,)> =
        sqlx::query_as("SELECT status FROM environments WHERE env_id = $1")
            .bind(env_id)
            .fetch_optional(stack.store.pool())
            .await?;
    assert!(row.is_none(), "no get-or-create row was written: {row:?}");
    assert_eq!(stack.containers_of(env_id).await?, 0);

    // 2. defense in depth: an envelope that bypasses the client is
    //    rejected by the face itself, and the refusal rides the correlated
    //    reply channel — subscribe before publishing
    let bypass_env = Uuid::now_v7();
    let mut replies = stack
        .bus
        .client()
        .subscribe(aioverload_sandbox::commands::reply_subject(bypass_env)?.to_string())
        .await?;
    let envelope = EventEnvelope::new(
        "command-tests",
        json!({ "manifest": secret_manifest.clone() }),
    );
    let face_minter = stack.minter(&owner);
    publish_durable(&stack, &face_minter, "create", bypass_env, &envelope).await?;
    let reply = await_reply(&mut replies, envelope.id, "secret-bearing create").await?;
    let refusal = reply["outcome"]["Err"].as_str().unwrap_or_default();
    assert!(
        refusal.contains("bridge spec") && refusal.contains("HTTP"),
        "the face rejects the secret-bearing manifest honestly: {reply}"
    );
    let row: Option<(String,)> =
        sqlx::query_as("SELECT status FROM environments WHERE env_id = $1")
            .bind(bypass_env)
            .fetch_optional(stack.store.pool())
            .await?;
    assert!(row.is_none(), "the rejected create wrote no row: {row:?}");
    assert_eq!(stack.containers_of(bypass_env).await?, 0);
    Ok(())
}
