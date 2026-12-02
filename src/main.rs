//! The sandbox daemon: loads layered configuration, logging and observability
//! through [`aioverload_shared`], then serves the environment API.
//!
//! Startup order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing subscriber
//!    (this binary is the only place in the crate allowed to);
//! 2. the layered configuration loads (defaults <- file <- env <- `--set`),
//!    and catalogs assemble from built-ins plus configured entries;
//! 3. the orchestrator connects to the container engine and negotiates the
//!    API version;
//! 4. the OpenAPI contract check runs — the daemon refuses to serve when any
//!    route misses its action/resource contract;
//! 5. the lifecycle events connect to NATS when configured;
//! 6. the platform guard arms: tokens verify against iam's public key,
//!    fresh principals are read from the iam API with the caller's own
//!    token, and Cedar decides against the committed baseline;
//! 7. the label-based garbage collector starts — one sweep immediately,
//!    then one per configured interval, stopped cleanly at shutdown; the
//!    API serves with graceful shutdown on Ctrl-C.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_sandbox::config::SandboxConfig;
use aioverload_sandbox::events::EnvEvents;
use aioverload_sandbox::guard;
use aioverload_sandbox::http::AppState;
use aioverload_sandbox::openapi;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;

/// The daemon's command line: the shared flags.
#[derive(Debug, Parser)]
struct Args {
    /// All the shared flags: `--config`, `--log-level`, `--log-format`,
    /// `--otlp-endpoint`, `--set`.
    #[command(flatten)]
    common: CommonArgs,
}

/// The service name traces and events carry.
const SERVICE: &str = "sandbox-service";

#[tokio::main]
async fn main() {
    let args = Args::parse();
    // the daemon installs the one global subscriber; the library never does
    let _guard = match aioverload_shared::init(SERVICE, &args.common) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("failed to initialize telemetry: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = run(args).await {
        tracing::error!(error = %e, "the sandbox daemon failed to start");
        eprintln!("the sandbox daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = SandboxConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;

    let toolsets = ToolsetCatalog::with_extras(config.catalogs.toolsets.clone())?;
    let services = ServiceCatalog::with_extras(config.catalogs.services.clone())?;

    // every route must declare its action/resource contract before serving
    openapi::check()?;

    let orchestrator = Orchestrator::connect(toolsets, services).await?;
    let engine_version = orchestrator.docker().version().await.ok();
    tracing::info!(
        engine_version = engine_version
            .map(|version| version.version)
            .unwrap_or_default()
            .as_deref()
            .unwrap_or("unknown"),
        "connected to the container engine"
    );

    // The idempotence store: get-or-create and the command journal are
    // durable or they are nothing — the daemon refuses to serve without it.
    let idem_store = aioverload_sandbox::store::Store::connect_and_migrate(&config.db.url).await?;
    tracing::info!("the idempotence store is migrated and ready");

    // The event bus is mandatory now: lifecycle events and the guard's
    // audit trail both travel on it, and iam's subscriber persists this
    // service's audit events into the platform's queryable trail.
    let nats_url = config.events.nats_url.clone().ok_or(
        "the guard requires the event bus (events.nats_url): the audit trail is not optional",
    )?;
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name(SERVICE),
    )
    .await
    .map_err(|e| format!("failed to connect to NATS at {nats_url}: {e}"))?;
    let events = EnvEvents::connected(bus.clone());

    // The real guard: this service's contracts in iam's types, the
    // committed Cedar baseline, the platform's public token key, and
    // fresh principals read from iam with the caller's own token.
    let (schema, policies) = guard::committed_cedar()?;
    let store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
    );
    let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
    let read_timeouts = (
        std::time::Duration::from_millis(config.guard.iam_connect_timeout_ms),
        std::time::Duration::from_millis(config.guard.iam_timeout_ms),
    );
    let principals =
        guard::IamPrincipalSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?;
    let delegations =
        guard::IamDelegationSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?;
    tracing::info!(
        iam = %config.guard.iam_url,
        token_public_key = verifier.public_key_b64(),
        "the platform guard is armed"
    );
    let guard_state = Arc::new(
        guard::GuardState::new(
            openapi::contracts()?,
            verifier,
            principals,
            delegations,
            authorizer.clone(),
            audit,
            guard::public_routes(),
        )
        // the ownership resolver: this service's own store — the
        // engine's labels — answers for the environment kind
        .attributes(Some(Arc::new(orchestrator.clone()))),
    );

    // The label-based garbage collector: one sweep at startup — a crashed
    // predecessor's environments are reclaimed without waiting a full
    // interval — then one sweep per interval. The loop is strictly
    // sequential, so no sweep ever runs concurrently with another, and the
    // shutdown signal is only acted on between sweeps, never mid-destroy.
    let gc = if config.gc.interval_secs > 0 {
        let gc_orchestrator = orchestrator.clone();
        let max_age = Duration::from_secs(config.gc.max_age_secs);
        // a sane floor so a misconfigured tiny interval cannot spin
        let interval = Duration::from_secs(config.gc.interval_secs.max(1));
        let (shutdown, mut stopping) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(async move {
            sweep(&gc_orchestrator, max_age).await;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => sweep(&gc_orchestrator, max_age).await,
                    _ = stopping.changed() => break,
                }
            }
        });
        Some((shutdown, handle))
    } else {
        None
    };

    // The NATS command face (ADR-0013): the same guard discipline on the
    // bus — proofs verify against iam's public key, delegation chains
    // introspect over iam's API, Cedar decides on the committed baseline,
    // decisions audit on the bus, and the R2 store arbitrates idempotence
    // for both faces.
    let command_tasks = if config.commands.enabled {
        let command_guard = Arc::new(aioverload_sandbox::commands::assemble_guard(
            guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
            guard::IamDelegationSource::new(
                &config.guard.iam_url,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            authorizer.clone(),
            aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
            idem_store.clone(),
            orchestrator.clone(),
            aioverload_sandbox::commands::ReplyPublisher::new(bus.clone(), guard::SERVICE),
            guard::SERVICE,
        ));
        let handler = Arc::new(aioverload_sandbox::commands::CommandHandler::new(
            idem_store.clone(),
            orchestrator.clone(),
            events.clone(),
            aioverload_sandbox::commands::ReplyPublisher::new(bus.clone(), guard::SERVICE),
        ));
        // async-first (ADR-0013): the daemon serves the durable WorkQueue
        // face; the core request-reply face exists for deployments that
        // keep the command subjects out of every stream (see serve_core)
        let durable = aioverload_sandbox::commands::serve_durable(
            command_guard,
            handler,
            bus.clone(),
            &config.commands.stream,
            &config.commands.durable,
        )
        .await?;
        tracing::info!(
            stream = %config.commands.stream,
            durable = %config.commands.durable,
            "serving the NATS command face"
        );
        Some(durable)
    } else {
        None
    };

    let state = Arc::new(AppState::new(orchestrator, events, idem_store));
    let router = aioverload_sandbox::http::router(state, guard_state);

    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the environment API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("the environment API server failed: {e}"))?;

    // stop the command face: an interrupted command stays reserved until
    // its lease and is then reconciled honestly by the store — aborting
    // the serve loop is the documented stop
    if let Some(durable) = command_tasks {
        durable.abort();
    }

    // stop the garbage collector cleanly: signal it, then wait until any
    // in-flight sweep has finished — never abort one mid-destroy
    if let Some((shutdown, handle)) = gc {
        let _ = shutdown.send(true);
        if let Err(e) = handle.await {
            tracing::warn!(error = %e, "the garbage collector did not stop cleanly");
        }
    }
    Ok(())
}

/// One garbage-collection sweep, honestly logged: what the sweep reports
/// destroyed is destroyed; a failure is a warning, retried by the next
/// sweep.
async fn sweep(orchestrator: &Orchestrator, max_age: Duration) {
    match orchestrator.gc_sweep(max_age).await {
        Ok(destroyed) if !destroyed.is_empty() => {
            tracing::info!(
                count = destroyed.len(),
                "garbage-collected abandoned environments"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "the garbage-collection sweep failed"),
    }
}

/// Resolves when the process receives Ctrl-C (or SIGTERM): the API drains
/// in-flight requests.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "SIGTERM cannot be trapped; waiting for Ctrl-C only");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
