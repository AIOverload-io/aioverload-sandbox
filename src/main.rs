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
//! 6. the guard seam arms: deny-all unless the (loud, UNSAFE, never default)
//!    dev bypass is set — until the IAM integration round replaces it with
//!    the real guard;
//! 7. the label-based garbage collector starts; the API serves with graceful
//!    shutdown on Ctrl-C.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_sandbox::config::SandboxConfig;
use aioverload_sandbox::events::EnvEvents;
use aioverload_sandbox::http::AppState;
use aioverload_sandbox::http::GuardSeam;
use aioverload_sandbox::openapi;
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::ToolsetCatalog;

/// The daemon's command line: the shared flags plus the guard dev bypass.
#[derive(Debug, Parser)]
struct Args {
    /// All the shared flags: `--config`, `--log-level`, `--log-format`,
    /// `--otlp-endpoint`, `--set`.
    #[command(flatten)]
    common: CommonArgs,

    /// **UNSAFE**: bypass the guard seam so local tests can exercise the
    /// routes; logged loudly as UNSAFE, never the default. Removed with the
    /// seam in the IAM integration round.
    #[arg(long)]
    dev_bypass_guard: bool,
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
    let mut config = SandboxConfig::load(args.common.config.as_deref(), &args.common.set)?;
    if args.dev_bypass_guard {
        config.guard.dev_bypass = true;
    }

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

    let events = match &config.events.nats_url {
        Some(url) => match aioverload_events::EventBus::connect(
            aioverload_events::BusOptions::new(url.as_str()).with_name(SERVICE),
        )
        .await
        {
            Ok(bus) => EnvEvents::connected(bus),
            Err(e) => return Err(format!("failed to connect to NATS at {url}: {e}").into()),
        },
        None => EnvEvents::disabled(),
    };

    let contracts: Arc<_> = openapi::contracts()?.into();
    let guard = if config.guard.dev_bypass {
        tracing::error!(
            "UNSAFE: the guard dev bypass is active — every request is allowed; never enable this in production"
        );
        GuardSeam::with_dev_bypass(contracts)
    } else {
        tracing::warn!(
            "the IAM guard is not wired yet: the temporary guard seam denies all API routes \
             (only /openapi.json and /healthz answer) — see the README for the integration round"
        );
        GuardSeam::deny_all(contracts)
    };

    if config.gc.interval_secs > 0 {
        let gc_orchestrator = orchestrator.clone();
        let max_age = Duration::from_secs(config.gc.max_age_secs);
        tokio::spawn(async move {
            let interval = Duration::from_secs(
                // a sane floor so a misconfigured tiny interval cannot spin
                config.gc.interval_secs.max(1),
            );
            loop {
                tokio::time::sleep(interval).await;
                match gc_orchestrator.gc_sweep(max_age).await {
                    Ok(destroyed) if !destroyed.is_empty() => {
                        tracing::info!(
                            count = destroyed.len(),
                            "garbage-collected abandoned environments"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "the garbage-collection sweep failed")
                    }
                }
            }
        });
    }

    let state = Arc::new(AppState::new(orchestrator, events));
    let router = aioverload_sandbox::http::router(state, Arc::new(guard));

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
    Ok(())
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
