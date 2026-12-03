//! The ADR-0015 sidecar spike: an agent container and a bridge container in
//! two separate containers of one deployment group, with a controlled NATS
//! path — proven on the real engine, through the real sandbox orchestrator.
//!
//! The smallest topology that satisfies the invariant (no proxy, no
//! production bridge — the bridge container here is the toolset image
//! running a throwaway TCP listener, standing in for the future
//! `aioverload-bridge` binary):
//!
//! ```text
//!   bus network (internal)              environment network (internal,
//!   ┌─────────────────────┐             created by the orchestrator)
//!   │  nats  ◄────────────┼──────┐      ┌──────────────────────────┐
//!   │  (ACL: this env's   │      ├──────┤  bridge  ◄────────────────┤
//!   │   subjects only)    │      │      │  (creds, both networks)   │
//!   └─────────────────────┘      │      │  agent   (no creds, env   │
//!        platform infra          │      │  network only)            │
//!                                │      └──────────────────────────┘
//! ```
//!
//! Both networks are engine-enforced `internal`, so nothing egresses. The
//! agent sits on the environment network only: it can reach the bridge (the
//! ADR-0015 agent-facing path) and nothing else — no route to NATS, no DNS
//! for it, no credentials in its environment, files, mounts or logs. The
//! bridge sits on both networks and reaches a real NATS whose user may
//! publish and subscribe only under `sandbox.v0.env.<env_id>.>` (the
//! ADR-0016 resource-subject shape). Stopping the bridge changes nothing to
//! the control plane: `Orchestrator::destroy_env` — the production teardown
//! path, which selects resources by label — removes the whole deployment
//! group, bridge included.
//!
//! What this spike deliberately does NOT prove (backend follow-ups): the
//! orchestrator has no bridge/second-network concept yet (the test drives
//! the bridge container through bollard directly, labeled so the production
//! `destroy_env` sweeps it), credentials are user/password in a generated
//! server config rather than iam-minted nkeys, and the bridge runs no real
//! A2O protocol. Kubernetes is untouched.

use std::collections::HashMap;

use aioverload_sandbox::isolation;
use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::toolsets::{PYTHON_UV, ToolsetCatalog};
use futures::StreamExt;
use rand::Rng;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The NATS server image (the same pin the guard tests use).
const NATS_IMAGE: &str = "nats:2.12.4";

/// The port the stand-in bridge listens on inside the environment network.
const BRIDGE_PORT: &str = "9000";

/// The bridge container's user: the same non-root uid the toolsets run as.
const BRIDGE_USER: &str = "65534";

/// The agent-side network probe: every connection it attempts is printed as
/// `<name>=CONNECTED` or `<name>=FAIL <error>`, so the assertions read real
/// engine errors, never inferred ones. `argv[1]` is the NATS container's
/// address on the bus network.
const AGENT_PROBE: &str = r#"
import socket, sys, time

def probe(host, port):
    try:
        socket.create_connection((host, port), timeout=3)
        return "CONNECTED"
    except Exception as e:
        return "FAIL %s: %s" % (type(e).__name__, e)

print("nats-name=" + probe("nats", 4222))
print("nats-ip=" + probe(sys.argv[1], 4222))
print("egress=" + probe("1.1.1.1", 443))
bridge = "FAIL never-tried"
for _ in range(20):
    bridge = probe("bridge", 9000)
    if bridge == "CONNECTED":
        break
    time.sleep(0.5)
print("bridge=" + bridge)
"#;

/// The bridge-side NATS probe: a minimal raw-socket NATS client, so the
/// server's own `-ERR` lines are read and asserted verbatim. Credentials and
/// subjects come from the bridge container's environment — exactly what a
/// real sidecar would receive. Proves: the scoped credentials authenticate,
/// the deployment subject round-trips, a foreign deployment's subject and a
/// wildcard are both refused by name, a wrong password is refused, and the
/// bridge has no egress either.
const BRIDGE_PROBE: &str = r#"
import os, socket, time

url = os.environ["NATS_URL"]
rest = url.split("://", 1)[1]
creds, hostport = rest.rsplit("@", 1)
user, password = creds.split(":", 1)
host, _, port = hostport.partition(":")
port = int(port or "4222")

def open_session(u, p):
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(5)
    f = s.makefile("rb")
    banner = f.readline().decode(errors="replace").strip()
    if not banner.startswith("INFO"):
        raise SystemExit("the server sent no INFO banner: " + banner)
    s.sendall(('CONNECT {"user":"%s","pass":"%s","verbose":false,"name":"spike"}\r\nPING\r\n' % (u, p)).encode())
    return s, f

def readline(f):
    return f.readline().decode(errors="replace").strip()

session = None
last = None
for _ in range(60):
    try:
        session = open_session(user, password)
        break
    except OSError as e:
        last = e
        time.sleep(0.5)
if session is None:
    raise SystemExit("nats never answered on the bus network: %s" % last)
s, f = session
line = readline(f)
if line != "PONG":
    raise SystemExit("the deployment credentials were refused: " + line)
print("AUTH_OK")

deploy = os.environ["DEPLOY_SUBJECT"]
s.sendall(("SUB %s 1\r\n" % deploy).encode())
s.sendall(("PUB %s 5\r\nhello\r\n" % deploy).encode())
s.sendall(b"PING\r\n")
looped = False
for _ in range(10):
    line = readline(f)
    if line.startswith("MSG"):
        looped = readline(f) == "hello"
        break
    if line.startswith("-ERR"):
        raise SystemExit("the deployment subject refused its own bridge: " + line)
if not looped:
    raise SystemExit("the allowed publish never looped back")
readline(f)
print("ALLOWED_LOOPBACK_OK")

foreign = os.environ["FOREIGN_SUBJECT"]
s.sendall(("PUB %s 1\r\nx\r\n" % foreign).encode())
s.sendall(b"PING\r\n")
print("DENIED_PUB " + readline(f))
readline(f)

wild = os.environ["WILD_SUBJECT"]
s.sendall(("SUB %s 2\r\n" % wild).encode())
s.sendall(b"PING\r\n")
print("DENIED_SUB " + readline(f))
readline(f)
s.close()

s2, f2 = open_session(user, "wrong-" + password)
print("WRONG_PASS " + readline(f2))
s2.close()

try:
    socket.create_connection(("1.1.1.1", 443), timeout=3)
    print("egress=CONNECTED")
except Exception as e:
    print("egress=FAIL %s: %s" % (type(e).__name__, e))
"#;

/// Panic-safe cleanup for everything the spike creates, mirroring the
/// launcher's teardown guard: the explicit teardown and a panic mid-scenario
/// take exactly one path — this Drop. Removals are scoped to the spike's
/// exact names and to containers carrying this environment's label (the
/// same selection `destroy_env` uses); nothing is ever pruned globally.
struct SpikeGuard {
    /// The deployment's environment id, once created.
    env_id: Option<Uuid>,
    /// The environment network name.
    env_network: Option<String>,
    /// The workspace volume name.
    workspace_volume: Option<String>,
    /// The bus network name.
    bus_network: Option<String>,
    /// The platform-infra containers (NATS), by exact name.
    infra_containers: Vec<String>,
}

impl SpikeGuard {
    /// A guard holding nothing yet.
    fn new() -> Self {
        SpikeGuard {
            env_id: None,
            env_network: None,
            workspace_volume: None,
            bus_network: None,
            infra_containers: Vec::new(),
        }
    }

    /// Tears everything down; the cleanup itself runs in the Drop guard, so
    /// the explicit teardown and a panic take one path.
    async fn teardown(self) -> TestResult<()> {
        drop(self);
        Ok(())
    }
}

impl Drop for SpikeGuard {
    fn drop(&mut self) {
        let infra = std::mem::take(&mut self.infra_containers);
        let env_id = self.env_id;
        let networks: Vec<String> = [self.env_network.take(), self.bus_network.take()]
            .into_iter()
            .flatten()
            .collect();
        let volume = self.workspace_volume.take();
        if infra.is_empty() && env_id.is_none() && networks.is_empty() && volume.is_none() {
            return;
        }
        // Drop cannot await: a dedicated thread runs its own runtime and
        // this thread joins it, so the resources are gone before the guard
        // is (the launcher teardown pattern).
        let done = std::thread::spawn(move || {
            let docker = match bollard::Docker::connect_with_defaults() {
                Ok(docker) => docker,
                Err(e) => {
                    eprintln!("reaching the container engine for the spike cleanup failed: {e}");
                    return;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the spike-cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                for name in &infra {
                    remove_container_best_effort(&docker, name).await;
                }
                if let Some(env_id) = env_id {
                    let mut filters = HashMap::new();
                    filters.insert("label", vec![isolation::LABEL_MANAGED.to_string()]);
                    let options =
                        bollard::query_parameters::ListContainersOptionsBuilder::default()
                            .all(true)
                            .filters(&filters)
                            .build();
                    if let Ok(containers) = docker.list_containers(Some(options)).await {
                        for summary in containers {
                            let labels = summary.labels.clone().unwrap_or_default();
                            if labels.get(isolation::LABEL_ENV) != Some(&env_id.to_string()) {
                                continue;
                            }
                            if let Some(name) = summary
                                .names
                                .as_ref()
                                .and_then(|names| names.first())
                                .map(|name| name.trim_start_matches('/').to_string())
                            {
                                remove_container_best_effort(&docker, &name).await;
                            }
                        }
                    }
                }
                for network in &networks {
                    let _ = docker.remove_network(network).await;
                }
                if let Some(volume) = &volume {
                    let _ = docker
                        .remove_volume(
                            volume,
                            None::<bollard::query_parameters::RemoveVolumeOptions>,
                        )
                        .await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the spike cleanup thread failed");
        }
    }
}

/// Removes one container by exact name, best effort.
async fn remove_container_best_effort(docker: &bollard::Docker, name: &str) {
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

/// Pulls an image if the engine does not have it.
async fn ensure_image(docker: &bollard::Docker, image: &str) -> TestResult<()> {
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
    Ok(())
}

/// Creates one engine-enforced no-egress network, labeled as test infra
/// (`managed=false`: neither `destroy_env` nor the sweep owns it).
async fn create_internal_network(docker: &bollard::Docker, name: &str) -> TestResult<()> {
    docker
        .create_network(bollard::models::NetworkCreateRequest {
            name: name.to_string(),
            internal: Some(true),
            labels: Some([(isolation::LABEL_MANAGED.to_string(), "false".to_string())].into()),
            ..bollard::models::NetworkCreateRequest::default()
        })
        .await
        .map_err(|e| format!("creating the network {name} failed: {e}"))?;
    Ok(())
}

/// The NATS server configuration for one deployment: a single user, whose
/// publish and subscribe rights are the deployment's own subject prefix
/// (plus `_INBOX.>`, the request-reply capability ADR-0016 documents).
fn nats_config(allowed_prefix: &str, user: &str, password: &str) -> String {
    format!(
        "port: 4222\n\
         authorization {{\n\
         \ttimeout: 2\n\
         \tusers: [\n\
         \t\t{{user: \"{user}\", password: \"{password}\", permissions: {{\n\
         \t\t\tpublish: {{allow: [\"{allowed_prefix}\", \"_INBOX.>\"]}},\n\
         \t\t\tsubscribe: {{allow: [\"{allowed_prefix}\", \"_INBOX.>\"]}}\n\
         \t\t}}}}\n\
         \t]\n\
         }}\n"
    )
}

/// Starts the real NATS server on the bus network only: no published port,
/// so nothing off the bus can reach it — the host included. The scratch
/// image has no shell, so the generated config is uploaded as a tar through
/// the engine's archive API (the `copy_in` pattern) into the created
/// container before it starts.
async fn start_nats(
    docker: &bollard::Docker,
    name: &str,
    bus_network: &str,
    config: &str,
) -> TestResult<()> {
    let endpoint = bollard::models::EndpointSettings {
        aliases: Some(vec!["nats".into()]),
        ..bollard::models::EndpointSettings::default()
    };
    let mut endpoints = HashMap::new();
    endpoints.insert(bus_network.to_string(), endpoint);
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some(NATS_IMAGE.into()),
                cmd: Some(vec!["--config".into(), "/nats.conf".into()]),
                labels: Some([(isolation::LABEL_MANAGED.to_string(), "false".to_string())].into()),
                networking_config: Some(bollard::models::NetworkingConfig {
                    endpoints_config: Some(endpoints),
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the NATS container failed: {e}"))?;
    // the image is scratch-based (no shell): the daemon extracts the
    // uploaded archive, so the config lands without any in-container tool
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(config.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, "nats.conf", config.as_bytes())?;
    let archive = builder.into_inner()?;
    docker
        .upload_to_container(
            name,
            Some(
                bollard::query_parameters::UploadToContainerOptionsBuilder::default()
                    .path("/")
                    .build(),
            ),
            bollard::body_full(bytes::Bytes::from(archive)),
        )
        .await
        .map_err(|e| format!("uploading the NATS config failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the NATS container failed: {e}"))?;
    Ok(())
}

/// Starts the stand-in bridge: the toolset image running a throwaway TCP
/// listener, inside the full isolation envelope, attached to BOTH the
/// environment network (alias `bridge`, the agent-facing side) and the bus
/// network (the NATS side), and labeled as part of the deployment group so
/// the production `destroy_env` sweeps it.
async fn start_bridge(
    docker: &bollard::Docker,
    name: &str,
    env_network: &str,
    bus_network: &str,
    env_id: Uuid,
    creator: Uuid,
    env: Vec<String>,
) -> TestResult<()> {
    let env_endpoint = bollard::models::EndpointSettings {
        aliases: Some(vec!["bridge".into()]),
        ..bollard::models::EndpointSettings::default()
    };
    let mut endpoints = HashMap::new();
    endpoints.insert(env_network.to_string(), env_endpoint);
    endpoints.insert(
        bus_network.to_string(),
        bollard::models::EndpointSettings::default(),
    );
    let host_config = isolation::envelope(&ResourceLimits {
        cpus: 1.0,
        memory_mb: 256,
        pids: 128,
    });
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some(PYTHON_UV.image.into()),
                cmd: Some(vec![
                    "python3".into(),
                    "-m".into(),
                    "http.server".into(),
                    BRIDGE_PORT.into(),
                ]),
                env: Some(env),
                user: Some(BRIDGE_USER.into()),
                labels: Some(isolation::env_labels(
                    env_id,
                    "sidecar-spike",
                    "sidecar-tests",
                    creator,
                    chrono::Utc::now(),
                    "bridge",
                )),
                host_config: Some(host_config),
                networking_config: Some(bollard::models::NetworkingConfig {
                    endpoints_config: Some(endpoints),
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the bridge container failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the bridge container failed: {e}"))?;
    Ok(())
}

/// Inspects one container, naming the failure.
async fn inspect_container(
    docker: &bollard::Docker,
    name: &str,
) -> TestResult<bollard::models::ContainerInspectResponse> {
    Ok(docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting {name} failed: {e}"))?)
}

/// The sorted names of the networks one inspected container is attached to.
fn attached_networks(inspect: &bollard::models::ContainerInspectResponse) -> Vec<String> {
    let mut names: Vec<String> = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.clone())
        .map(|networks| networks.into_keys().collect())
        .unwrap_or_default();
    names.sort();
    names
}

/// Runs a command in a container and collects its outcome.
async fn exec(
    orchestrator: &Orchestrator,
    container: &str,
    cmd: Vec<String>,
) -> TestResult<aioverload_sandbox::exec::ExecOutcome> {
    orchestrator.exec().run_collect(container, cmd).await
}

/// Runs a command in a container that has no `/workspace`: `run_collect`
/// anchors every command in the workspace, which the bridge deliberately
/// does not mount — its probes go through the streaming exec API with no
/// working directory, collected the same way.
async fn exec_unanchored(
    orchestrator: &Orchestrator,
    container: &str,
    cmd: Vec<String>,
) -> TestResult<aioverload_sandbox::exec::ExecOutcome> {
    use aioverload_sandbox::exec::ExecEvent;

    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let runner = orchestrator.exec().clone();
    let name = container.to_string();
    let handle = tokio::spawn(async move { runner.run(&name, cmd, None, tx).await });
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    while let Some(event) = rx.recv().await {
        match event {
            ExecEvent::Stdout { text } => stdout.extend_from_slice(text.as_bytes()),
            ExecEvent::Stderr { text } => stderr.extend_from_slice(text.as_bytes()),
            ExecEvent::Exit { code } => exit_code = Some(code),
        }
    }
    handle
        .await
        .map_err(|e| format!("the exec task failed: {e}"))??;
    Ok(aioverload_sandbox::exec::ExecOutcome {
        exit_code: exit_code.unwrap_or(-1),
        stdout,
        stderr,
    })
}

/// Collects one container's logs (stdout + stderr) as text.
async fn container_logs(docker: &bollard::Docker, name: &str) -> TestResult<String> {
    let mut stream = docker.logs(
        name,
        Some(
            bollard::query_parameters::LogsOptionsBuilder::default()
                .stdout(true)
                .stderr(true)
                .build(),
        ),
    );
    let mut text = String::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("reading the logs of {name} failed: {e}"))?;
        match chunk {
            bollard::container::LogOutput::StdOut { message }
            | bollard::container::LogOutput::StdErr { message }
            | bollard::container::LogOutput::StdIn { message }
            | bollard::container::LogOutput::Console { message } => {
                text.push_str(&String::from_utf8_lossy(&message));
            }
        }
    }
    Ok(text)
}

/// Asserts one probe line reports a real connection failure.
fn assert_probe_failed(stdout: &str, who: &str, probe: &str) {
    let line = stdout
        .lines()
        .find(|line| line.starts_with(&format!("{probe}=")))
        .unwrap_or_else(|| panic!("the {who} probe answered no `{probe}` line: {stdout}"));
    assert!(
        line.contains("=FAIL"),
        "the {who} `{probe}` probe must fail, got: {line}"
    );
    assert!(
        !line.contains("CONNECTED"),
        "the {who} `{probe}` probe must never connect, got: {line}"
    );
}

/// Asserts a container is gone from the engine.
async fn assert_container_gone(docker: &bollard::Docker, name: &str) -> TestResult<()> {
    let err = docker
        .inspect_container(name, None)
        .await
        .expect_err(&format!("{name} must be gone"));
    let message = err.to_string().to_lowercase();
    assert!(
        message.contains("not found") || message.contains("no such"),
        "inspecting the removed {name} says it is gone: {message}"
    );
    Ok(())
}

/// The spike: one deployment (agent + bridge), one NATS, and every
/// ADR-0015 network/credential/cleanup constraint asserted for real.
#[tokio::test]
async fn the_sidecar_topology_controls_the_nats_path() -> TestResult<()> {
    let orchestrator =
        Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
    let docker = orchestrator.docker().clone();
    let mut guard = SpikeGuard::new();

    // --- the deployment: a real environment through the real orchestrator --
    let creator = Uuid::now_v7();
    let record = orchestrator
        .create_env(
            &Manifest {
                name: "sidecar-spike".into(),
                owner: "sidecar-tests".into(),
                toolsets: vec!["python-uv".into()],
                toolset_env: Default::default(),
                services: vec![],
                limits: ResourceLimits {
                    cpus: 1.0,
                    memory_mb: 512,
                    pids: 256,
                },
                network: NetworkPolicy::default(),
                bridge: None,
            },
            creator,
        )
        .await?;
    let env_id = record.env_id;
    let hex = env_id.simple().to_string();
    let agent = record.primary_container.clone();
    let env_network = record.network.name.clone();
    let workspace_volume = record.workspace_volume.clone();
    guard.env_id = Some(env_id);
    guard.env_network = Some(env_network.clone());
    guard.workspace_volume = Some(workspace_volume.clone());
    assert!(
        record.network.internal,
        "the environment network has no egress"
    );

    // --- the bus: one internal network the agent never joins ---------------
    let bus_network = format!("aioverload-bus-{hex}");
    // names are registered before creation: a mid-setup failure unwinds
    // through the guard, which removes whatever exists by then
    guard.bus_network = Some(bus_network.clone());
    create_internal_network(&docker, &bus_network).await?;

    // --- the scoped credentials and the real NATS --------------------------
    let bridge_user = format!("bridge-{}", &hex[..12]);
    let bridge_password: String = rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let allowed_prefix = format!("sandbox.v0.env.{env_id}.>");
    let deploy_subject = format!("sandbox.v0.env.{env_id}.cmd.message");
    let foreign_subject = format!("sandbox.v0.env.{}.cmd.exec", Uuid::now_v7());
    let wild_subject = "sandbox.v0.env.>".to_string();
    ensure_image(&docker, NATS_IMAGE).await?;
    let nats = format!("aioverload-nats-{hex}");
    guard.infra_containers.push(nats.clone());
    start_nats(
        &docker,
        &nats,
        &bus_network,
        &nats_config(&allowed_prefix, &bridge_user, &bridge_password),
    )
    .await?;

    // --- the bridge: both networks, the only credential holder -------------
    let bridge = format!("aioverload-bridge-{hex}");
    start_bridge(
        &docker,
        &bridge,
        &env_network,
        &bus_network,
        env_id,
        creator,
        vec![
            format!("NATS_URL=nats://{bridge_user}:{bridge_password}@nats:4222"),
            format!("DEPLOY_SUBJECT={deploy_subject}"),
            format!("FOREIGN_SUBJECT={foreign_subject}"),
            format!("WILD_SUBJECT={wild_subject}"),
        ],
    )
    .await?;

    // --- phase A: the topology, read back from the engine ------------------
    let agent_inspect = inspect_container(&docker, &agent).await?;
    let bridge_inspect = inspect_container(&docker, &bridge).await?;
    let nats_inspect = inspect_container(&docker, &nats).await?;
    assert_eq!(
        attached_networks(&agent_inspect),
        vec![env_network.clone()],
        "the agent sits on the environment network and nothing else"
    );
    let mut expected_bridge_networks = vec![bus_network.clone(), env_network.clone()];
    expected_bridge_networks.sort();
    assert_eq!(
        attached_networks(&bridge_inspect),
        expected_bridge_networks,
        "the bridge is the only container attached to both networks"
    );
    assert_eq!(
        attached_networks(&nats_inspect),
        vec![bus_network.clone()],
        "NATS is reachable on the bus only"
    );
    let bus_internal = docker
        .inspect_network(
            &bus_network,
            Some(bollard::query_parameters::InspectNetworkOptionsBuilder::default().build()),
        )
        .await?
        .internal;
    assert_eq!(
        bus_internal,
        Some(true),
        "the bus network has no egress either"
    );
    for (what, inspect) in [("agent", &agent_inspect), ("bridge", &bridge_inspect)] {
        let host_config = inspect
            .host_config
            .clone()
            .ok_or_else(|| format!("{what}: no host config on inspect"))?;
        isolation::verify(&host_config, PYTHON_UV.user, &[]).map_err(|e| format!("{what}: {e}"))?;
        let binds = host_config.binds.clone().unwrap_or_default();
        assert!(
            binds.iter().all(|bind| !bind.contains("docker.sock")),
            "{what}: no container may carry the engine socket: {binds:?}"
        );
    }
    let agent_binds = agent_inspect
        .host_config
        .as_ref()
        .and_then(|host| host.binds.clone())
        .unwrap_or_default();
    assert_eq!(
        agent_binds.len(),
        1,
        "the agent's only mount beyond tmpfs is the workspace: {agent_binds:?}"
    );
    let bridge_binds = bridge_inspect
        .host_config
        .as_ref()
        .and_then(|host| host.binds.clone())
        .unwrap_or_default();
    assert!(
        bridge_binds.is_empty(),
        "the bridge never mounts the agent's workspace: {bridge_binds:?}"
    );
    let agent_env = agent_inspect
        .config
        .as_ref()
        .and_then(|config| config.env.clone())
        .unwrap_or_default();
    assert!(
        agent_env
            .iter()
            .all(|line| !line.contains("NATS") && !line.contains(&bridge_password)),
        "the agent's container environment carries no bridge credential: {agent_env:?}"
    );
    let bridge_env = bridge_inspect
        .config
        .as_ref()
        .and_then(|config| config.env.clone())
        .unwrap_or_default();
    assert!(
        bridge_env
            .iter()
            .any(|line| line.contains("NATS_URL") && line.contains(&bridge_user)),
        "positive control: the bridge does hold the credential: {bridge_env:?}"
    );
    let nats_ip = nats_inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.clone())
        .and_then(|networks| networks.get(&bus_network).cloned())
        .and_then(|endpoint| endpoint.ip_address)
        .filter(|ip| !ip.is_empty())
        .ok_or("the NATS container has no address on the bus network")?;

    // --- phase B: the agent's network world --------------------------------
    let probe = exec(
        &orchestrator,
        &agent,
        vec!["python3".into(), "-c".into(), AGENT_PROBE.into(), nats_ip],
    )
    .await?;
    assert_eq!(
        probe.exit_code,
        0,
        "the agent probe itself ran: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let stdout = String::from_utf8_lossy(&probe.stdout);
    assert_probe_failed(&stdout, "agent", "nats-name");
    assert_probe_failed(&stdout, "agent", "nats-ip");
    assert_probe_failed(&stdout, "agent", "egress");
    let nats_ip_line = stdout
        .lines()
        .find(|line| line.starts_with("nats-ip="))
        .unwrap_or_default()
        .to_lowercase();
    assert!(
        nats_ip_line.contains("unreachable")
            || nats_ip_line.contains("timed out")
            || nats_ip_line.contains("timeout"),
        "the bus address is unroutable from the agent's network: {nats_ip_line}"
    );
    assert!(
        stdout.contains("bridge=CONNECTED"),
        "the one reachable peer is the bridge (the ADR-0015 agent path): {stdout}"
    );

    // --- phase C: no bridge credential anywhere the agent can see ----------
    let agent_env_out = exec(&orchestrator, &agent, vec!["env".into()]).await?;
    let agent_env_text = String::from_utf8_lossy(&agent_env_out.stdout);
    assert!(
        !agent_env_text.contains("NATS")
            && !agent_env_text.contains(&bridge_user)
            && !agent_env_text.contains(&bridge_password),
        "no credential in the agent's process environment: {agent_env_text}"
    );
    let bridge_env_out = exec_unanchored(&orchestrator, &bridge, vec!["env".into()]).await?;
    assert_eq!(
        bridge_env_out.exit_code,
        0,
        "env runs in the bridge: {}",
        String::from_utf8_lossy(&bridge_env_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bridge_env_out.stdout).contains(&bridge_password),
        "positive control: the same probe finds the credential in the bridge"
    );
    // a known non-secret marker proves the grep probe really searches the
    // agent's filesystem (grep exists, the directories are scanned) before
    // the credential's absence is asserted on the same probe
    let marker_write = exec(
        &orchestrator,
        &agent,
        vec![
            "sh".into(),
            "-c".into(),
            "echo spike-grep-marker > /workspace/grep-marker.txt".into(),
        ],
    )
    .await?;
    assert_eq!(
        marker_write.exit_code,
        0,
        "the marker lands in the agent's workspace: {}",
        String::from_utf8_lossy(&marker_write.stderr)
    );
    let control = exec(
        &orchestrator,
        &agent,
        vec![
            "sh".into(),
            "-c".into(),
            "grep -rF 'spike-grep-marker' /workspace /tmp".into(),
        ],
    )
    .await?;
    assert_eq!(
        control.exit_code,
        0,
        "the grep probe works — grep exists and searches the agent's files: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    assert!(
        String::from_utf8_lossy(&control.stdout).contains("spike-grep-marker"),
        "positive control: grep finds the known marker: {}",
        String::from_utf8_lossy(&control.stdout)
    );
    let grep = exec(
        &orchestrator,
        &agent,
        vec![
            "sh".into(),
            "-c".into(),
            format!("grep -rF '{bridge_password}' /workspace /tmp"),
        ],
    )
    .await?;
    assert_eq!(
        grep.exit_code,
        1,
        "no file the agent can read carries the credential (exit 1 is `no match`, \
         not a grep error): {}",
        String::from_utf8_lossy(&grep.stderr)
    );
    let secrets = exec(
        &orchestrator,
        &agent,
        vec!["ls".into(), "/run/secrets".into()],
    )
    .await?;
    assert_ne!(secrets.exit_code, 0, "the agent has no secrets mount");
    let marker = exec(
        &orchestrator,
        &agent,
        vec![
            "sh".into(),
            "-c".into(),
            "echo agent-log-marker > /proc/1/fd/2".into(),
        ],
    )
    .await?;
    assert_eq!(
        marker.exit_code, 0,
        "the log marker lands in the agent's log"
    );
    let agent_logs = container_logs(&docker, &agent).await?;
    assert!(
        agent_logs.contains("agent-log-marker"),
        "positive control: the agent's log is really captured"
    );
    assert!(
        !agent_logs.contains(&bridge_password)
            && !agent_logs.contains("NATS_URL")
            && !agent_logs.contains(&bridge_user),
        "no bridge credential in the agent's log: {agent_logs}"
    );

    // --- phase D: the bridge's scoped NATS path ----------------------------
    let nats_probe = exec_unanchored(
        &orchestrator,
        &bridge,
        vec!["python3".into(), "-c".into(), BRIDGE_PROBE.into()],
    )
    .await?;
    let nats_stdout = String::from_utf8_lossy(&nats_probe.stdout);
    assert_eq!(
        nats_probe.exit_code,
        0,
        "the bridge probe ran to completion: {nats_stdout} {}",
        String::from_utf8_lossy(&nats_probe.stderr)
    );
    assert!(
        nats_stdout.contains("AUTH_OK"),
        "the scoped credentials authenticate against the real NATS: {nats_stdout}"
    );
    assert!(
        nats_stdout.contains("ALLOWED_LOOPBACK_OK"),
        "publish and subscribe work on the deployment's own subject: {nats_stdout}"
    );
    let denied_pub = nats_stdout
        .lines()
        .find(|line| line.starts_with("DENIED_PUB"))
        .unwrap_or_default();
    assert!(
        denied_pub.contains("Permissions Violation for Publish")
            && denied_pub.contains(&foreign_subject),
        "publishing on another deployment's subject is refused by name: {denied_pub}"
    );
    let denied_sub = nats_stdout
        .lines()
        .find(|line| line.starts_with("DENIED_SUB"))
        .unwrap_or_default();
    assert!(
        denied_sub.contains("Permissions Violation for Subscription")
            && denied_sub.contains(&wild_subject),
        "subscribing beyond the deployment's subject is refused by name: {denied_sub}"
    );
    let wrong_pass = nats_stdout
        .lines()
        .find(|line| line.starts_with("WRONG_PASS"))
        .unwrap_or_default();
    assert!(
        wrong_pass.contains("Authorization Violation"),
        "the credential itself is enforced: {wrong_pass}"
    );
    assert_probe_failed(&nats_stdout, "bridge", "egress");

    // --- phase E: the control plane destroys the group, bridge stopped -----
    docker
        .stop_container(&bridge, None)
        .await
        .map_err(|e| format!("stopping the bridge failed: {e}"))?;
    let stopped = inspect_container(&docker, &bridge).await?;
    assert_eq!(
        stopped.state.as_ref().and_then(|state| state.running),
        Some(false),
        "the bridge is down before the destroy"
    );
    let alive = exec(&orchestrator, &agent, vec!["true".into()]).await?;
    assert_eq!(
        alive.exit_code, 0,
        "the agent outlives its bridge — the deployment group is not the bridge"
    );
    orchestrator.destroy_env(env_id).await?;
    assert_container_gone(&docker, &agent).await?;
    assert_container_gone(&docker, &bridge).await?;
    let networks = docker
        .list_networks(Some(
            bollard::query_parameters::ListNetworksOptionsBuilder::default().build(),
        ))
        .await?;
    assert!(
        networks
            .iter()
            .all(|network| network.name.as_deref() != Some(env_network.as_str())),
        "the environment network is gone with the deployment"
    );
    let volume_err = docker
        .inspect_volume(&workspace_volume)
        .await
        .expect_err("the workspace volume must be gone");
    assert!(
        volume_err.to_string().to_lowercase().contains("no such"),
        "the workspace volume is gone: {volume_err}"
    );
    let nats_after = inspect_container(&docker, &nats).await?;
    assert_eq!(
        nats_after.state.as_ref().and_then(|state| state.running),
        Some(true),
        "the platform NATS survives the deployment teardown"
    );

    // --- teardown and exact zero-residue proof -----------------------------
    guard.teardown().await?;
    let containers = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::default()
                .all(true)
                .build(),
        ))
        .await?;
    let ours = [agent.as_str(), bridge.as_str(), nats.as_str()];
    assert!(
        containers.iter().all(|summary| {
            summary.names.as_ref().is_none_or(|names| {
                names
                    .iter()
                    .all(|name| !ours.contains(&name.trim_start_matches('/')))
            })
        }),
        "no container of the spike survives: {ours:?}"
    );
    let networks = docker
        .list_networks(Some(
            bollard::query_parameters::ListNetworksOptionsBuilder::default().build(),
        ))
        .await?;
    assert!(
        networks.iter().all(|network| {
            network.name.as_deref() != Some(env_network.as_str())
                && network.name.as_deref() != Some(bus_network.as_str())
        }),
        "no network of the spike survives"
    );
    let volumes = docker
        .list_volumes(None::<bollard::query_parameters::ListVolumesOptions>)
        .await?;
    assert!(
        volumes
            .volumes
            .unwrap_or_default()
            .iter()
            .all(|volume| volume.name != workspace_volume),
        "no volume of the spike survives"
    );
    Ok(())
}
