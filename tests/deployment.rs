//! The ADR-0019 deployment group, realized by the production orchestrator:
//! a manifest carrying a bridge spec becomes one agent environment plus one
//! bridge container on two engine-enforced internal networks — proven on
//! the real engine, through the real `create_env` / `destroy_env`.
//!
//! The bridge container here is the toolset image running a throwaway TCP
//! listener, standing in for the future `aioverload-bridge` binary (the
//! sidecar lane) — exactly the spike's stand-in, but realized by the
//! orchestrator from the manifest's bridge spec instead of driven through
//! bollard by hand. What is asserted, per the lane's brief:
//!
//! - the group: one bridge, attached to the environment network (alias
//!   `bridge`) and to the per-deployment internal bus network, labeled into
//!   the group; the agent on the environment network alone;
//! - the agent's isolation: no route to NATS (by name or by bus address),
//!   no egress, no credential in its environment, files or logs — every
//!   absence proven against a positive control;
//! - the bridge's path: the spec's env really lands in the bridge container
//!   (its scoped credential authenticates against a real NATS on the bus,
//!   foreign subjects are refused by name);
//! - two groups side by side are network-isolated, and destroying one
//!   leaves the other fully working;
//! - teardown: the production `destroy_env` removes the whole group —
//!   stopped bridge and bus network included — leaving zero residue.
//!
//! No real secret appears anywhere: the credentials are generated,
//! test-only values on a throwaway NATS.

use std::collections::BTreeMap;
use std::collections::HashMap;

use aioverload_sandbox::isolation;
use aioverload_sandbox::manifest::{BridgeSpec, Manifest, NetworkPolicy, ResourceLimits};
use aioverload_sandbox::orchestrator::{BRIDGE_ALIAS, Orchestrator};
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

/// The agent-side network probe: every connection it attempts is printed as
/// `<name>=CONNECTED` or `<name>=FAIL <error>`, so the assertions read real
/// engine errors, never inferred ones. `argv[1]` is the NATS container's
/// address on this group's bus network; `argv[2..]` are extra
/// `name=host:port` targets (a peer group's addresses, in the two-group
/// test).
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
for spec in sys.argv[2:]:
    name, _, hostport = spec.partition("=")
    host, _, port = hostport.rpartition(":")
    print("%s=%s" % (name, probe(host, int(port))))
"#;

/// The bridge-side NATS probe: a minimal raw-socket NATS client, so the
/// server's own `-ERR` lines are read and asserted verbatim. Credentials and
/// subjects come from the bridge container's environment — exactly what the
/// bridge spec injected. Proves: the spec's env landed in the bridge
/// container, the scoped credentials authenticate on the bus, the
/// deployment subject round-trips, a foreign deployment's subject and a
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
    s.sendall(('CONNECT {"user":"%s","pass":"%s","verbose":false,"name":"deployment-test"}\r\nPING\r\n' % (u, p)).encode())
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

/// The plain cross-network probe: `name=host:port` targets from argv,
/// printed as `<name>=CONNECTED` or `<name>=FAIL <error>`. Runs in a bridge
/// container to prove the buses of two groups do not route to each other.
const CROSS_PROBE: &str = r#"
import socket, sys

def probe(host, port):
    try:
        socket.create_connection((host, port), timeout=3)
        return "CONNECTED"
    except Exception as e:
        return "FAIL %s: %s" % (type(e).__name__, e)

for spec in sys.argv[1:]:
    name, _, hostport = spec.partition("=")
    host, _, port = hostport.rpartition(":")
    print("%s=%s" % (name, probe(host, int(port))))
"#;

/// Panic-safe cleanup, mirroring the sidecar spike's guard: the explicit
/// teardown and a panic mid-scenario take exactly one path — this Drop.
/// Removals are scoped to the test's exact names and to containers carrying
/// this environment's label (the same selection `destroy_env` uses);
/// nothing is ever pruned globally.
struct GroupGuard {
    /// The groups' environment ids, once created.
    env_ids: Vec<Uuid>,
    /// The platform-infra containers (NATS), by exact name.
    infra_containers: Vec<String>,
    /// The networks to remove if they survive their group.
    networks: Vec<String>,
    /// The volumes to remove if they survive their group.
    volumes: Vec<String>,
}

impl GroupGuard {
    /// A guard holding nothing yet.
    fn new() -> Self {
        GroupGuard {
            env_ids: Vec::new(),
            infra_containers: Vec::new(),
            networks: Vec::new(),
            volumes: Vec::new(),
        }
    }

    /// Tears everything down; the cleanup itself runs in the Drop guard, so
    /// the explicit teardown and a panic take one path.
    async fn teardown(self) -> TestResult<()> {
        drop(self);
        Ok(())
    }
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        let infra = std::mem::take(&mut self.infra_containers);
        let env_ids = std::mem::take(&mut self.env_ids);
        let networks = std::mem::take(&mut self.networks);
        let volumes = std::mem::take(&mut self.volumes);
        if infra.is_empty() && env_ids.is_empty() && networks.is_empty() && volumes.is_empty() {
            return;
        }
        // Drop cannot await: a dedicated thread runs its own runtime and
        // this thread joins it, so the resources are gone before the guard
        // is (the launcher teardown pattern).
        let done = std::thread::spawn(move || {
            let docker = match bollard::Docker::connect_with_defaults() {
                Ok(docker) => docker,
                Err(e) => {
                    eprintln!("reaching the container engine for the group cleanup failed: {e}");
                    return;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the group-cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                for name in &infra {
                    remove_container_best_effort(&docker, name).await;
                }
                for env_id in &env_ids {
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
                for volume in &volumes {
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
            eprintln!("the group cleanup thread failed");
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

/// Starts the real NATS server on one group's bus network only: no
/// published port, so nothing off the bus can reach it — the host included.
/// The scratch image has no shell, so the generated config is uploaded as a
/// tar through the engine's archive API into the created container before
/// it starts.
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

/// One group's bridge spec: the toolset image running the stand-in
/// listener, with the deployment's (test-only) credentials in its env —
/// exactly the shape the launcher will compose for a real bridge.
fn bridge_spec(user: &str, password: &str, env_id: Uuid) -> BridgeSpec {
    BridgeSpec {
        image: PYTHON_UV.image.into(),
        command: vec![
            "python3".into(),
            "-m".into(),
            "http.server".into(),
            BRIDGE_PORT.into(),
        ],
        env: BTreeMap::from([
            (
                "NATS_URL".to_string(),
                format!("nats://{user}:{password}@nats:4222"),
            ),
            (
                "DEPLOY_SUBJECT".to_string(),
                format!("sandbox.v0.env.{env_id}.cmd.message"),
            ),
            (
                "FOREIGN_SUBJECT".to_string(),
                format!("sandbox.v0.env.{}.cmd.exec", Uuid::now_v7()),
            ),
            ("WILD_SUBJECT".to_string(), "sandbox.v0.env.>".to_string()),
        ]),
    }
}

/// One group's manifest: a python agent plus the bridge spec.
fn group_manifest(name: &str, bridge: BridgeSpec) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "deployment-tests".into(),
        toolsets: vec!["python-uv".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 512,
            pids: 256,
        },
        network: NetworkPolicy::default(),
        bridge: Some(bridge),
    }
}

/// A generated, test-only credential pair for one group.
fn test_credential(hex: &str) -> (String, String) {
    let user = format!("bridge-{}", &hex[..12]);
    let password: String = rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    (user, password)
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

/// The container's address on one network, when attached.
fn address_on(
    inspect: &bollard::models::ContainerInspectResponse,
    network: &str,
) -> TestResult<String> {
    inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.clone())
        .and_then(|networks| networks.get(network).cloned())
        .and_then(|endpoint| endpoint.ip_address)
        .filter(|ip| !ip.is_empty())
        .ok_or_else(|| format!("no address on the {network} network").into())
}

/// The name of the one container of this environment carrying this role
/// label (the bridge is found by label, never by a name the test would
/// have to reconstruct).
async fn container_of_role(
    docker: &bollard::Docker,
    env_id: Uuid,
    role: &str,
) -> TestResult<String> {
    let mut filters = HashMap::new();
    filters.insert("label", vec![isolation::LABEL_MANAGED.to_string()]);
    let options = bollard::query_parameters::ListContainersOptionsBuilder::default()
        .all(true)
        .filters(&filters)
        .build();
    let containers = docker.list_containers(Some(options)).await?;
    for summary in containers {
        let labels = summary.labels.clone().unwrap_or_default();
        if labels.get(isolation::LABEL_ENV) == Some(&env_id.to_string())
            && labels.get(isolation::LABEL_ROLE).map(String::as_str) == Some(role)
            && let Some(name) = summary
                .names
                .as_ref()
                .and_then(|names| names.first())
                .map(|name| name.trim_start_matches('/').to_string())
        {
            return Ok(name);
        }
    }
    Err(format!("no `{role}` container in the group {env_id}").into())
}

/// Whether one network is engine-enforced internal.
async fn network_internal(docker: &bollard::Docker, name: &str) -> TestResult<bool> {
    Ok(docker
        .inspect_network(
            name,
            Some(bollard::query_parameters::InspectNetworkOptionsBuilder::default().build()),
        )
        .await?
        .internal
        .unwrap_or(false))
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

/// Asserts a network is gone from the engine.
async fn assert_network_gone(docker: &bollard::Docker, name: &str) -> TestResult<()> {
    let err = docker
        .inspect_network(
            name,
            Some(bollard::query_parameters::InspectNetworkOptionsBuilder::default().build()),
        )
        .await
        .expect_err(&format!("the network {name} must be gone"));
    let message = err.to_string().to_lowercase();
    assert!(
        message.contains("not found") || message.contains("no such"),
        "inspecting the removed network {name} says it is gone: {message}"
    );
    Ok(())
}

/// Asserts no container, network or volume of the test survives.
async fn assert_zero_residue(
    docker: &bollard::Docker,
    containers: &[&str],
    networks: &[&str],
    volumes: &[&str],
) -> TestResult<()> {
    let running = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::default()
                .all(true)
                .build(),
        ))
        .await?;
    assert!(
        running.iter().all(|summary| {
            summary.names.as_ref().is_none_or(|names| {
                names
                    .iter()
                    .all(|name| !containers.contains(&name.trim_start_matches('/')))
            })
        }),
        "no container of the test survives: {containers:?}"
    );
    let existing = docker
        .list_networks(Some(
            bollard::query_parameters::ListNetworksOptionsBuilder::default().build(),
        ))
        .await?;
    assert!(
        existing
            .iter()
            .all(|network| !networks.contains(&network.name.as_deref().unwrap_or_default())),
        "no network of the test survives: {networks:?}"
    );
    let existing = docker
        .list_volumes(None::<bollard::query_parameters::ListVolumesOptions>)
        .await?;
    assert!(
        existing
            .volumes
            .unwrap_or_default()
            .iter()
            .all(|volume| !volumes.contains(&volume.name.as_str())),
        "no volume of the test survives: {volumes:?}"
    );
    Ok(())
}

/// The one-group proof: the production `create_env` realizes the whole
/// ADR-0019 topology from the manifest's bridge spec, the agent is isolated
/// from the bus with positive controls, and the production `destroy_env`
/// sweeps the group — stopped bridge and bus network included.
#[tokio::test]
async fn the_group_is_realized_and_the_agent_isolated() -> TestResult<()> {
    let orchestrator =
        Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
    let docker = orchestrator.docker().clone();
    let mut guard = GroupGuard::new();

    // --- the group, realized by the production create path -----------------
    let env_id = Uuid::now_v7();
    let hex = env_id.simple().to_string();
    let (bridge_user, bridge_password) = test_credential(&hex);
    // the spec is composed before the env id exists on the engine, exactly
    // like the launcher's composition: the deployment subjects ride the
    // caller-chosen id
    let record = orchestrator
        .create_env_with_id(
            &group_manifest(
                "deploy-a",
                bridge_spec(&bridge_user, &bridge_password, env_id),
            ),
            Uuid::now_v7(),
            env_id,
        )
        .await?;
    let agent = record.primary_container.clone();
    let env_network = record.network.name.clone();
    let workspace_volume = record.workspace_volume.clone();
    let bus_network = orchestrator.bus_network_name(env_id);
    guard.env_ids.push(env_id);
    guard.networks.push(env_network.clone());
    guard.networks.push(bus_network.clone());
    guard.volumes.push(workspace_volume.clone());
    assert!(
        record.network.internal,
        "the environment network has no egress"
    );
    let bridge = container_of_role(&docker, env_id, isolation::ROLE_BRIDGE).await?;
    assert!(
        network_internal(&docker, &bus_network).await?,
        "the bus network has no egress either"
    );

    // --- the bus: one real NATS, scoped to this deployment's subjects ------
    ensure_image(&docker, NATS_IMAGE).await?;
    let nats = format!("aioverload-nats-{hex}");
    guard.infra_containers.push(nats.clone());
    let allowed_prefix = format!("sandbox.v0.env.{env_id}.>");
    start_nats(
        &docker,
        &nats,
        &bus_network,
        &nats_config(&allowed_prefix, &bridge_user, &bridge_password),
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
    // the bridge's alias on the environment network is the well-known one
    let aliases = bridge_inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.clone())
        .and_then(|networks| networks.get(&env_network).cloned())
        .and_then(|endpoint| endpoint.aliases)
        .unwrap_or_default();
    assert!(
        aliases.iter().any(|alias| alias == BRIDGE_ALIAS),
        "the agent dials the bridge at the well-known alias: {aliases:?}"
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
    let nats_ip = address_on(&nats_inspect, &bus_network)?;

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
        "the one reachable peer is the bridge (the ADR-0019 agent path): {stdout}"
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
    // agent's filesystem before the credential's absence is asserted on it
    let marker_write = exec(
        &orchestrator,
        &agent,
        vec![
            "sh".into(),
            "-c".into(),
            "echo deploy-grep-marker > /workspace/grep-marker.txt".into(),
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
            "grep -rF 'deploy-grep-marker' /workspace /tmp".into(),
        ],
    )
    .await?;
    assert_eq!(
        control.exit_code,
        0,
        "the grep probe works — grep exists and searches the agent's files: {}",
        String::from_utf8_lossy(&control.stderr)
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
        "the spec's env landed in the bridge and authenticates on the bus: {nats_stdout}"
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
        denied_pub.contains("Permissions Violation for Publish"),
        "publishing on another deployment's subject is refused by name: {denied_pub}"
    );
    let denied_sub = nats_stdout
        .lines()
        .find(|line| line.starts_with("DENIED_SUB"))
        .unwrap_or_default();
    assert!(
        denied_sub.contains("Permissions Violation for Subscription"),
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
    assert_network_gone(&docker, &env_network).await?;
    assert_network_gone(&docker, &bus_network).await?;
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
    assert_zero_residue(
        &docker,
        &[agent.as_str(), bridge.as_str(), nats.as_str()],
        &[env_network.as_str(), bus_network.as_str()],
        &[workspace_volume.as_str()],
    )
    .await?;
    Ok(())
}

/// The two-group proof: two deployments side by side share nothing — no
/// network, no route, no credential path — and destroying one leaves the
/// other fully working.
#[tokio::test]
async fn two_groups_are_isolated_and_independently_torn_down() -> TestResult<()> {
    let orchestrator =
        Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
    let docker = orchestrator.docker().clone();
    let mut guard = GroupGuard::new();

    // --- two groups, each with its own bus and NATS -------------------------
    let mut groups = Vec::new();
    for name in ["group-a", "group-b"] {
        let env_id = Uuid::now_v7();
        let hex = env_id.simple().to_string();
        let (user, password) = test_credential(&hex);
        let record = orchestrator
            .create_env_with_id(
                &group_manifest(name, bridge_spec(&user, &password, env_id)),
                Uuid::now_v7(),
                env_id,
            )
            .await?;
        let env_network = record.network.name.clone();
        let bus_network = orchestrator.bus_network_name(env_id);
        guard.env_ids.push(env_id);
        guard.networks.push(env_network.clone());
        guard.networks.push(bus_network.clone());
        guard.volumes.push(record.workspace_volume.clone());
        let nats = format!("aioverload-nats-{hex}");
        guard.infra_containers.push(nats.clone());
        ensure_image(&docker, NATS_IMAGE).await?;
        start_nats(
            &docker,
            &nats,
            &bus_network,
            &nats_config(&format!("sandbox.v0.env.{env_id}.>"), &user, &password),
        )
        .await?;
        groups.push((env_id, record, env_network, bus_network, nats));
    }
    let [
        (env_a, record_a, env_net_a, bus_a, nats_a),
        (env_b, record_b, env_net_b, bus_b, nats_b),
    ] = groups.try_into().map_err(|_| "two groups")?;
    let agent_a = record_a.primary_container.clone();
    let agent_b = record_b.primary_container.clone();
    let bridge_a = container_of_role(&docker, env_a, isolation::ROLE_BRIDGE).await?;
    let bridge_b = container_of_role(&docker, env_b, isolation::ROLE_BRIDGE).await?;

    // --- the network worlds are disjoint ------------------------------------
    let bridge_a_inspect = inspect_container(&docker, &bridge_a).await?;
    let bridge_b_inspect = inspect_container(&docker, &bridge_b).await?;
    let mut expected_a = vec![bus_a.clone(), env_net_a.clone()];
    expected_a.sort();
    assert_eq!(
        attached_networks(&bridge_a_inspect),
        expected_a,
        "group A's bridge sits on A's networks only"
    );
    let mut expected_b = vec![bus_b.clone(), env_net_b.clone()];
    expected_b.sort();
    assert_eq!(
        attached_networks(&bridge_b_inspect),
        expected_b,
        "group B's bridge sits on B's networks only"
    );
    let bridge_b_on_env_b = address_on(&bridge_b_inspect, &env_net_b)?;
    let nats_b_inspect = inspect_container(&docker, &nats_b).await?;
    let nats_b_ip = address_on(&nats_b_inspect, &bus_b)?;
    let nats_a_ip = address_on(&inspect_container(&docker, &nats_a).await?, &bus_a)?;

    // --- A cannot reach anything of B, by name or by address ----------------
    let probe = exec(
        &orchestrator,
        &agent_a,
        vec![
            "python3".into(),
            "-c".into(),
            AGENT_PROBE.into(),
            nats_a_ip.clone(),
            format!("peer-bridge={bridge_b_on_env_b}:{BRIDGE_PORT}"),
            format!("peer-nats={nats_b_ip}:4222"),
        ],
    )
    .await?;
    assert_eq!(
        probe.exit_code,
        0,
        "the agent probe itself ran: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let stdout = String::from_utf8_lossy(&probe.stdout);
    assert_probe_failed(&stdout, "agent A", "nats-name");
    assert_probe_failed(&stdout, "agent A", "nats-ip");
    assert_probe_failed(&stdout, "agent A", "peer-bridge");
    assert_probe_failed(&stdout, "agent A", "peer-nats");
    assert!(
        stdout.contains("bridge=CONNECTED"),
        "positive control: agent A reaches its own bridge: {stdout}"
    );

    // --- the buses do not route to each other --------------------------------
    // even the bridge — the one dual-homed container — has no path from its
    // bus to the other group's bus, so A's credential can never be
    // replayed against B's NATS
    let cross = exec_unanchored(
        &orchestrator,
        &bridge_a,
        vec![
            "python3".into(),
            "-c".into(),
            CROSS_PROBE.into(),
            format!("peer-nats={nats_b_ip}:4222"),
        ],
    )
    .await?;
    let cross_stdout = String::from_utf8_lossy(&cross.stdout);
    assert_probe_failed(&cross_stdout, "bridge A", "peer-nats");

    // --- positive control: B's own paths all work ----------------------------
    let probe_b = exec(
        &orchestrator,
        &agent_b,
        vec![
            "python3".into(),
            "-c".into(),
            AGENT_PROBE.into(),
            nats_b_ip.clone(),
        ],
    )
    .await?;
    let stdout_b = String::from_utf8_lossy(&probe_b.stdout);
    assert!(
        stdout_b.contains("bridge=CONNECTED"),
        "agent B reaches its own bridge: {stdout_b}"
    );
    assert_probe_failed(&stdout_b, "agent B", "nats-ip");
    let nats_probe_b = exec_unanchored(
        &orchestrator,
        &bridge_b,
        vec!["python3".into(), "-c".into(), BRIDGE_PROBE.into()],
    )
    .await?;
    assert!(
        String::from_utf8_lossy(&nats_probe_b.stdout).contains("AUTH_OK"),
        "B's bridge authenticates on B's bus with B's credential: {}",
        String::from_utf8_lossy(&nats_probe_b.stdout)
    );

    // --- destroying A leaves B fully working ---------------------------------
    orchestrator.destroy_env(env_a).await?;
    assert_container_gone(&docker, &agent_a).await?;
    assert_container_gone(&docker, &bridge_a).await?;
    assert_network_gone(&docker, &env_net_a).await?;
    assert_network_gone(&docker, &bus_a).await?;
    let alive_b = exec(&orchestrator, &agent_b, vec!["true".into()]).await?;
    assert_eq!(alive_b.exit_code, 0, "agent B outlives group A's teardown");
    let nats_probe_b = exec_unanchored(
        &orchestrator,
        &bridge_b,
        vec!["python3".into(), "-c".into(), BRIDGE_PROBE.into()],
    )
    .await?;
    assert!(
        String::from_utf8_lossy(&nats_probe_b.stdout).contains("AUTH_OK"),
        "B's bridge still authenticates after A is gone"
    );
    let nats_a_gone = inspect_container(&docker, &nats_a).await;
    assert!(
        nats_a_gone.is_ok(),
        "A's NATS is test infra — the guard removes it, not destroy_env"
    );

    // --- teardown and exact zero-residue proof -------------------------------
    orchestrator.destroy_env(env_b).await?;
    guard.teardown().await?;
    assert_zero_residue(
        &docker,
        &[
            agent_a.as_str(),
            agent_b.as_str(),
            bridge_a.as_str(),
            bridge_b.as_str(),
            nats_a.as_str(),
            nats_b.as_str(),
        ],
        &[
            env_net_a.as_str(),
            bus_a.as_str(),
            env_net_b.as_str(),
            bus_b.as_str(),
        ],
        &[
            record_a.workspace_volume.as_str(),
            record_b.workspace_volume.as_str(),
        ],
    )
    .await?;
    Ok(())
}
