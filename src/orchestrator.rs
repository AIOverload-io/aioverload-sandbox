//! The container orchestrator: manifests to isolated containers, through
//! bollard.
//!
//! [`Orchestrator::create_env`] turns a validated [`Manifest`] into one
//! environment: an internal (no-egress) network, a shared workspace volume,
//! one container per toolset, one per attached service — every container
//! carrying the full isolation envelope ([`crate::isolation`]). Creation is
//! two steps so the pure part is unit-testable without Docker:
//!
//! - [`Orchestrator::plan_env`] resolves the manifest against the catalogs,
//!   generates the service credentials, and builds every container
//!   configuration ([`EnvPlan`]);
//! - `create_env` materializes the plan against the engine: pull images,
//!   network, volume, a transient workspace-ownership bootstrap, containers,
//!   healthchecks, connection-info injection into the workspace, toolset
//!   setup commands.
//!
//! ## The deployment group (ADR-0019)
//!
//! A manifest carrying a [`crate::manifest::BridgeSpec`] realizes an agent
//! deployment group: one bridge container next to the environment, attached
//! to the environment network (under the well-known alias `bridge`, the only
//! address the agent dials) **and** to a second, per-deployment internal
//! network — the bus — that nothing else in the group joins. The agent
//! containers stay on the environment network alone: no route to the bus, no
//! DNS for it. Both networks are engine-enforced `internal`, and the bridge
//! carries the same isolation envelope as every other container. The whole
//! group — bridge and bus network included — is labeled into the
//! environment, so [`Orchestrator::destroy_env`] and the sweep reclaim it
//! exactly like the rest.
//!
//! ## Egress policy
//!
//! The default — and, in v0, the only implemented mode — is **no egress**: the
//! environment network is created `internal`, so the engine itself enforces
//! that nothing leaves. A manifest that lists `network.allowed_hosts` fails
//! loudly with a clear error instead of opening egress silently: selective
//! egress needs an allowlisting proxy sidecar, which the integration round
//! adds (see the README). Deny by default, never fail open.
//!
//! ## State
//!
//! The daemon keeps no state of its own: every environment resource carries
//! [`crate::isolation`] labels, so [`Orchestrator::list_envs`],
//! [`Orchestrator::inspect_env`] and [`Orchestrator::destroy_env`] rebuild
//! everything from the engine, and [`Orchestrator::gc_sweep`] garbage
//! collects abandoned environments by label.
//!
//! ## The workspace-ownership bootstrap
//!
//! Docker initializes named volumes as root-owned, and no Docker API sets
//! volume ownership — a non-root toolset user could never write to the
//! shared workspace. Before the environment's containers start, the
//! orchestrator therefore runs one transient bootstrap container: a pinned
//! busybox, on **no network**, with a read-only root filesystem, all
//! capabilities dropped except `CHOWN`, which chowns the workspace volume to
//! the primary toolset user and is removed immediately after. It is the one
//! deliberate, documented exception inside the orchestrator — no environment
//! container runs as root (see the README's isolation section).

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::Duration;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use bollard::Docker;
use bollard::models::ContainerInspectResponse;
use bollard::models::ContainerStateStatusEnum;
use bollard::models::ContainerSummary;
use bollard::models::ContainerSummaryStateEnum;
use bollard::models::HealthConfig;
use bollard::models::HostConfig;
use bollard::models::NetworkCreateRequest;
use bollard::models::Volume;
use bollard::models::VolumeCreateRequest;
use bollard::query_parameters::CreateContainerOptionsBuilder;
use bollard::query_parameters::CreateImageOptionsBuilder;
use bollard::query_parameters::InspectContainerOptionsBuilder;
use bollard::query_parameters::InspectNetworkOptionsBuilder;
use bollard::query_parameters::ListContainersOptionsBuilder;
use bollard::query_parameters::ListNetworksOptionsBuilder;
use bollard::query_parameters::ListVolumesOptionsBuilder;
use bollard::query_parameters::RemoveContainerOptionsBuilder;
use bollard::query_parameters::RemoveVolumeOptionsBuilder;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::SharedResult;
use crate::exec::ExecRunner;
use crate::isolation;
use crate::manifest::Manifest;
use crate::services::ConnectionInfo;
use crate::services::CredentialsPlan;
use crate::services::GeneratedCredentials;
use crate::services::HealthcheckSpec;
use crate::services::ServiceCatalog;
use crate::services::ServiceEntry;
use crate::toolsets::ToolsetCatalog;

/// The pinned image of the transient workspace-ownership bootstrap.
pub const BOOTSTRAP_IMAGE: &str = "busybox:1.37.0";
/// Where the workspace volume is mounted in every toolset container.
pub const WORKSPACE_PATH: &str = "/workspace";
/// The bootstrap script — a source constant targeting [`WORKSPACE_PATH`].
/// The toolset user is passed as the positional argument `$1`
/// (`sh -c script name arg...`), so no catalog-provided string is ever
/// interpolated into what the shell runs; together with the user
/// validation at catalog load ([`crate::isolation::validate_catalog_user`])
/// there is no path from config data to shell metacharacters. The chmod
/// must run before the chown: after the chown the bootstrap no longer owns
/// the workspace and its CAP_FOWNER is dropped.
const BOOTSTRAP_SCRIPT: &str = "chmod 1777 /workspace && chown -R \"$1\":\"$1\" /workspace";
/// Directory inside the workspace where connection info lands.
pub const INFO_DIR: &str = ".aioverload";
/// Name of the connection-info JSON file inside [`INFO_DIR`].
pub const SERVICES_JSON: &str = "services.json";
/// Name of the connection-info env file inside [`INFO_DIR`].
pub const SERVICES_ENV: &str = "services.env";
/// Upper bound for waiting on one service healthcheck.
const HEALTH_WAIT_CAP: Duration = Duration::from_secs(120);
/// Floor for waiting on one service healthcheck.
const HEALTH_WAIT_FLOOR: Duration = Duration::from_secs(10);
/// How long the workspace bootstrap may take.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(60);
/// Prefix of every network, volume and container the orchestrator creates.
pub const NAME_PREFIX: &str = "aioverload";
/// The bridge container's user: the same non-root uid the toolsets run as.
pub const BRIDGE_USER: &str = "65534";
/// The bridge's network alias on the environment network: the one address
/// the agent dials (ADR-0019 — the bridge never initiates connections into
/// the environment).
pub const BRIDGE_ALIAS: &str = "bridge";

/// The container orchestrator: [`Docker`] plus the two catalogs.
#[derive(Clone)]
pub struct Orchestrator {
    docker: Docker,
    toolsets: ToolsetCatalog,
    services: ServiceCatalog,
    exec: ExecRunner,
}

impl Orchestrator {
    /// Connects to the local container engine (Docker or Podman, whatever
    /// `DOCKER_HOST` points at) and negotiates the API version: the client's
    /// default is capped to whatever the engine supports, so a newer bollard
    /// against an older engine still works.
    ///
    /// # Errors
    ///
    /// Returns an error when no engine is reachable.
    pub async fn connect(toolsets: ToolsetCatalog, services: ServiceCatalog) -> SharedResult<Self> {
        let docker = Docker::connect_with_defaults()
            .map_err(|e| format!("failed to connect to the container engine: {e}"))?;
        let docker = docker
            .negotiate_version()
            .await
            .map_err(|e| format!("failed to negotiate the engine API version: {e}"))?;
        Ok(Self::with_docker(docker, toolsets, services))
    }

    /// Builds an orchestrator over an already-configured engine client:
    /// no dialing, no version negotiation — the client is used as given
    /// (a custom transport, or a deliberately unreachable engine in
    /// tests).
    #[must_use]
    pub fn with_docker(docker: Docker, toolsets: ToolsetCatalog, services: ServiceCatalog) -> Self {
        let exec = ExecRunner::new(docker.clone());
        Orchestrator {
            docker,
            toolsets,
            services,
            exec,
        }
    }

    /// The catalogs this orchestrator resolves manifests against.
    #[must_use]
    pub fn catalogs(&self) -> (&ToolsetCatalog, &ServiceCatalog) {
        (&self.toolsets, &self.services)
    }

    /// The underlying bollard client, as an escape hatch.
    #[must_use]
    pub fn docker(&self) -> &Docker {
        &self.docker
    }

    /// Plans an environment: resolves the manifest against the catalogs and
    /// builds every container configuration, without touching the engine.
    ///
    /// Pure, so every planning decision is unit-testable without Docker.
    ///
    /// # Errors
    ///
    /// Returns a clear error when the manifest is invalid, a catalog id is
    /// unknown, a service id is attached twice, or selective egress is
    /// requested (not implemented in v0 — deny by default, never fail open).
    pub fn plan_env(&self, manifest: &Manifest, creator: Uuid) -> SharedResult<EnvPlan> {
        manifest.validate()?;
        self.plan_validated_env(manifest, creator, Uuid::now_v7())
    }

    /// [`Orchestrator::plan_env`] with a caller-chosen environment id —
    /// the idempotent get-or-create path (ADR-0016: creation ids are
    /// generated by the caller and bound durably by the owning service).
    ///
    /// # Errors
    ///
    /// Same as [`Orchestrator::plan_env`].
    pub fn plan_env_with_id(
        &self,
        manifest: &Manifest,
        creator: Uuid,
        env_id: Uuid,
    ) -> SharedResult<EnvPlan> {
        manifest.validate()?;
        self.plan_validated_env(manifest, creator, env_id)
    }

    /// Plans an already-validated manifest (validation is not repeated).
    fn plan_validated_env(
        &self,
        manifest: &Manifest,
        creator: Uuid,
        env_id: Uuid,
    ) -> SharedResult<EnvPlan> {
        let created_at = Utc::now();
        let hex = env_id.simple().to_string();

        if !manifest.network.allowed_hosts.is_empty() {
            return Err(format!(
                "selective egress is not implemented yet (requested hosts: {}); \
                 v0 environments are fully no-egress by default",
                manifest.network.allowed_hosts.join(", ")
            )
            .into());
        }

        let mut seen_services: BTreeMap<String, ()> = BTreeMap::new();
        for service in &manifest.services {
            if seen_services.insert(service.id.clone(), ()).is_some() {
                return Err(
                    format!("the manifest attaches the service `{}` twice", service.id).into(),
                );
            }
        }

        let network_name = format!("{NAME_PREFIX}-net-{hex}");
        let workspace_volume = format!("{NAME_PREFIX}-ws-{hex}");
        let env_base_labels = |role: &str,
                               entry: &str,
                               primary: bool,
                               order: usize,
                               extra: BTreeMap<String, String>|
         -> HashMap<String, String> {
            let mut labels = isolation::env_labels(
                env_id,
                &manifest.name,
                &manifest.owner,
                creator,
                created_at,
                role,
            );
            labels.insert(isolation::LABEL_ENTRY.into(), entry.into());
            labels.insert(isolation::LABEL_ORDER.into(), order.to_string());
            if primary {
                labels.insert(isolation::LABEL_PRIMARY.into(), "true".into());
            }
            for (key, value) in extra {
                labels.insert(key, value);
            }
            labels
        };

        // --- toolset containers -------------------------------------------------
        let mut toolsets = Vec::new();
        let mut services_info: Vec<ConnectionInfo> = Vec::new();
        let mut toolset_entries = Vec::new();
        for toolset_id in &manifest.toolsets {
            let entry = self.toolsets.resolve(toolset_id)?;
            toolset_entries.push(entry.clone());
        }
        let primary_user = toolset_entries
            .first()
            .ok_or("the manifest declares no toolset")?
            .user
            .clone();

        // service plans first: their connection info rides along the primary
        // container's labels so `inspect_env` never needs a second source
        let mut service_plans = Vec::new();
        for (service_index, request) in manifest.services.iter().enumerate() {
            let entry = self.services.resolve(&request.id)?.clone();
            let credentials = crate::services::generate_credentials(&entry.credentials)?;
            let connection = ConnectionInfo::build(&entry, &entry.id, credentials.clone())?;
            services_info.push(connection.clone());
            let name = format!("{NAME_PREFIX}-{}-{hex}-svc-{}", manifest.name, entry.id);
            let mut host_config = isolation::envelope(&manifest.limits);
            let data_volume = match (&entry.data_path, entry.data_tmpfs_mb) {
                (Some(path), Some(size)) => {
                    isolation::add_user_tmpfs(
                        &mut host_config,
                        path,
                        size * 1024 * 1024,
                        &entry.user,
                    );
                    None
                }
                (Some(path), None) => {
                    let volume = format!("{NAME_PREFIX}-data-{hex}-{}", entry.id);
                    let binds = host_config.binds.get_or_insert_with(Vec::new);
                    binds.push(format!("{volume}:{path}"));
                    Some(volume)
                }
                _ => None,
            };
            // writable socket and scratch directories the entry needs on
            // the read-only root filesystem
            for dir in &entry.tmpfs_dirs {
                isolation::add_tmpfs(&mut host_config, dir, isolation::TMPFS_SIZE);
            }
            // the envelope bites at create time: whatever a catalog entry
            // says (config extras included), the planned container either
            // carries the full envelope or the environment is refused here
            let mut expect_tmpfs: Vec<&str> = entry.tmpfs_dirs.iter().map(String::as_str).collect();
            if let Some(path) = &entry.data_path
                && entry.data_tmpfs_mb.is_some()
            {
                expect_tmpfs.push(path);
            }
            isolation::verify(&host_config, &entry.user, &expect_tmpfs)?;
            let mut env = env_lines(&entry.env);
            let mut cmd = entry.command.clone();
            match &entry.credentials {
                CredentialsPlan::Postgres { database, .. } => {
                    let GeneratedCredentials {
                        username: Some(user),
                        password: Some(password),
                        ..
                    } = &credentials
                    else {
                        return Err(internal_credentials_mismatch(&entry));
                    };
                    env.push(format!("POSTGRES_USER={user}"));
                    env.push(format!("POSTGRES_PASSWORD={password}"));
                    env.push(format!("POSTGRES_DB={database}"));
                }
                CredentialsPlan::Redis { .. } => {
                    let GeneratedCredentials {
                        password: Some(password),
                        ..
                    } = &credentials
                    else {
                        return Err(internal_credentials_mismatch(&entry));
                    };
                    env.push(format!("REDIS_PASSWORD={password}"));
                    cmd.push("--requirepass".into());
                    cmd.push((*password).clone());
                }
                CredentialsPlan::S3 { .. } => {}
                CredentialsPlan::None => {}
            }
            let container = PlannedContainer {
                name,
                image: entry.image.clone(),
                user: entry.user.clone(),
                env,
                cmd,
                working_dir: None,
                host_config,
                labels: env_base_labels(
                    isolation::ROLE_SERVICE,
                    &entry.id,
                    false,
                    service_index,
                    BTreeMap::new(),
                ),
                healthcheck: entry.healthcheck.as_ref().map(healthcheck),
                aliases: vec![entry.id.clone()],
            };
            service_plans.push(PlannedService {
                container,
                entry,
                connection,
                data_volume,
            });
        }

        for (index, entry) in toolset_entries.iter().enumerate() {
            let primary = index == 0;
            let name = format!("{NAME_PREFIX}-{}-{hex}-toolset-{}", manifest.name, entry.id);
            let mut host_config = isolation::envelope(&manifest.limits);
            let binds = host_config.binds.get_or_insert_with(Vec::new);
            binds.push(format!("{workspace_volume}:{WORKSPACE_PATH}"));
            // same bite at create time: no planned toolset container may
            // escape the envelope, whatever the catalog entry says
            isolation::verify(&host_config, &entry.user, &[])?;
            // the manifest's declarative per-toolset env merges over the
            // catalog entry's: deterministic (BTreeMap order), the manifest
            // wins a key conflict
            let mut env = entry.env.clone();
            if let Some(extra) = manifest.toolset_env.get(&entry.id) {
                env.extend(extra.clone());
            }
            let mut extra = BTreeMap::new();
            if primary {
                extra.insert(
                    isolation::LABEL_SERVICES_INFO.into(),
                    serde_json::to_string(&services_info)
                        .map_err(|e| format!("failed to serialize connection info: {e}"))?,
                );
            }
            let container = PlannedContainer {
                name,
                image: entry.image.clone(),
                user: entry.user.clone(),
                env: env_lines(&env),
                cmd: vec!["tail".into(), "-f".into(), "/dev/null".into()],
                // never set the container working dir to the workspace
                // mountpoint: the engine creates a missing working directory
                // *through* the volume mount at create time, re-initializing
                // it to root:755 and undoing the bootstrap's ownership. The
                // exec API carries the working directory per command instead
                working_dir: None,
                host_config,
                labels: env_base_labels(isolation::ROLE_TOOLSET, &entry.id, primary, index, extra),
                healthcheck: None,
                aliases: vec![entry.id.clone()],
            };
            toolsets.push(PlannedToolset {
                container,
                setup_commands: entry.setup_commands.clone(),
                primary,
            });
        }

        // --- the workspace-ownership bootstrap -----------------------------------
        let bootstrap = PlannedContainer {
            name: format!("{NAME_PREFIX}-boot-{hex}"),
            image: BOOTSTRAP_IMAGE.into(),
            user: "0".into(),
            env: vec![],
            cmd: vec![
                "sh".into(),
                "-c".into(),
                BOOTSTRAP_SCRIPT.into(),
                // `$0` — a name for the shell's error messages
                "bootstrap".into(),
                // the toolset user rides in as the positional argument `$1`,
                // never interpolated into the script text: no catalog string
                // can alter what the bootstrap runs
                primary_user.clone(),
            ],
            working_dir: None,
            host_config: bootstrap_host_config(&manifest.limits, &workspace_volume),
            labels: env_base_labels("bootstrap", "bootstrap", false, 0, BTreeMap::new()),
            healthcheck: None,
            aliases: vec![],
        };
        // the bootstrap's exception is pinned, not assumed: uid 0, no
        // network, exactly CHOWN — anything else is a bug, refused loudly
        isolation::verify_bootstrap(&bootstrap.host_config, &bootstrap.user)?;

        // --- the bridge sidecar (ADR-0019) ---------------------------------
        // one container, the only one attached to both the environment
        // network and the deployment's bus network; the same isolation
        // envelope as every other container, and no mounts at all — the
        // bridge never touches the agent's workspace
        let (bus_network_name, bridge) = match &manifest.bridge {
            Some(spec) => {
                let host_config = isolation::envelope(&manifest.limits);
                isolation::verify(&host_config, BRIDGE_USER, &[])?;
                let mut labels = isolation::env_labels(
                    env_id,
                    &manifest.name,
                    &manifest.owner,
                    creator,
                    created_at,
                    isolation::ROLE_BRIDGE,
                );
                labels.insert(isolation::LABEL_ENTRY.into(), "bridge".into());
                let container = PlannedContainer {
                    name: format!("{NAME_PREFIX}-{}-{hex}-bridge", manifest.name),
                    image: spec.image.clone(),
                    user: BRIDGE_USER.into(),
                    env: env_lines(&spec.env),
                    cmd: spec.command.clone(),
                    working_dir: None,
                    host_config,
                    labels,
                    healthcheck: None,
                    aliases: vec![BRIDGE_ALIAS.into()],
                };
                (Some(self.bus_network_name(env_id)), Some(container))
            }
            None => (None, None),
        };

        Ok(EnvPlan {
            env_id,
            creator,
            name: manifest.name.clone(),
            owner: manifest.owner.clone(),
            created_at,
            network_name,
            bus_network_name,
            workspace_volume,
            primary_user,
            bootstrap,
            toolsets,
            services: service_plans,
            bridge,
        })
    }

    /// Creates an environment from a manifest: plans it, then materializes
    /// every container against the engine.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest does not plan, an image cannot be
    /// pulled, the workspace bootstrap fails, a service does not become
    /// healthy in time, or a toolset setup command exits nonzero. On failure
    /// the partial environment is destroyed — nothing is left behind.
    pub async fn create_env(&self, manifest: &Manifest, creator: Uuid) -> SharedResult<EnvRecord> {
        let plan = self.plan_env(manifest, creator)?;
        self.materialize(plan).await
    }

    /// [`Orchestrator::create_env`] with a caller-chosen environment id:
    /// the idempotent get-or-create path. Everything else — validation,
    /// planning, cleanup on failure — is identical.
    ///
    /// # Errors
    ///
    /// Same as [`Orchestrator::create_env`].
    pub async fn create_env_with_id(
        &self,
        manifest: &Manifest,
        creator: Uuid,
        env_id: Uuid,
    ) -> SharedResult<EnvRecord> {
        let plan = self.plan_env_with_id(manifest, creator, env_id)?;
        self.materialize(plan).await
    }

    /// Materializes a planned environment.
    async fn materialize(&self, plan: EnvPlan) -> SharedResult<EnvRecord> {
        let span = tracing::info_span!(
            "sandbox.create_env",
            env_id = %plan.env_id,
            name = %plan.name
        );
        async {
            let result = self.materialize_inner(&plan).await;
            if result.is_err()
                && let Err(destroy_error) = self.destroy_env(plan.env_id).await
            {
                tracing::warn!(
                    error = %destroy_error,
                    "cleaning up a failed environment partially failed"
                );
            }
            result
        }
        .instrument(span)
        .await
    }

    /// The engine-touching half of creation; `materialize` cleans up on error.
    async fn materialize_inner(&self, plan: &EnvPlan) -> SharedResult<EnvRecord> {
        // pull first: a missing image must be a clear error, not a 404 deep
        // inside container creation
        let mut images: Vec<String> = vec![plan.bootstrap.image.clone()];
        images.extend(plan.toolsets.iter().map(|t| t.container.image.clone()));
        images.extend(plan.services.iter().map(|s| s.container.image.clone()));
        if let Some(bridge) = &plan.bridge {
            images.push(bridge.image.clone());
        }
        for image in images {
            self.ensure_image(&image).await?;
        }

        // network: internal — the engine enforces no egress
        let network_labels = isolation::env_labels(
            plan.env_id,
            &plan.name,
            &plan.owner,
            plan.creator,
            plan.created_at,
            "network",
        );
        self.docker
            .create_network(NetworkCreateRequest {
                name: plan.network_name.clone(),
                internal: Some(true),
                labels: Some(network_labels),
                ..NetworkCreateRequest::default()
            })
            .await
            .map_err(|e| {
                format!(
                    "failed to create the environment network {}: {e}",
                    plan.network_name
                )
            })?;

        // the deployment group's bus network: internal too, and only the
        // bridge ever joins it
        if let Some(bus_network) = &plan.bus_network_name {
            let bus_labels = isolation::env_labels(
                plan.env_id,
                &plan.name,
                &plan.owner,
                plan.creator,
                plan.created_at,
                isolation::ROLE_BRIDGE,
            );
            self.docker
                .create_network(NetworkCreateRequest {
                    name: bus_network.clone(),
                    internal: Some(true),
                    labels: Some(bus_labels),
                    ..NetworkCreateRequest::default()
                })
                .await
                .map_err(|e| format!("failed to create the bus network {bus_network}: {e}"))?;
        }

        // workspace volume
        let volume_labels = isolation::env_labels(
            plan.env_id,
            &plan.name,
            &plan.owner,
            plan.creator,
            plan.created_at,
            "workspace",
        );
        self.docker
            .create_volume(VolumeCreateRequest {
                name: Some(plan.workspace_volume.clone()),
                labels: Some(volume_labels),
                ..VolumeCreateRequest::default()
            })
            .await
            .map_err(|e| {
                format!(
                    "failed to create the workspace volume {}: {e}",
                    plan.workspace_volume
                )
            })?;
        for service in &plan.services {
            if let Some(volume) = &service.data_volume {
                self.docker
                    .create_volume(VolumeCreateRequest {
                        name: Some(volume.clone()),
                        labels: Some(isolation::env_labels(
                            plan.env_id,
                            &plan.name,
                            &plan.owner,
                            plan.creator,
                            plan.created_at,
                            "data",
                        )),
                        ..VolumeCreateRequest::default()
                    })
                    .await
                    .map_err(|e| format!("failed to create the data volume {volume}: {e}"))?;
            }
        }

        // workspace ownership: the transient bootstrap, then it is gone
        self.run_bootstrap(&plan.bootstrap).await?;

        // toolset containers
        for toolset in &plan.toolsets {
            self.create_and_start(&toolset.container, &plan.network_name)
                .await?;
        }

        // service containers + their healthchecks
        for service in &plan.services {
            let id = self
                .create_and_start(&service.container, &plan.network_name)
                .await?;
            if let Some(check) = service.entry.healthcheck.as_ref() {
                self.wait_healthy(&id, check).await?;
            }
        }

        // the bridge: the only container attached to both networks — the
        // environment network under its well-known alias, the bus network
        // without one
        if let Some(bridge) = &plan.bridge {
            let bus_network = plan
                .bus_network_name
                .as_ref()
                .ok_or("a bridge is planned without its bus network")?;
            let endpoints = vec![
                (plan.network_name.clone(), bridge.aliases.clone()),
                (bus_network.clone(), Vec::new()),
            ];
            let id = self.create_container_on(bridge, &endpoints).await?;
            self.docker
                .start_container(&id, None)
                .await
                .map_err(|e| format!("failed to start {}: {e}", bridge.name))?;
        }

        // connection info into the workspace, readable by the toolset user
        let services_json = serde_json::to_vec(
            &plan
                .services
                .iter()
                .map(|s| &s.connection)
                .collect::<Vec<_>>(),
        )
        .map_err(|e| format!("failed to serialize the connection info: {e}"))?;
        let services_env: String = plan
            .services
            .iter()
            .map(|service| service.connection.env_file())
            .collect();
        let info_tar = crate::exec::info_tar(&services_json, services_env.as_bytes())?;
        for toolset in &plan.toolsets {
            self.exec
                .upload_workspace(&toolset.container.name, &info_tar, WORKSPACE_PATH)
                .await?;
        }

        // toolset setup commands, in the primary container
        let primary = plan
            .toolsets
            .iter()
            .find(|toolset| toolset.primary)
            .ok_or("the plan declares no primary toolset")?;
        for command in &primary.setup_commands {
            let outcome = self
                .exec
                .run_collect(
                    &primary.container.name,
                    ["sh", "-c"]
                        .iter()
                        .map(|s| (*s).to_string())
                        .chain([command.clone()])
                        .collect(),
                )
                .await?;
            if outcome.exit_code != 0 {
                return Err(format!(
                    "the setup command `{command}` failed with exit code {} (stderr: {})",
                    outcome.exit_code,
                    String::from_utf8_lossy(&outcome.stderr)
                )
                .into());
            }
        }

        let mut record = self.inspect_env(plan.env_id).await?;
        record.status = EnvStatus::Ready;
        Ok(record)
    }

    /// Runs the transient workspace-ownership bootstrap to completion and
    /// removes it; it must exit zero.
    async fn run_bootstrap(&self, bootstrap: &PlannedContainer) -> SharedResult<()> {
        let bootstrap_id = self.create_container(bootstrap, "none").await?;
        self.docker
            .start_container(&bootstrap_id, None)
            .await
            .map_err(|e| format!("failed to start the workspace bootstrap: {e}"))?;
        let deadline = tokio::time::Instant::now() + BOOTSTRAP_TIMEOUT;
        // poll by *status*, not by `running`: a not-yet-started container
        // reports `running=false` with exit code 0, and a fast command can
        // start and exit between two polls — only a terminal status proves
        // the command ran
        let exit_code = loop {
            let inspect = self
                .docker
                .inspect_container(&bootstrap_id, None)
                .await
                .map_err(|e| format!("failed to inspect the workspace bootstrap: {e}"))?;
            if let Some(state) = inspect.state.as_ref()
                && matches!(
                    state.status,
                    Some(ContainerStateStatusEnum::EXITED) | Some(ContainerStateStatusEnum::DEAD)
                )
            {
                break state.exit_code.unwrap_or(-1);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("the workspace bootstrap did not finish in time".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        self.remove_container(&bootstrap_id).await?;
        if exit_code != 0 {
            return Err(
                format!("the workspace bootstrap failed with exit code {exit_code}").into(),
            );
        }
        Ok(())
    }

    /// Creates and starts one planned container on the environment network,
    /// returning the engine-assigned container id.
    async fn create_and_start(
        &self,
        container: &PlannedContainer,
        network: &str,
    ) -> SharedResult<String> {
        let id = self.create_container(container, network).await?;
        self.docker
            .start_container(&id, None)
            .await
            .map_err(|e| format!("failed to start {}: {e}", container.name))?;
        Ok(id)
    }

    /// Creates one planned container, attached to the given network with its
    /// aliases, and returns the engine-assigned container id. The id is what
    /// immediate follow-up calls (inspect, health wait) must use: the
    /// engine's name index is only eventually consistent after a create.
    ///
    /// The networkless bootstrap passes `"none"`, which is set as the host
    /// network mode without an endpoint config — the engine treats
    /// an `EndpointsConfig` entry for the `none` pseudo-network differently
    /// from the plain mode.
    async fn create_container(
        &self,
        container: &PlannedContainer,
        network: &str,
    ) -> SharedResult<String> {
        if network == "none" {
            return self.create_container_on(container, &[]).await;
        }
        let endpoints = [(network.to_string(), container.aliases.clone())];
        self.create_container_on(container, &endpoints).await
    }

    /// Creates one planned container attached to every given network —
    /// `(network name, aliases)` per endpoint, empty aliases meaning none —
    /// and returns the engine-assigned container id. No endpoint at all is
    /// the bootstrap's shape (its host network mode is `none`). The bridge
    /// is the only planned container with two endpoints (ADR-0019).
    async fn create_container_on(
        &self,
        container: &PlannedContainer,
        endpoints: &[(String, Vec<String>)],
    ) -> SharedResult<String> {
        use bollard::models::ContainerCreateBody;
        use bollard::models::EndpointSettings;
        use bollard::models::NetworkingConfig;

        let networking_config = if endpoints.is_empty() {
            None
        } else {
            let mut map = HashMap::new();
            for (network, aliases) in endpoints {
                let mut endpoint = EndpointSettings::default();
                if !aliases.is_empty() {
                    endpoint.aliases = Some(aliases.clone());
                }
                map.insert(network.clone(), endpoint);
            }
            Some(NetworkingConfig {
                endpoints_config: Some(map),
            })
        };

        let body = ContainerCreateBody {
            image: Some(container.image.clone()),
            cmd: (!container.cmd.is_empty()).then(|| container.cmd.clone()),
            env: (!container.env.is_empty()).then(|| container.env.clone()),
            user: Some(container.user.clone()),
            working_dir: container.working_dir.clone(),
            labels: Some(container.labels.clone()),
            healthcheck: container.healthcheck.clone(),
            host_config: Some(container.host_config.clone()),
            networking_config,
            ..ContainerCreateBody::default()
        };
        let created = self
            .docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&container.name)
                        .build(),
                ),
                body,
            )
            .await
            .map_err(|e| format!("failed to create {}: {e}", container.name))?;
        Ok(created.id)
    }

    /// Pulls an image if the engine does not have it, failing with a clear
    /// error when the pull fails.
    async fn ensure_image(&self, image: &str) -> SharedResult<()> {
        let pull = self.docker.create_image(
            Some(
                CreateImageOptionsBuilder::default()
                    .from_image(image)
                    .build(),
            ),
            None,
            None,
        );
        let mut pull = Box::pin(pull);
        while let Some(progress) = pull.next().await {
            let progress = progress.map_err(|e| format!("failed to pull image `{image}`: {e}"))?;
            if let Some(error) = &progress
                .error_detail
                .as_ref()
                .and_then(|d| d.message.clone())
            {
                return Err(format!("failed to pull image `{image}`: {error}").into());
            }
        }
        Ok(())
    }

    /// Waits until one service container reports healthy (or carries no
    /// healthcheck), a bounded time derived from the check spec.
    async fn wait_healthy(&self, container: &str, check: &HealthcheckSpec) -> SharedResult<()> {
        let wait = std::cmp::min(
            HEALTH_WAIT_CAP,
            std::cmp::max(
                HEALTH_WAIT_FLOOR,
                Duration::from_millis(
                    check.start_period_ms + check.retries * check.interval_ms + check.timeout_ms,
                ),
            ),
        );
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let inspect = self
                .docker
                .inspect_container(container, None)
                .await
                .map_err(|e| format!("failed to inspect {container}: {e}"))?;
            // poll by *status*: `running=false` alone is ambiguous between
            // not-started-yet and gone
            if let Some(state) = inspect.state.as_ref()
                && matches!(
                    state.status,
                    Some(ContainerStateStatusEnum::EXITED) | Some(ContainerStateStatusEnum::DEAD)
                )
            {
                return Err(format!("the service container {container} is not running").into());
            }
            let Some(health) = inspect
                .state
                .as_ref()
                .and_then(|state| state.health.clone())
                .and_then(|health| health.status)
            else {
                return Ok(()); // no healthcheck on this container
            };
            match health {
                bollard::models::HealthStatusEnum::HEALTHY => return Ok(()),
                bollard::models::HealthStatusEnum::UNHEALTHY => {
                    return Err(format!(
                        "the service container {container} reports unhealthy within the start period"
                    )
                    .into());
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "the service container {container} did not become healthy within {}s",
                    wait.as_secs()
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(check.interval_ms.min(1000))).await;
        }
    }

    /// Removes one container, force-flagged, tolerating a missing container.
    async fn remove_container(&self, name: &str) -> SharedResult<()> {
        self.docker
            .remove_container(
                name,
                Some(
                    RemoveContainerOptionsBuilder::default()
                        .force(true)
                        .v(true)
                        .build(),
                ),
            )
            .await
            .map_err(|e| format!("failed to remove container {name}: {e}"))?;
        Ok(())
    }

    /// Removes one network of the group, disconnecting whatever endpoints
    /// remain first: the network is the group's own resource, so a leftover
    /// endpoint — a platform attachment on the bus, say — must not leak it
    /// (the sweep would retry the destroy forever). The endpoint's
    /// container is left running, only detached. A network that vanished
    /// mid-destroy is not a failure.
    async fn remove_network(&self, name: &str) -> SharedResult<()> {
        match self.docker.remove_network(name).await {
            Ok(()) => return Ok(()),
            Err(e) if vanished(&e.to_string()) => return Ok(()),
            Err(e) if !e.to_string().contains("active endpoints") => {
                return Err(format!("failed to remove the network {name}: {e}").into());
            }
            Err(_) => {}
        }
        let inspect = self
            .docker
            .inspect_network(
                name,
                Some(bollard::query_parameters::InspectNetworkOptionsBuilder::default().build()),
            )
            .await
            .map_err(|e| {
                format!("failed to inspect the network {name} before disconnecting it: {e}")
            })?;
        for (container, _) in inspect.containers.unwrap_or_default() {
            self.docker
                .disconnect_network(
                    name,
                    bollard::models::NetworkDisconnectRequest {
                        container: container.clone(),
                        force: Some(true),
                    },
                )
                .await
                .map_err(|e| {
                    format!("failed to disconnect {container} from the network {name}: {e}")
                })?;
        }
        self.docker
            .remove_network(name)
            .await
            .map_err(|e| format!("failed to remove the network {name}: {e}"))?;
        Ok(())
    }

    /// Destroys an environment: every labeled container, every labeled
    /// volume, and the network — the bus network of a deployment group
    /// included, so a stopped bridge is swept with its group. A network
    /// that still has endpoints (a platform attachment on the bus) is
    /// disconnected first: the network is the group's own resource and
    /// must not leak; the attached containers are left running. Nothing
    /// is left behind silently.
    ///
    /// Removal is best-effort across resources — one stuck volume does not
    /// spare the containers — but honest about the outcome: any removal
    /// that failed is reported, so the caller (the garbage collector above
    /// all) never counts a partially destroyed environment as gone. A
    /// resource that vanished mid-destroy (a concurrent destroy) is not a
    /// failure; destroying an already-gone environment is.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists, or when
    /// any resource could not be removed — the environment is then only
    /// partially destroyed and a later sweep retries it.
    pub async fn destroy_env(&self, env_id: Uuid) -> SharedResult<()> {
        let span = tracing::info_span!("sandbox.destroy_env", env_id = %env_id);
        async {
            let containers = self.env_containers(env_id).await?;
            let volumes = self.env_volumes(env_id).await?;
            let network = self.network_name(env_id);
            let bus_network = self.bus_network_name(env_id);
            if containers.is_empty() && volumes.is_empty() {
                let networks = self
                    .docker
                    .list_networks(Some(ListNetworksOptionsBuilder::default().build()))
                    .await
                    .unwrap_or_default();
                let exists = |name: &str| networks.iter().any(|n| n.name.as_deref() == Some(name));
                if !exists(&network) && !exists(&bus_network) {
                    return Err(format!("no such environment: {env_id}").into());
                }
            }
            let mut failures = Vec::new();
            for summary in containers {
                let Some(name) = summary
                    .names
                    .as_ref()
                    .and_then(|names| names.first())
                    .map(|name| name.trim_start_matches('/').to_string())
                else {
                    continue;
                };
                if let Err(e) = self.remove_container(&name).await
                    && !vanished(&e.to_string())
                {
                    failures.push(format!("container {name}: {e}"));
                }
            }
            for volume in volumes {
                if let Err(e) = self
                    .docker
                    .remove_volume(&volume, Some(RemoveVolumeOptionsBuilder::default().build()))
                    .await
                    && !vanished(&e.to_string())
                {
                    failures.push(format!("volume {volume}: {e}"));
                }
            }
            for name in [&network, &bus_network] {
                if let Err(e) = self.remove_network(name).await {
                    failures.push(format!("network {name}: {e}"));
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "the environment {env_id} was only partially destroyed ({}); \
                     the next sweep retries it",
                    failures.join("; ")
                )
                .into())
            }
        }
        .instrument(span)
        .await
    }

    /// Whether the environment still exists on the engine — an exact-name
    /// lookup of its network, never a listing (the engine's list index is
    /// eventually consistent right after a creation, and a lagging list
    /// must never read as "gone").
    ///
    /// # Errors
    ///
    /// Returns an error when the engine cannot answer.
    pub async fn env_exists(&self, env_id: Uuid) -> SharedResult<bool> {
        match self
            .docker
            .inspect_network(
                &self.network_name(env_id),
                Some(bollard::query_parameters::InspectNetworkOptionsBuilder::default().build()),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if vanished(&e.to_string()) => Ok(false),
            Err(e) => Err(format!("failed to inspect the network of {env_id}: {e}").into()),
        }
    }

    /// Lists every environment, rebuilt from the engine's labeled resources.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine cannot answer.
    pub async fn list_envs(&self) -> SharedResult<Vec<EnvSummary>> {
        let containers = self.managed_containers().await?;
        let mut envs: BTreeMap<Uuid, Vec<ContainerSummary>> = BTreeMap::new();
        for summary in containers {
            if let Some(env_id) = env_of(&summary) {
                envs.entry(env_id).or_default().push(summary);
            }
        }
        let mut summaries = Vec::new();
        for (env_id, containers) in envs {
            if let Some(summary) = env_summary(env_id, &containers) {
                summaries.push(summary);
            }
        }
        Ok(summaries)
    }

    /// Inspects one environment: its containers, network, services and
    /// connection info, rebuilt from the engine.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists.
    pub async fn inspect_env(&self, env_id: Uuid) -> SharedResult<EnvRecord> {
        let mut containers = self.env_containers(env_id).await?;
        if containers.is_empty() {
            return Err(format!("no such environment: {env_id}").into());
        }
        // the engine's list order is arbitrary; the order label restores the
        // manifest's order (toolsets first, then services)
        containers.sort_by_key(|summary| {
            summary
                .labels
                .as_ref()
                .and_then(|labels| labels.get(isolation::LABEL_ORDER))
                .and_then(|order| order.parse::<u64>().ok())
                .unwrap_or(u64::MAX)
        });
        let labels = containers
            .first()
            .and_then(|summary| summary.labels.clone())
            .unwrap_or_default();
        let name = labels
            .get(isolation::LABEL_NAME)
            .cloned()
            .unwrap_or_default();
        let owner = labels
            .get(isolation::LABEL_OWNER)
            .cloned()
            .unwrap_or_default();
        let created_at = labels
            .get(isolation::LABEL_CREATED)
            .and_then(|raw| raw.parse::<i64>().ok())
            .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
            .unwrap_or_default();

        let network_name = self.network_name(env_id);
        let network_internal = self
            .docker
            .inspect_network(
                &network_name,
                Some(InspectNetworkOptionsBuilder::default().build()),
            )
            .await
            .ok()
            .and_then(|network| network.internal)
            .unwrap_or(true);

        let mut toolsets = Vec::new();
        let mut services = Vec::new();
        let mut services_info: Vec<ConnectionInfo> = Vec::new();
        let mut primary_container = String::new();
        let mut all_running = true;
        for summary in &containers {
            let container_labels = summary.labels.clone().unwrap_or_default();
            let container_name = summary
                .names
                .as_ref()
                .and_then(|names| names.first())
                .map(|name| name.trim_start_matches('/').to_string())
                .unwrap_or_default();
            let inspect = self
                .docker
                .inspect_container(
                    &container_name,
                    Some(InspectContainerOptionsBuilder::default().build()),
                )
                .await
                .map_err(|e| format!("failed to inspect {container_name}: {e}"))?;
            let running = inspect
                .state
                .as_ref()
                .and_then(|state| state.running)
                .unwrap_or(false);
            all_running &= running;
            let state = state_of(&inspect);
            let role = container_labels
                .get(isolation::LABEL_ROLE)
                .cloned()
                .unwrap_or_default();
            let entry = container_labels
                .get(isolation::LABEL_ENTRY)
                .cloned()
                .unwrap_or_default();
            let primary = container_labels
                .get(isolation::LABEL_PRIMARY)
                .is_some_and(|value| value == "true");
            if primary {
                primary_container.clone_from(&container_name);
                if let Some(raw) = container_labels.get(isolation::LABEL_SERVICES_INFO) {
                    services_info = serde_json::from_str(raw)
                        .map_err(|e| format!("malformed connection info labels: {e}"))?;
                }
            }
            if role == isolation::ROLE_TOOLSET {
                toolsets.push(EnvContainer {
                    name: container_name,
                    toolset: entry,
                    image: summary.image.clone().unwrap_or_default(),
                    primary,
                    state,
                });
            } else if role == isolation::ROLE_SERVICE {
                let health = inspect
                    .state
                    .as_ref()
                    .and_then(|state| state.health.clone())
                    .and_then(|health| health.status)
                    .map(|status| format!("{status:?}"));
                services.push(EnvService {
                    name: container_name,
                    service: entry,
                    image: summary.image.clone().unwrap_or_default(),
                    state,
                    health,
                    connection: None,
                });
            }
        }
        for service in &mut services {
            service.connection = services_info
                .iter()
                .find(|info| info.service == service.service)
                .cloned();
        }
        let status = if all_running {
            EnvStatus::Ready
        } else {
            EnvStatus::Degraded
        };
        Ok(EnvRecord {
            env_id,
            name,
            owner,
            created_at,
            status,
            network: NetworkInfo {
                name: network_name,
                internal: network_internal,
            },
            workspace_volume: format!("{NAME_PREFIX}-ws-{}", env_id.simple()),
            primary_container,
            toolsets,
            services,
        })
    }

    /// Garbage-collects abandoned environments: every managed environment
    /// whose creation time is older than `older_than` is destroyed —
    /// environments left behind by crashed daemons included, found purely by
    /// label. Discovery covers containers, networks *and* volumes, so a
    /// leftover volume whose containers and network are already gone is
    /// still reclaimed instead of leaking forever.
    ///
    /// The returned list is honest: an environment whose destruction fails
    /// is logged and left out of it, so a later sweep retries it.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine cannot answer.
    pub async fn gc_sweep(&self, older_than: Duration) -> SharedResult<Vec<Uuid>> {
        let cutoff = Utc::now().timestamp() - older_than.as_secs() as i64;
        let mut env_ids: BTreeMap<Uuid, i64> = BTreeMap::new();
        for summary in self.managed_containers().await? {
            let (Some(env_id), Some(created)) = (env_of(&summary), created_of(&summary)) else {
                continue;
            };
            env_ids
                .entry(env_id)
                .and_modify(|c| *c = (*c).min(created))
                .or_insert(created);
        }
        for network in self
            .docker
            .list_networks(Some(ListNetworksOptionsBuilder::default().build()))
            .await
            .map_err(|e| format!("failed to list networks: {e}"))?
        {
            let labels = network.labels.clone().unwrap_or_default();
            if !labels
                .get(isolation::LABEL_MANAGED)
                .is_some_and(|v| v == "true")
            {
                continue;
            }
            let (Some(env_id), Some(created)) = (
                labels
                    .get(isolation::LABEL_ENV)
                    .and_then(|id| Uuid::parse_str(id).ok()),
                labels
                    .get(isolation::LABEL_CREATED)
                    .and_then(|raw| raw.parse().ok()),
            ) else {
                continue;
            };
            env_ids
                .entry(env_id)
                .and_modify(|c| *c = (*c).min(created))
                .or_insert(created);
        }
        let options = ListVolumesOptionsBuilder::default().build();
        let volumes = self
            .docker
            .list_volumes(Some(options))
            .await
            .map_err(|e| format!("failed to list volumes: {e}"))?;
        for Volume { labels, .. } in volumes.volumes.unwrap_or_default() {
            if !labels
                .get(isolation::LABEL_MANAGED)
                .is_some_and(|v| v == "true")
            {
                continue;
            }
            let (Some(env_id), Some(created)) = (
                labels
                    .get(isolation::LABEL_ENV)
                    .and_then(|id| Uuid::parse_str(id).ok()),
                labels
                    .get(isolation::LABEL_CREATED)
                    .and_then(|raw| raw.parse().ok()),
            ) else {
                continue;
            };
            env_ids
                .entry(env_id)
                .and_modify(|c| *c = (*c).min(created))
                .or_insert(created);
        }
        let mut destroyed = Vec::new();
        for (env_id, created) in env_ids {
            if created > cutoff {
                continue;
            }
            match self.destroy_env(env_id).await {
                Ok(()) => destroyed.push(env_id),
                Err(e) => {
                    tracing::warn!(
                        env_id = %env_id,
                        error = %e,
                        "failed to destroy an abandoned environment; the next sweep retries it"
                    );
                }
            }
        }
        Ok(destroyed)
    }

    /// The name of the environment network of one environment id.
    ///
    /// The full UUID v7 simple form rides in the name: the time-ordered
    /// prefix alone would collide between environments created in the same
    /// moment.
    #[must_use]
    pub fn network_name(&self, env_id: Uuid) -> String {
        let hex = env_id.simple().to_string();
        format!("{NAME_PREFIX}-net-{hex}")
    }

    /// The name of the deployment group's bus network — the second internal
    /// network only the bridge joins (ADR-0019). It exists on the engine
    /// only for environments whose manifest carried a bridge spec; the name
    /// is derived either way so teardown needs no lookup.
    #[must_use]
    pub fn bus_network_name(&self, env_id: Uuid) -> String {
        let hex = env_id.simple().to_string();
        format!("{NAME_PREFIX}-bus-{hex}")
    }

    /// The primary toolset container of one environment.
    ///
    /// # Errors
    ///
    /// Returns an error when no environment with this id exists.
    pub async fn primary_container(&self, env_id: Uuid) -> SharedResult<String> {
        let record = self.inspect_env(env_id).await?;
        if record.primary_container.is_empty() {
            return Err(format!("the environment {env_id} has no primary container").into());
        }
        Ok(record.primary_container)
    }

    /// The exec runner, for commands inside environments.
    #[must_use]
    pub fn exec(&self) -> &ExecRunner {
        &self.exec
    }

    /// Every managed container (label `io.aioverload.managed`), created first.
    async fn managed_containers(&self) -> SharedResult<Vec<ContainerSummary>> {
        let mut filters = HashMap::new();
        filters.insert("label", vec![isolation::LABEL_MANAGED.to_string()]);
        let options = ListContainersOptionsBuilder::default()
            .all(true)
            .filters(&filters)
            .build();
        self.docker
            .list_containers(Some(options))
            .await
            .map_err(|e| format!("failed to list containers: {e}"))
            .map_err(Into::into)
    }

    /// The managed containers of one environment.
    async fn env_containers(&self, env_id: Uuid) -> SharedResult<Vec<ContainerSummary>> {
        let mut containers = Vec::new();
        for summary in self.managed_containers().await? {
            if env_of(&summary) == Some(env_id) {
                containers.push(summary);
            }
        }
        Ok(containers)
    }

    /// The managed volumes of one environment.
    async fn env_volumes(&self, env_id: Uuid) -> SharedResult<Vec<String>> {
        let options = ListVolumesOptionsBuilder::default().build();
        let response = self
            .docker
            .list_volumes(Some(options))
            .await
            .map_err(|e| format!("failed to list volumes: {e}"))?;
        let mut volumes = Vec::new();
        for Volume { name, labels, .. } in response.volumes.unwrap_or_default() {
            if labels
                .get(isolation::LABEL_MANAGED)
                .is_some_and(|v| v == "true")
                && labels
                    .get(isolation::LABEL_ENV)
                    .is_some_and(|id| Uuid::parse_str(id) == Ok(env_id))
            {
                volumes.push(name);
            }
        }
        Ok(volumes)
    }
}

/// The planned form of one environment, before any engine call: every
/// container configuration, credential and name, decided.
#[derive(Debug)]
pub struct EnvPlan {
    /// The fresh environment id (UUID v7, time-ordered).
    pub env_id: Uuid,
    /// Environment name from the manifest.
    pub name: String,
    /// Owner label from the manifest (display only).
    pub owner: String,
    /// The creating principal's id: the platform owner of the
    /// environment, recorded on every resource's labels and named by
    /// the attribute resolver as the resource's owner.
    pub creator: Uuid,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Name of the internal environment network.
    pub network_name: String,
    /// Name of the deployment group's bus network — the second internal
    /// network only the bridge joins; `Some` exactly when the manifest
    /// carried a bridge spec (ADR-0019).
    pub bus_network_name: Option<String>,
    /// Name of the shared workspace volume.
    pub workspace_volume: String,
    /// The uid of the primary toolset's user (the workspace owner).
    pub primary_user: String,
    /// The transient workspace-ownership bootstrap.
    pub bootstrap: PlannedContainer,
    /// The planned toolset containers, in manifest order.
    pub toolsets: Vec<PlannedToolset>,
    /// The planned service containers, in manifest order.
    pub services: Vec<PlannedService>,
    /// The planned bridge sidecar, when the manifest carries a bridge spec.
    pub bridge: Option<PlannedContainer>,
}

/// One planned container: everything the engine needs, nothing more.
#[derive(Clone)]
pub struct PlannedContainer {
    /// Container name (unique: derived from the environment id).
    pub name: String,
    /// Pinned image.
    pub image: String,
    /// Non-root user (the bootstrap is the documented exception: `0`).
    pub user: String,
    /// Environment variables, `KEY=VALUE`.
    pub env: Vec<String>,
    /// The full command.
    pub cmd: Vec<String>,
    /// Working directory.
    pub working_dir: Option<String>,
    /// The isolation envelope plus this container's mounts.
    pub host_config: HostConfig,
    /// The container's labels.
    pub labels: HashMap<String, String>,
    /// The healthcheck, when there is one.
    pub healthcheck: Option<HealthConfig>,
    /// Network aliases (service ids are their DNS names).
    pub aliases: Vec<String>,
}

impl std::fmt::Debug for PlannedContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // env lines carry credentials (generated service passwords, the
        // bridge's deployment secrets): print the variable names, never
        // the values
        let env_names: Vec<&str> = self
            .env
            .iter()
            .map(|line| line.split('=').next().unwrap_or(line.as_str()))
            .collect();
        f.debug_struct("PlannedContainer")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("user", &self.user)
            .field("env", &env_names)
            .field("cmd", &self.cmd)
            .field("working_dir", &self.working_dir)
            .field("host_config", &self.host_config)
            .field("labels", &self.labels)
            .field("healthcheck", &self.healthcheck)
            .field("aliases", &self.aliases)
            .finish()
    }
}

/// One planned toolset container.
#[derive(Debug, Clone)]
pub struct PlannedToolset {
    /// The container configuration.
    pub container: PlannedContainer,
    /// Setup commands to run inside the container before ready.
    pub setup_commands: Vec<String>,
    /// Whether this is the primary container.
    pub primary: bool,
}

/// One planned service container.
#[derive(Debug, Clone)]
pub struct PlannedService {
    /// The container configuration.
    pub container: PlannedContainer,
    /// The catalog entry it was built from.
    pub entry: ServiceEntry,
    /// How it is reached, inside the environment network.
    pub connection: ConnectionInfo,
    /// The name of its data volume, when it has one.
    pub data_volume: Option<String>,
}

/// The status of an environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnvStatus {
    /// Every container of the environment is running.
    Ready,
    /// At least one container is not running.
    Degraded,
}

/// One environment, as the API returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvRecord {
    /// The environment id.
    pub env_id: Uuid,
    /// Environment name from the manifest.
    pub name: String,
    /// Owner from the manifest.
    pub owner: String,
    /// Creation timestamp (RFC 3339, UTC).
    pub created_at: DateTime<Utc>,
    /// The current status.
    pub status: EnvStatus,
    /// The environment network.
    pub network: NetworkInfo,
    /// The shared workspace volume.
    pub workspace_volume: String,
    /// The primary container's name (default exec target).
    pub primary_container: String,
    /// The toolset containers.
    pub toolsets: Vec<EnvContainer>,
    /// The attached services with their connection info.
    pub services: Vec<EnvService>,
}

/// The environment network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkInfo {
    /// The network name.
    pub name: String,
    /// Whether the network is internal (no egress).
    pub internal: bool,
}

/// One toolset container of an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvContainer {
    /// Container name.
    pub name: String,
    /// The toolset catalog id.
    pub toolset: String,
    /// The pinned image it runs.
    pub image: String,
    /// Whether this is the primary container.
    pub primary: bool,
    /// The container state (running, exited, ...).
    pub state: String,
}

/// One attached service of an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvService {
    /// Container name.
    pub name: String,
    /// The service catalog id.
    pub service: String,
    /// The pinned image it runs.
    pub image: String,
    /// The container state (running, exited, ...).
    pub state: String,
    /// The last health status (healthy, unhealthy, ...), when a healthcheck
    /// exists.
    pub health: Option<String>,
    /// How to reach it inside the environment network.
    pub connection: Option<ConnectionInfo>,
}

/// One environment in a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvSummary {
    /// The environment id.
    pub env_id: Uuid,
    /// Environment name from the manifest.
    pub name: String,
    /// Owner from the manifest.
    pub owner: String,
    /// Creation timestamp (RFC 3339, UTC).
    pub created_at: DateTime<Utc>,
    /// The current status.
    pub status: EnvStatus,
    /// The toolset catalog ids, in manifest order.
    pub toolsets: Vec<String>,
    /// The attached service catalog ids.
    pub services: Vec<String>,
}

/// The bootstrap's host config: the one documented exception — root with
/// only `CHOWN`, on no network, read-only root filesystem, all limits.
///
/// The bootstrap exists because Docker initializes named volumes root-owned
/// and no Docker API sets volume ownership; without it the non-root toolset
/// user could never write to the shared workspace. It runs once per
/// environment creation, attached to nothing, and is removed before the
/// environment's containers start.
fn bootstrap_host_config(limits: &crate::manifest::ResourceLimits, workspace: &str) -> HostConfig {
    let mut config = isolation::envelope(limits);
    config.network_mode = Some("none".into());
    config.cap_add = Some(vec!["CHOWN".into()]);
    let binds = config.binds.get_or_insert_with(Vec::new);
    binds.push(format!("{workspace}:{WORKSPACE_PATH}"));
    config
}

/// Converts a healthcheck spec to the engine's health config.
fn healthcheck(spec: &HealthcheckSpec) -> HealthConfig {
    HealthConfig {
        test: Some(vec!["CMD-SHELL".into(), spec.test.clone()]),
        interval: Some((spec.interval_ms * 1_000_000) as i64),
        timeout: Some((spec.timeout_ms * 1_000_000) as i64),
        retries: Some(spec.retries as i64),
        start_period: Some((spec.start_period_ms * 1_000_000) as i64),
        ..HealthConfig::default()
    }
}

/// The Cedar entity kind of an environment — the kind the route
/// contracts declare and the attribute resolver serves.
pub const ENV_KIND: &str = "SandboxEnv";

/// Flattens a `KEY=VALUE` map into env lines.
fn env_lines(env: &BTreeMap<String, String>) -> Vec<String> {
    env.iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// The state string of one inspected container.
fn state_of(inspect: &ContainerInspectResponse) -> String {
    inspect
        .state
        .as_ref()
        .and_then(|state| state.status)
        .map_or_else(String::new, |status| status.to_string())
}

/// The environment id carried by one container, when parseable.
fn env_of(summary: &ContainerSummary) -> Option<Uuid> {
    summary
        .labels
        .as_ref()?
        .get(isolation::LABEL_ENV)?
        .parse()
        .ok()
}

/// The resource attributes of one environment, from its labels: the
/// creator principal the creation handler recorded. An environment
/// without a creator label (created before the adoption round) owns
/// nothing — the owner arm cannot match, so non-admins are denied
/// while the role arm stays alive (ADR-0012's containment).
fn env_attributes(
    labels: &std::collections::HashMap<String, String>,
) -> aioverload_iam::ResourceAttributes {
    match labels
        .get(crate::isolation::LABEL_CREATOR)
        .map(String::as_str)
    {
        Some(creator) => match creator.parse::<Uuid>() {
            Ok(creator) => aioverload_iam::ResourceAttributes::owned_by([creator]),
            // a malformed creator label is data trouble, not an empty
            // owner: the guard denies fail-closed with the reason
            Err(_) => aioverload_iam::ResourceAttributes::empty(),
        },
        None => aioverload_iam::ResourceAttributes::empty(),
    }
}

/// The ownership resolver: the sandbox's own store is the engine's
/// labels, and an environment's owner is the principal that created it
/// — resolved per decision, never from client input (ADR-0012). Only
/// the environment kind is served; any other kind is a misdeclaration.
impl aioverload_iam::AttributeResolver for Orchestrator {
    fn resolve(
        &self,
        kind: &str,
        id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
    > {
        let kind = kind.to_string();
        let id = id.to_string();
        Box::pin(async move {
            if kind != ENV_KIND {
                return Err(format!("no resource attributes are served for kind `{kind}`").into());
            }
            let env_id: Uuid = id
                .parse()
                .map_err(|_| format!("the resource id `{id}` is not a uuid"))?;
            let containers = self.env_containers(env_id).await?;
            let Some(first) = containers.first() else {
                // no such environment: unknown to the resolver — the
                // guard denies, audited
                return Ok(None);
            };
            let labels = first.labels.clone().unwrap_or_default();
            Ok(Some(env_attributes(&labels)))
        })
    }
}

/// The creation timestamp label of one container, in Unix seconds.
fn created_of(summary: &ContainerSummary) -> Option<i64> {
    summary
        .labels
        .as_ref()?
        .get(isolation::LABEL_CREATED)?
        .parse()
        .ok()
}

/// Whether an engine error just says the resource is already gone — a
/// concurrent destroy won the race, which is not a failure. Crate-wide:
/// the idempotence layer classifies engine errors with the same rule.
pub(crate) fn vanished(message: &str) -> bool {
    let message = message.to_lowercase();
    message.contains("not found") || message.contains("no such ")
}

/// Builds one environment summary from its containers (at least one).
fn env_summary(env_id: Uuid, containers: &[ContainerSummary]) -> Option<EnvSummary> {
    // restore the manifest's order: toolsets first, then services
    let mut ordered: Vec<&ContainerSummary> = containers.iter().collect();
    ordered.sort_by_key(|summary| {
        summary
            .labels
            .as_ref()
            .and_then(|labels| labels.get(isolation::LABEL_ORDER))
            .and_then(|order| order.parse::<u64>().ok())
            .unwrap_or(u64::MAX)
    });
    let labels = ordered.first()?.labels.clone().unwrap_or_default();
    if labels.get(isolation::LABEL_ENV)?.as_str() != env_id.to_string() {
        return None;
    }
    let created_at = labels
        .get(isolation::LABEL_CREATED)
        .and_then(|raw| raw.parse::<i64>().ok())
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
        .unwrap_or_default();
    let mut toolsets = Vec::new();
    let mut services = Vec::new();
    let mut all_running = true;
    for summary in &ordered {
        let running = summary
            .state
            .as_ref()
            .is_some_and(|state| *state == ContainerSummaryStateEnum::RUNNING);
        all_running &= running;
        let labels = summary.labels.clone().unwrap_or_default();
        let entry = labels
            .get(isolation::LABEL_ENTRY)
            .cloned()
            .unwrap_or_default();
        match labels.get(isolation::LABEL_ROLE).map(String::as_str) {
            Some(role) if role == isolation::ROLE_TOOLSET => toolsets.push(entry),
            Some(role) if role == isolation::ROLE_SERVICE => services.push(entry),
            _ => {}
        }
    }
    Some(EnvSummary {
        env_id,
        name: labels
            .get(isolation::LABEL_NAME)
            .cloned()
            .unwrap_or_default(),
        owner: labels
            .get(isolation::LABEL_OWNER)
            .cloned()
            .unwrap_or_default(),
        created_at,
        status: if all_running {
            EnvStatus::Ready
        } else {
            EnvStatus::Degraded
        },
        toolsets,
        services,
    })
}

/// The error for a catalog entry whose credentials do not match its plan —
/// an internal inconsistency, impossible from configuration alone.
fn internal_credentials_mismatch(entry: &ServiceEntry) -> Box<dyn std::error::Error + Send + Sync> {
    format!(
        "internal error: the generated credentials do not match the plan of `{}`",
        entry.id
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::NetworkPolicy;
    use crate::manifest::ServiceRequest;

    fn orchestrator() -> Orchestrator {
        // planning is pure: the Docker client is never touched by plan_env
        Orchestrator {
            docker: Docker::connect_with_defaults().unwrap_or_else(|_| {
                Docker::connect_with_http("http://127.0.0.1:1", 5, bollard::API_DEFAULT_VERSION)
                    .expect("test client")
            }),
            toolsets: ToolsetCatalog::builtins(),
            services: ServiceCatalog::builtins(),
            exec: ExecRunner::new(
                Docker::connect_with_http("http://127.0.0.1:1", 5, bollard::API_DEFAULT_VERSION)
                    .expect("test client"),
            ),
        }
    }

    fn orchestrator_with(toolsets: ToolsetCatalog, services: ServiceCatalog) -> Orchestrator {
        Orchestrator {
            toolsets,
            services,
            ..orchestrator()
        }
    }

    fn manifest(toolsets: &[&str], services: &[&str]) -> Manifest {
        Manifest {
            name: "demo".into(),
            owner: "launcher".into(),
            toolsets: toolsets.iter().map(|s| (*s).to_string()).collect(),
            toolset_env: BTreeMap::new(),
            services: services.iter().map(|s| ServiceRequest::new(*s)).collect(),
            limits: Default::default(),
            network: NetworkPolicy::default(),
            bridge: None,
        }
    }

    #[test]
    fn planning_builds_one_isolated_container_per_toolset() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["python-uv", "node"], &[]), creator())
            .unwrap();
        assert_eq!(plan.toolsets.len(), 2);
        let primary = &plan.toolsets[0];
        assert!(primary.primary);
        assert_eq!(primary.container.user, "65534");
        assert_eq!(primary.container.image, crate::toolsets::PYTHON_UV.image);
        assert_eq!(
            primary.container.cmd,
            vec!["tail", "-f", "/dev/null"],
            "toolset containers idle until exec"
        );
        assert_eq!(
            primary.container.working_dir, None,
            "the container working dir must not be the workspace mountpoint"
        );
        isolation::verify(&primary.container.host_config, &primary.container.user, &[]).unwrap();
        assert!(
            primary
                .container
                .host_config
                .binds
                .as_ref()
                .is_some_and(|binds| binds.iter().any(|bind| bind.ends_with(WORKSPACE_PATH))),
            "the workspace volume is bound"
        );
        assert!(
            !plan.toolsets[1]
                .container
                .labels
                .contains_key(isolation::LABEL_SERVICES_INFO),
            "connection info rides on the primary container only"
        );
        assert_eq!(plan.bootstrap.user, "0");
        assert_eq!(
            plan.bootstrap.host_config.network_mode.as_deref(),
            Some("none")
        );
        assert_eq!(
            plan.bootstrap.host_config.cap_add,
            Some(vec!["CHOWN".to_string()])
        );
        assert_eq!(
            plan.bootstrap.host_config.cap_drop,
            Some(vec!["ALL".to_string()])
        );
        assert!(
            isolation::verify(&plan.bootstrap.host_config, "ignored", &[]).is_err(),
            "the bootstrap deliberately breaks the envelope shape: user 0, one capability kept"
        );
        assert!(
            plan.bootstrap.cmd[2].contains("chmod 1777 /workspace"),
            "the bootstrap chowns the workspace to the primary toolset user"
        );
    }

    #[test]
    fn planning_merges_toolset_env_over_the_catalog_entry() {
        let orchestrator = orchestrator();
        let mut manifest = manifest(&["python-uv", "shell"], &[]);
        manifest.toolset_env.insert(
            "python-uv".into(),
            BTreeMap::from([
                ("DEPLOYMENT_ID".to_string(), "dep-test".to_string()),
                // a key the catalog also sets: the manifest wins
                ("HOME".to_string(), "/tmp/elsewhere".to_string()),
            ]),
        );
        let plan = orchestrator.plan_env(&manifest, creator()).unwrap();

        let primary = &plan.toolsets[0];
        assert_eq!(primary.container.image, crate::toolsets::PYTHON_UV.image);
        assert!(
            primary
                .container
                .env
                .contains(&"DEPLOYMENT_ID=dep-test".to_string()),
            "the manifest's pair lands in the primary container: {:?}",
            primary.container.env
        );
        assert!(
            primary
                .container
                .env
                .contains(&"HOME=/tmp/elsewhere".to_string()),
            "the manifest wins a key conflict over the catalog"
        );
        assert!(
            primary
                .container
                .env
                .contains(&"UV_CACHE_DIR=/tmp/uv".to_string()),
            "the catalog's untouched pairs survive the merge"
        );
        // exactly one HOME line: the merge replaced, never duplicated
        assert_eq!(
            primary
                .container
                .env
                .iter()
                .filter(|line| line.starts_with("HOME="))
                .count(),
            1
        );

        let shell = &plan.toolsets[1];
        assert_eq!(
            shell.container.env,
            vec!["HOME=/tmp".to_string()],
            "a toolset the manifest does not name keeps the catalog env alone"
        );
    }

    #[test]
    fn planning_attaches_services_with_credentials_and_healthchecks() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["python-uv"], &["postgres", "redis"]), creator())
            .unwrap();
        assert_eq!(plan.services.len(), 2);

        let postgres = &plan.services[0];
        assert_eq!(postgres.container.user, "70");
        assert_eq!(postgres.container.cmd, vec!["postgres"]);
        let env = postgres.container.env.join("\n");
        assert!(env.contains("POSTGRES_USER=env"));
        assert!(env.contains("POSTGRES_DB=app"));
        assert!(postgres.container.healthcheck.is_some());
        isolation::verify(
            &postgres.container.host_config,
            &postgres.container.user,
            &["/var/run/postgresql"],
        )
        .unwrap();
        let data = postgres.data_volume.as_deref().unwrap_or_default();
        assert!(
            postgres
                .container
                .host_config
                .binds
                .as_ref()
                .is_some_and(|binds| binds.iter().any(|bind| bind.starts_with(data))),
            "the postgres data dir is a per-environment volume bind"
        );
        assert!(postgres.connection.url.starts_with("postgres://"));

        let redis = &plan.services[1];
        assert_eq!(redis.container.user, "999");
        assert!(redis.container.cmd[0] == "redis-server");
        assert!(redis.container.cmd.contains(&"--requirepass".to_string()));
        isolation::verify(&redis.container.host_config, &redis.container.user, &[]).unwrap();
        assert!(
            redis
                .container
                .host_config
                .binds
                .as_ref()
                .is_some_and(|binds| binds.iter().any(|bind| bind.contains("/data"))),
            "the redis data dir is a per-environment volume bind"
        );
        assert!(redis.connection.url.starts_with("redis://:"));
    }

    #[test]
    fn s3_service_uses_a_user_owned_tmpfs_data_dir() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["shell"], &["s3"]), creator())
            .unwrap();
        let s3 = &plan.services[0];
        assert_eq!(s3.container.user, "1000");
        assert!(s3.data_volume.is_none());
        isolation::verify(&s3.container.host_config, &s3.container.user, &["/data"]).unwrap();
        let tmpfs = s3.container.host_config.tmpfs.clone().unwrap();
        assert!(
            tmpfs
                .get("/data")
                .is_some_and(|options| options.contains("uid=1000")),
            "the seaweedfs data dir is a uid-mapped tmpfs"
        );
    }

    /// A fresh creating principal for every planned environment.
    fn creator() -> Uuid {
        Uuid::now_v7()
    }

    /// The label mapping: a creator label names exactly one owner; a
    /// missing or malformed label owns nothing (the deny shape that
    /// keeps the role arm alive for admins).
    #[tokio::test]
    async fn env_labels_map_to_owner_attributes() {
        let creator = Uuid::now_v7();
        let mut labels = std::collections::HashMap::new();
        labels.insert(
            crate::isolation::LABEL_CREATOR.to_string(),
            creator.to_string(),
        );
        assert_eq!(
            env_attributes(&labels),
            aioverload_iam::ResourceAttributes::owned_by([creator])
        );
        labels.remove(crate::isolation::LABEL_CREATOR);
        assert_eq!(
            env_attributes(&labels),
            aioverload_iam::ResourceAttributes::empty(),
            "an environment without a creator label owns nothing"
        );
        labels.insert(
            crate::isolation::LABEL_CREATOR.to_string(),
            "not a uuid".into(),
        );
        assert_eq!(
            env_attributes(&labels),
            aioverload_iam::ResourceAttributes::empty(),
            "a malformed creator label owns nothing — deny, not guess"
        );
    }

    /// The resolver serves exactly the environment kind, and exactly
    /// uuid ids — the misdeclare-safe guards (ADR-0012's caveat), both
    /// failing before any engine call.
    #[tokio::test]
    async fn the_resolver_serves_only_env_kind_and_uuid_ids() {
        let orchestrator = orchestrator();
        use aioverload_iam::AttributeResolver;
        let wrong_kind = orchestrator
            .resolve("SandboxToolset", "some id")
            .await
            .unwrap_err();
        assert!(
            wrong_kind
                .to_string()
                .contains("no resource attributes are served"),
            "a misdeclared kind is refused: {wrong_kind}"
        );
        let bad_id = orchestrator.resolve(ENV_KIND, "all").await.unwrap_err();
        assert!(
            bad_id.to_string().contains("is not a uuid"),
            "a literal collection id trips the guard fail-closed: {bad_id}"
        );
    }

    #[test]
    fn every_planned_container_carries_the_env_labels() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["node"], &["postgres"]), creator())
            .unwrap();
        let mut all = vec![&plan.bootstrap];
        all.extend(plan.toolsets.iter().map(|toolset| &toolset.container));
        all.extend(plan.services.iter().map(|service| &service.container));
        for container in all {
            let labels = &container.labels;
            assert_eq!(
                labels.get(isolation::LABEL_MANAGED).map(String::as_str),
                Some("true")
            );
            assert!(labels.contains_key(isolation::LABEL_ENV));
            assert_eq!(
                labels.get(isolation::LABEL_NAME).map(String::as_str),
                Some("demo")
            );
            assert_eq!(
                labels.get(isolation::LABEL_OWNER).map(String::as_str),
                Some("launcher")
            );
            assert_eq!(
                labels.get(isolation::LABEL_CREATOR).map(String::as_str),
                Some(plan.creator.to_string().as_str()),
                "the creating principal rides every resource's labels"
            );
            assert!(labels.contains_key(isolation::LABEL_CREATED));
            assert!(labels.contains_key(isolation::LABEL_ENTRY));
        }
        let primary_labels = &plan.toolsets[0].container.labels;
        assert_eq!(
            primary_labels
                .get(isolation::LABEL_ROLE)
                .map(String::as_str),
            Some(isolation::ROLE_TOOLSET)
        );
        assert_eq!(
            primary_labels
                .get(isolation::LABEL_PRIMARY)
                .map(String::as_str),
            Some("true")
        );
        let services_info: Vec<ConnectionInfo> =
            serde_json::from_str(primary_labels.get(isolation::LABEL_SERVICES_INFO).unwrap())
                .unwrap();
        assert_eq!(services_info.len(), 1);
        assert_eq!(services_info[0].service, "postgres");
    }

    #[test]
    fn planning_rejects_unknown_catalog_ids_and_duplicates() {
        let orchestrator = orchestrator();
        let err = orchestrator
            .plan_env(&manifest(&["haskell"], &[]), creator())
            .unwrap_err();
        assert!(err.to_string().contains("haskell"));

        let err = orchestrator
            .plan_env(&manifest(&["node"], &["cassandra"]), creator())
            .unwrap_err();
        assert!(err.to_string().contains("cassandra"));

        let err = orchestrator
            .plan_env(&manifest(&["node"], &["postgres", "postgres"]), creator())
            .unwrap_err();
        assert!(
            err.to_string().contains("twice"),
            "duplicate services are rejected"
        );
    }

    #[test]
    fn the_bootstrap_takes_the_toolset_user_as_an_argument_never_as_script() {
        let mut weird = crate::toolsets::SHELL.to_entry();
        weird.id = "weird".into();
        weird.user = "u_1x".into();
        let orchestrator = orchestrator_with(
            ToolsetCatalog::with_extras(vec![weird]).unwrap(),
            ServiceCatalog::builtins(),
        );
        let plan = orchestrator
            .plan_env(&manifest(&["weird"], &[]), creator())
            .unwrap();
        assert_eq!(
            plan.bootstrap.cmd,
            vec!["sh", "-c", BOOTSTRAP_SCRIPT, "bootstrap", "u_1x"],
            "the user must ride in as the positional argument $1"
        );
        // the script text is a source constant: no catalog string can
        // alter what the shell runs
        assert!(!BOOTSTRAP_SCRIPT.contains("u_1x"));
        assert!(BOOTSTRAP_SCRIPT.contains(WORKSPACE_PATH));
    }

    #[test]
    fn a_catalog_toolset_running_as_root_is_refused_at_plan_time() {
        let mut root_shell = crate::toolsets::SHELL.to_entry();
        root_shell.id = "root-shell".into();
        root_shell.user = "0".into();
        let orchestrator = orchestrator_with(
            ToolsetCatalog::with_extras(vec![root_shell]).unwrap(),
            ServiceCatalog::builtins(),
        );
        let err = orchestrator
            .plan_env(&manifest(&["root-shell"], &[]), creator())
            .unwrap_err();
        assert!(
            err.to_string().contains("the container user is `0`"),
            "the refusal must name the violation: {err}"
        );
    }

    #[test]
    fn a_catalog_service_running_as_root_is_refused_at_plan_time() {
        let mut root_pg = crate::services::POSTGRES.to_entry();
        root_pg.id = "root-pg".into();
        root_pg.user = "0".into();
        let orchestrator = orchestrator_with(
            ToolsetCatalog::builtins(),
            ServiceCatalog::with_extras(vec![root_pg]).unwrap(),
        );
        let err = orchestrator
            .plan_env(&manifest(&["shell"], &["root-pg"]), creator())
            .unwrap_err();
        assert!(
            err.to_string().contains("the container user is `0`"),
            "the refusal must name the violation: {err}"
        );
    }

    #[test]
    fn planning_refuses_selective_egress_loudly() {
        let orchestrator = orchestrator();
        let mut manifest = manifest(&["node"], &[]);
        manifest.network.allowed_hosts = vec!["pypi.org".into()];
        let err = orchestrator.plan_env(&manifest, creator()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("selective egress"), "{msg}");
        assert!(msg.contains("pypi.org"), "{msg}");
    }

    #[test]
    fn planning_refuses_invalid_manifests() {
        let orchestrator = orchestrator();
        let mut bad_memory = manifest(&["node"], &[]);
        bad_memory.limits.memory_mb = 1;
        assert!(orchestrator.plan_env(&bad_memory, creator()).is_err());
        let empty_toolsets = manifest(&[], &[]);
        assert!(orchestrator.plan_env(&empty_toolsets, creator()).is_err());
    }

    #[test]
    fn healthchecks_convert_to_engine_nanoseconds() {
        let spec = HealthcheckSpec {
            test: "true".into(),
            interval_ms: 1500,
            timeout_ms: 3000,
            retries: 10,
            start_period_ms: 2000,
        };
        let config = healthcheck(&spec);
        assert_eq!(config.test, Some(vec!["CMD-SHELL".into(), "true".into()]));
        assert_eq!(config.interval, Some(1_500_000_000));
        assert_eq!(config.retries, Some(10));
        assert_eq!(config.start_period, Some(2_000_000_000));
    }

    #[test]
    fn vanished_recognizes_only_already_gone_errors() {
        assert!(vanished(
            "Error response from daemon: No such container: abc"
        ));
        assert!(vanished("Error response from daemon: No such volume: data"));
        assert!(vanished("network aioverload-net-abc not found"));
        assert!(!vanished(
            "Error response from daemon: volume is in use - [abc]"
        ));
        assert!(!vanished("permission denied"));
    }

    #[test]
    fn names_are_derived_from_the_environment_id() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["node"], &[]), creator())
            .unwrap();
        let hex = &plan.env_id.simple().to_string();
        assert_eq!(plan.network_name, format!("aioverload-net-{hex}"));
        assert_eq!(plan.workspace_volume, format!("aioverload-ws-{hex}"));
        assert!(
            plan.toolsets[0]
                .container
                .name
                .starts_with("aioverload-demo-")
        );
        assert!(plan.toolsets[0].container.name.ends_with("-toolset-node"));
    }

    #[test]
    fn service_aliases_make_catalog_ids_dns_names() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["node"], &["redis"]), creator())
            .unwrap();
        assert_eq!(plan.services[0].container.aliases, vec!["redis"]);
        assert_eq!(plan.services[0].connection.host, "redis");
    }

    /// A manifest carrying a bridge spec, with an obviously fake test
    /// credential — never a real secret, in fixtures or anywhere else.
    fn bridge_manifest() -> Manifest {
        let mut manifest = manifest(&["shell"], &[]);
        manifest.bridge = Some(crate::manifest::BridgeSpec {
            image: "example/bridge:1.0.0".into(),
            command: vec!["bridge-bin".into(), "--serve".into()],
            env: std::collections::BTreeMap::from([(
                "NATS_URL".to_string(),
                "nats://bridge:test-only-fake@nats:4222".to_string(),
            )]),
        });
        manifest
    }

    #[test]
    fn no_bridge_means_no_bus_network_and_no_bridge_container() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&manifest(&["shell"], &[]), creator())
            .unwrap();
        assert_eq!(plan.bus_network_name, None);
        assert!(plan.bridge.is_none());
    }

    #[test]
    fn a_bridge_spec_plans_the_bus_network_and_the_dual_homed_bridge() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&bridge_manifest(), creator())
            .unwrap();
        let hex = &plan.env_id.simple().to_string();
        assert_eq!(
            plan.bus_network_name.as_deref(),
            Some(format!("aioverload-bus-{hex}").as_str()),
            "the bus network is per-deployment"
        );
        let bridge = plan.bridge.as_ref().expect("the bridge is planned");
        assert_eq!(bridge.image, "example/bridge:1.0.0");
        assert_eq!(bridge.cmd, vec!["bridge-bin", "--serve"]);
        assert_eq!(
            bridge.env,
            vec!["NATS_URL=nats://bridge:test-only-fake@nats:4222"],
            "the bridge-only env comes from the spec, verbatim"
        );
        assert_eq!(bridge.user, BRIDGE_USER, "non-root like every container");
        assert_eq!(bridge.aliases, vec![BRIDGE_ALIAS]);
        assert!(
            bridge
                .host_config
                .binds
                .as_ref()
                .is_none_or(|binds| binds.is_empty()),
            "the bridge never mounts the agent's workspace"
        );
        isolation::verify(&bridge.host_config, &bridge.user, &[])
            .expect("the bridge carries the same isolation envelope");
        assert_eq!(
            bridge.labels.get(isolation::LABEL_ROLE).map(String::as_str),
            Some(isolation::ROLE_BRIDGE)
        );
        assert_eq!(
            bridge.labels.get(isolation::LABEL_ENV).map(String::as_str),
            Some(plan.env_id.to_string().as_str()),
            "the bridge is labeled into the group, so destroy and the sweep find it"
        );
        assert_eq!(
            bridge
                .labels
                .get(isolation::LABEL_CREATOR)
                .map(String::as_str),
            Some(plan.creator.to_string().as_str())
        );
        assert!(
            !bridge.labels.contains_key(isolation::LABEL_SERVICES_INFO),
            "connection info stays on the primary toolset container"
        );
    }

    #[test]
    fn the_planned_bridge_debug_never_prints_a_secret_value() {
        let orchestrator = orchestrator();
        let plan = orchestrator
            .plan_env(&bridge_manifest(), creator())
            .unwrap();
        let printed = format!("{plan:?}");
        assert!(
            printed.contains("NATS_URL"),
            "names stay readable: {printed}"
        );
        assert!(
            !printed.contains("test-only-fake"),
            "no env value ever prints: {printed}"
        );
    }

    #[test]
    fn an_invalid_bridge_spec_fails_at_plan_time() {
        let orchestrator = orchestrator();
        let mut bad = bridge_manifest();
        bad.bridge.as_mut().unwrap().image = "  ".into();
        let err = orchestrator.plan_env(&bad, creator()).unwrap_err();
        assert!(err.to_string().contains("bridge.image"), "{err}");
    }

    #[test]
    fn setup_commands_are_planned_from_the_catalog_entry() {
        let mut custom = crate::toolsets::SHELL.to_entry();
        custom.setup_commands = vec!["echo ready > /workspace/setup-ran.txt".into()];
        let orchestrator = Orchestrator {
            docker: orchestrator().docker,
            toolsets: ToolsetCatalog::with_extras(vec![custom]).unwrap(),
            services: ServiceCatalog::builtins(),
            exec: ExecRunner::new(orchestrator().docker),
        };
        let plan = orchestrator
            .plan_env(&manifest(&["shell"], &[]), creator())
            .unwrap();
        assert_eq!(
            plan.toolsets[0].setup_commands,
            vec!["echo ready > /workspace/setup-ran.txt"]
        );
    }
}
