//! The isolation envelope: the security settings every environment container
//! carries, no exceptions.
//!
//! Every container the orchestrator creates — toolset, attached service,
//! anything a later round adds — passes through [`envelope`], which sets:
//!
//! - a **non-root user** (the catalog entry's uid; root or `0` is refused by
//!   [`verify`]),
//! - a **read-only root filesystem** with tmpfs mounts for `/tmp` and the
//!   entry's writable data paths (the workspace volume stays writable at
//!   `/workspace`),
//! - **CPU, memory and pid limits** from the manifest,
//! - **no egress by default** (the environment network is internal; see
//!   [`crate::orchestrator`]),
//! - **never privileged**: no extra capabilities, `ALL` dropped,
//!   `no-new-privileges` set.
//!
//! [`verify`] is the executable form of that promise: the unit tests run it
//! on every container configuration the orchestrator builds, and the
//! integration tests run it on the containers the engine actually created
//! (through `docker inspect`).

use bollard::models::HostConfig;

use crate::manifest::ResourceLimits;

/// Label marking a resource as managed by this daemon (containers, networks,
/// volumes): the garbage collector and the list/inspect APIs rely on it.
pub const LABEL_MANAGED: &str = "io.aioverload.managed";
/// Label carrying the environment id a resource belongs to.
pub const LABEL_ENV: &str = "io.aioverload.env";
/// Label carrying the environment name.
pub const LABEL_NAME: &str = "io.aioverload.name";
/// Label carrying the environment owner (the creating principal).
pub const LABEL_OWNER: &str = "io.aioverload.owner";
/// The creating principal's id (uuid): the platform owner of the
/// environment — the id the attribute resolver names as the resource's
/// owner (ADR-0012). Never derived from client input beyond the
/// guard-verified principal.
pub const LABEL_CREATOR: &str = "io.aioverload.creator";
/// Label carrying the environment creation time, in Unix seconds.
pub const LABEL_CREATED: &str = "io.aioverload.created";
/// Label carrying the role of a container: `toolset` or `service`.
pub const LABEL_ROLE: &str = "io.aioverload.role";
/// Label carrying the catalog entry id a container was built from.
pub const LABEL_ENTRY: &str = "io.aioverload.entry";
/// Label marking the environment's primary container (where exec commands
/// run by default and the connection info is anchored).
pub const LABEL_PRIMARY: &str = "io.aioverload.primary";
/// Label carrying the JSON array of [`crate::services::ConnectionInfo`] of an
/// environment's attached services.
pub const LABEL_SERVICES_INFO: &str = "io.aioverload.services-info";
/// Label carrying the manifest order of a container within its role, so
/// inspections rebuild the manifest's order (toolsets first, then services).
pub const LABEL_ORDER: &str = "io.aioverload.order";

/// Role label value for toolset containers.
pub const ROLE_TOOLSET: &str = "toolset";
/// Role label value for attached-service containers.
pub const ROLE_SERVICE: &str = "service";
/// Role label value for the bridge sidecar container of a deployment group
/// (ADR-0019) — and for its bus network, the second internal network only
/// the bridge joins.
pub const ROLE_BRIDGE: &str = "bridge";

/// Default tmpfs size for `/tmp`, in bytes (64 MiB).
pub const TMPFS_SIZE: u64 = 64 * 1024 * 1024;

/// The mount options of a tmpfs directory: writable, but no execution, no
/// setuid bits, and size-capped.
const TMPFS_OPTIONS: &str = "rw,noexec,nosuid";

/// Returns the default isolation envelope for the given resource limits:
/// the [`HostConfig`] every container starts from, before its own binds and
/// data mounts are added.
///
/// [`verify`] on the result of this function (plus a non-root user) is what
/// the isolation unit tests assert.
#[must_use]
pub fn envelope(limits: &ResourceLimits) -> HostConfig {
    HostConfig {
        readonly_rootfs: Some(true),
        privileged: Some(false),
        cap_drop: Some(vec!["ALL".into()]),
        security_opt: Some(vec!["no-new-privileges".into()]),
        nano_cpus: Some((limits.cpus * 1_000_000_000.0) as i64),
        memory: Some((limits.memory_mb * 1024 * 1024) as i64),
        pids_limit: Some(limits.pids as i64),
        tmpfs: Some(tmpfs_map(&[("/tmp", TMPFS_SIZE)])),
        ..HostConfig::default()
    }
}

/// Adds one tmpfs directory to a [`HostConfig`] (creating the map when
/// needed), with the standard options and the given size in bytes.
pub fn add_tmpfs(config: &mut HostConfig, path: &str, size: u64) {
    let map = config
        .tmpfs
        .get_or_insert_with(std::collections::HashMap::new);
    map.insert(path.into(), format!("{TMPFS_OPTIONS},size={size}"));
}

/// Adds one tmpfs directory owned by the container's user, for data paths of
/// images whose directories are root-owned: the `uid=`/`mode=` mount options
/// make them writable by that uid without any privileged chown.
pub fn add_user_tmpfs(config: &mut HostConfig, path: &str, size: u64, user: &str) {
    let map = config
        .tmpfs
        .get_or_insert_with(std::collections::HashMap::new);
    map.insert(
        path.into(),
        format!("{TMPFS_OPTIONS},size={size},uid={user},mode=0700"),
    );
}

/// Builds a tmpfs map from `(path, size)` pairs.
fn tmpfs_map(dirs: &[(&str, u64)]) -> std::collections::HashMap<String, String> {
    dirs.iter()
        .map(|(path, size)| ((*path).to_string(), format!("{TMPFS_OPTIONS},size={size}")))
        .collect()
}

/// Verifies that a container configuration carries the full isolation
/// envelope.
///
/// `user` is the configured container user (checked against root);
/// `expect_tmpfs` are tmpfs directories the caller expects besides `/tmp`.
///
/// # Errors
///
/// Returns one clear error naming the missing or wrong setting.
pub fn verify(config: &HostConfig, user: &str, expect_tmpfs: &[&str]) -> Result<(), String> {
    let refuse = |what: String| Err(format!("isolation envelope violated: {what}"));
    if user == "root" || user == "0" {
        return refuse(format!(
            "the container user is `{user}` (non-root required)"
        ));
    }
    if config.cap_add.as_ref().is_some_and(|caps| !caps.is_empty()) {
        return refuse("capabilities are added".into());
    }
    verify_common(config, expect_tmpfs)
}

/// Verifies the bootstrap container: the one documented exception to the
/// envelope — it runs as uid 0 because nothing else can hand the fresh
/// workspace volume to the toolset user — pinned to exactly that exception:
/// no network, only the `CHOWN` capability added, every other envelope
/// setting in place.
///
/// # Errors
///
/// Returns one clear error naming the missing or wrong setting.
pub fn verify_bootstrap(config: &HostConfig, user: &str) -> Result<(), String> {
    let refuse = |what: String| Err(format!("bootstrap envelope violated: {what}"));
    if user != "0" {
        return refuse(format!("the bootstrap must run as uid 0, not `{user}`"));
    }
    if config.network_mode.as_deref() != Some("none") {
        return refuse("the bootstrap must be attached to no network".into());
    }
    let added = config.cap_add.as_deref().unwrap_or(&[]);
    if added.len() != 1 || added[0] != "CHOWN" {
        return refuse("the bootstrap may add exactly the CHOWN capability".into());
    }
    verify_common(config, &[])
}

/// The settings every container shares, the bootstrap included: read-only
/// root filesystem, never privileged, all capabilities dropped,
/// no-new-privileges, resource limits, and the expected tmpfs mounts.
fn verify_common(config: &HostConfig, expect_tmpfs: &[&str]) -> Result<(), String> {
    let refuse = |what: String| Err(format!("isolation envelope violated: {what}"));
    if config.readonly_rootfs != Some(true) {
        return refuse("the root filesystem is not read-only".into());
    }
    if config.privileged.unwrap_or(false) {
        return refuse("the container is privileged".into());
    }
    let Some(cap_drop) = &config.cap_drop else {
        return refuse("no capabilities are dropped".into());
    };
    if !cap_drop.iter().any(|cap| cap == "ALL") {
        return refuse("not all capabilities are dropped".into());
    }
    let Some(security_opt) = &config.security_opt else {
        return refuse("no security options are set".into());
    };
    if !security_opt.iter().any(|opt| opt == "no-new-privileges") {
        return refuse("no-new-privileges is not set".into());
    }
    if config.nano_cpus.unwrap_or(0) <= 0 {
        return refuse("no CPU limit is set".into());
    }
    if config.memory.unwrap_or(0) <= 0 {
        return refuse("no memory limit is set".into());
    }
    if config.pids_limit.unwrap_or(0) <= 0 {
        return refuse("no pid limit is set".into());
    }
    let Some(tmpfs) = &config.tmpfs else {
        return refuse("no tmpfs directories are mounted".into());
    };
    for path in expect_tmpfs.iter().chain(std::iter::once(&"/tmp")) {
        let Some(options) = tmpfs.get(*path) else {
            return refuse(format!("no tmpfs is mounted at `{path}`"));
        };
        if !options.starts_with("rw") || !options.contains("noexec") {
            return refuse(format!("the tmpfs at `{path}` is not rw,noexec: {options}"));
        }
    }
    Ok(())
}

/// Validates a catalog entry's container user before it ever reaches a
/// container configuration: a uid (`"1000"`), a `uid:gid` pair, or a POSIX
/// username (`[a-z_][a-z0-9_-]*`).
///
/// The charset deliberately admits no shell metacharacters, spaces or
/// quotes. This is a format check only: `"0"` is a valid format — the
/// envelope check [`verify`] refuses it at plan time.
///
/// # Errors
///
/// Returns one clear error naming the invalid user and the allowed shapes.
pub fn validate_catalog_user(user: &str) -> Result<(), String> {
    let refuse = || {
        Err(format!(
            "invalid container user `{user}`: expected a uid, a uid:gid pair, or a POSIX username"
        ))
    };
    if user.is_empty() {
        return refuse();
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let username = |s: &str| {
        let mut chars = s.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    };
    match user.split_once(':') {
        Some((owner, group)) => {
            if !((digits(owner) || username(owner)) && (digits(group) || username(group))) {
                return refuse();
            }
        }
        None => {
            if !(digits(user) || username(user)) {
                return refuse();
            }
        }
    }
    Ok(())
}

/// The labels every resource of an environment carries.
///
/// # Errors
///
/// Returns an error when the created timestamp cannot be parsed (never for
/// the caller's `chrono` timestamps).
pub fn env_labels(
    env_id: uuid::Uuid,
    name: &str,
    owner: &str,
    creator: uuid::Uuid,
    created: chrono::DateTime<chrono::Utc>,
    role: &str,
) -> std::collections::HashMap<String, String> {
    let mut labels = std::collections::HashMap::new();
    labels.insert(LABEL_MANAGED.into(), "true".into());
    labels.insert(LABEL_ENV.into(), env_id.to_string());
    labels.insert(LABEL_NAME.into(), name.into());
    labels.insert(LABEL_OWNER.into(), owner.into());
    labels.insert(LABEL_CREATOR.into(), creator.to_string());
    labels.insert(LABEL_CREATED.into(), created.timestamp().to_string());
    labels.insert(LABEL_ROLE.into(), role.into());
    labels
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ResourceLimits;

    #[test]
    fn the_envelope_carries_every_setting() {
        let limits = ResourceLimits {
            cpus: 1.5,
            memory_mb: 512,
            pids: 128,
        };
        let config = envelope(&limits);
        verify(&config, "1000", &[]).unwrap();
        assert_eq!(config.readonly_rootfs, Some(true));
        assert_eq!(config.privileged, Some(false));
        assert_eq!(config.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(config.nano_cpus, Some(1_500_000_000));
        assert_eq!(config.memory, Some(512 * 1024 * 1024));
        assert_eq!(config.pids_limit, Some(128));
        let tmpfs = config.tmpfs.unwrap();
        assert_eq!(
            tmpfs.get("/tmp").map(String::as_str),
            Some("rw,noexec,nosuid,size=67108864")
        );
    }

    #[test]
    fn the_bootstrap_check_pins_its_documented_exception() {
        let mut config = envelope(&ResourceLimits::default());
        config.network_mode = Some("none".into());
        config.cap_add = Some(vec!["CHOWN".into()]);
        assert!(verify_bootstrap(&config, "0").is_ok());

        // any drift from the pinned exception bites
        assert!(
            verify_bootstrap(&config, "1000")
                .unwrap_err()
                .contains("uid 0")
        );
        let mut online = config.clone();
        online.network_mode = None;
        assert!(
            verify_bootstrap(&online, "0")
                .unwrap_err()
                .contains("no network")
        );
        let mut caps = config.clone();
        caps.cap_add = Some(vec!["CHOWN".into(), "SYS_ADMIN".into()]);
        assert!(verify_bootstrap(&caps, "0").unwrap_err().contains("CHOWN"));
        let mut weak = config;
        weak.readonly_rootfs = Some(false);
        assert!(
            verify_bootstrap(&weak, "0")
                .unwrap_err()
                .contains("read-only")
        );
    }

    #[test]
    fn verification_bites_on_every_violation() {
        let limits = ResourceLimits::default();
        let good = envelope(&limits);

        // root user
        let mut config = good.clone();
        assert!(verify(&config, "root", &[]).is_err());
        assert!(verify(&config, "0", &[]).is_err());

        // writable root filesystem
        config = good.clone();
        config.readonly_rootfs = Some(false);
        assert!(
            verify(&config, "100", &[])
                .unwrap_err()
                .contains("read-only")
        );

        // privileged
        config = good.clone();
        config.privileged = Some(true);
        assert!(
            verify(&config, "100", &[])
                .unwrap_err()
                .contains("privileged")
        );

        // capabilities kept
        config = good.clone();
        config.cap_drop = Some(vec!["NET_ADMIN".into()]);
        assert!(verify(&config, "100", &[]).unwrap_err().contains("dropped"));
        config = good.clone();
        config.cap_add = Some(vec!["SYS_ADMIN".into()]);
        assert!(verify(&config, "100", &[]).unwrap_err().contains("added"));

        // no-new-privileges missing
        config = good.clone();
        config.security_opt = Some(vec![]);
        assert!(
            verify(&config, "100", &[])
                .unwrap_err()
                .contains("no-new-privileges")
        );

        // missing resource limits
        config = good.clone();
        config.nano_cpus = None;
        assert!(verify(&config, "100", &[]).unwrap_err().contains("CPU"));
        config = good.clone();
        config.memory = None;
        assert!(verify(&config, "100", &[]).unwrap_err().contains("memory"));
        config = good.clone();
        config.pids_limit = None;
        assert!(verify(&config, "100", &[]).unwrap_err().contains("pid"));

        // missing / expected tmpfs
        config = good.clone();
        config.tmpfs = None;
        assert!(verify(&config, "100", &[]).unwrap_err().contains("tmpfs"));
        config = good.clone();
        assert!(
            verify(&config, "100", &["/var/lib/postgresql/data"])
                .unwrap_err()
                .contains("/var/lib/postgresql/data")
        );
    }

    #[test]
    fn data_tmpfs_mounts_are_user_owned_and_expected_by_verify() {
        let mut config = envelope(&ResourceLimits::default());
        add_tmpfs(&mut config, "/data", 1024);
        add_user_tmpfs(&mut config, "/data2", 2048, "1000");
        verify(&config, "1000", &["/data", "/data2"]).unwrap();
        let tmpfs = config.tmpfs.unwrap();
        assert_eq!(
            tmpfs.get("/data").map(String::as_str),
            Some("rw,noexec,nosuid,size=1024")
        );
        assert_eq!(
            tmpfs.get("/data2").map(String::as_str),
            Some("rw,noexec,nosuid,size=2048,uid=1000,mode=0700")
        );
    }

    #[test]
    fn env_labels_carry_the_environment_bookkeeping() {
        use chrono::TimeZone;
        let created = chrono::Utc.timestamp_opt(1730000000, 0).unwrap();
        let labels = env_labels(
            uuid::Uuid::now_v7(),
            "demo",
            "launcher",
            uuid::Uuid::now_v7(),
            created,
            "toolset",
        );
        assert_eq!(labels.get(LABEL_MANAGED).map(String::as_str), Some("true"));
        assert_eq!(labels.get(LABEL_ROLE).map(String::as_str), Some("toolset"));
        assert_eq!(
            labels.get(LABEL_CREATED).map(String::as_str),
            Some("1730000000")
        );
        assert!(labels.contains_key(LABEL_ENV));
    }
}
