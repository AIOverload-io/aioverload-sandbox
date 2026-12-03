//! The declarative environment definition.
//!
//! An environment is fully described by a [`Manifest`]: the toolsets it runs
//! (catalog ids), the services attached to it (catalog ids plus options), its
//! resource limits and its network policy. Everything is data — the catalogs
//! resolve the ids to images and settings, the orchestrator turns the manifest
//! into isolated containers.
//!
//! A manifest is *validated up front* ([`Manifest::validate`]): a bad name, an
//! unknown toolset, an oversized limit or a malformed host never reaches the
//! container engine, and the error says exactly which field is wrong.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::SharedResult;

/// Highest CPU count one environment may reserve, in whole cores.
pub const MAX_CPUS: f64 = 16.0;
/// Smallest memory reservation accepted, in MiB.
pub const MIN_MEMORY_MB: u64 = 64;
/// Highest memory reservation accepted, in MiB.
pub const MAX_MEMORY_MB: u64 = 16384;
/// Smallest process limit accepted.
pub const MIN_PIDS: u64 = 32;
/// Highest process limit accepted.
pub const MAX_PIDS: u64 = 4096;

/// Default CPU reservation, in whole cores.
pub const DEFAULT_CPUS: f64 = 2.0;
/// Default memory reservation, in MiB.
pub const DEFAULT_MEMORY_MB: u64 = 2048;
/// Default process limit.
pub const DEFAULT_PIDS: u64 = 512;

/// The longest environment name accepted.
const MAX_NAME_LEN: usize = 48;

/// The declarative environment definition: toolsets, attached services,
/// resource limits and network policy.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
///
/// use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
///
/// let manifest = Manifest {
///     name: "demo".into(),
///     owner: "launcher".into(),
///     toolsets: vec!["python-uv".into()],
///     toolset_env: BTreeMap::new(),
///     services: vec![],
///     limits: ResourceLimits::default(),
///     network: NetworkPolicy::default(),
///     bridge: None,
/// };
/// manifest.validate().unwrap();
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Environment name: lowercase `[a-z0-9][a-z0-9-]`, at most 48 characters.
    pub name: String,
    /// The principal that created the environment; the future IAM guard turns
    /// this into the resource owner the Cedar policies check.
    pub owner: String,
    /// Toolset catalog ids to install, in order; the first one is the primary
    /// container where [`crate::exec`] commands run by default.
    pub toolsets: Vec<String>,
    /// Declarative per-toolset environment, keyed by toolset id: each entry's
    /// pairs merge over the catalog entry's own `env` when that toolset's
    /// container is planned — deterministic (sorted keys), the manifest wins
    /// a key conflict.
    ///
    /// Values MUST be non-secret — a deployment coordinate like
    /// `DEPLOYMENT_ID`, never a credential: they travel on every face, the
    /// NATS command face and JetStream included, and persist unredacted in
    /// the get-or-create row. The platform does not inspect values for
    /// credentials — the rule binds the caller, not the validator. The
    /// bridge spec's `env` stays the only secret channel, its HTTP-only
    /// invariant unchanged.
    #[serde(default)]
    pub toolset_env: BTreeMap<String, BTreeMap<String, String>>,
    /// Attached-service catalog ids with their per-environment options.
    #[serde(default)]
    pub services: Vec<ServiceRequest>,
    /// CPU, memory and process limits applied to every container of the
    /// environment.
    #[serde(default)]
    pub limits: ResourceLimits,
    /// Network policy of the environment: no egress unless hosts are explicitly
    /// allowed.
    #[serde(default)]
    pub network: NetworkPolicy,
    /// The optional bridge sidecar of an agent deployment (ADR-0019): one
    /// container realized next to the environment, the only one attached to
    /// both the environment network and the internal bus network. Absent,
    /// the environment is exactly what it always was.
    #[serde(default)]
    pub bridge: Option<BridgeSpec>,
}

/// The redaction marker standing in for secret values wherever a
/// [`BridgeSpec`] is printed or persisted: Debug output, the get-or-create
/// row. The value never leaves the process that received it.
pub const REDACTED: &str = "<redacted>";

/// The bridge sidecar of an agent deployment (ADR-0019): image, command and
/// the bridge-only environment.
///
/// The `env` is **secret-bearing** — it carries the deployment's credentials
/// (the agent principal's API key, the NATS credential). Three rules follow,
/// and the codebase enforces each one:
///
/// - its [`Debug`] impl prints the variable names with every value redacted;
/// - a manifest carrying one never rides the NATS command face: the client
///   refuses it before serialization and the handler rejects it defensively,
///   so no secret ever enters JetStream (ADR-0019 decision 4);
/// - the HTTP face — the documented ADR-0013 synchronous exception — accepts
///   it, and the get-or-create row persists only the redacted form
///   ([`BridgeSpec::redacted`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeSpec {
    /// The bridge container image, with a pinned tag (never `latest`).
    pub image: String,
    /// The bridge command and its arguments; empty runs the image's default
    /// command.
    #[serde(default)]
    pub command: Vec<String>,
    /// The bridge-only environment, `KEY=VALUE` — the deployment's
    /// credentials live here and nowhere else in the deployment group.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for BridgeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the env values are the deployment's secrets: names print, values
        // never do
        let redacted: BTreeMap<&String, &str> =
            self.env.keys().map(|key| (key, REDACTED)).collect();
        f.debug_struct("BridgeSpec")
            .field("image", &self.image)
            .field("command", &self.command)
            .field("env", &redacted)
            .finish()
    }
}

impl BridgeSpec {
    /// A copy with every env value replaced by [`REDACTED`] — the only form
    /// that may be persisted (the get-or-create row). The structure (image,
    /// command, variable names) stays readable for operators.
    #[must_use]
    pub fn redacted(&self) -> Self {
        BridgeSpec {
            image: self.image.clone(),
            command: self.command.clone(),
            env: self
                .env
                .keys()
                .map(|key| (key.clone(), REDACTED.to_string()))
                .collect(),
        }
    }

    /// Validates the spec so a bad one never reaches the container engine:
    /// a non-empty image reference without whitespace, environment variable
    /// names in `[A-Za-z_][A-Za-z0-9_]*`, and values that survive the
    /// engine's `KEY=VALUE` line format (no NUL, no line breaks).
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the offending field.
    pub fn validate(&self) -> SharedResult<()> {
        if self.image.trim().is_empty() {
            return Err("the manifest bridge.image must not be empty".into());
        }
        if self.image.chars().any(char::is_whitespace) {
            return Err(format!(
                "the manifest bridge.image `{}` must not contain whitespace",
                self.image
            )
            .into());
        }
        for (key, value) in &self.env {
            validate_env_pair("bridge.env", key, value)?;
        }
        Ok(())
    }
}

/// One `KEY=VALUE` pair check shared by every declarative env map of the
/// manifest: the name in `[A-Za-z_][A-Za-z0-9_]*`, the value free of what
/// the engine's `KEY=VALUE` line format cannot carry. `field` names the map
/// in the error.
fn validate_env_pair(field: &str, key: &str, value: &str) -> SharedResult<()> {
    let valid_key = !key.is_empty()
        && key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_key {
        return Err(format!(
            "the manifest {field} name `{key}` is invalid: expected [A-Za-z_][A-Za-z0-9_]*"
        )
        .into());
    }
    if value.contains(['\0', '\n', '\r']) {
        return Err(format!(
            "the manifest {field} value of `{key}` contains a NUL or a line break, which the engine's KEY=VALUE format cannot carry"
        )
        .into());
    }
    Ok(())
}

/// One attached service: the catalog id plus per-environment options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceRequest {
    /// Service catalog id, e.g. `postgres`.
    pub id: String,
    /// Options overriding the catalog entry defaults for this environment,
    /// e.g. `{"database": "app"}`.
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

impl ServiceRequest {
    /// A service request with no options.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        ServiceRequest {
            id: id.into(),
            options: BTreeMap::new(),
        }
    }
}

impl From<&str> for ServiceRequest {
    fn from(id: &str) -> Self {
        ServiceRequest::new(id)
    }
}

impl From<String> for ServiceRequest {
    fn from(id: String) -> Self {
        ServiceRequest::new(id)
    }
}

/// Resource limits applied to every container of the environment.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// CPU reservation in whole cores (1.0 is one core).
    #[serde(default = "default_cpus")]
    pub cpus: f64,
    /// Memory reservation in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u64,
    /// Maximum number of processes (kernel pids limit).
    #[serde(default = "default_pids")]
    pub pids: u64,
}

/// Field default: [`DEFAULT_CPUS`].
fn default_cpus() -> f64 {
    DEFAULT_CPUS
}

/// Field default: [`DEFAULT_MEMORY_MB`].
fn default_memory_mb() -> u64 {
    DEFAULT_MEMORY_MB
}

/// Field default: [`DEFAULT_PIDS`].
fn default_pids() -> u64 {
    DEFAULT_PIDS
}

impl Default for ResourceLimits {
    fn default() -> Self {
        ResourceLimits {
            cpus: DEFAULT_CPUS,
            memory_mb: DEFAULT_MEMORY_MB,
            pids: DEFAULT_PIDS,
        }
    }
}

/// The network policy of an environment.
///
/// The default is **no egress**: the environment network is internal, so the
/// container engine itself enforces that nothing leaves. `allowed_hosts`
/// declares the exceptions — see the module documentation of
/// [`crate::orchestrator`] for what v0 does with them.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// Hosts the environment may reach; empty means no egress at all.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl Manifest {
    /// Validates the manifest so a bad one never reaches the container
    /// engine.
    ///
    /// Checked: name syntax and length, non-empty owner, at least one toolset,
    /// limit bounds, host syntax of the network policy, and the per-toolset
    /// environment — every `toolset_env` key must name a declared toolset and
    /// every pair must survive the engine's `KEY=VALUE` format.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the offending field.
    pub fn validate(&self) -> SharedResult<()> {
        validate_name(&self.name)?;
        if self.owner.trim().is_empty() {
            return Err("the manifest owner must not be empty".into());
        }
        if self.toolsets.is_empty() {
            return Err("the manifest must declare at least one toolset".into());
        }
        for toolset in &self.toolsets {
            if toolset.trim().is_empty() {
                return Err("toolset ids must not be empty".into());
            }
        }
        for (toolset, env) in &self.toolset_env {
            if !self.toolsets.iter().any(|declared| declared == toolset) {
                return Err(format!(
                    "the manifest toolset_env names `{toolset}`, which the toolsets list does not declare"
                )
                .into());
            }
            for (key, value) in env {
                validate_env_pair("toolset_env", key, value)?;
            }
        }
        for service in &self.services {
            if service.id.trim().is_empty() {
                return Err("service ids must not be empty".into());
            }
        }
        self.limits.validate()?;
        self.network.validate()?;
        if let Some(bridge) = &self.bridge {
            bridge.validate()?;
        }
        Ok(())
    }

    /// Whether the manifest carries a bridge spec — and is therefore
    /// secret-bearing (ADR-0019): such a manifest is composed through the
    /// HTTP face only, never published on the NATS command face. A manifest
    /// whose only extra is `toolset_env` is not secret-bearing: that field
    /// is required to be non-secret (see its documentation — the platform
    /// does not inspect values) and rides every face.
    #[must_use]
    pub fn carries_secrets(&self) -> bool {
        self.bridge.is_some()
    }
}

impl ResourceLimits {
    /// Validates the limit bounds.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the offending limit.
    pub fn validate(&self) -> SharedResult<()> {
        if self.cpus <= 0.0 || self.cpus > MAX_CPUS {
            return Err(format!(
                "the manifest limits.cpus must be greater than 0 and at most {MAX_CPUS} (got {})",
                self.cpus
            )
            .into());
        }
        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&self.memory_mb) {
            return Err(format!(
                "the manifest limits.memory_mb must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB} (got {})",
                self.memory_mb
            )
            .into());
        }
        if !(MIN_PIDS..=MAX_PIDS).contains(&self.pids) {
            return Err(format!(
                "the manifest limits.pids must be between {MIN_PIDS} and {MAX_PIDS} (got {})",
                self.pids
            )
            .into());
        }
        Ok(())
    }
}

impl NetworkPolicy {
    /// Validates the allowed hosts as DNS names (a dot-separated sequence of
    /// labels, each `[a-z0-9-]`, optionally a leading `.` for a whole domain
    /// and a `:port` suffix).
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the offending host.
    pub fn validate(&self) -> SharedResult<()> {
        for host in &self.allowed_hosts {
            if !is_dns_host(host) {
                return Err(format!(
                    "the manifest network.allowed_hosts entry `{host}` is not a valid DNS host (lowercase labels, optional leading `.` for a domain, optional `:port`)"
                )
                .into());
            }
        }
        Ok(())
    }
}

/// Validates the environment name: lowercase `[a-z0-9-]`, must start and end
/// alphanumeric, at most 48 characters (it becomes part of container,
/// network and volume names).
fn validate_name(name: &str) -> SharedResult<()> {
    let invalid = |why: &str| format!("the manifest name `{name}` is invalid: {why}");
    if name.len() > MAX_NAME_LEN {
        return Err(invalid(&format!("longer than {MAX_NAME_LEN} characters")).into());
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(invalid("it is empty").into());
    };
    let last = name.chars().next_back();
    let valid_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    if !first.is_ascii_alphanumeric() {
        return Err(invalid("it must start with a lowercase letter or digit").into());
    }
    if !last.is_some_and(|c| c.is_ascii_alphanumeric()) {
        return Err(invalid("it must end with a lowercase letter or digit").into());
    }
    if !name.chars().all(valid_char) {
        return Err(invalid("only lowercase letters, digits and `-` are allowed").into());
    }
    if name.contains("--") {
        return Err(invalid("it must not contain `--`").into());
    }
    Ok(())
}

/// One DNS host check: dot-separated labels of `[a-z0-9-]`, optionally a
/// single leading `.` (whole domain) and an optional `:port` suffix.
fn is_dns_host(raw: &str) -> bool {
    let host = raw.strip_suffix_port();
    let Some(host) = host else {
        return false;
    };
    let host = host.strip_prefix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.iter().all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

/// Helper for [`is_dns_host`]: strips a `:port` suffix, `None` when the port
/// is not a number.
trait StripPort {
    /// The host without its `:port` suffix, `None` on an invalid port.
    fn strip_suffix_port(&self) -> Option<&str>;
}

impl StripPort for str {
    fn strip_suffix_port(&self) -> Option<&str> {
        match self.rsplit_once(':') {
            None => Some(self),
            Some((host, port))
                if !port.is_empty() && port.parse::<u32>().is_ok_and(|p| p > 0 && p <= 65535) =>
            {
                Some(host)
            }
            Some(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str) -> Manifest {
        Manifest {
            name: name.into(),
            owner: "launcher".into(),
            toolsets: vec!["python-uv".into()],
            toolset_env: BTreeMap::new(),
            services: vec![],
            limits: ResourceLimits::default(),
            network: NetworkPolicy::default(),
            bridge: None,
        }
    }

    #[test]
    fn a_minimal_valid_manifest_passes() {
        manifest("demo").validate().unwrap();
    }

    #[test]
    fn defaults_fill_missing_fields_on_parse() {
        let parsed: Manifest =
            serde_json::from_str(r#"{"name":"demo","owner":"o","toolsets":["python-uv"]}"#)
                .unwrap();
        assert_eq!(parsed.limits, ResourceLimits::default());
        assert_eq!(parsed.network, NetworkPolicy::default());
        assert!(parsed.services.is_empty());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = serde_json::from_str::<Manifest>(
            r#"{"name":"demo","owner":"o","toolsets":[],"bogus":1}"#,
        );
        assert!(err.is_err(), "typos must fail, not silently pass");
    }

    #[test]
    fn toolset_env_defaults_to_empty_and_parses_when_present() {
        let parsed: Manifest =
            serde_json::from_str(r#"{"name":"demo","owner":"o","toolsets":["python-uv"]}"#)
                .unwrap();
        assert!(parsed.toolset_env.is_empty());
        assert!(!parsed.carries_secrets());

        let parsed: Manifest = serde_json::from_str(
            r#"{"name":"demo","owner":"o","toolsets":["python-uv"],
                "toolset_env":{"python-uv":{"DEPLOYMENT_ID":"dep-test"}}}"#,
        )
        .unwrap();
        assert_eq!(parsed.toolset_env["python-uv"]["DEPLOYMENT_ID"], "dep-test");
        parsed.validate().unwrap();
        assert!(
            !parsed.carries_secrets(),
            "a toolset_env-only manifest is not secret-bearing"
        );
    }

    #[test]
    fn toolset_env_references_and_pairs_are_validated() {
        // a key that names no declared toolset never reaches the engine
        let mut bad = manifest("demo");
        bad.toolset_env.insert(
            "node".into(),
            BTreeMap::from([("K".to_string(), "v".to_string())]),
        );
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains("node"), "the error names the toolset: {err}");
        assert!(
            err.contains("toolset_env"),
            "the error names the field: {err}"
        );

        // the KEY=VALUE rules are the bridge spec's
        let mut bad = manifest("demo");
        bad.toolset_env.insert(
            "python-uv".into(),
            BTreeMap::from([("1BAD".to_string(), "v".to_string())]),
        );
        assert!(bad.validate().unwrap_err().to_string().contains("1BAD"));
        let mut bad = manifest("demo");
        bad.toolset_env.insert(
            "python-uv".into(),
            BTreeMap::from([("GOOD_KEY".to_string(), "two\nlines".to_string())]),
        );
        assert!(bad.validate().unwrap_err().to_string().contains("GOOD_KEY"));

        // a declared reference with clean pairs passes
        let mut good = manifest("demo");
        good.toolset_env.insert(
            "python-uv".into(),
            BTreeMap::from([("DEPLOYMENT_ID".to_string(), "dep-test".to_string())]),
        );
        good.validate().unwrap();
    }

    #[test]
    fn bad_names_are_rejected_with_clear_errors() {
        for name in ["", "Demo", "demo_", "-demo", "demo-", "de--mo", "démon"] {
            let err = manifest(name).validate().unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(name) || name.is_empty(),
                "error names it: {msg}"
            );
            assert!(msg.contains("name"), "error names the field: {msg}");
        }
        let too_long = "a".repeat(MAX_NAME_LEN + 1);
        let err = manifest(&too_long).validate().unwrap_err();
        assert!(err.to_string().contains("longer than"));
    }

    #[test]
    fn empty_owner_or_toolsets_are_rejected() {
        let mut bad = manifest("demo");
        bad.owner = "  ".into();
        assert!(bad.validate().unwrap_err().to_string().contains("owner"));

        let mut empty = manifest("demo");
        empty.toolsets = vec![];
        assert!(
            empty
                .validate()
                .unwrap_err()
                .to_string()
                .contains("toolset"),
            "at least one toolset is required"
        );
    }

    #[test]
    fn limit_bounds_are_enforced() {
        let mut bad = manifest("demo");
        bad.limits.cpus = 0.0;
        assert!(bad.validate().unwrap_err().to_string().contains("cpus"));
        bad.limits.cpus = MAX_CPUS + 1.0;
        assert!(bad.validate().unwrap_err().to_string().contains("cpus"));
        bad.limits.cpus = 1.5;
        bad.limits.memory_mb = MIN_MEMORY_MB - 1;
        assert!(
            bad.validate()
                .unwrap_err()
                .to_string()
                .contains("memory_mb")
        );
        bad.limits.memory_mb = MAX_MEMORY_MB;
        bad.limits.pids = MAX_PIDS + 1;
        assert!(bad.validate().unwrap_err().to_string().contains("pids"));
        bad.limits.pids = MIN_PIDS;
        bad.validate().unwrap();
    }

    #[test]
    fn host_syntax_is_validated() {
        for host in [
            "pypi.org",
            ".pypi.org",
            "objects.githubusercontent.com",
            "pypi.org:443",
        ] {
            let policy = NetworkPolicy {
                allowed_hosts: vec![host.into()],
            };
            policy.validate().unwrap_or_else(|e| panic!("{host}: {e}"));
        }
        for host in [
            "",
            "PYPI.ORG",
            "pypi..org",
            "pypi.org:",
            "pypi:99999",
            "-pypi.org",
        ] {
            let policy = NetworkPolicy {
                allowed_hosts: vec![host.into()],
            };
            let err = policy.validate().unwrap_err().to_string();
            assert!(
                err.contains(host) || host.is_empty(),
                "error names the host: {err}"
            );
        }
    }

    /// A bridge spec with an obviously fake, test-only credential — never a
    /// real secret, in fixtures or anywhere else.
    fn bridge_spec() -> BridgeSpec {
        BridgeSpec {
            image: "ghcr.io/astral-sh/uv:0.9.30-python3.13-bookworm-slim".into(),
            command: vec!["python3".into(), "-m".into(), "http.server".into()],
            env: BTreeMap::from([
                (
                    "NATS_URL".to_string(),
                    "nats://user:test-only-fake@nats:4222".to_string(),
                ),
                ("DEPLOYMENT_ID".to_string(), "dep-test".to_string()),
            ]),
        }
    }

    #[test]
    fn a_manifest_without_a_bridge_parses_and_carries_no_secret() {
        let parsed: Manifest =
            serde_json::from_str(r#"{"name":"demo","owner":"o","toolsets":["python-uv"]}"#)
                .unwrap();
        assert_eq!(parsed.bridge, None);
        assert!(!parsed.carries_secrets());
    }

    #[test]
    fn a_bridge_spec_parses_with_defaults_and_validates() {
        let parsed: Manifest = serde_json::from_str(
            r#"{"name":"demo","owner":"o","toolsets":["python-uv"],
                "bridge":{"image":"example/bridge:1.0.0"}}"#,
        )
        .unwrap();
        let bridge = parsed.bridge.as_ref().expect("the bridge parses");
        assert_eq!(bridge.image, "example/bridge:1.0.0");
        assert!(
            bridge.command.is_empty(),
            "empty command: the image default"
        );
        assert!(bridge.env.is_empty());
        assert!(parsed.carries_secrets());
        parsed.validate().unwrap();

        bridge_spec().validate().unwrap();
    }

    #[test]
    fn bad_bridge_specs_are_rejected_with_clear_errors() {
        let mut bad = bridge_spec();
        bad.image = "  ".into();
        assert!(bad.validate().unwrap_err().to_string().contains("image"));
        bad.image = "example/ bridge:1".into();
        assert!(
            bad.validate()
                .unwrap_err()
                .to_string()
                .contains("whitespace")
        );
        bad.image = "example/bridge:1".into();
        bad.env.insert("1BAD".into(), "x".into());
        assert!(bad.validate().unwrap_err().to_string().contains("1BAD"));
        bad.env.remove("1BAD");
        bad.env.insert("GOOD_KEY".into(), "two\nlines".into());
        assert!(bad.validate().unwrap_err().to_string().contains("GOOD_KEY"));
        let mut manifest = manifest("demo");
        manifest.bridge = Some(bad);
        assert!(
            manifest.validate().is_err(),
            "manifest validation reaches the bridge spec"
        );
    }

    #[test]
    fn the_bridge_debug_never_prints_a_secret_value() {
        let mut manifest = manifest("demo");
        manifest.bridge = Some(bridge_spec());
        let printed = format!("{manifest:?}");
        assert!(
            printed.contains("NATS_URL"),
            "the variable names stay readable: {printed}"
        );
        assert!(
            !printed.contains("test-only-fake"),
            "no env value ever prints: {printed}"
        );
        assert!(printed.contains(REDACTED));
        let spec_printed = format!("{:?}", manifest.bridge.as_ref().unwrap());
        assert!(!spec_printed.contains("test-only-fake"));
    }

    #[test]
    fn the_redacted_copy_keeps_the_shape_and_drops_the_values() {
        let spec = bridge_spec();
        let redacted = spec.redacted();
        assert_eq!(redacted.image, spec.image);
        assert_eq!(redacted.command, spec.command);
        assert_eq!(
            redacted.env.keys().collect::<Vec<_>>(),
            spec.env.keys().collect::<Vec<_>>(),
            "the variable names survive for operators"
        );
        assert!(
            redacted.env.values().all(|value| value == REDACTED),
            "every value is the marker"
        );
        // the original is untouched
        assert!(
            spec.env
                .values()
                .any(|value| value.contains("test-only-fake"))
        );
    }
}
