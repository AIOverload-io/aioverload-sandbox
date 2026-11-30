//! The toolset catalog: environments' languages and tools, as data.
//!
//! A toolset is a catalog entry — never code. Built-ins ship for
//! [`PYTHON_UV`], [`NODE`], [`RUST`] and [`SHELL`]; any additional entry
//! (or override of a built-in) arrives as configuration
//! ([`ToolsetCatalog::with_extras`]), so adding a toolset never touches this
//! file. Each entry pins its image tag: environments are reproducible.
//!
//! The catalog only describes: it is the orchestrator that turns an entry
//! into an isolated container ([`crate::orchestrator`]), running the entry's
//! `setup_commands` inside the freshly created container after boot.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The built-in `python-uv` toolset: Python 3.13 with the `uv` package
/// manager, ready offline (no egress needed to bootstrap).
pub const PYTHON_UV: ToolsetEntryRef = ToolsetEntryRef {
    id: "python-uv",
    description: "Python 3.13 with the uv package manager",
    image: "ghcr.io/astral-sh/uv:0.9.30-python3.13-bookworm-slim",
    user: "65534",
    setup_commands: &[],
    pre_installed: &["python 3.13", "uv 0.9.30"],
    env: &[("UV_CACHE_DIR", "/tmp/uv"), ("HOME", "/tmp")],
};

/// The built-in `node` toolset: Node.js 22.
pub const NODE: ToolsetEntryRef = ToolsetEntryRef {
    id: "node",
    description: "Node.js 22",
    image: "node:22.23.5-slim",
    user: "1000",
    setup_commands: &[],
    pre_installed: &["node 22", "npm"],
    env: &[("HOME", "/tmp"), ("NPM_CONFIG_CACHE", "/tmp/npm")],
};

/// The built-in `rust` toolset: the Rust toolchain with cargo.
pub const RUST: ToolsetEntryRef = ToolsetEntryRef {
    id: "rust",
    description: "Rust toolchain with cargo",
    image: "rust:1.100.0-slim",
    user: "65534",
    setup_commands: &[],
    pre_installed: &["rustc 1.100", "cargo"],
    env: &[
        ("HOME", "/tmp"),
        ("CARGO_HOME", "/tmp/cargo"),
        ("RUSTUP_HOME", "/tmp/rustup"),
    ],
};

/// The built-in `shell` toolset: a minimal busybox environment.
pub const SHELL: ToolsetEntryRef = ToolsetEntryRef {
    id: "shell",
    description: "Minimal busybox shell",
    image: "busybox:1.37.0",
    user: "65534",
    setup_commands: &[],
    pre_installed: &["busybox 1.37"],
    env: &[("HOME", "/tmp")],
};

/// Every built-in toolset entry, in stable order.
pub const BUILTINS: &[ToolsetEntryRef] = &[PYTHON_UV, NODE, RUST, SHELL];

/// One toolset catalog entry: everything needed to run the toolset inside an
/// isolated environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolsetEntry {
    /// Catalog id, referenced by the manifest's `toolsets` list.
    pub id: String,
    /// One-line human description.
    pub description: String,
    /// Container image with a pinned tag (never `latest`).
    pub image: String,
    /// The user the container runs as — a non-root uid, enforced by
    /// [`crate::isolation`].
    pub user: String,
    /// Commands run inside the container right after boot, before the
    /// environment is ready.
    #[serde(default)]
    pub setup_commands: Vec<String>,
    /// Tools pre-installed in the image, informational for the catalog API.
    #[serde(default)]
    pub pre_installed: Vec<String>,
    /// Environment variables set in the toolset container (writable paths
    /// must live under `/tmp` or `/workspace`: the root filesystem is
    /// read-only).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// The constant catalog form of a built-in entry (arrays instead of vecs).
#[derive(Debug, Clone, Copy)]
pub struct ToolsetEntryRef {
    /// Catalog id, referenced by the manifest's `toolsets` list.
    pub id: &'static str,
    /// One-line human description.
    pub description: &'static str,
    /// Container image with a pinned tag.
    pub image: &'static str,
    /// The non-root user the container runs as.
    pub user: &'static str,
    /// Commands run inside the container right after boot.
    pub setup_commands: &'static [&'static str],
    /// Tools pre-installed in the image, informational for the catalog API.
    pub pre_installed: &'static [&'static str],
    /// Environment variables set in the toolset container.
    pub env: &'static [(&'static str, &'static str)],
}

impl ToolsetEntryRef {
    /// The owned [`ToolsetEntry`] form of the constant entry.
    #[must_use]
    pub fn to_entry(&self) -> ToolsetEntry {
        ToolsetEntry {
            id: self.id.to_string(),
            description: self.description.to_string(),
            image: self.image.to_string(),
            user: self.user.to_string(),
            setup_commands: self
                .setup_commands
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            pre_installed: self
                .pre_installed
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            env: self
                .env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }
}

/// The catalog of toolset entries: built-ins plus configured extras, merged
/// by id (a configured entry overrides the built-in with the same id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsetCatalog {
    entries: Vec<ToolsetEntry>,
}

impl ToolsetCatalog {
    /// Only the built-in entries.
    #[must_use]
    pub fn builtins() -> Self {
        ToolsetCatalog {
            entries: BUILTINS.iter().map(|entry| entry.to_entry()).collect(),
        }
    }

    /// Built-ins plus configured entries, merged by id — a configured entry
    /// replaces the built-in with the same id, everything else appends.
    ///
    /// # Errors
    ///
    /// Returns an error when an entry's container user is not a uid,
    /// uid:gid pair, or POSIX username —
    /// [`crate::isolation::validate_catalog_user`].
    pub fn with_extras(extras: Vec<ToolsetEntry>) -> crate::SharedResult<Self> {
        let mut entries = Self::builtins().entries;
        for extra in extras {
            crate::isolation::validate_catalog_user(&extra.user)?;
            if let Some(existing) = entries.iter_mut().find(|e| e.id == extra.id) {
                *existing = extra;
            } else {
                entries.push(extra);
            }
        }
        Ok(ToolsetCatalog { entries })
    }

    /// Every entry, in catalog order.
    #[must_use]
    pub fn entries(&self) -> &[ToolsetEntry] {
        &self.entries
    }

    /// Resolves one catalog id.
    ///
    /// # Errors
    ///
    /// Returns a clear error naming the unknown id and the known ones.
    pub fn resolve(&self, id: &str) -> crate::SharedResult<&ToolsetEntry> {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| {
                format!(
                    "unknown toolset `{id}`; known toolsets: {}",
                    self.entries
                        .iter()
                        .map(|entry| entry.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
                .into()
            })
    }
}

impl Default for ToolsetCatalog {
    fn default() -> Self {
        Self::builtins()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_the_four_documented_entries_with_pinned_images() {
        let catalog = ToolsetCatalog::builtins();
        let ids: Vec<&str> = catalog.entries().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["python-uv", "node", "rust", "shell"]);
        for entry in catalog.entries() {
            assert!(
                !entry.image.ends_with(":latest") && entry.image.contains(':'),
                "{} must pin an image tag",
                entry.id
            );
            assert!(
                !entry.user.is_empty() && entry.user != "0" && entry.user != "root",
                "{} must run as a non-root user",
                entry.id
            );
        }
    }

    #[test]
    fn resolve_finds_builtins_and_rejects_unknown_ids_clearly() {
        let catalog = ToolsetCatalog::builtins();
        assert_eq!(
            catalog.resolve("python-uv").unwrap().image,
            PYTHON_UV.to_entry().image
        );
        let err = catalog.resolve("haskell").unwrap_err().to_string();
        assert!(err.contains("haskell"));
        assert!(err.contains("python-uv"), "known ids are listed: {err}");
    }

    #[test]
    fn extras_add_new_entries_and_override_builtins() {
        let custom = ToolsetEntry {
            id: "deno".into(),
            description: "Deno".into(),
            image: "denoland/deno:v2.0.0".into(),
            user: "1000".into(),
            setup_commands: vec![],
            pre_installed: vec!["deno".into()],
            env: BTreeMap::new(),
        };
        let mut override_node = custom.clone();
        override_node.id = "node".into();
        override_node.image = "node:23.0.0-slim".into();

        let catalog = ToolsetCatalog::with_extras(vec![custom, override_node]).unwrap();
        assert_eq!(
            catalog.resolve("deno").unwrap().image,
            "denoland/deno:v2.0.0"
        );
        assert_eq!(
            catalog.resolve("node").unwrap().image,
            "node:23.0.0-slim",
            "the configured entry overrides the built-in by id"
        );
        assert_eq!(catalog.entries().len(), BUILTINS.len() + 1);
    }

    #[test]
    fn catalog_entries_with_invalid_users_are_refused_at_load() {
        for user in ["", "bad user", "root; evil", "1000:0:1", "UPPER", "`id`"] {
            let mut entry = SHELL.to_entry();
            entry.id = "custom".into();
            entry.user = user.into();
            let err = ToolsetCatalog::with_extras(vec![entry])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("invalid container user"),
                "the user `{user}` must be refused: {err}"
            );
        }
        // valid shapes load: uid, uid:gid, POSIX username. "0" passes the
        // FORMAT check on purpose — the envelope refuses it at plan time.
        for user in ["1000", "1000:1000", "app_user", "0"] {
            let mut entry = SHELL.to_entry();
            entry.id = "custom".into();
            entry.user = user.into();
            assert!(
                ToolsetCatalog::with_extras(vec![entry]).is_ok(),
                "the user `{user}` is a valid format"
            );
        }
    }

    #[test]
    fn every_builtin_user_passes_validation() {
        for entry in ToolsetCatalog::builtins().entries() {
            crate::isolation::validate_catalog_user(&entry.user)
                .unwrap_or_else(|e| panic!("builtin `{}`: {e}", entry.id));
        }
    }

    #[test]
    fn entries_roundtrip_through_json_for_config_files() {
        let entry = PYTHON_UV.to_entry();
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: ToolsetEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, parsed);
    }
}
