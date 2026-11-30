//! The attached-service catalog: per-environment service containers, as data.
//!
//! A service is a catalog entry — never code. Built-ins ship for
//! [`POSTGRES`], [`REDIS`] and [`S3_SEAWEEDFS`]; any additional entry (or
//! override of a built-in) arrives as configuration
//! ([`ServiceCatalog::with_extras`]). Each entry pins its image tag and
//! describes everything the orchestrator needs: the non-root user the
//! container runs as, its internal ports, its writable data path, the
//! credentials to generate, and its healthcheck.
//!
//! Services are reachable only *inside* their environment network — no ports
//! are published to the host. For each attached service the orchestrator
//! generates fresh credentials, waits for the healthcheck to pass, and
//! injects the resulting [`ConnectionInfo`] into the environment workspace
//! (`.aioverload/services.json` and `.aioverload/services.env`).

use std::collections::BTreeMap;

use rand::distr::Alphanumeric;
use rand::distr::SampleString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::SharedResult;

/// The built-in `postgres` service: PostgreSQL 17 on Alpine.
pub const POSTGRES: ServiceEntryRef = ServiceEntryRef {
    id: "postgres",
    description: "PostgreSQL 17 relational database",
    image: "postgres:17.6-alpine",
    user: "70",
    ports: &[5432],
    data_path: Some("/var/lib/postgresql/data"),
    data_tmpfs_mb: None,
    // the socket directory must be writable under the read-only rootfs
    tmpfs_dirs: &["/var/run/postgresql"],
    command: &["postgres"],
    env: &[("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")],
    credentials: CredentialsPlanRef::Postgres {
        user_prefix: "env",
        user_len: 10,
        password_len: 24,
        database: "app",
    },
    healthcheck: Some(HealthcheckSpecRef {
        test: "pg_isready -U $POSTGRES_USER -d $POSTGRES_DB",
        interval_ms: 1000,
        timeout_ms: 3000,
        retries: 30,
        start_period_ms: 5000,
    }),
};

/// The built-in `redis` service: Redis 7 on Alpine.
pub const REDIS: ServiceEntryRef = ServiceEntryRef {
    id: "redis",
    description: "Redis 7 in-memory store",
    image: "redis:7.4.5-alpine",
    user: "999",
    ports: &[6379],
    data_path: Some("/data"),
    data_tmpfs_mb: None,
    tmpfs_dirs: &[],
    command: &["redis-server"],
    env: &[],
    credentials: CredentialsPlanRef::Redis { password_len: 24 },
    healthcheck: Some(HealthcheckSpecRef {
        test: "redis-cli -a $REDIS_PASSWORD ping | grep PONG",
        interval_ms: 1000,
        timeout_ms: 3000,
        retries: 30,
        start_period_ms: 1000,
    }),
};

/// The built-in `s3` service: an S3-compatible object store (SeaweedFS,
/// Apache-2.0) per environment.
pub const S3_SEAWEEDFS: ServiceEntryRef = ServiceEntryRef {
    id: "s3",
    description: "S3-compatible object store (SeaweedFS)",
    image: "chrislusf/seaweedfs:3.90",
    user: "1000",
    ports: &[8333],
    data_path: Some("/data"),
    // the image's /data is root-owned, so the entry uses a uid-mapped tmpfs
    data_tmpfs_mb: Some(256),
    tmpfs_dirs: &[],
    command: &["server", "-dir=/data", "-s3", "-s3.port=8333"],
    env: &[],
    credentials: CredentialsPlanRef::S3 {
        access_key_len: 20,
        secret_len: 40,
        bucket: "artifacts",
    },
    healthcheck: Some(HealthcheckSpecRef {
        test: "weed -h >/dev/null 2>&1 || curl -sf http://127.0.0.1:8333/status >/dev/null",
        interval_ms: 2000,
        timeout_ms: 3000,
        retries: 30,
        start_period_ms: 3000,
    }),
};

/// Every built-in service entry, in stable order.
pub const BUILTINS: &[ServiceEntryRef] = &[POSTGRES, REDIS, S3_SEAWEEDFS];

/// The constant catalog form of a credentials plan (strings as
/// `&'static str`), so built-in entries can be constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialsPlanRef {
    /// A PostgreSQL user, password and database.
    Postgres {
        /// Prefix of the generated user name.
        user_prefix: &'static str,
        /// Length of the random suffix appended to the prefix.
        user_len: u8,
        /// Length of the generated password.
        password_len: u8,
        /// The database created for the environment.
        database: &'static str,
    },
    /// A Redis `requirepass` password.
    Redis {
        /// Length of the generated password.
        password_len: u8,
    },
    /// S3 access key and secret.
    S3 {
        /// Length of the generated access key.
        access_key_len: u8,
        /// Length of the generated secret.
        secret_len: u8,
        /// The bucket created for the environment.
        bucket: &'static str,
    },
    /// No credentials.
    None,
}

impl CredentialsPlanRef {
    /// The owned [`CredentialsPlan`] form.
    #[must_use]
    pub fn to_plan(&self) -> CredentialsPlan {
        match self {
            CredentialsPlanRef::Postgres {
                user_prefix,
                user_len,
                password_len,
                database,
            } => CredentialsPlan::Postgres {
                user_prefix: (*user_prefix).to_string(),
                user_len: *user_len,
                password_len: *password_len,
                database: (*database).to_string(),
            },
            CredentialsPlanRef::Redis { password_len } => CredentialsPlan::Redis {
                password_len: *password_len,
            },
            CredentialsPlanRef::S3 {
                access_key_len,
                secret_len,
                bucket,
            } => CredentialsPlan::S3 {
                access_key_len: *access_key_len,
                secret_len: *secret_len,
                bucket: (*bucket).to_string(),
            },
            CredentialsPlanRef::None => CredentialsPlan::None,
        }
    }
}

/// The credentials one service generates per environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialsPlan {
    /// A PostgreSQL user, password and database.
    Postgres {
        /// Prefix of the generated user name.
        user_prefix: String,
        /// Length of the random suffix appended to the prefix.
        user_len: u8,
        /// Length of the generated password.
        password_len: u8,
        /// The database created for the environment.
        database: String,
    },
    /// A Redis `requirepass` password.
    Redis {
        /// Length of the generated password.
        password_len: u8,
    },
    /// S3 access key and secret.
    S3 {
        /// Length of the generated access key.
        access_key_len: u8,
        /// Length of the generated secret.
        secret_len: u8,
        /// The bucket created for the environment.
        bucket: String,
    },
    /// No credentials.
    None,
}

/// The healthcheck of a service, as the container engine runs it
/// (a `CMD-SHELL` test).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthcheckSpec {
    /// The shell command deciding health (exit 0 is healthy).
    pub test: String,
    /// Time between checks, in milliseconds.
    pub interval_ms: u64,
    /// Time before one check run is considered hung, in milliseconds.
    pub timeout_ms: u64,
    /// Consecutive failures before the service is unhealthy.
    pub retries: u64,
    /// Grace period before failures count, in milliseconds.
    pub start_period_ms: u64,
}

/// The constant catalog form of a healthcheck (strings as `&'static str`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthcheckSpecRef {
    /// The shell command deciding health (exit 0 is healthy).
    pub test: &'static str,
    /// Time between checks, in milliseconds.
    pub interval_ms: u64,
    /// Time before one check run is considered hung, in milliseconds.
    pub timeout_ms: u64,
    /// Consecutive failures before the service is unhealthy.
    pub retries: u64,
    /// Grace period before failures count, in milliseconds.
    pub start_period_ms: u64,
}

impl HealthcheckSpecRef {
    /// The owned [`HealthcheckSpec`] form.
    #[must_use]
    pub fn to_spec(&self) -> HealthcheckSpec {
        HealthcheckSpec {
            test: self.test.to_string(),
            interval_ms: self.interval_ms,
            timeout_ms: self.timeout_ms,
            retries: self.retries,
            start_period_ms: self.start_period_ms,
        }
    }
}

/// One service catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceEntry {
    /// Catalog id, referenced by the manifest's `services` list.
    pub id: String,
    /// One-line human description.
    pub description: String,
    /// Container image with a pinned tag (never `latest`).
    pub image: String,
    /// The user the container runs as — a non-root uid, enforced by
    /// [`crate::isolation`].
    pub user: String,
    /// Ports the service listens on inside the environment network (never
    /// published to the host).
    pub ports: Vec<u16>,
    /// The service's writable data directory: mounted as a per-environment
    /// volume, or as a size-limited tmpfs when `data_tmpfs_mb` is set.
    pub data_path: Option<String>,
    /// When set, the data path is a tmpfs of this size in MiB instead of a
    /// volume — for images whose data directory is root-owned.
    pub data_tmpfs_mb: Option<u64>,
    /// Extra writable directories the service needs on a read-only root
    /// filesystem, mounted as size-capped tmpfs (e.g. a socket directory).
    pub tmpfs_dirs: Vec<String>,
    /// The full command the service container runs (overriding the image's
    /// default command, since the catalog is the single source of truth).
    pub command: Vec<String>,
    /// Environment variables set at creation (before credentials, which the
    /// orchestrator adds).
    pub env: BTreeMap<String, String>,
    /// The credentials generated for each environment.
    pub credentials: CredentialsPlan,
    /// The healthcheck the orchestrator waits for, when there is one.
    pub healthcheck: Option<HealthcheckSpec>,
}

/// The constant catalog form of a built-in entry (arrays instead of vecs).
#[derive(Debug, Clone)]
pub struct ServiceEntryRef {
    /// Catalog id, referenced by the manifest's `services` list.
    pub id: &'static str,
    /// One-line human description.
    pub description: &'static str,
    /// Container image with a pinned tag.
    pub image: &'static str,
    /// The non-root user the container runs as.
    pub user: &'static str,
    /// Ports the service listens on inside the environment network.
    pub ports: &'static [u16],
    /// The service's writable data directory.
    pub data_path: Option<&'static str>,
    /// Tmpfs size for the data path, instead of a volume.
    pub data_tmpfs_mb: Option<u64>,
    /// Extra writable directories on a read-only root filesystem.
    pub tmpfs_dirs: &'static [&'static str],
    /// The full command the service container runs.
    pub command: &'static [&'static str],
    /// Environment variables set at creation.
    pub env: &'static [(&'static str, &'static str)],
    /// The credentials generated for each environment.
    pub credentials: CredentialsPlanRef,
    /// The healthcheck the orchestrator waits for.
    pub healthcheck: Option<HealthcheckSpecRef>,
}

impl ServiceEntryRef {
    /// The owned [`ServiceEntry`] form of the constant entry.
    #[must_use]
    pub fn to_entry(&self) -> ServiceEntry {
        ServiceEntry {
            id: self.id.to_string(),
            description: self.description.to_string(),
            image: self.image.to_string(),
            user: self.user.to_string(),
            ports: self.ports.to_vec(),
            data_path: self.data_path.map(Into::into),
            data_tmpfs_mb: self.data_tmpfs_mb,
            tmpfs_dirs: self.tmpfs_dirs.iter().map(|s| (*s).to_string()).collect(),
            command: self.command.iter().map(|s| (*s).to_string()).collect(),
            env: self
                .env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            credentials: self.credentials.to_plan(),
            healthcheck: self.healthcheck.as_ref().map(HealthcheckSpecRef::to_spec),
        }
    }
}

/// The catalog of service entries: built-ins plus configured extras, merged
/// by id (a configured entry overrides the built-in with the same id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCatalog {
    entries: Vec<ServiceEntry>,
}

impl ServiceCatalog {
    /// Only the built-in entries.
    #[must_use]
    pub fn builtins() -> Self {
        ServiceCatalog {
            entries: BUILTINS.iter().map(|entry| entry.to_entry()).collect(),
        }
    }

    /// Built-ins plus configured entries, merged by id.
    ///
    /// # Errors
    ///
    /// Returns an error when an entry's container user is not a uid,
    /// uid:gid pair, or POSIX username —
    /// [`crate::isolation::validate_catalog_user`].
    pub fn with_extras(extras: Vec<ServiceEntry>) -> crate::SharedResult<Self> {
        let mut entries = Self::builtins().entries;
        for extra in extras {
            crate::isolation::validate_catalog_user(&extra.user)?;
            if let Some(existing) = entries.iter_mut().find(|e| e.id == extra.id) {
                *existing = extra;
            } else {
                entries.push(extra);
            }
        }
        Ok(ServiceCatalog { entries })
    }

    /// Every entry, in catalog order.
    #[must_use]
    pub fn entries(&self) -> &[ServiceEntry] {
        &self.entries
    }

    /// Resolves one catalog id.
    ///
    /// # Errors
    ///
    /// Returns a clear error naming the unknown id and the known ones.
    pub fn resolve(&self, id: &str) -> SharedResult<&ServiceEntry> {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| {
                format!(
                    "unknown service `{id}`; known services: {}",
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

impl Default for ServiceCatalog {
    fn default() -> Self {
        Self::builtins()
    }
}

/// The generated credentials of one attached service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratedCredentials {
    /// PostgreSQL: the generated user; S3: the access key; Redis: unused.
    pub username: Option<String>,
    /// The generated password (PostgreSQL, Redis) or the S3 secret.
    pub password: Option<String>,
    /// PostgreSQL: the database; S3: the bucket; Redis: unused.
    pub database: Option<String>,
}

impl GeneratedCredentials {
    /// No credentials at all.
    #[must_use]
    pub fn none() -> Self {
        GeneratedCredentials {
            username: None,
            password: None,
            database: None,
        }
    }
}

/// Generates fresh credentials for one service of one environment.
///
/// # Errors
///
/// Returns an error when a configured length is zero (a misconfigured
/// catalog entry).
pub fn generate_credentials(plan: &CredentialsPlan) -> SharedResult<GeneratedCredentials> {
    let random = |len: u8, what: &str| -> SharedResult<String> {
        if len == 0 {
            return Err(format!("the {what} credential length must be greater than 0").into());
        }
        Ok(Alphanumeric.sample_string(&mut rand::rng(), len as usize))
    };
    match plan {
        CredentialsPlan::Postgres {
            user_prefix,
            user_len,
            password_len,
            database,
        } => Ok(GeneratedCredentials {
            username: Some(format!(
                "{user_prefix}{}",
                random(*user_len, "postgres user")?
            )),
            password: Some(random(*password_len, "postgres password")?),
            database: Some(database.clone()),
        }),
        CredentialsPlan::Redis { password_len } => Ok(GeneratedCredentials {
            password: Some(random(*password_len, "redis password")?),
            ..GeneratedCredentials::none()
        }),
        CredentialsPlan::S3 {
            access_key_len,
            secret_len,
            bucket,
        } => Ok(GeneratedCredentials {
            username: Some(random(*access_key_len, "s3 access key")?),
            password: Some(random(*secret_len, "s3 secret")?),
            database: Some(bucket.clone()),
        }),
        CredentialsPlan::None => Ok(GeneratedCredentials::none()),
    }
}

/// How one service is reached, inside its environment network.
///
/// This is the structure injected into the workspace
/// (`.aioverload/services.json`) and returned by the environment API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionInfo {
    /// The service catalog id.
    pub service: String,
    /// Hostname of the service container inside the environment network.
    pub host: String,
    /// Port the service listens on inside the environment network.
    pub port: u16,
    /// Connection URL with the generated credentials.
    pub url: String,
    /// Environment variables carrying the connection details (also written
    /// to `.aioverload/services.env` in the workspace).
    pub env: BTreeMap<String, String>,
    /// The generated credentials, when the service has any.
    pub credentials: GeneratedCredentials,
}

impl ConnectionInfo {
    /// Builds the connection info of one service from its catalog entry and
    /// generated credentials. Pure: the orchestrator calls it with the
    /// container name it assigned.
    pub fn build(
        entry: &ServiceEntry,
        host: &str,
        credentials: GeneratedCredentials,
    ) -> SharedResult<Self> {
        let port = entry
            .ports
            .first()
            .copied()
            .ok_or_else(|| format!("the service `{}` declares no port", entry.id))?;
        let (url, env) = match (&entry.credentials, &credentials) {
            (
                CredentialsPlan::Postgres { .. },
                GeneratedCredentials {
                    username: Some(user),
                    password: Some(password),
                    database: Some(database),
                },
            ) => {
                let mut env = BTreeMap::new();
                env.insert("POSTGRES_HOST".into(), host.into());
                env.insert("POSTGRES_PORT".into(), port.to_string());
                env.insert("POSTGRES_USER".into(), user.clone());
                env.insert("POSTGRES_PASSWORD".into(), password.clone());
                env.insert("POSTGRES_DB".into(), database.clone());
                env.insert(
                    "POSTGRES_URL".into(),
                    format!("postgres://{user}:{password}@{host}:{port}/{database}"),
                );
                (format!("postgres://{user}:@{host}:{port}/{database}"), env)
            }
            (
                CredentialsPlan::Redis { .. },
                GeneratedCredentials {
                    password: Some(password),
                    ..
                },
            ) => {
                let mut env = BTreeMap::new();
                env.insert("REDIS_HOST".into(), host.into());
                env.insert("REDIS_PORT".into(), port.to_string());
                env.insert("REDIS_PASSWORD".into(), password.clone());
                env.insert(
                    "REDIS_URL".into(),
                    format!("redis://:{password}@{host}:{port}/0"),
                );
                (format!("redis://:{password}@{host}:{port}/0"), env)
            }
            (
                CredentialsPlan::S3 { bucket, .. },
                GeneratedCredentials {
                    username: Some(access_key),
                    password: Some(secret),
                    ..
                },
            ) => {
                let mut env = BTreeMap::new();
                env.insert("S3_ENDPOINT".into(), format!("http://{host}:{port}"));
                env.insert("S3_ACCESS_KEY".into(), access_key.clone());
                env.insert("S3_SECRET_KEY".into(), secret.clone());
                env.insert("S3_BUCKET".into(), bucket.clone());
                env.insert("AWS_ENDPOINT_URL".into(), format!("http://{host}:{port}"));
                env.insert("AWS_ACCESS_KEY_ID".into(), access_key.clone());
                env.insert("AWS_SECRET_ACCESS_KEY".into(), secret.clone());
                let _ = bucket;
                (format!("http://{host}:{port}"), env)
            }
            (CredentialsPlan::None, _) => (format!("{host}:{port}"), BTreeMap::new()),
            (plan, credentials) => {
                return Err(format!(
                    "the credentials generated for `{}` do not match its plan {plan:?}: {credentials:?}",
                    entry.id
                )
                .into());
            }
        };
        Ok(ConnectionInfo {
            service: entry.id.clone(),
            host: host.into(),
            port,
            url,
            env,
            credentials,
        })
    }

    /// The `KEY=VALUE` lines of [`ConnectionInfo::env`], for
    /// `.aioverload/services.env` in the workspace.
    #[must_use]
    pub fn env_file(&self) -> String {
        self.env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_the_three_documented_entries() {
        let catalog = ServiceCatalog::builtins();
        let ids: Vec<&str> = catalog.entries().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["postgres", "redis", "s3"]);
        for entry in catalog.entries() {
            assert!(entry.image.contains(':'), "{} pins a tag", entry.id);
            assert_ne!(entry.user, "0", "{} runs non-root", entry.id);
            assert!(
                entry.healthcheck.is_some(),
                "{} declares a healthcheck",
                entry.id
            );
        }
    }

    #[test]
    fn postgres_connection_info_carries_url_and_env() {
        let entry = POSTGRES.to_entry();
        let credentials = generate_credentials(&POSTGRES.to_entry().credentials).unwrap();
        assert_eq!(credentials.username.as_deref().unwrap().len(), 3 + 10);
        assert_eq!(credentials.password.as_deref().unwrap().len(), 24);

        let info = ConnectionInfo::build(&entry, "pg", credentials).unwrap();
        assert_eq!(info.port, 5432);
        assert_eq!(info.host, "pg");
        assert!(info.url.starts_with("postgres://env"));
        assert_eq!(
            info.env.get("POSTGRES_HOST").map(String::as_str),
            Some("pg")
        );
        let url = info.env.get("POSTGRES_URL").unwrap();
        assert!(url.starts_with("postgres://env") && url.contains("@pg:5432/app"));
        assert!(info.env_file().contains("POSTGRES_URL="));
        assert!(info.env_file().ends_with('\n'));
    }

    #[test]
    fn redis_credentials_become_a_passworded_url() {
        let entry = REDIS.to_entry();
        let credentials = generate_credentials(&REDIS.to_entry().credentials).unwrap();
        let info = ConnectionInfo::build(&entry, "redis", credentials).unwrap();
        assert_eq!(info.port, 6379);
        assert!(info.url.starts_with("redis://:"));
        assert!(info.url.ends_with("@redis:6379/0"));
    }

    #[test]
    fn s3_credentials_become_object_store_env() {
        let entry = S3_SEAWEEDFS.to_entry();
        let credentials = generate_credentials(&S3_SEAWEEDFS.to_entry().credentials).unwrap();
        let info = ConnectionInfo::build(&entry, "s3", credentials).unwrap();
        assert_eq!(info.port, 8333);
        assert_eq!(
            info.env.get("AWS_ACCESS_KEY_ID").map(String::as_str),
            info.credentials.username.as_deref()
        );
        assert_eq!(
            info.env.get("S3_BUCKET").map(String::as_str),
            Some("artifacts")
        );
    }

    #[test]
    fn credential_plans_match_their_credentials() {
        let entry = POSTGRES.to_entry();
        // redis-shaped credentials against a postgres plan must error loudly
        let err = ConnectionInfo::build(
            &entry,
            "pg",
            GeneratedCredentials {
                username: None,
                password: Some("x".into()),
                database: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("postgres"));

        let credentials = generate_credentials(&CredentialsPlan::None).unwrap();
        assert_eq!(credentials, GeneratedCredentials::none());
        let err = generate_credentials(&CredentialsPlan::Redis { password_len: 0 }).unwrap_err();
        assert!(err.to_string().contains("redis password"));
    }

    #[test]
    fn extras_override_and_extend_the_catalog() {
        let mut custom = POSTGRES.to_entry();
        custom.image = "postgres:18.0-alpine".into();
        let catalog = ServiceCatalog::with_extras(vec![custom]).unwrap();
        assert_eq!(
            catalog.resolve("postgres").unwrap().image,
            "postgres:18.0-alpine"
        );

        let mut nats = REDIS.to_entry();
        nats.id = "nats".into();
        let catalog = ServiceCatalog::with_extras(vec![nats]).unwrap();
        assert!(catalog.resolve("nats").is_ok());
        assert_eq!(catalog.entries().len(), BUILTINS.len() + 1);
    }

    #[test]
    fn catalog_entries_with_invalid_users_are_refused_at_load() {
        let mut entry = REDIS.to_entry();
        entry.id = "custom".into();
        entry.user = "bad user".into();
        let err = ServiceCatalog::with_extras(vec![entry])
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid container user"), "{err}");
    }

    #[test]
    fn every_builtin_user_passes_validation() {
        for entry in ServiceCatalog::builtins().entries() {
            crate::isolation::validate_catalog_user(&entry.user)
                .unwrap_or_else(|e| panic!("builtin `{}`: {e}", entry.id));
        }
    }

    #[test]
    fn service_entries_roundtrip_through_json_for_config_files() {
        let entry = S3_SEAWEEDFS.to_entry();
        let parsed: ServiceEntry =
            serde_json::from_str(&serde_json::to_string(&entry).unwrap()).unwrap();
        assert_eq!(entry, parsed);
    }
}
