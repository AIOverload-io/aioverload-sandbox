//! The durable idempotence store, SQL-first (ADR-0008, ADR-0016): the
//! get-or-create record of every environment and the journal of every
//! command, so redelivery — a retried HTTP call today, a redelivered
//! JetStream command tomorrow — never doubles an effect.
//!
//! Two arbiters, both atomic in SQL so they hold across daemon replicas:
//!
//! - [`Store::begin_create`]: the first `INSERT ... ON CONFLICT DO NOTHING`
//!   wins the environment id. The loser reads the row: same manifest and
//!   owner replays the stored record, different content is an honest
//!   conflict, an in-flight creation reports `InProgress`, and a crashed
//!   creator (lease expired — the database clock decides, one clock for
//!   every replica) is taken over for reconciliation.
//! - [`Store::begin_command`]: the same first-writer-wins claim for
//!   commands. `completed` replays the stored result verbatim;
//!   `failed_transient` is taken over and re-run; `failed_terminal`
//!   replays its stored error and is never re-run; an `in_progress` row
//!   past its lease is reconciled to a terminal failure — the executor
//!   crashed and the outcome is honestly unknown, so the command is never
//!   silently re-run (that could double the effect).
//!
//! Queries live in `queries/*.sql`, compile-time checked by sqlx against
//! the committed schema (`migrations/0001_idempotence.sql`), the offline
//! cache committed under `.sqlx/`.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::SharedResult;

/// The stored error a crash-reconciled command replays: the outcome is
/// unknown, and re-running could double the effect, so the caller retries
/// under a new command id.
pub const CRASHED_COMMAND: &str = "the executor crashed or lost the command before completing \
                                   it; the outcome is unknown — retry with a new command id";

/// How many times a begin re-reads after losing a takeover race before
/// giving up honestly.
const BEGIN_ATTEMPTS: usize = 4;

/// Connects a pool with the platform's sane defaults.
///
/// # Errors
///
/// Returns an error when the database is unreachable.
pub async fn connect(url: &str) -> SharedResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .map_err(|e| format!("failed to connect to the sandbox database: {e}"))?;
    Ok(pool)
}

/// Runs the embedded migrations against the database.
///
/// # Errors
///
/// Returns an error when a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the sandbox migrations: {e}"))?;
    Ok(())
}

/// The outcome of [`Store::begin_create`].
#[derive(Debug)]
pub enum BeginCreate {
    /// This caller won the claim and creates now.
    Fresh,
    /// This caller won the takeover of a creation whose creator crashed:
    /// the engine may hold a partial or complete environment — reconcile
    /// (adopt or destroy) before creating.
    FreshAfterCrash,
    /// The environment exists: the stored record, replayed verbatim.
    Replay(serde_json::Value),
    /// Another instance is creating this environment right now.
    InProgress,
    /// The id exists with a different manifest or owner.
    Conflict,
}

/// The outcome of [`Store::begin_command`].
#[derive(Debug)]
pub enum BeginCommand {
    /// This caller won the claim and executes now.
    Fresh,
    /// The command ran already: the stored result, replayed verbatim.
    Replay(serde_json::Value),
    /// The command failed terminally: the stored error, replayed as-is —
    /// terminal failures are never re-run.
    ReplayFailure(String),
    /// Another instance is executing this command right now.
    InProgress,
    /// The id exists with a different kind, resource or payload.
    Conflict,
}

/// The face-level verdict for one envelope delivery
/// ([`Store::envelope_begin`]) — the messaging twin of [`BeginCommand`],
/// keyed by the envelope id alone: the guard resolves the contract and the
/// resource, the service's operation layer owns kind and payload identity.
#[derive(Debug)]
pub enum EnvelopeBegin {
    /// No completed outcome stands: the handler runs (its operation layer
    /// performs the atomic reservation and execution).
    Fresh,
    /// A reply stands for this envelope: the recorded command reply (or a
    /// semantically equal reconstruction from the stored result when the
    /// reply itself was never recorded), with the environment the command
    /// targeted — the messaging face republishes it as the correlated
    /// reply event.
    Replay {
        /// The environment the command targeted.
        env_id: Uuid,
        /// The command reply, as the face answered it.
        reply: serde_json::Value,
    },
    /// A live execution holds the envelope: redeliver later.
    InProgress,
}

/// The idempotence store: one pool, the two arbiters, and the completion
/// writes.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Wraps an already-connected pool (migrations are the caller's job —
    /// [`migrate`], once per database).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Store { pool }
    }

    /// The underlying pool, for reconciliation tooling and tests that
    /// inspect the journal directly.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Connects and migrates: the daemon's boot path.
    ///
    /// # Errors
    ///
    /// Returns an error when the database is unreachable or a migration
    /// fails.
    pub async fn connect_and_migrate(url: &str) -> SharedResult<Self> {
        let pool = connect(url).await?;
        migrate(&pool).await?;
        Ok(Store { pool })
    }

    /// Claims the creation of `env_id` for `(owner, manifest_hash)`; see
    /// [`BeginCreate`] for the outcomes. `lease` bounds how long a crashed
    /// creator blocks the id.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails, or when the begin cannot
    /// settle after losing takeover races repeatedly.
    pub async fn begin_create(
        &self,
        env_id: Uuid,
        owner: Uuid,
        manifest: &serde_json::Value,
        manifest_hash: &str,
        lease: Duration,
    ) -> SharedResult<BeginCreate> {
        for _ in 0..BEGIN_ATTEMPTS {
            let inserted = sqlx::query_file!(
                "queries/env_begin_create.sql",
                env_id,
                owner,
                manifest,
                manifest_hash,
                lease.as_secs_f64()
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to begin the creation of {env_id}: {e}"))?;
            if inserted.is_some() {
                return Ok(BeginCreate::Fresh);
            }
            let Some(row) = sqlx::query_file!("queries/env_get.sql", env_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the creation of {env_id}: {e}"))?
            else {
                // deleted between the insert and the read: try again
                continue;
            };
            if row.manifest_hash != manifest_hash || row.owner_id != owner {
                return Ok(BeginCreate::Conflict);
            }
            match row.status.as_str() {
                "ready" => {
                    let record = row.record.ok_or_else(|| {
                        format!("the creation of {env_id} is ready without a stored record")
                    })?;
                    return Ok(BeginCreate::Replay(record));
                }
                "failed" => {
                    if self.takeover_create(env_id, lease).await? {
                        return Ok(BeginCreate::Fresh);
                    }
                }
                _ => {
                    if row.lease_fresh.unwrap_or(false) {
                        return Ok(BeginCreate::InProgress);
                    }
                    if self.takeover_create(env_id, lease).await? {
                        return Ok(BeginCreate::FreshAfterCrash);
                    }
                }
            }
            // a concurrent redelivery won the takeover: re-read and settle
        }
        Err(format!(
            "the creation state of {env_id} did not settle after {BEGIN_ATTEMPTS} attempts"
        )
        .into())
    }

    /// The atomic takeover behind [`BeginCreate::Fresh`] (from `failed`)
    /// and [`BeginCreate::FreshAfterCrash`] (from an expired `creating`).
    async fn takeover_create(&self, env_id: Uuid, lease: Duration) -> SharedResult<bool> {
        Ok(
            sqlx::query_file!("queries/env_takeover.sql", env_id, lease.as_secs_f64())
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to take over the creation of {env_id}: {e}"))?
                .is_some(),
        )
    }

    /// Records the creation's result: the record the API returned, replayed
    /// on every redelivery.
    ///
    /// # Errors
    ///
    /// Returns an error when the row is no longer the caller's in-flight
    /// creation (reconciled or deleted underneath), or the database fails.
    pub async fn complete_create(
        &self,
        env_id: Uuid,
        record: &serde_json::Value,
    ) -> SharedResult<()> {
        let updated = sqlx::query_file!("queries/env_complete.sql", env_id, record)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to complete the creation of {env_id}: {e}"))?;
        if updated.is_none() {
            return Err(
                format!("the creation of {env_id} was no longer in flight at completion").into(),
            );
        }
        Ok(())
    }

    /// Records a retryable creation failure: the next redelivery takes over
    /// and creates again.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails; a row that is no longer
    /// in flight is ignored (the failure is moot).
    pub async fn fail_create(&self, env_id: Uuid, error: &str) -> SharedResult<()> {
        sqlx::query_file!("queries/env_fail.sql", env_id, error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the creation failure of {env_id}: {e}"))?;
        Ok(())
    }

    /// Deletes the get-or-create row: the environment is gone (destroyed,
    /// or found vanished at replay). Returns whether a row was deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails.
    pub async fn delete_env(&self, env_id: Uuid) -> SharedResult<bool> {
        Ok(sqlx::query_file!("queries/env_delete.sql", env_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to delete the creation row of {env_id}: {e}"))?
            .is_some())
    }

    /// The envelope-level verdict for the messaging face: what a redelivery
    /// of the envelope `command_id` should see. Read-only by design — the
    /// atomic reservation stays in [`Store::begin_command`], which the
    /// handler's operation layer performs, so there is exactly one
    /// idempotence mechanism and one executor.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot answer; the caller fails
    /// closed.
    pub async fn envelope_begin(&self, command_id: Uuid) -> SharedResult<EnvelopeBegin> {
        let Some(row) = sqlx::query_file!("queries/cmd_envelope_get.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the envelope {command_id}: {e}"))?
        else {
            return Ok(EnvelopeBegin::Fresh);
        };
        let reply_of = |outcome: serde_json::Value| serde_json::json!({ "command_id": command_id, "outcome": outcome });
        match row.status.as_str() {
            "completed" => {
                let reply = match row.reply {
                    Some(reply) => reply,
                    // the crash window (or an HTTP-executed command): the
                    // stored result reconstructs a semantically equal reply
                    None => reply_of(serde_json::json!({
                        "Ok": row.result.unwrap_or(serde_json::Value::Null),
                    })),
                };
                Ok(EnvelopeBegin::Replay {
                    env_id: row.env_id,
                    reply,
                })
            }
            "failed_terminal" => {
                let reason = row
                    .error
                    .unwrap_or_else(|| "the command failed terminally".to_string());
                Ok(EnvelopeBegin::Replay {
                    env_id: row.env_id,
                    reply: reply_of(serde_json::json!({
                        "Err": reason,
                    })),
                })
            }
            "failed_transient" => Ok(EnvelopeBegin::Fresh),
            _ => {
                if row.lease_fresh.unwrap_or(false) {
                    Ok(EnvelopeBegin::InProgress)
                } else {
                    // expired: the operation layer reconciles it honestly
                    Ok(EnvelopeBegin::Fresh)
                }
            }
        }
    }

    /// Records the exact reply a command face answered, for verbatim replay
    /// of the envelope. Bookkeeping, not a state transition; zero rows
    /// updated is valid (create commands keep their idempotence in the
    /// environments table, so they have no command row).
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails.
    pub async fn record_reply(
        &self,
        command_id: Uuid,
        reply: &serde_json::Value,
    ) -> SharedResult<()> {
        sqlx::query_file!("queries/cmd_record_reply.sql", command_id, reply)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the reply of {command_id}: {e}"))?;
        Ok(())
    }

    /// Claims `command_id` for `(env_id, kind, request_hash)`; see
    /// [`BeginCommand`] for the outcomes. `lease` bounds how long a crashed
    /// executor blocks the id before the command is reconciled.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails, or when the begin cannot
    /// settle after losing takeover races repeatedly.
    pub async fn begin_command(
        &self,
        command_id: Uuid,
        env_id: Uuid,
        kind: &str,
        request_hash: &str,
        lease: Duration,
    ) -> SharedResult<BeginCommand> {
        for _ in 0..BEGIN_ATTEMPTS {
            let inserted = sqlx::query_file!(
                "queries/cmd_begin.sql",
                command_id,
                env_id,
                kind,
                request_hash,
                lease.as_secs_f64()
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to begin the command {command_id}: {e}"))?;
            if inserted.is_some() {
                return Ok(BeginCommand::Fresh);
            }
            let Some(row) = sqlx::query_file!("queries/cmd_get.sql", command_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the command {command_id}: {e}"))?
            else {
                continue;
            };
            if row.env_id != env_id || row.kind != kind || row.request_hash != request_hash {
                return Ok(BeginCommand::Conflict);
            }
            match row.status.as_str() {
                "completed" => {
                    let result = row.result.ok_or_else(|| {
                        format!("the command {command_id} completed without a stored result")
                    })?;
                    return Ok(BeginCommand::Replay(result));
                }
                "failed_terminal" => {
                    return Ok(BeginCommand::ReplayFailure(
                        row.error
                            .unwrap_or_else(|| "the command failed terminally".to_string()),
                    ));
                }
                "failed_transient" => {
                    let taken = sqlx::query_file!(
                        "queries/cmd_takeover_retry.sql",
                        command_id,
                        lease.as_secs_f64()
                    )
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| format!("failed to retry the command {command_id}: {e}"))?;
                    if taken.is_some() {
                        return Ok(BeginCommand::Fresh);
                    }
                }
                _ => {
                    if row.lease_fresh.unwrap_or(false) {
                        return Ok(BeginCommand::InProgress);
                    }
                    let reconciled = sqlx::query_file!(
                        "queries/cmd_reconcile_expired.sql",
                        command_id,
                        CRASHED_COMMAND
                    )
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| format!("failed to reconcile the command {command_id}: {e}"))?;
                    if reconciled.is_some() {
                        return Ok(BeginCommand::ReplayFailure(CRASHED_COMMAND.to_string()));
                    }
                }
            }
            // a concurrent redelivery won the takeover: re-read and settle
        }
        Err(
            format!("the command {command_id} did not settle after {BEGIN_ATTEMPTS} attempts")
                .into(),
        )
    }

    /// Records the command's result: replayed verbatim on every redelivery.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is no longer the caller's
    /// in-flight row — reconciled while the executor was still running, so
    /// the executor must report its outcome as lost rather than overwrite
    /// the honest terminal failure — or when the database fails.
    pub async fn complete_command(
        &self,
        command_id: Uuid,
        result: &serde_json::Value,
    ) -> SharedResult<()> {
        let updated = sqlx::query_file!("queries/cmd_complete.sql", command_id, result)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to complete the command {command_id}: {e}"))?;
        if updated.is_none() {
            return Err(format!(
                "the command {command_id} was reconciled while it executed; \
                 its outcome could not be recorded"
            )
            .into());
        }
        Ok(())
    }

    /// Records a failure of an in-flight command: transient (the next
    /// redelivery retries) or terminal (replayed as-is, never re-run).
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails; a row that is no longer
    /// in flight is ignored (the failure is moot).
    pub async fn fail_command(
        &self,
        command_id: Uuid,
        transient: bool,
        error: &str,
    ) -> SharedResult<()> {
        let status = if transient {
            "failed_transient"
        } else {
            "failed_terminal"
        };
        sqlx::query_file!("queries/cmd_fail.sql", command_id, status, error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the failure of {command_id}: {e}"))?;
        Ok(())
    }
}
