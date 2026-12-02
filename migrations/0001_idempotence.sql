-- The sandbox idempotence store: environments get-or-created by id, and the
-- command journal that makes exec/files/destroy safe under redelivery.
-- SQL-first (ADR-0008): this file is the schema's source of truth; queries
-- live in queries/*.sql and are compile-time checked by sqlx against this
-- schema, with the offline cache committed under .sqlx/.

-- One environment creation: the get-or-create record (ADR-0016 — the caller
-- generates the id, the owning service validates and binds it durably).
CREATE TABLE environments (
    env_id        uuid PRIMARY KEY,
    -- the creating principal: the platform owner the guard resolved
    owner_id      uuid NOT NULL,
    -- the manifest as received, and its sha256: same id with different
    -- content is an honest conflict, never a silent overwrite
    manifest      jsonb NOT NULL,
    manifest_hash text NOT NULL,
    -- creating -> ready (record stored) | failed (retryable)
    status        text NOT NULL CHECK (status IN ('creating', 'ready', 'failed')),
    -- the EnvRecord the API returned, replayed verbatim on redelivery
    record        jsonb,
    -- the last creation error, when status = failed
    error         text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    -- a crashed creator's row becomes takeable once this passes
    lease_until   timestamptz NOT NULL
);

-- The command journal: one row per command id, whatever the face (HTTP
-- today, NATS next). No foreign key to environments: command rows outlive
-- the environment they targeted (a destroyed environment's commands stay
-- replayable, and destroy itself is a command).
CREATE TABLE commands (
    command_id   uuid PRIMARY KEY,
    -- the environment the command targets (kept after the environment is
    -- gone: the journal is history, not a live reference)
    env_id       uuid NOT NULL,
    -- what the command does; same id with a different kind, resource or
    -- payload is an honest conflict
    kind         text NOT NULL CHECK (kind IN ('exec', 'copy_in', 'copy_out', 'destroy')),
    -- sha256 of the canonical request (kind, environment, payload)
    request_hash text NOT NULL,
    -- in_progress (lease-bounded) -> completed (result stored, terminal)
    -- | failed_transient (retryable: a redelivery takes over and re-runs)
    -- | failed_terminal (replayed as-is, never re-run — e.g. the executor
    -- crashed mid-command and the outcome is honestly unknown)
    status       text NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed_transient', 'failed_terminal')),
    -- the stored result, replayed verbatim on redelivery
    result       jsonb,
    -- the stored error for the failed states
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- an in_progress row past its lease is reconciled (executor crash)
    lease_until  timestamptz NOT NULL
);

-- The journal is inspected per environment (ops tooling, tests).
CREATE INDEX commands_env_id ON commands (env_id);
