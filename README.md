> **ARCHIVED — development moved to the monorepo.**
> Canonical development of this crate now lives in
> [AIOverload-io/aioverload-platform](https://github.com/AIOverload-io/aioverload-platform)
> at `crates/aioverload-sandbox` (imported with full history; see commit `a818163`).
> This repository is kept read-only for its history, tags and releases —
> please do not open issues or PRs here.

# aioverload-sandbox

Agent sandbox for the AiOverload platform: secure, configurable container environments for agents — declarative manifests, toolset and service catalogs as data, isolation by default, lifecycle events, and the guarded environment API on top of Docker or Podman (bollard).

Everything an environment is arrives as data. The daemon turns a manifest into isolated containers and serves the seven-route v0 API; the `SandboxClient` library is the surface other services (launcher, harness, bridge) consume.

## Quickstart

```rust
use aioverload_sandbox::{SandboxClient, SharedResult};
use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};

// a platform bearer token, exchanged with the iam service
const TOKEN: &str = "...";

#[tokio::main]
async fn main() -> SharedResult<()> {
    // every route requires a platform token; the quickstart hardcodes
    // one — real callers exchange credentials with the iam service
    let client = SandboxClient::with_bearer_token("http://127.0.0.1:8900", TOKEN)?;

    let record = client.create_env(&Manifest {
        name: "demo".into(),
        owner: "launcher".into(),
        toolsets: vec!["python-uv".into()],
        services: vec!["postgres".into()],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
        bridge: None,
    }).await?;

    let outcome = client.exec(record.env_id, vec!["uv".into(), "--version".into()]).await?;
    assert_eq!(outcome.exit_code, 0);

    client.destroy_env(record.env_id).await?;
    Ok(())
}
```

Run the daemon:

```text
aioverload-sandbox --config sandbox.toml
```

## The manifest reference

An environment is fully described by one manifest, validated up front so a bad one never reaches the container engine:

| Field | Meaning | Constraints |
|---|---|---|
| `name` | environment name, part of resource names | lowercase `[a-z0-9][a-z0-9-]`, ≤ 48 chars |
| `owner` | a display label for the environment's human owner (the *platform* owner is the creating principal, recorded from the guard-verified token) | non-empty |
| `toolsets` | catalog ids, in order; the first is the primary exec target | ≥ 1, all known |
| `toolset_env` | per-toolset environment, keyed by toolset id; merged over the catalog entry's `env` when the container is planned (deterministic, the manifest wins a key conflict) | declared toolsets only, names `[A-Za-z_][A-Za-z0-9_]*`, values free of NUL/line breaks |
| `services` | attached-service catalog ids plus per-env options | all known, no duplicates |
| `limits` | `cpus` (≤ 16), `memory_mb` (64–16384), `pids` (32–4096) | bounds enforced |
| `network` | `allowed_hosts` — see the egress policy below | DNS syntax, validated |
| `bridge` | optional bridge sidecar of an agent deployment (ADR-0019): `image`, `command`, bridge-only `env` | image non-empty, env names `[A-Za-z_][A-Za-z0-9_]*` |

Defaults: 2 CPUs, 2048 MiB, 512 pids.

`toolset_env` values MUST be non-secret — a deployment coordinate like `DEPLOYMENT_ID`, never a credential: they travel on every face, the NATS command face and JetStream included, and persist unredacted in the get-or-create row. The platform does not inspect values for credentials — the rule binds the caller, not the validator. The bridge spec's `env` stays the only secret channel, with the HTTP-only invariant below unchanged.

## The deployment group (ADR-0019)

A manifest carrying a `bridge` spec realizes an agent deployment group: one bridge container next to the environment, attached to the environment network (under the well-known alias `bridge`, the only address the agent dials) **and** to a second, per-deployment internal network — the bus — that nothing else in the group joins. The agent containers stay on the environment network alone: no route to the bus, no DNS for it. Both networks are engine-enforced `internal`, the bridge carries the same isolation envelope as every other container (non-root, read-only root filesystem, limits, never privileged) and never mounts the workspace. The whole group — bridge and bus network included — is labeled into the environment, so `destroy_env` and the garbage collector reclaim it exactly like the rest; a stopped bridge changes nothing to the teardown.

The bridge spec's `env` is **secret-bearing** (the deployment's credentials), so three rules hold: its `Debug` prints variable names with every value redacted; a manifest carrying one never rides the NATS command face — `CommandClient::create_env` refuses it before serialization (nothing is ever published) and the command handler rejects it again defensively, so no secret enters JetStream; the HTTP face — the documented ADR-0013 synchronous exception — accepts it, and the get-or-create row persists only the redacted form. Non-sensitive manifests keep the NATS face by default. `tests/deployment.rs` proves the topology on the real engine.

## The catalogs (data, never code)

**Toolsets** (`src/toolsets.rs`): built-in entries `python-uv` (uv 0.9.30 + Python 3.13, works offline), `node` (22), `rust` (1.100), `shell` (busybox) — each with a pinned image tag, its non-root user, setup commands, and pre-installed tools. **Attached services** (`src/services.rs`): built-in `postgres` (17.6-alpine), `redis` (7.4.5-alpine), `s3` (SeaweedFS 3.90) — each with its image, non-root user, ports, data path, credentials plan, and healthcheck.

A new toolset or service is a **config entry** — never code:

```toml
[[catalogs.toolsets]]
id = "deno"
description = "Deno"
image = "denoland/deno:v2.0.0"
user = "1000"
```

Config entries layer on top of the built-ins by id (an entry with a built-in's id overrides it). Configuration is layered the shared way: struct defaults <- `--config` file (`.toml`/`.json`) <- `SANDBOX_*` env vars <- `--set` overrides.

For every attached service the orchestrator generates fresh credentials, waits for the healthcheck, and injects connection info into the workspace: `.aioverload/services.json` (structured) and `.aioverload/services.env` (`KEY=value` lines: `POSTGRES_URL`, `REDIS_URL`, `S3_ENDPOINT`, ...). Services are reachable only inside the environment network — no ports are published to the host.

## Isolation defaults

Every container the orchestrator creates — toolset, attached service, everything — carries the same envelope (`src/isolation.rs`):

- a **non-root user** (the catalog entry's uid; `root`/`0` is refused),
- a **read-only root filesystem** with size-capped tmpfs for `/tmp` and the entry's writable paths; the workspace volume is the one writable exception,
- **CPU, memory and pid limits** from the manifest,
- **no egress by default**: the environment network is created *internal*, so the engine itself enforces that nothing leaves (integration tests prove an outbound connect fails),
- **never privileged**: all capabilities dropped, `no-new-privileges` set, no capabilities added.

Unit tests assert the envelope on every container configuration the planner builds; integration tests assert it on the containers the engine actually created (through `docker inspect`).

### The egress policy, v0

The manifest accepts `network.allowed_hosts` (DNS names, validated), but the orchestrator **refuses to create an environment that lists any** — with a clear error, never silently opening egress. Selective egress needs an allowlisting proxy sidecar on a second, non-internal network leg; that lands in a later round together with its integration test. Deny by default, never fail open.

### The workspace-ownership bootstrap (one documented exception)

Docker initializes named volumes as root-owned and no Docker API sets volume ownership — a non-root toolset user could never write to the shared workspace. Before the environment's containers start, the orchestrator runs one transient bootstrap: a pinned busybox, on **no network**, read-only rootfs, all capabilities dropped except `CHOWN`, which makes the workspace writable by the toolset user and is removed immediately after. It is the one deliberate exception inside the orchestrator — no environment container runs as root. (Two engine quirks are baked into how this works: the working directory of a container must never be the workspace mountpoint — the engine would re-create it *through* the volume and reset its ownership — and container starts must be polled by terminal status, not by `running`.)

## The guard (the real iam wiring)

Every API request passes the platform guard: PASETO v4 tokens verified against iam's public key, fresh principal data read from the iam API per request, and the Cedar decision evaluated against the baseline policies generated from this service's own route contracts. Deny by default, audit everything, fail closed — an allow that cannot be audited is withdrawn, an undeclared route is refused before any handler logic runs, and every allow and deny lands on the audit bus, where iam's subscriber persists it into the platform's queryable trail (`GET /v0/audit` on the iam service).

**The wiring choice** (documented, deliberate): iam's `Guard::new` takes a concrete `Arc<TokenAuthority>`, constructible only from a *matching signing pair* — a public-key-only consumer cannot compose it without holding iam's **signing secret**, which can mint a token for any principal: a bypass of iam's whole issuance ceremony. The secret never leaves iam. The sandbox therefore composes the guard consumer-side (`src/guard.rs`), from iam's own pieces plus what its HTTP surface provides to a foreign service:

- **Token verification with iam's own public-key verifier** — iam ships `TokenVerifier` as public API (the same type its `TokenAuthority` holds and delegates to, so issuer and consumer verify identically by construction — ADR-0012). `guard.token_public_key` (iam's `token.signing_public_key`, base64) builds it; the signing secret never leaves iam.
- **Fresh principals with the caller's own token** — iam's `GET /v0/principals/{id}` is `org-admin` **or self**, so the caller's bearer token is exactly the privilege needed to read the caller's fresh record: roles, scopes and the disabled flag are read from iam's source of truth for every decision, and iam audits the read. No service account, no cache.
- **Fresh delegation records with the caller's own token** — iam's `GET /v0/delegations/{id}` introspection route (ADR-0012) admits the delegator, the delegated agent, or an admin, so an agent's token reads its own delegation per request. The guard verifies the whole chain against the fresh record: the delegation exists, is unrevoked and unexpired, the token's agent and delegator match the record, and the token's scopes are a subset of the delegation's. Any failure denies, audited with the attempted action and the reason naming the break. A token naming a *different agent's* delegation is refused even earlier — by iam's own parties-only owner gate on the introspection route — and revocation or expiry mid-life denies on the next use (iam's guard refuses the broken chain's freshness reads; the sandbox fails closed with `503`, never a pass).

Everything else is iam's: the route registry (iam's `RouteRegistry` over this service's contracts parsed into iam's `RouteContract` type — the committed `contracts/openapi.json` and iam's committed contract are cross-checked by tests, so wire-format drift in either repo fails here), the Cedar decision (iam's `Authorizer` over the committed baseline `contracts/cedar/`, generated by iam's own policy generator from the same contracts — drift-tested the same way), the audit sink (iam's `AuditPublisher` on the event bus), and the principal enrichment that handlers receive through the request extensions.

**Delegated agents act on behalf of their delegator — evaluate-on-behalf-of.** A chain-valid agent token does not evaluate as the agent: the decision principal is the **delegator**, because an agent acts on behalf of a principal with a strictly smaller subset of its authority, and the delegator is the authority being exercised. The delegator's **roles are stripped** (roles are never delegated — no chain can escalate to org-admin) and the **delegation's fresh scopes** ride the principal (the record is the source of truth over the token's claims, mirroring iam's own guard). Audit attribution never follows the substitution: every allow and deny names the token's subject — the agent — as the principal, the delegator as the actor, and the delegation record id. The handler receives the substituted principal, so an environment an agent creates is owned by its delegator — the launcher's whole flow closes through ownership, not through any admin.

**Ownership over the environments** (ADR-0012): the per-request routes — read, exec, files, destroy — gate on the resolved owner or an admin. The creating principal's id rides every environment resource as an `io.aioverload.creator` label, and the orchestrator implements iam's `AttributeResolver` over those labels: env id → the creator, resolved per decision, never from client input. Every posture fails closed — an unknown environment denies, a failing resolver is a `503` with the attempted action audited, no resolver at all denies loudly, and an environment without a creator label (from before the adoption) owns nothing, so non-admins are denied while the admin's role arm never depends on the resolver. A collection route can never resolve ownership (its resource id is the literal `all`), which is why list stays org-admin and create stays authenticated (the recorded scope-gating deviation).

Because the audit trail travels on the event bus and an unauditable allow is withdrawn, **`events.nats_url` is now required** — the daemon refuses to start without it. The guard's own configuration: `guard.iam_url` and `guard.token_public_key`, both mandatory, validated at startup with clear errors; plus `guard.iam_connect_timeout_ms` (default 2000) and `guard.iam_timeout_ms` (default 5000) — the per-request principal read fails fast against a hung iam (the read errors, the guard fails closed with `503`) instead of stalling every guarded request.

## The API (v0, unstable)

| Method | Path | Operation | Action | Who |
|---|---|---|---|---|
| `POST` | `/v0/envs` | `create_env` | `sandbox.envs.create` | any authenticated principal |
| `GET` | `/v0/envs` | `list_envs` | `sandbox.envs.list` | org-admins |
| `GET` | `/v0/envs/{id}` | `read_env` | `sandbox.envs.read` | owner or admin* |
| `POST` | `/v0/envs/{id}/exec` | `exec_env` | `sandbox.envs.exec` | owner or admin* |
| `POST` | `/v0/envs/{id}/files` | `copy_files` | `sandbox.envs.files` | owner or admin* |
| `DELETE` | `/v0/envs/{id}` | `destroy_env` | `sandbox.envs.destroy` | owner or admin* |
| `GET` | `/v0/toolsets` | `list_toolsets` | `sandbox.toolsets.list` | any signed-in principal |

\* the owner condition is live: the committed Cedar baseline carries `resource.owner.contains(principal.id)` beside the org-admin arm, and the attribute resolver names the creator as the owner (ADR-0012).

Exec streams NDJSON: one event per line, `{"type":"stdout","text":...}` / `{"type":"stderr",...}` and a final `{"type":"exit","code":0}`. File copy carries base64 payloads in both directions. The OpenAPI document is served at `/openapi.json` and committed as `contracts/openapi.json` (regenerate with `UPDATE_CONTRACTS=1 cargo test`; a drift test fails otherwise). Per ADR-0007, v0 is unstable: breaking changes are allowed and expected; the surface graduates to v1 when another brick depends on it.

## Lifecycle events

`env.created`, `env.ready` and `env.destroyed` publish on the event backbone (`aioverload-events`) on the canonical versioned subjects `sandbox.v0.env.*`, with the shared envelope. Publishing is best effort by design: a NATS hiccup logs a warning and never fails the environment operation. The bus itself is mandatory — the guard audits on it — so the daemon refuses to start without `events.nats_url`. The integration test runs a real NATS (started through bollard — the sandbox's own container path) and asserts all three events arrive. On the command face they fire on real effects only: an idempotent replay stays silent.

## Durable idempotence (ADR-0016)

Every mutating operation is idempotent by caller-supplied id, durably, in Postgres (`db.url`, required — SQL-first: `migrations/`, `queries/`, the `.sqlx/` offline cache committed): `POST /v0/envs?env_id=` is get-or-create (same id + same manifest + same owner replays the stored record, different content is a `409`, a crashed creator is reconciled against the engine — adopted when it completed, recreated when it left nothing, never guessed); `exec`/files/`destroy` accept a `command_id` and journal it (`begin` Fresh/Replay/InProgress, first-writer-wins across replicas, transient failures retryable, unknown outcomes terminal and honest). `src/ops.rs` is the one operation layer both faces call — there is no second idempotence mechanism. `tests/idempotence.rs` proves it all against real Postgres and Docker.

## The NATS command face (ADR-0013, ADR-0016)

The messaging twin of the API: `sandbox.v0.env.<env_id>.cmd.{create,exec,copy-in,copy-out,destroy}`, committed with payload schemas as `contracts/commands.json` (regenerate with `UPDATE_CONTRACTS=1 cargo test`). Every command passes the events crate's `CommandGuard` with production ports to the real iam — publisher proofs verified against iam's public key (`aud` = the exact subject, `payload_hash` = the exact bytes), delegation chains introspected over iam's API (a verified agent acts as its delegator, roles stripped — proofs never carry roles, so the org-admin arm is inert here by design and administration goes through HTTP), Cedar decided on the same committed baseline as the HTTP guard, every decision audited on iam's trail, ownership resolved fresh from the engine's labels. The daemon serves the JetStream durable face (`SANDBOX_CMD`, WorkQueue, one durable name shared by every instance). The ack discipline: only a guard-source unavailability (proof verifier, delegation source, owner resolver, authorizer, audit sink, idempotence store) naks for redelivery — the handler never ran; a handler/ops error is a final reply and is acked, recorded `failed_transient` (retried by the honest republication of the same envelope — a fresh proof over the same bytes) or terminal (replayed forever), never silently re-executed. The durable transport's replies travel on the **correlated reply channel** `sandbox.v0.env.<env_id>.evt.reply` (committed in the contract document): every processed command's recorded reply — ok, replayed or honestly failed — published as an envelope whose `correlation_id` is the command id. Deliberately neither an `_INBOX` (the JetStream publish acknowledgement would race it) nor a lifecycle subject (those carry effects, Executed only). Best-effort: the store stays the authority, and redelivering the same envelope republishes the recorded reply. `commands::serve_core` is the request-reply exception for deployments that keep the command subjects out of every stream — the two transports never share a subject set, each would answer on the other's reply subject. The handler calls `ops::*` with the envelope id as the command id: one idempotence, whichever face. `tests/commands.rs` proves it against real NATS + Postgres + Docker + iam.

## The NATS command client (`src/client.rs`)

`CommandClient` is the reusable caller side for the launcher, the harness — any service: `create_env` / `exec` / `copy_in` / `copy_out` / `destroy_env` with the same wire models, the caller owning the command ids (its idempotence keys). One call subscribes to the reply channel **before** publishing, mints a fresh proof through the IAM port (`IamProofMinter` — iam's `POST /v0/command-proofs` with the publisher's own credential; the proof is never logged, persisted or put in an error), publishes with `Nats-Msg-Id` = command id, and waits bounded for the correlated reply. A missing reply is retried by the honest republication — same envelope bytes and command id (the store replays or safely resumes: never a second effect, always the identical result), fresh proof, suffixed `Nats-Msg-Id` so the duplicate window does not filter the retry — and the final timeout is an honest error naming the command. A reply for an already-stored command is recovered the same way: the guard-level replay republishes it. The HTTP `SandboxClient` is unchanged.

## Telemetry

The crate is instrumented with the `tracing` re-exported by `aioverload-shared` and never installs a subscriber: the daemon binary calls `aioverload_shared::init` at startup, and the library's spans (`sandbox.create_env`, `sandbox.destroy_env`, ...) flow into it, OTLP included. Errors follow the shared convention: `SharedResult<T>` — plain boxed errors, no anyhow/thiserror.

## Builds

The crate consumes its siblings as git dependencies (the `AIOverload-io` public remotes). One exception: the unit test `the_contract_fixture_is_iam_s_committed_artifact` reads iam's committed contract from a sibling `aioverload-iam` checkout (`../aioverload-iam/contracts/openapi.json`), so that one repository must still sit side by side for `cargo test` — CI's test job fetches it; nothing else needs any checkout.

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io publishing); the crate is consumed as a git dependency, never from crates.io.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
