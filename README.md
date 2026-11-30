# aioverload-sandbox

Agent sandbox for the AiOverload platform: secure, configurable container environments for agents — declarative manifests, toolset and service catalogs as data, isolation by default, lifecycle events, and the guarded environment API on top of Docker or Podman (bollard).

Everything an environment is arrives as data. The daemon turns a manifest into isolated containers and serves the seven-route v0 API; the `SandboxClient` library is the surface other services (launcher, harness, bridge) consume.

## Quickstart

```rust
use aioverload_sandbox::{SandboxClient, SharedResult};
use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};

#[tokio::main]
async fn main() -> SharedResult<()> {
    // the daemon refuses every API route until the IAM integration round
    // wires the real guard; --dev-bypass-guard exists for local tests
    let client = SandboxClient::new("http://127.0.0.1:8900")?;

    let record = client.create_env(&Manifest {
        name: "demo".into(),
        owner: "launcher".into(),
        toolsets: vec!["python-uv".into()],
        services: vec!["postgres".into()],
        limits: ResourceLimits::default(),
        network: NetworkPolicy::default(),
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
| `owner` | the creating principal (the future Cedar resource owner) | non-empty |
| `toolsets` | catalog ids, in order; the first is the primary exec target | ≥ 1, all known |
| `services` | attached-service catalog ids plus per-env options | all known, no duplicates |
| `limits` | `cpus` (≤ 16), `memory_mb` (64–16384), `pids` (32–4096) | bounds enforced |
| `network` | `allowed_hosts` — see the egress policy below | DNS syntax, validated |

Defaults: 2 CPUs, 2048 MiB, 512 pids.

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

## The guard seam (temporary, deny by default)

`aioverload-iam` is being built in parallel and is not consumable yet, so the HTTP layer carries a **temporary, documented seam** in place of the real IAM guard:

- **Deny-all by default.** Without the dev bypass, every request except the public infrastructure routes (`GET /openapi.json`, `GET /healthz`) is refused with `403` — even routes with a declared contract. No authentication exists yet, so nothing is allowed. A route without a declared contract is also denied, at runtime and at startup.
- **Dev bypass, never default.** `--dev-bypass-guard` (or `guard.dev_bypass = true` in config) lets local tests exercise the routes; the daemon logs it at `ERROR` level as `UNSAFE` on startup and the seam logs every bypassed request.
- **Every route declares its action/resource contract** — the `x-aioverload-contract` OpenAPI extension, the exact wire format the IAM policy generator and guard consume (see the committed baseline `contracts/openapi.json`). `openapi::contracts()` fails when any operation misses its contract, and the daemon refuses to start.

**The integration round replaces the seam with no other changes:** add the `aioverload-iam` dependency, build `Arc<aioverload_iam::guard::Guard>` from the same contracts (wire-compatible), swap `from_fn_with_state(seam, sandbox::http::guard_middleware)` for `from_fn_with_state(guard, aioverload_iam::guard::guard_middleware)`, and delete the seam module and the bypass flag. Routes, contracts, the OpenAPI document, and the client library stay untouched.

## The API (v0, unstable)

| Method | Path | Operation | Action | Who |
|---|---|---|---|---|
| `POST` | `/v0/envs` | `create_env` | `sandbox.envs.create` | any principal (own resource) |
| `GET` | `/v0/envs` | `list_envs` | `sandbox.envs.list` | org-admins |
| `GET` | `/v0/envs/{id}` | `read_env` | `sandbox.envs.read` | owner or admin* |
| `POST` | `/v0/envs/{id}/exec` | `exec_env` | `sandbox.envs.exec` | owner or admin* |
| `POST` | `/v0/envs/{id}/files` | `copy_files` | `sandbox.envs.files` | owner or admin* |
| `DELETE` | `/v0/envs/{id}` | `destroy_env` | `sandbox.envs.destroy` | owner or admin* |
| `GET` | `/v0/toolsets` | `list_toolsets` | `sandbox.toolsets.list` | any signed-in principal |

\* the owner condition arrives with the IAM round's Cedar policies (the environment's owner travels as the resource attribute); the contract declares the admin path today.

Exec streams NDJSON: one event per line, `{"type":"stdout","text":...}` / `{"type":"stderr",...}` and a final `{"type":"exit","code":0}`. File copy carries base64 payloads in both directions. The OpenAPI document is served at `/openapi.json` and committed as `contracts/openapi.json` (regenerate with `UPDATE_CONTRACTS=1 cargo test`; a drift test fails otherwise). Per ADR-0007, v0 is unstable: breaking changes are allowed and expected; the surface graduates to v1 when another brick depends on it.

## Lifecycle events

`env.created`, `env.ready` and `env.destroyed` publish on the event backbone (`aioverload-events`) on the canonical versioned subjects `sandbox.v0.env.*`, with the shared envelope. Publishing is best effort by design: a NATS hiccup logs a warning and never fails the environment operation. The daemon runs without NATS when no `events.nats_url` is configured. The integration test runs a real NATS (started through bollard — the sandbox's own container path) and asserts all three events arrive.

## Telemetry

The crate is instrumented with the `tracing` re-exported by `aioverload-shared` and never installs a subscriber: the daemon binary calls `aioverload_shared::init` at startup, and the library's spans (`sandbox.create_env`, `sandbox.destroy_env`, ...) flow into it, OTLP included. Errors follow the shared convention: `SharedResult<T>` — plain boxed errors, no anyhow/thiserror.

## Builds

The crate depends on its siblings through path dependencies (`../aioverload-shared`, `../aioverload-events`), so all three repositories must sit side by side locally — CI fetches the siblings and places them next to the checkout. Git dependencies replace the paths once the repositories are pushed.

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io publishing); the crate is consumed as a git dependency, never from crates.io.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
