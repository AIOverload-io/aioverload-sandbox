//! The NATS command face (ADR-0013, ADR-0016): guarded, idempotent
//! environment commands on resource-scoped subjects — the messaging twin of
//! the HTTP routes, over the very same operation layer.
//!
//! # The commands
//!
//! | Subject                                    | Verb       | Action                  | Who                    |
//! |--------------------------------------------|------------|-------------------------|------------------------|
//! | `sandbox.v0.env.<env_id>.cmd.create`       | `create`   | `sandbox.envs.create`   | any verified publisher |
//! | `sandbox.v0.env.<env_id>.cmd.exec`         | `exec`     | `sandbox.envs.exec`     | owner or org-admin     |
//! | `sandbox.v0.env.<env_id>.cmd.copy-in`      | `copy-in`  | `sandbox.envs.files`    | owner or org-admin     |
//! | `sandbox.v0.env.<env_id>.cmd.copy-out`     | `copy-out` | `sandbox.envs.files`    | owner or org-admin     |
//! | `sandbox.v0.env.<env_id>.cmd.destroy`      | `destroy`  | `sandbox.envs.destroy`  | owner or org-admin     |
//!
//! The actions, the resource kind (`SandboxEnv`) and the `who` are the HTTP
//! routes' own vocabulary: one Cedar baseline governs both faces, so a
//! policy change bites everywhere at once. One deliberate asymmetry, by
//! design of the proof format: proofs never carry roles, so the org-admin
//! arm — declared for vocabulary parity — stays inert on this face; role
//! administration goes through the HTTP guard, which loads fresh roles.
//! What remains here is the owner arm: the resource's owners (resolved
//! fresh, delegator for a verified agent) and nothing else. The contracts
//! are committed as data (`contracts/commands.json`, regenerated with
//! `UPDATE_CONTRACTS=1 cargo test`), payload schemas included.
//!
//! One payload rule is enforced on this face beyond the schema: a `create`
//! whose manifest carries a bridge spec is **rejected** (ADR-0019). The
//! spec's env is secret-bearing, and a JetStream-carried command would
//! persist those secrets in the stream — the reusable client
//! ([`crate::client::CommandClient`]) refuses such a manifest before it
//! even serializes, and this face rejects it again defensively. The HTTP
//! face — the documented ADR-0013 synchronous exception — is where
//! secret-bearing environments are composed.
//!
//! # The composition — nothing is duplicated
//!
//! - **Identity, authorization, audit** ride the events crate's
//!   [`CommandGuard`] with production ports to the real iam: proofs verify
//!   against iam's public key ([`IamProofVerifier`]), delegation chains
//!   introspect over iam's API ([`IamCommandDelegations`]), the Cedar
//!   decision runs on the same committed baseline the HTTP guard loads
//!   ([`CedarCommandAuthorizer`]), and decisions land on the platform's
//!   single audit trail ([`CommandAuditBridge`]).
//! - **Ownership is resolved fresh** from the engine's labels through the
//!   orchestrator's own resolver ([`EngineOwners`]) — never from the
//!   payload. A delegated agent evaluates on behalf of its delegator
//!   (ADR-0012), so the delegator is both the owner the Cedar clause
//!   compares and the creator `ops::create_env` records.
//! - **Idempotence is the R2 store's, unchanged.** The guard's
//!   `IdempotencyStore` port is an envelope-level *view* of the same
//!   commands table ([`StoreIdempotency`]): a completed envelope replays
//!   its recorded reply verbatim, a live one is redelivered later — and
//!   the actual reservation, execution and completion stay inside
//!   [`crate::ops`], keyed by the envelope id. One mechanism, one
//!   executor, whichever face the command arrived on.
//! - **The environment id is the subject's**, never the payload's: the
//!   payload types carry no environment id at all, and `create` binds the
//!   caller-generated id from the subject (ADR-0016).
//! - **Lifecycle events fire on real effects only**: an `Executed` create
//!   publishes `env.created`/`env.ready`, an `Executed` destroy publishes
//!   `env.destroyed`; replays stay silent.
//!
//! # Serving
//!
//! The daemon serves the **JetStream durable pull consumer** on the
//! `SANDBOX_CMD` WorkQueue stream (async-first, ADR-0013): every instance
//! shares the one durable name. Only a guard-source unavailability naks
//! for redelivery; a handler (ops) error is a final reply and is acked —
//! an ops-transient failure is recorded `failed_transient` and retried by
//! the honest republication of the same envelope, never silently
//! re-executed (see [`serve_durable`]).
//!
//! The durable transport has **no public reply channel**: the recorded
//! reply of a command (exec output, copy results, destroy outcome) is
//! consultable by redelivering the same envelope — the idempotent replay
//! answers it verbatim — while observable *effects* travel as the
//! lifecycle events (`sandbox.v0.env.*`). A caller that needs the result
//! synchronously uses the HTTP face (or [`serve_core`] in a deployment
//! that keeps the command subjects out of every stream — the two
//! transports never share a subject set, each would answer on the other's
//! reply subject). The committed contract document is
//! [`contract_document`].

use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use aioverload_events::command::{
    self, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandRegistry, CommandWho,
    DelegationActor, DelegationSource, IdempotencyStore, OwnerAttributes, OwnerResolver,
    ProofVerifier, PublisherClaims, PublisherKind,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_iam::audit::{AuditEvent, AuditKind, AuditPublisher};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Principal, PrincipalKind};
use aioverload_shared::tracing;

use crate::events::EnvEvents;
use crate::guard::{IamDelegationSource, TokenVerifier};
use crate::manifest::Manifest;
use crate::ops;
use crate::orchestrator::{ENV_KIND, Orchestrator};
use crate::store::{EnvelopeBegin, Store};

/// The subject domain of the sandbox command face.
pub const DOMAIN: &str = "sandbox";
/// The subject kind of the sandbox command face.
pub const KIND: &str = "env";
/// The subject version of the sandbox command face.
pub const VERSION: Version = Version::V0;
/// The umbrella filter every sandbox command arrives on.
pub const COMMAND_FILTER: &str = "sandbox.v0.env.*.cmd.>";
/// The default JetStream stream carrying the durable commands
/// (WorkQueue retention: one command, one consumer group, one execution).
pub const DEFAULT_STREAM: &str = "SANDBOX_CMD";
/// The default durable consumer name and core queue group — every sandbox
/// instance joins the *same* ones, so each command is processed once.
pub const DEFAULT_GROUP: &str = "sandbox-cmd";
/// The stream's duplicate window: above the publisher's retry horizon, per
/// ADR-0016 (the store stays the authority; `Nats-Msg-Id` is the bounded
/// transport shortcut).
pub const DUPLICATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(900);

/// The `create` command payload: the manifest, nothing else — the
/// environment id is the subject's, the owner is the verified principal's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateEnvCommand {
    /// The environment manifest.
    pub manifest: Manifest,
}

/// The `exec` command payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecCommand {
    /// The command and its arguments, e.g. `["uv", "--version"]`.
    pub cmd: Vec<String>,
    /// Working directory inside the container; defaults to the workspace.
    #[serde(default)]
    pub working_dir: Option<String>,
}

/// One file of a `copy-in` command, base64-encoded for the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandFile {
    /// Path relative to the workspace root.
    pub path: String,
    /// The file contents, base64-encoded.
    pub content_base64: String,
}

/// The `copy-in` command payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyInCommand {
    /// The files to copy into the workspace.
    pub files: Vec<CommandFile>,
}

/// The `copy-out` command payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyOutCommand {
    /// The workspace-relative paths to read back.
    pub paths: Vec<String>,
}

/// The `destroy` command payload: empty — the subject names everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DestroyCommand {}

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes. The
/// actions, kinds and `who` deliberately repeat the HTTP routes': one
/// vocabulary, one baseline, both faces.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    let owner_or_admin = || CommandWho {
        roles: vec!["org-admin".to_string()],
        owner: true,
    };
    vec![
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            verb: "create".to_string(),
            action: "sandbox.envs.create".to_string(),
            resource_kind: ENV_KIND.to_string(),
            // any verified publisher may create — exactly the HTTP route's
            // "signed in"; the creator owns what it creates
            who: CommandWho::default(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            verb: "exec".to_string(),
            action: "sandbox.envs.exec".to_string(),
            resource_kind: ENV_KIND.to_string(),
            who: owner_or_admin(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            verb: "copy-in".to_string(),
            action: "sandbox.envs.files".to_string(),
            resource_kind: ENV_KIND.to_string(),
            who: owner_or_admin(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            verb: "copy-out".to_string(),
            action: "sandbox.envs.files".to_string(),
            resource_kind: ENV_KIND.to_string(),
            who: owner_or_admin(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            verb: "destroy".to_string(),
            action: "sandbox.envs.destroy".to_string(),
            resource_kind: ENV_KIND.to_string(),
            who: owner_or_admin(),
        },
    ]
}

/// The registry over [`contracts`].
///
/// # Errors
///
/// Returns an error when a contract is malformed — a boot-time bug.
pub fn registry() -> SharedResult<CommandRegistry> {
    CommandRegistry::new(contracts())
}

/// The umbrella subject filter, parsed.
///
/// # Errors
///
/// Returns an error when the constant does not parse — a boot-time bug.
pub fn command_filter() -> SharedResult<aioverload_events::subject::SubjectFilter> {
    aioverload_events::subject::SubjectFilter::new(COMMAND_FILTER)
}

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema — the messaging
/// face's `openapi.json`, committed at `contracts/commands.json`.
#[must_use]
pub fn contract_document() -> serde_json::Value {
    let schemas: [(&str, schemars::Schema); 5] = [
        ("create", schemars::schema_for!(CreateEnvCommand)),
        ("exec", schemars::schema_for!(ExecCommand)),
        ("copy-in", schemars::schema_for!(CopyInCommand)),
        ("copy-out", schemars::schema_for!(CopyOutCommand)),
        ("destroy", schemars::schema_for!(DestroyCommand)),
    ];
    let commands: Vec<serde_json::Value> = contracts()
        .iter()
        .map(|contract| {
            let schema = schemas
                .iter()
                .find(|(verb, _)| *verb == contract.verb)
                .map(|(_, schema)| schema.clone())
                .unwrap_or_default();
            serde_json::json!({
                "subject_filter": contract.filter().map(|f| f.to_string()).unwrap_or_default(),
                "verb": contract.verb,
                "action": contract.action,
                "resource_kind": contract.resource_kind,
                "who": contract.who,
                "payload_schema": schema,
            })
        })
        .collect();
    serde_json::json!({
        "service": "sandbox",
        "domain": DOMAIN,
        "version": "v0",
        "kind": KIND,
        "stream": {
            "name": DEFAULT_STREAM,
            "retention": "workqueue",
            "subjects": [COMMAND_FILTER],
            "duplicate_window_seconds": DUPLICATE_WINDOW.as_secs(),
        },
        "reply_channel": {
            "subject_pattern": "sandbox.v0.env.<env_id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id and whose payload is the recorded command reply. Deliberately neither an _INBOX (the JetStream publish acknowledgement would race it on stream-captured subjects) nor a lifecycle subject (those carry effects, Executed only): a client subscribes here before publishing and matches its own command id. Best-effort: the store stays the authority, and redelivering the same envelope republishes the recorded reply.",
        },
        "commands": commands,
    })
}

/// Where the committed contract document lives, relative to the workspace
/// root.
pub const CONTRACTS_PATH: &str = "contracts/commands.json";

/// The correlated reply subject of one environment's commands:
/// `sandbox.v0.env.<env_id>.evt.reply`.
///
/// Why a dedicated subject: the `_INBOX` reply path is unusable on
/// stream-captured subjects (the JetStream publish acknowledgement races
/// the answer — proven in the R2B round), and the lifecycle subjects carry
/// *effects* (Executed only, by contract). The reply channel is neither: it
/// carries the recorded reply of every processed command — ok, replayed or
/// honestly failed — correlated by the envelope's `correlation_id` (the
/// command id), so a client subscribes once per environment and matches
/// its own commands. Being under the deployment's subtree, the sidecar
/// ACL shape (`sandbox.v0.env.<id>.>`) covers it without a new grant.
///
/// # Errors
///
/// Returns an error when the env id does not form a valid subject segment.
pub fn reply_subject(env_id: Uuid) -> SharedResult<Subject> {
    Subject::new(DOMAIN, Version::V0, format!("env.{env_id}.evt.reply"))
}

/// The publisher of the correlated reply channel. Best-effort by design:
/// the store stays the authority — a lost reply event is recovered by
/// redelivering the same envelope (the replay republishes it). The proof
/// is never part of a reply event.
#[derive(Clone)]
pub struct ReplyPublisher {
    /// The bus the replies ride.
    bus: EventBus,
    /// The emitting service, as the envelope source.
    source: String,
}

impl ReplyPublisher {
    /// Wraps the bus.
    #[must_use]
    pub fn new(bus: EventBus, source: impl Into<String>) -> Self {
        ReplyPublisher {
            bus,
            source: source.into(),
        }
    }

    /// Publishes one recorded reply on its environment's reply subject,
    /// correlated by the reply's command id. Failures are logged and
    /// dropped — a redelivery of the envelope replays the reply.
    pub async fn publish(&self, env_id: Uuid, reply: &serde_json::Value) {
        let Ok(subject) = reply_subject(env_id) else {
            return;
        };
        let mut envelope = EventEnvelope::new(self.source.clone(), reply.clone());
        if let Some(command_id) = reply
            .get("command_id")
            .and_then(|id| id.as_str())
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            envelope = envelope.with_correlation_id(command_id);
        }
        if let Err(error) = self.bus.publish(&subject, &envelope).await {
            tracing::warn!(
                error = %error,
                %subject,
                "a command reply event could not be published; a redelivery of the envelope replays it"
            );
        }
    }
}

/// The production proof verifier: iam's public-key PASETO verifier, its
/// claims mapped onto the guard's. Signature and expiry failures are the
/// verifier's; every error is a denial at the guard.
pub struct IamProofVerifier {
    /// The iam verifier (public key only).
    verifier: TokenVerifier,
}

impl IamProofVerifier {
    /// Wraps iam's verifier.
    #[must_use]
    pub fn new(verifier: TokenVerifier) -> Self {
        IamProofVerifier { verifier }
    }
}

/// Maps iam's principal kind onto the events vocabulary.
fn publisher_kind(kind: PrincipalKind) -> PublisherKind {
    match kind {
        PrincipalKind::Human => PublisherKind::Human,
        PrincipalKind::Machine => PublisherKind::Machine,
        PrincipalKind::Agent => PublisherKind::Agent,
    }
}

impl ProofVerifier for IamProofVerifier {
    fn verify<'a>(
        &'a self,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<PublisherClaims>> {
        Box::pin(async move {
            let claims = self.verifier.verify(proof)?;
            Ok(PublisherClaims {
                subject: claims.subject,
                kind: publisher_kind(claims.kind),
                scopes: claims.scopes,
                on_behalf_of: claims.on_behalf_of.map(|actor| DelegationActor {
                    id: actor.id,
                    kind: publisher_kind(actor.kind),
                    delegation_id: actor.delegation_id,
                }),
                audience: claims.audience,
                payload_hash: claims.payload_hash,
                token_id: claims.token_id,
                expires_at: claims.expires_at,
            })
        })
    }
}

/// The production delegation source: iam's introspection over HTTP,
/// presenting the publisher's proof as the read credential (the deployment
/// gives the sandbox no credential of its own — the documented fallback of
/// the port; a broken chain the parties-only gate refuses surfaces as a
/// fail-closed source error).
pub struct IamCommandDelegations {
    /// The introspection client the HTTP guard already uses.
    source: IamDelegationSource,
}

impl IamCommandDelegations {
    /// Wraps the introspection source.
    #[must_use]
    pub fn new(source: IamDelegationSource) -> Self {
        IamCommandDelegations { source }
    }
}

impl DelegationSource for IamCommandDelegations {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<command::CommandDelegation>>> {
        Box::pin(async move {
            let detail = self.source.load(delegation_id, proof).await?;
            Ok(detail.map(|detail| command::CommandDelegation {
                id: detail.delegation_id,
                agent_id: detail.agent_id,
                delegator_id: detail.delegator_id,
                scopes: detail.scopes,
                expires_at: detail.expires_at,
                revoked: detail.revoked,
            }))
        })
    }
}

/// The production authorizer: the platform authorizer over the committed
/// Cedar baseline — the same policies the HTTP guard enforces, so the two
/// faces can never drift apart.
pub struct CedarCommandAuthorizer {
    /// The shared Cedar authorizer.
    authorizer: Arc<Authorizer>,
}

impl CedarCommandAuthorizer {
    /// Wraps the shared authorizer.
    #[must_use]
    pub fn new(authorizer: Arc<Authorizer>) -> Self {
        CedarCommandAuthorizer { authorizer }
    }
}

impl CommandAuthorizer for CedarCommandAuthorizer {
    fn authorize<'a>(
        &'a self,
        decision: &'a CommandDecision<'a>,
    ) -> command::BoxFuture<'a, SharedResult<CommandAuthorization>> {
        Box::pin(async move {
            let principal = decision.principal;
            let mut cedar_principal = Principal::new(
                principal.id,
                match principal.kind {
                    PublisherKind::Human => PrincipalKind::Human,
                    PublisherKind::Machine => PrincipalKind::Machine,
                    PublisherKind::Agent => PrincipalKind::Agent,
                },
                principal.id.to_string(),
            );
            cedar_principal.roles = principal.roles.iter().cloned().collect();
            cedar_principal.scopes = principal.scopes.iter().cloned().collect();
            let resource = match decision.attributes {
                Some(attributes) => Resource::with_attributes(
                    decision.resource_kind,
                    decision.resource_id,
                    aioverload_iam::resource::ResourceAttributes {
                        owner: attributes.owner.clone(),
                    },
                ),
                None => Resource::new(decision.resource_kind, decision.resource_id),
            };
            let decision_out = self
                .authorizer
                .authorize(
                    &cedar_principal,
                    decision.action,
                    &resource,
                    &AuthContext::default(),
                )
                .await;
            Ok(CommandAuthorization {
                allowed: decision_out.allowed,
                reason: decision_out.reason,
            })
        })
    }
}

/// The production audit sink: command decisions become iam audit events on
/// the platform's single trail — an allow that cannot be audited is
/// withdrawn by the guard, exactly like an HTTP allow.
pub struct CommandAuditBridge {
    /// The iam audit publisher (the same bus the HTTP guard audits on).
    publisher: AuditPublisher,
    /// The guarding service name.
    service: String,
}

impl CommandAuditBridge {
    /// Wraps the audit publisher.
    #[must_use]
    pub fn new(publisher: AuditPublisher, service: impl Into<String>) -> Self {
        CommandAuditBridge {
            publisher,
            service: service.into(),
        }
    }
}

impl CommandAuditSink for CommandAuditBridge {
    fn audit<'a>(
        &'a self,
        event: &'a CommandAuditEvent,
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let kind = match event.kind {
                CommandAuditKind::Allow => AuditKind::Allow,
                CommandAuditKind::Deny => AuditKind::Deny,
            };
            let mut audit = AuditEvent::new(kind, &self.service)
                .with_action(&event.action)
                .with_resource(&event.resource)
                .with_reason(&event.reason)
                .with_context("subject", event.subject.clone())
                .with_context("face", "nats");
            if let Some(principal_id) = event.principal_id {
                audit = audit.for_principal(principal_id);
            }
            if let Some(command_id) = event.command_id {
                audit = audit.with_context("command_id", command_id.to_string());
            }
            if let Some(actor_id) = event.actor_id {
                audit = audit.with_context("actor_id", actor_id.to_string());
            }
            if let Some(delegation_id) = event.delegation_id {
                audit = audit.with_context("delegation_id", delegation_id.to_string());
            }
            self.publisher.publish(&audit).await
        })
    }
}

/// The guard's idempotence port over the R2 store: an envelope-level view
/// of the very table `ops` arbitrates on. `begin` is read-only (the atomic
/// reservation stays in `ops`, so there is exactly one executor);
/// `complete` records the exact reply for verbatim replay — bookkeeping on
/// the row `ops` already completed, or a no-op for creates (whose
/// idempotence lives in the environments table). A guard-level replay
/// republishes the recorded reply on the correlated reply channel — the
/// handler does not run on this path, and a client waiting on the channel
/// must still get its answer.
pub struct StoreIdempotency {
    /// The R2 store.
    store: Store,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl StoreIdempotency {
    /// Wraps the store and the reply channel.
    #[must_use]
    pub fn new(store: Store, replies: ReplyPublisher) -> Self {
        StoreIdempotency { store, replies }
    }
}

impl IdempotencyStore for StoreIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.envelope_begin(command_id).await? {
                EnvelopeBegin::Fresh => Ok(CommandBegin::Fresh),
                EnvelopeBegin::Replay { env_id, reply } => {
                    self.replies.publish(env_id, &reply).await;
                    Ok(CommandBegin::Replay(serde_json::to_vec(&reply).map_err(
                        |e| format!("the recorded reply of {command_id} does not serialize: {e}"),
                    )?))
                }
                EnvelopeBegin::InProgress => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let reply: serde_json::Value = serde_json::from_slice(outcome).map_err(|e| {
                format!("the command reply of {command_id} does not parse for recording: {e}")
            })?;
            self.store.record_reply(command_id, &reply).await
        })
    }
}

/// The production owner resolver: the engine's labels through the
/// orchestrator's own attribute resolver — the same fresh source the HTTP
/// guard's ownership checks use, never the payload.
pub struct EngineOwners {
    /// The orchestrator (its `AttributeResolver` impl reads the labels).
    orchestrator: Orchestrator,
}

impl EngineOwners {
    /// Wraps the orchestrator.
    #[must_use]
    pub fn new(orchestrator: Orchestrator) -> Self {
        EngineOwners { orchestrator }
    }
}

impl OwnerResolver for EngineOwners {
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            use aioverload_iam::AttributeResolver;
            let attributes = self.orchestrator.resolve(kind, id).await?;
            Ok(attributes.map(|attributes| OwnerAttributes {
                owner: attributes.owner,
            }))
        })
    }
}

/// The command handler: one dispatch per verb onto [`ops`], with the
/// verified principal as the only identity and the subject's resource id
/// as the only environment id. Lifecycle events fire on real effects only.
pub struct CommandHandler {
    /// The idempotence store (shared with the guard's port).
    store: Store,
    /// The orchestrator driving the engine.
    orchestrator: Orchestrator,
    /// The lifecycle publisher.
    events: EnvEvents,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl CommandHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(
        store: Store,
        orchestrator: Orchestrator,
        events: EnvEvents,
        replies: ReplyPublisher,
    ) -> Self {
        CommandHandler {
            store,
            orchestrator,
            events,
            replies,
        }
    }

    /// Handles one verified command: dispatches it, then publishes the
    /// reply — ok and honest error alike — on the correlated channel, so
    /// a client waiting on `sandbox.v0.env.<id>.evt.reply` always gets
    /// its answer. (Guard-level denials never reach the handler: they are
    /// audited, and the client's bounded wait times out honestly.)
    ///
    /// # Errors
    ///
    /// Returns an error when the payload does not match the verb's
    /// contract or the operation fails; the guard records it as the
    /// command's error reply.
    pub async fn handle(
        &self,
        request: CommandRequest<serde_json::Value>,
    ) -> SharedResult<serde_json::Value> {
        let parts = command::parse_command_subject(&request.subject)
            .ok_or_else(|| format!("`{}` is not a command subject", request.subject))?;
        let env_id: Uuid = request.resource_id.parse().map_err(|_| {
            format!(
                "the subject's resource id `{}` is not a uuid",
                request.resource_id
            )
        })?;
        let command_id = request.command_id;
        let outcome = self
            .dispatch(
                &parts.verb,
                env_id,
                command_id,
                request.envelope.payload,
                request.principal.id,
            )
            .await;
        let reply = match &outcome {
            Ok(value) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Ok": value },
            }),
            Err(error) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Err": error },
            }),
        };
        self.replies.publish(env_id, &reply).await;
        outcome.map_err(Into::into)
    }

    /// The per-verb dispatch onto [`ops`]. The reply value mirrors the
    /// stored operation result field for field, so the store's
    /// reconstruction fallback (the crash window) answers exactly what a
    /// fresh execution answered.
    async fn dispatch(
        &self,
        verb: &str,
        env_id: Uuid,
        command_id: Uuid,
        payload: serde_json::Value,
        principal: Uuid,
    ) -> Result<serde_json::Value, String> {
        let malformed = |verb: &str, e: serde_json::Error| {
            format!("the `{verb}` command payload does not match its contract: {e}")
        };
        match verb {
            "create" => {
                let command: CreateEnvCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("create", e))?;
                // defense in depth (ADR-0019): the client refuses a
                // secret-bearing manifest before serialization, and the
                // face refuses it again here — a bridge spec's env carries
                // the deployment's secrets, and this face never lets them
                // reach the engine from a JetStream-carried command
                if command.manifest.carries_secrets() {
                    return Err(
                        "the NATS command face rejects a manifest carrying a bridge spec: \
                         it is secret-bearing and is composed through the sandbox HTTP face \
                         (ADR-0013's documented synchronous exception, ADR-0019)"
                            .to_string(),
                    );
                }
                let outcome = ops::create_env(
                    &self.store,
                    &self.orchestrator,
                    &command.manifest,
                    principal,
                    Some(env_id),
                )
                .await
                .map_err(|e| e.to_string())?;
                if outcome.was_executed() {
                    let record = outcome.into_inner();
                    self.events.created(&record).await;
                    self.events.ready(&record).await;
                    return serde_json::to_value(record)
                        .map_err(|e| format!("the create record does not serialize: {e}"));
                }
                serde_json::to_value(outcome.into_inner())
                    .map_err(|e| format!("the create record does not serialize: {e}"))
            }
            "exec" => {
                let command: ExecCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("exec", e))?;
                let outcome = ops::exec(
                    &self.store,
                    &self.orchestrator,
                    env_id,
                    command_id,
                    command.cmd,
                    command.working_dir,
                    None,
                )
                .await
                .map_err(|e| e.to_string())?;
                // the wire reply mirrors ops' stored exec result field for
                // field (exit_code, stdout_b64, stderr_b64)
                use base64::Engine;
                let outcome = outcome.into_inner();
                Ok(serde_json::json!({
                    "exit_code": outcome.exit_code,
                    "stdout_b64": base64::engine::general_purpose::STANDARD.encode(&outcome.stdout),
                    "stderr_b64": base64::engine::general_purpose::STANDARD.encode(&outcome.stderr),
                }))
            }
            "copy-in" => {
                let command: CopyInCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("copy-in", e))?;
                use base64::Engine;
                let mut files = Vec::with_capacity(command.files.len());
                for file in command.files {
                    let contents = base64::engine::general_purpose::STANDARD
                        .decode(&file.content_base64)
                        .map_err(|e| format!("invalid base64 for `{}`: {e}", file.path))?;
                    files.push(crate::exec::WorkspaceFile {
                        path: file.path,
                        contents,
                    });
                }
                let outcome =
                    ops::copy_in(&self.store, &self.orchestrator, env_id, command_id, files)
                        .await
                        .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({ "copied": outcome.into_inner() }))
            }
            "copy-out" => {
                let command: CopyOutCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("copy-out", e))?;
                let outcome = ops::copy_out(
                    &self.store,
                    &self.orchestrator,
                    env_id,
                    command_id,
                    command.paths,
                )
                .await
                .map_err(|e| e.to_string())?;
                use base64::Engine;
                let files: Vec<serde_json::Value> = outcome
                    .into_inner()
                    .into_iter()
                    .map(|file| {
                        serde_json::json!({
                            "path": file.path,
                            "content_b64": base64::engine::general_purpose::STANDARD.encode(&file.contents),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "files": files }))
            }
            "destroy" => {
                let _command: DestroyCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("destroy", e))?;
                let outcome =
                    ops::destroy(&self.store, &self.orchestrator, env_id, Some(command_id))
                        .await
                        .map_err(|e| e.to_string())?;
                if outcome.was_executed() {
                    self.events
                        .destroyed(env_id, "destroyed by the command face")
                        .await;
                }
                Ok(serde_json::json!({ "destroyed": true }))
            }
            other => Err(format!("no handler for the `{other}` command")),
        }
    }
}

/// Ensures the durable command stream exists: WorkQueue retention over the
/// umbrella filter, with the platform's duplicate window.
///
/// # Errors
///
/// Returns an error when the stream cannot be created or read back.
pub async fn ensure_stream(
    bus: &EventBus,
    stream: &str,
) -> SharedResult<aioverload_events::stream::Stream> {
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(stream, vec![command_filter()?])
                .with_retention(aioverload_events::stream::Retention::WorkQueue)
                .with_duplicate_window(DUPLICATE_WINDOW),
        )
        .await
}

/// The durable pull consumer every instance shares.
///
/// # Errors
///
/// Returns an error when the consumer cannot be created.
pub async fn durable_consumer(
    stream: &aioverload_events::stream::Stream,
    durable: &str,
) -> SharedResult<aioverload_events::stream::Consumer> {
    stream
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            durable,
            Some(command_filter()?),
        ))
        .await
}

/// Assembles the production guard over the real iam ports and the R2
/// store — the one composition both the daemon and the tests use.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn assemble_guard(
    verifier: TokenVerifier,
    delegations: IamDelegationSource,
    authorizer: Arc<Authorizer>,
    audit: AuditPublisher,
    store: Store,
    orchestrator: Orchestrator,
    replies: ReplyPublisher,
    service: &str,
) -> CommandGuard {
    CommandGuard::new(
        // the contracts are validated constants; a failure here is a
        // build-time bug the unit tests catch
        registry().expect("the committed command contracts are valid"),
        Arc::new(IamProofVerifier::new(verifier)),
        Arc::new(IamCommandDelegations::new(delegations)),
        Arc::new(CedarCommandAuthorizer::new(authorizer)),
        Arc::new(CommandAuditBridge::new(audit, service)),
        Arc::new(StoreIdempotency::new(store, replies)),
        service,
    )
    .with_owners(Some(Arc::new(EngineOwners::new(orchestrator))))
}

/// Serves the core NATS queue group (the request-reply exception): every
/// instance joins the same group, responses travel on the request's
/// `_INBOX` reply subject.
///
/// **Serve core XOR durable on a given subject set, never both.** The two
/// transports answer on each other's reply subjects: a stream capturing
/// the subjects acks every request (the ack races the guard's reply on the
/// caller's inbox), and the core subscriber replies to every durable
/// publish (its reply races the publisher's JetStream ack). The daemon
/// serves durable (async-first, ADR-0013); this core face is for
/// deployments that leave the command subjects out of every stream.
#[must_use]
pub fn serve_core(
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    bus: EventBus,
    group: &str,
) -> tokio::task::JoinHandle<()> {
    let filter = command_filter().expect("the committed command filter parses");
    let group = group.to_string();
    tokio::spawn(async move {
        let handler = move |request: CommandRequest<serde_json::Value>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve(&bus, &filter, &group, handler).await {
            tracing::error!(error = %error, "the core command face stopped");
        }
    })
}

/// Serves the JetStream durable pull consumer on the WorkQueue command
/// stream. This is the daemon's command face (async-first, ADR-0013); see
/// [`serve_core`] for why the two transports never share a subject set.
///
/// The ack discipline, precisely: only a **guard-source unavailability**
/// naks for redelivery — the proof verifier, the delegation source, the
/// owner resolver, the authorizer, the audit sink or the idempotence
/// store could not answer, so the decision could not be made and the
/// handler never ran. A **handler (ops) error is a final reply and is
/// ACKed**: the outcome is recorded — an ops-transient failure as
/// `failed_transient`, which the store retries on the honest
/// republication of the same envelope (a fresh proof over the same
/// bytes; the store takes the row over), a terminal failure as a replay
/// that answers the same error forever. Nothing is ever silently
/// re-executed.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve_durable(
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    bus: EventBus,
    stream: &str,
    durable: &str,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    let stream = ensure_stream(&bus, stream).await?;
    let consumer = durable_consumer(&stream, durable).await?;
    Ok(tokio::spawn(async move {
        let handler = move |request: CommandRequest<serde_json::Value>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve_stream(&consumer, handler).await {
            tracing::error!(error = %error, "the durable command face stopped");
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed contract document lives at `contracts/commands.json`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_command_contracts_match_the_code() -> SharedResult<()> {
        let document = serde_json::to_string_pretty(&contract_document())? + "\n";
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CONTRACTS_PATH);
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::write(&path, &document)
                .map_err(|e| format!("writing {} failed: {e}", path.display()))?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                path.display()
            )
        })?;
        assert_eq!(
            committed, document,
            "the committed command contracts drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }

    /// The registry resolves every declared verb and denies the rest — and
    /// the actions repeat the HTTP vocabulary, so the committed Cedar
    /// baseline governs both faces.
    #[test]
    fn the_registry_covers_the_five_verbs() -> SharedResult<()> {
        let registry = registry()?;
        let id = Uuid::now_v7();
        for verb in ["create", "exec", "copy-in", "copy-out", "destroy"] {
            let subject =
                command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), verb)?;
            let resolved = registry
                .resolve(&subject)
                .unwrap_or_else(|| panic!("`{verb}` resolves"));
            assert_eq!(resolved.resource_id, id.to_string());
            assert!(
                resolved.contract.action.starts_with("sandbox.envs."),
                "the action repeats the HTTP vocabulary: {}",
                resolved.contract.action
            );
            assert_eq!(resolved.contract.resource_kind, ENV_KIND);
        }
        let undeclared =
            command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), "steal")?;
        assert!(registry.resolve(&undeclared).is_none());
        Ok(())
    }

    /// The owner-gated verbs carry the HTTP who (org-admin + owner); create
    /// stays open to any verified publisher.
    #[test]
    fn the_who_matches_the_http_routes() {
        for contract in contracts() {
            if contract.verb == "create" {
                assert_eq!(contract.who, CommandWho::default());
            } else {
                assert!(contract.who.owner, "{} is owner-gated", contract.verb);
                assert_eq!(contract.who.roles, vec!["org-admin".to_string()]);
            }
        }
    }
}
