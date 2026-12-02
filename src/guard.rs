//! The platform guard wiring: how a service that is not the iam server
//! mounts the real iam guard over its own routes.
//!
//! Everything here composes iam's pieces — its [`RouteRegistry`], its
//! [`Authorizer`] (the Cedar decision), its [`AuditEvent`] bus sink, its
//! [`Principal`] enrichment — with the two pieces iam's API surface does
//! not provide to a foreign service:
//!
//! 1. **Token verification with iam's own public-key verifier.** iam
//!    ships [`TokenVerifier`] —
//!    public-key-only PASETO v4 verification, the same type its
//!    `TokenAuthority` holds and delegates to, so issuer and consumer
//!    verify identically by construction (ADR-0012). The sandbox
//!    constructs it from the platform's published public key
//!    (`guard.token_public_key`, base64); the signing secret never
//!    leaves iam. iam's `Guard::new` still takes the concrete
//!    `TokenAuthority` — constructible only from a matching signing
//!    pair — so a public-key-only consumer cannot compose it; this
//!    module remains the composition, now verifying with iam's own
//!    verifier instead of a consumer-side copy.
//! 2. **Fresh principal data.** iam's
//!    [`PrincipalSource`](aioverload_iam::guard::PrincipalSource) trait
//!    is host-implemented over the host's store; the sandbox has no
//!    principals store, and the trait carries no caller credential for
//!    an HTTP lookup. iam's own contract answers the wiring: `GET
//!    /v0/principals/{id}` is `org-admin` **or self**, so the caller's
//!    own bearer token is exactly the privilege needed to read the
//!    caller's fresh record. [`IamPrincipalSource`] performs that
//!    self-read per request — fresh roles, fresh scopes, the disabled
//!    flag, straight from iam's source of truth, and iam audits the
//!    read like any other decision.
//!
//! The middleware ([`guard_middleware`]) mirrors iam's
//! `aioverload_iam::guard::guard_middleware` decision for decision:
//! public infrastructure passes, an undeclared route is denied `403`
//! before any handler logic runs, authentication failures are `401`,
//! principal-source failures fail closed (`503`), every decision —
//! allow and deny — lands on the audit bus, and an allow that cannot be
//! audited is withdrawn. The integration test proves the observable
//! behavior against the real iam server over real tokens.
//!
//! **Delegated agent tokens pass — through a verified chain.** iam's
//! introspection route (`GET /v0/delegations/{id}`, ADR-0012) lets the
//! sandbox verify a delegation the way iam's own guard does through its
//! store: [`IamDelegationSource`] reads the record per request with the
//! caller's own token, and the guard checks the whole chain — the
//! delegation exists, is unrevoked and unexpired, the token's agent and
//! delegator match the record, and the token's scopes are a subset of
//! the delegation's. Any failure denies, audited with the reason
//! naming it.
//!
//! **How a valid agent then exercises the delegator's authority**
//! (the launcher's core flow): the decision principal is the
//! **delegator** — evaluate-on-behalf-of. An agent acts on behalf of a
//! principal with a strictly smaller subset of its authority, so the
//! Cedar evaluation anchors on the delegator (owner clauses name
//! owners, and the delegator is who the agent acts for), with the
//! delegator's **roles stripped** (roles are not delegated — no admin
//! escalation through a chain) and the **delegation's fresh scopes**
//! on the principal (the record is the source of truth over the
//! token's claims, mirroring iam's own guard). The acting agent's
//! identity is never lost: the audit events name the token's subject —
//! the agent — as the principal, the delegator as the actor, and the
//! delegation record id, and the handler receives the substituted
//! principal, so an environment created by an agent is owned by its
//! delegator. iam's own guard keeps the agent as the Cedar principal,
//! which works there because both parties are owners of a delegation
//! resource; an environment's owner is its creator alone, so the
//! substitution is what makes ownership reachable for delegated
//! agents within the committed policy vocabulary.
//!
//! [`RouteRegistry`]: aioverload_iam::guard::RouteRegistry
//! [`Authorizer`]: aioverload_iam::authorizer::Authorizer
//! [`AuditEvent`]: aioverload_iam::audit::AuditEvent
//! [`Principal`]: aioverload_iam::principal::Principal

use std::sync::Arc;
use std::time::Duration;

use aioverload_iam::audit::AuditEvent;
use aioverload_shared::SharedResult;
use std::str::FromStr;
use uuid::Uuid;

pub use aioverload_iam::token::{TokenClaims, TokenVerifier};

/// The assembled guard state: everything a decision needs, the
/// consumer-side twin of iam's `aioverload_iam::guard::Guard`.
pub struct GuardState {
    /// The registry of this service's route contracts — iam's own type,
    /// built from this service's OpenAPI document.
    registry: aioverload_iam::guard::RouteRegistry,
    /// The verify-only half of the platform token authority.
    tokens: TokenVerifier,
    /// The per-request principal loader, reading iam with the caller's
    /// token.
    principals: IamPrincipalSource,
    /// The per-request delegation loader, reading iam's introspection
    /// route with the caller's own token — the chain verification.
    delegations: IamDelegationSource,
    /// The Cedar decision engine over the committed baseline.
    authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
    /// The audit sink: the platform bus publisher, whose events iam's
    /// subscriber persists into the queryable trail.
    audit: Arc<dyn aioverload_iam::audit::AuditSink>,
    /// The resource attribute resolver of the owning service, when this
    /// composition guards owner routes. `None` denies every `who.owner`
    /// contract — fail closed (ADR-0012).
    attributes: Option<Arc<dyn aioverload_iam::resource::AttributeResolver>>,
    /// Infrastructure routes reachable without a contract, e.g.
    /// `("GET", "/openapi.json")`. Everything else denies.
    public: Vec<(String, String)>,
}

impl GuardState {
    /// Assembles the guard state.
    #[must_use]
    pub fn new(
        contracts: Vec<aioverload_iam::guard::RouteContract>,
        tokens: TokenVerifier,
        principals: IamPrincipalSource,
        delegations: IamDelegationSource,
        authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
        audit: Arc<dyn aioverload_iam::audit::AuditSink>,
        public: Vec<(String, String)>,
    ) -> Self {
        GuardState {
            registry: aioverload_iam::guard::RouteRegistry::from_contracts(contracts),
            tokens,
            principals,
            delegations,
            authorizer,
            audit,
            attributes: None,
            public,
        }
    }

    /// Registers the resource attribute resolver of the owning service —
    /// the composition step owner-gated routes need (ADR-0012). Without
    /// it every `who.owner` contract denies: fail closed.
    #[must_use]
    pub fn attributes(
        mut self,
        attributes: Option<Arc<dyn aioverload_iam::resource::AttributeResolver>>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// The registry of declared contracts.
    #[must_use]
    pub fn registry(&self) -> &aioverload_iam::guard::RouteRegistry {
        &self.registry
    }

    /// Whether the pair is a declared public infrastructure route.
    fn is_public_infrastructure(&self, method: &str, path: &str) -> bool {
        self.public.iter().any(|(public_method, public_path)| {
            public_method.eq_ignore_ascii_case(method) && public_path == path
        })
    }

    /// The full guard decision for one request, extracted for tests —
    /// iam's `Guard::decide` mirrored decision for decision, with the
    /// chain verified through iam's introspection route instead of a
    /// store, and the owner attributes resolved from this service's
    /// own data.
    async fn decide(
        &self,
        method: &str,
        path: &str,
        uri: &axum::http::Uri,
        headers: &axum::http::HeaderMap,
        remote: Option<std::net::SocketAddr>,
    ) -> GuardDecision {
        if self.is_public_infrastructure(method, path) {
            return GuardDecision::PassThrough;
        }
        let Some(resolved) = self.registry.resolve(method, path) else {
            return GuardDecision::Undeclared;
        };
        let contract = resolved.contract;
        if contract.access == aioverload_iam::guard::Access::Public {
            return GuardDecision::PassThrough;
        }

        let Ok(token) = aioverload_iam::authorizer::bearer_token(headers) else {
            return GuardDecision::NoToken;
        };
        let Ok(claims) = self.tokens.verify(&token) else {
            return GuardDecision::BadToken;
        };

        // Agents act through a delegation; a chain that cannot even be
        // looked up is denied before anything else — never guessed at.
        let chain = match &claims.on_behalf_of {
            None if claims.kind == aioverload_iam::principal::PrincipalKind::Agent => {
                return GuardDecision::Denied {
                    principal_id: Some(claims.subject),
                    action: contract.action.to_string(),
                    resource: resource_name(contract, uri, claims.subject),
                    reason: "an agent always acts through a delegation; the token names none"
                        .to_string(),
                    context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                };
            }
            Some(actor) if actor.delegation_id.is_none() => {
                return GuardDecision::Denied {
                    principal_id: Some(claims.subject),
                    action: contract.action.to_string(),
                    resource: resource_name(contract, uri, claims.subject),
                    reason:
                        "the token names an actor without a delegation record id — the chain cannot be verified"
                            .to_string(),
                    context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                };
            }
            Some(actor) => actor
                .delegation_id
                .map(|delegation_id| (actor.clone(), delegation_id)),
            None => None,
        };

        let Ok(record) = self.principals.load(claims.subject, &token).await else {
            return GuardDecision::SourceError {
                action: contract.action.to_string(),
                reason: "the principal read from the iam API failed; the guard fails closed"
                    .to_string(),
            };
        };
        let Some(record) = record else {
            return GuardDecision::UnknownPrincipal(claims.subject);
        };

        // The delegation chain: verify it against iam's fresh record,
        // then exercise the delegator's authority — never the agent's
        // own (an agent holds no roles), and never more than the
        // delegation grants.
        let principal = match chain {
            None => aioverload_iam::principal::Principal {
                id: record.id,
                kind: record.kind,
                name: record.name,
                roles: record.roles.iter().cloned().collect(),
                scopes: record.scopes.iter().cloned().collect(),
                on_behalf_of: None,
                disabled: record.disabled,
            },
            Some((actor, delegation_id)) => {
                let delegation = match self.delegations.load(delegation_id, &token).await {
                    Ok(Some(delegation)) => delegation,
                    Ok(None) => {
                        return GuardDecision::Denied {
                            principal_id: Some(claims.subject),
                            action: contract.action.to_string(),
                            resource: resource_name(contract, uri, claims.subject),
                            reason: "the delegation no longer exists".to_string(),
                            context: early_context(
                                claims.on_behalf_of.clone(),
                                remote,
                                method,
                                path,
                            ),
                        };
                    }
                    Err(error) => {
                        return GuardDecision::SourceError {
                            action: contract.action.to_string(),
                            reason: error.to_string(),
                        };
                    }
                };
                if delegation.revoked {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the delegation was revoked".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.expires_at <= chrono::Utc::now() {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the delegation expired".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.agent_id != claims.subject {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason:
                            "the token's agent does not match its delegation — the chain is broken"
                                .to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.delegator_id != actor.id {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason:
                            "the token's delegator does not match its delegation — the chain is broken"
                                .to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if !claims
                    .scopes
                    .iter()
                    .all(|scope| delegation.scopes.contains(scope))
                {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the token's scopes exceed its delegation".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                // Evaluate on behalf of: the delegator is the authority
                // being exercised, so the decision anchors on the
                // delegator — owner clauses name owners, and the agent
                // acts for the delegator, not for itself. Roles are
                // never delegated (they are stripped, so a delegation
                // cannot carry org-admin through), and the delegation's
                // fresh scopes ride the principal (the record is the
                // source of truth over the token's claims).
                aioverload_iam::principal::Principal {
                    id: delegation.delegator_id,
                    kind: actor.kind,
                    name: record.name,
                    roles: std::collections::BTreeSet::new(),
                    scopes: delegation.scopes.iter().cloned().collect(),
                    on_behalf_of: Some(aioverload_iam::principal::Actor {
                        id: delegation.delegator_id,
                        kind: actor.kind,
                        delegation_id: Some(delegation.delegation_id),
                    }),
                    disabled: record.disabled,
                }
            }
        };
        let subject = claims.subject;
        let principal_id = principal.id;
        let delegation_id = claims.on_behalf_of.as_ref().and_then(|a| a.delegation_id);
        let Ok(mut resource) = resolve_resource(contract, &resolved.path_params, uri, principal_id)
        else {
            return GuardDecision::SourceError {
                action: contract.action.to_string(),
                reason: "the route's resource id could not be resolved from the request"
                    .to_string(),
            };
        };
        let context = aioverload_iam::authorizer::AuthContext {
            actor: principal.on_behalf_of.clone(),
            source: remote
                .map(|address| address.to_string())
                .unwrap_or_default(),
            method: method.to_string(),
            path: path.to_string(),
        };
        // Owner-gated contracts resolve the resource's attributes from
        // the owning service at decision time — never from client
        // input. Every failure denies; attributes can only grant the
        // owner arm, never widen beyond it (ADR-0012).
        if contract.who.owner {
            match self.attributes.as_ref() {
                None => {
                    return GuardDecision::Denied {
                        principal_id: Some(subject),
                        action: contract.action.to_string(),
                        resource: format!("{}::{}", resource.kind, resource.id),
                        reason:
                            "the route gates on resource ownership but no attribute resolver is registered"
                                .to_string(),
                        context,
                    };
                }
                Some(resolver) => match resolver.resolve(&resource.kind, &resource.id).await {
                    Ok(Some(attributes)) => resource.attributes = Some(attributes),
                    Ok(None) => {
                        return GuardDecision::Denied {
                            principal_id: Some(subject),
                            action: contract.action.to_string(),
                            resource: format!("{}::{}", resource.kind, resource.id),
                            reason: "the resource is unknown to the attribute resolver".to_string(),
                            context,
                        };
                    }
                    Err(error) => {
                        return GuardDecision::SourceError {
                            action: contract.action.to_string(),
                            reason: format!(
                                "the resource attributes could not be resolved: {error}"
                            ),
                        };
                    }
                },
            }
        }
        let decision = self
            .authorizer
            .authorize(&principal, &contract.action, &resource, &context)
            .await;
        if decision.allowed {
            GuardDecision::Allowed {
                principal,
                subject,
                delegation_id,
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        } else {
            GuardDecision::Denied {
                principal_id: Some(subject),
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        }
    }
}

/// The guard's verdict for one request, before it becomes a response —
/// iam's decision shapes, one-for-one.
#[derive(Debug)]
enum GuardDecision {
    /// Infrastructure route or declared public route: no guard decision.
    PassThrough,
    /// No declared contract for the route.
    Undeclared,
    /// No bearer token where one is required.
    NoToken,
    /// The token failed verification.
    BadToken,
    /// The token's subject matches no principal iam knows.
    UnknownPrincipal(Uuid),
    /// A data source the decision needed failed — the principal source,
    /// the delegation introspection, the resource attribute resolver.
    /// Fail closed; the action names what was being attempted.
    SourceError {
        /// The action that was being attempted.
        action: String,
        /// Why the source failed.
        reason: String,
    },
    /// Cedar (or the guard) denied.
    Denied {
        /// The principal, when known.
        principal_id: Option<Uuid>,
        /// The action.
        action: String,
        /// The resource as `Type::id`.
        resource: String,
        /// Why.
        reason: String,
        /// The context.
        context: aioverload_iam::authorizer::AuthContext,
    },
    /// Cedar allowed; the principal travels on to the handler.
    Allowed {
        /// The enriched principal the decision evaluated — for a
        /// delegated agent, the substituted delegator principal.
        principal: aioverload_iam::principal::Principal,
        /// The token's subject: the principal that presented the
        /// credential (the agent, for a delegated token) — audit
        /// attribution never follows the substitution.
        subject: Uuid,
        /// The delegation record id, for a delegated token.
        delegation_id: Option<Uuid>,
        /// The action.
        action: String,
        /// The resource as `Type::id`.
        resource: String,
        /// The satisfying policies.
        reason: String,
        /// The context.
        context: aioverload_iam::authorizer::AuthContext,
    },
}

/// The audit resource name for early denials, before a resource
/// resolves — iam's own `resource_name`, mirrored.
fn resource_name(
    contract: &aioverload_iam::guard::RouteContract,
    uri: &axum::http::Uri,
    caller: Uuid,
) -> String {
    match resolve_resource(contract, &std::collections::BTreeMap::new(), uri, caller) {
        Ok(resource) => format!("{}::{}", resource.kind, resource.id),
        Err(_) => contract.route_name(),
    }
}

/// The context for early denials (before any principal loads) — iam's
/// shape, with the on-behalf-of actor the token named, when it did.
fn early_context(
    actor: Option<aioverload_iam::principal::Actor>,
    remote: Option<std::net::SocketAddr>,
    method: &str,
    path: &str,
) -> aioverload_iam::authorizer::AuthContext {
    aioverload_iam::authorizer::AuthContext {
        actor,
        source: remote
            .map(|address| address.to_string())
            .unwrap_or_default(),
        method: method.to_string(),
        path: path.to_string(),
    }
}

/// Resolves a contract's resource from the request — the consumer-side
/// mirror of iam's private `resolve_resource`: the same selectors, the
/// same fallbacks.
fn resolve_resource(
    contract: &aioverload_iam::guard::RouteContract,
    path_params: &std::collections::BTreeMap<String, String>,
    uri: &axum::http::Uri,
    caller: Uuid,
) -> SharedResult<aioverload_iam::authorizer::Resource> {
    let id = match &contract.resource.selector {
        aioverload_iam::guard::ResourceSelector::Literal { id } => id.clone(),
        aioverload_iam::guard::ResourceSelector::PathParam { name } => path_params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("the path parameter `{name}` is missing"))?,
        aioverload_iam::guard::ResourceSelector::QueryParam { name } => {
            query_param(uri, name).unwrap_or_else(|| caller.to_string())
        }
        aioverload_iam::guard::ResourceSelector::Caller => caller.to_string(),
    };
    Ok(aioverload_iam::authorizer::Resource::new(
        contract.resource.kind.clone(),
        id,
    ))
}

/// A one-line query parameter parser: values are ids and simple tokens
/// here, never percent-encoded forms — iam's own `query_param`, mirrored.
fn query_param(uri: &axum::http::Uri, name: &str) -> Option<String> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

/// The public infrastructure routes reachable without a contract: the
/// OpenAPI document and the health probe. Everything else goes through
/// the guard.
#[must_use]
pub fn public_routes() -> Vec<(String, String)> {
    vec![
        ("GET".to_string(), "/openapi.json".to_string()),
        ("GET".to_string(), "/healthz".to_string()),
    ]
}

/// The guard middleware: the consumer-side twin of iam's
/// `guard_middleware`, mirroring it decision for decision. Run it with
/// `axum::middleware::from_fn_with_state(guard, guard_middleware)` and
/// serve with `into_make_service_with_connect_info::<SocketAddr>()` so
/// the origin address reaches the audit trail.
///
/// Deny by default, audit everything, fail closed: a route without a
/// declared contract is denied before any handler logic runs, an allow
/// that cannot be audited is withdrawn, and the guard-verified principal
/// travels to handlers through the request extensions (iam's
/// `Authenticated` extractor reads it there).
pub async fn guard_middleware(
    axum::extract::State(guard): axum::extract::State<Arc<GuardState>>,
    axum::extract::ConnectInfo(remote): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use aioverload_iam::audit::{AuditEvent, AuditKind};

    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let uri = request.uri().clone();
    let decision = guard
        .decide(&method, &path, &uri, request.headers(), Some(remote))
        .await;
    let span =
        aioverload_shared::tracing::debug_span!("sandbox.guard", method = %method, path = %path);
    aioverload_shared::tracing::instrument::Instrument::instrument(async {
        // The request-shaped fields every event carries; each branch clones
        // the base and adds its decision fields.
        let base = |kind: AuditKind| {
            AuditEvent::new(kind, SERVICE)
                .with_context("method", method.as_str())
                .with_context("path", path.as_str())
                .with_context("source", remote.to_string())
        };

        match decision {
            GuardDecision::PassThrough => next.run(request).await,
            GuardDecision::Undeclared => {
                let reason = format!(
                    "no action/resource contract is declared for {method} {path}; undeclared routes are denied"
                );
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.undeclared")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&guard, event, axum::http::StatusCode::FORBIDDEN, reason).await
            }
            GuardDecision::NoToken => {
                let reason = "the request carries no Authorization header".to_string();
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::BadToken => {
                let reason =
                    "the bearer token failed verification (wrong key, tampered or expired)"
                        .to_string();
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::UnknownPrincipal(id) => {
                let reason = "the token speaks for an unknown principal".to_string();
                let event = base(AuditKind::Deny)
                    .for_principal(id)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::SourceError { action, reason } => {
                let event = base(AuditKind::Deny)
                    .with_action(action)
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(
                    &guard,
                    event,
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    reason,
                )
                .await
            }
            GuardDecision::Denied {
                principal_id,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = base(AuditKind::Deny)
                    .with_action(action)
                    .with_resource(resource)
                    .with_reason(reason.clone());
                if let Some(id) = principal_id {
                    event = event.for_principal(id);
                }
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                    if let Some(delegation_id) = actor.delegation_id {
                        event =
                            event.with_context("delegation_id", delegation_id.to_string());
                    }
                }
                audit_deny(&guard, event, axum::http::StatusCode::FORBIDDEN, reason).await
            }
            GuardDecision::Allowed {
                principal,
                subject,
                delegation_id,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = AuditEvent::new(AuditKind::Allow, SERVICE)
                    .for_principal(subject)
                    .with_action(action)
                    .with_resource(resource)
                    .with_reason(reason)
                    .with_context("method", method.as_str())
                    .with_context("path", path.as_str())
                    .with_context("source", remote.to_string());
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                }
                if let Some(delegation_id) = delegation_id {
                    event = event.with_context("delegation_id", delegation_id.to_string());
                }
                if let Err(error) = guard.audit.audit(&event).await {
                    // Fail closed: a decision that cannot be audited is
                    // not allowed to stand.
                    return denied(
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        format!("the allow could not be audited, so it was withdrawn: {error}"),
                    );
                }
                request.extensions_mut().insert(principal);
                next.run(request).await
            }
        }
    }, span)
    .await
}

/// Audits a deny and answers with the status; an audit failure is logged —
/// the decision was deny either way.
async fn audit_deny(
    guard: &GuardState,
    event: AuditEvent,
    status: axum::http::StatusCode,
    reason: String,
) -> axum::response::Response {
    if let Err(error) = guard.audit.audit(&event).await {
        aioverload_shared::tracing::error!(error = %error, "a deny could not be audited");
    }
    denied(status, reason)
}

/// A JSON denial response — iam's shape: `{"error": reason}`.
fn denied(status: axum::http::StatusCode, reason: String) -> axum::response::Response {
    use axum::response::IntoResponse;
    aioverload_shared::tracing::debug!(status = %status, reason = %reason, "the guard denied a request");
    (status, axum::Json(serde_json::json!({ "error": reason }))).into_response()
}

/// The service name audit events are attributed to.
pub const SERVICE: &str = "sandbox-service";

/// The committed Cedar schema, generated from this service's route
/// contracts by iam's policy generator (`UPDATE_CONTRACTS=1 cargo test`
/// regenerates; the drift test fails when either side changes).
const CEDAR_SCHEMA: &str = include_str!("../contracts/cedar/schema.json");

/// The committed Cedar baseline policies, same generator, same drift
/// test. The format is iam's `render_baseline`: `// id`-commented,
/// `@id`-annotated policy blocks.
const CEDAR_BASELINE: &str = include_str!("../contracts/cedar/baseline.cedar");

/// The committed Cedar authorization data: the schema and the baseline
/// policies generated from this service's own route contracts — the
/// same contracts the registry resolves, the same generator iam's server
/// runs over its own document.
///
/// # Errors
///
/// Returns an error when the committed artifacts are malformed or carry
/// no policies — a build-time mistake, caught here instead of at the
/// first decision.
pub fn committed_cedar()
-> SharedResult<(serde_json::Value, Vec<aioverload_iam::policy::PolicyText>)> {
    let schema: serde_json::Value = serde_json::from_str(CEDAR_SCHEMA)
        .map_err(|e| format!("the committed Cedar schema is malformed: {e}"))?;
    let policies = parse_baseline(CEDAR_BASELINE)?;
    Ok((schema, policies))
}

/// Parses the committed baseline format — iam's `render_baseline` output:
/// one block per policy, `// <id>` comment, `@id("<id>")` annotation, the
/// Cedar source, a blank line between blocks.
///
/// # Errors
///
/// Returns an error when a block is malformed or the annotation and the
/// comment disagree.
fn parse_baseline(text: &str) -> SharedResult<Vec<aioverload_iam::policy::PolicyText>> {
    let mut policies = Vec::new();
    let mut id: Option<String> = None;
    let mut cedar = String::new();
    for line in text.lines() {
        if let Some(commented) = line.strip_prefix("// ") {
            if let Some(finished) = id.take() {
                policies.push(aioverload_iam::policy::PolicyText {
                    id: finished,
                    cedar: cedar.trim_end().to_string(),
                });
                cedar.clear();
            }
            id = Some(commented.trim().to_string());
            continue;
        }
        if let Some(rest) = line.trim().strip_prefix("@id(\"") {
            let annotated = rest
                .strip_suffix("\")")
                .ok_or_else(|| "a policy @id annotation is not closed".to_string())?;
            let expected = id
                .as_ref()
                .ok_or_else(|| "a policy block has no id comment".to_string())?;
            if expected != annotated {
                return Err(
                    format!("the policy block `{expected}` is annotated `{annotated}`").into(),
                );
            }
            continue;
        }
        if id.is_some() {
            cedar.push_str(line);
            cedar.push('\n');
        }
    }
    if let Some(finished) = id.take() {
        policies.push(aioverload_iam::policy::PolicyText {
            id: finished,
            cedar: cedar.trim_end().to_string(),
        });
    }
    if policies.is_empty() {
        return Err("the committed Cedar baseline carries no policies".into());
    }
    Ok(policies)
}

/// Fresh principal data from the iam API, loaded per request with the
/// caller's own credential.
///
/// iam's `GET /v0/principals/{id}` contract is `org-admin` **or self**, so
/// the caller's bearer token is exactly the privilege needed to read the
/// caller's own record — no service account, no extra roles, no cached
/// copy that could go stale: roles, scopes and the disabled flag are read
/// from iam's source of truth for every decision, and iam audits the read
/// like any other decision.
pub struct IamPrincipalSource {
    /// The HTTP client, built with the two timeouts below so a hung or
    /// slow iam fails fast instead of stalling every guarded request.
    http: reqwest::Client,
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    base: reqwest::Url,
    /// The connect timeout for every iam read — two seconds by
    /// default, configurable as `guard.iam_connect_timeout_ms`.
    connect_timeout: Duration,
    /// The total timeout for every iam read — five seconds by default,
    /// configurable as `guard.iam_timeout_ms`. On expiry the read
    /// errors and the guard fails closed with `503`.
    timeout: Duration,
}

impl IamPrincipalSource {
    /// Builds the source for an iam API at `iam_url`, with a
    /// `connect_timeout` and a total `timeout` for every read. Both are
    /// short by design (the daemon defaults to two and five seconds): a
    /// hung iam fails fast per request — the read errors, the guard
    /// fails closed with `503` — rather than stalling the request.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamPrincipalSource {
            http,
            base,
            connect_timeout,
            timeout,
        })
    }

    /// The connect timeout applied to every iam read.
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// The total timeout applied to every iam read.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The iam API base URL the source reads from.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    /// Loads one principal's fresh record with the caller's own token.
    ///
    /// `Ok(None)` means iam knows no principal with this id; every other
    /// failure — iam unreachable, the self-read denied, a malformed
    /// response — is an error, and the guard fails closed on it.
    ///
    /// # Errors
    ///
    /// Returns an error when iam cannot answer or refuses the read.
    pub async fn load(
        &self,
        id: Uuid,
        bearer: &str,
    ) -> SharedResult<Option<aioverload_iam::guard::PrincipalRecord>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(["v0", "principals", &id.to_string()]);
        let response = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let detail: PrincipalDetail = response
                    .json()
                    .await
                    .map_err(|e| format!("the iam API returned a malformed principal: {e}"))?;
                if detail.id != id {
                    return Err(format!(
                        "the iam API answered for principal `{}`, not `{id}`",
                        detail.id
                    )
                    .into());
                }
                let kind = aioverload_iam::principal::PrincipalKind::from_str(&detail.kind)
                    .map_err(|e| format!("the iam API returned an unknown principal kind: {e}"))?;
                Ok(Some(aioverload_iam::guard::PrincipalRecord {
                    id: detail.id,
                    kind,
                    name: detail.name,
                    roles: detail.roles,
                    scopes: detail.scopes,
                    disabled: detail.disabled,
                }))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            status => Err(format!(
                "iam refused the principal read for `{id}`: {status} — the guard fails closed"
            )
            .into()),
        }
    }
}

/// Fresh delegation records from the iam API, loaded per request with
/// the caller's own credential.
///
/// iam's `GET /v0/delegations/{id}` introspection route (ADR-0012) is
/// the consumer's window into the delegation chain: its who-contract
/// admits the delegator, the delegated agent, or an org admin, so an
/// agent's own bearer token is exactly the privilege needed to read its
/// own delegation — the same self-read principle
/// [`IamPrincipalSource`] uses for principals. The guard verifies the
/// whole chain against the fresh record per request: revocation and
/// expiry are visible the moment they happen, with no cached copy to
/// go stale. A revoked delegation stays readable to its parties — a
/// consumer guard must be able to see the revoked state to enforce it.
pub struct IamDelegationSource {
    /// The HTTP client, built with the same short timeouts as the
    /// principal source: a hung iam fails fast per request instead of
    /// stalling every guarded request.
    http: reqwest::Client,
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    base: reqwest::Url,
    /// The connect timeout for every introspection read.
    connect_timeout: Duration,
    /// The total timeout for every introspection read.
    timeout: Duration,
}

impl IamDelegationSource {
    /// Builds the source for an iam API at `iam_url`, with the same
    /// `connect_timeout` and total `timeout` pattern as the principal
    /// source — normally the same configured values.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamDelegationSource {
            http,
            base,
            connect_timeout,
            timeout,
        })
    }

    /// The connect timeout applied to every introspection read.
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// The total timeout applied to every introspection read.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The iam API base URL the source reads from.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    /// Loads one delegation's fresh record with the caller's own token.
    ///
    /// `Ok(None)` means iam knows no delegation with this id (iam's
    /// introspection answers `403` uniformly for a forbidden and an
    /// unknown id, so `None` surfaces through the refused read as a
    /// fail-closed error, exactly like the principal source); every
    /// other failure — iam unreachable, the read refused, a malformed
    /// response — is an error the guard fails closed on.
    ///
    /// # Errors
    ///
    /// Returns an error when iam cannot answer or refuses the read.
    pub async fn load(&self, id: Uuid, bearer: &str) -> SharedResult<Option<DelegationDetail>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(["v0", "delegations", &id.to_string()]);
        let response = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let detail: DelegationDetail = response
                    .json()
                    .await
                    .map_err(|e| format!("the iam API returned a malformed delegation: {e}"))?;
                if detail.delegation_id != id {
                    return Err(format!(
                        "the iam API answered for delegation `{}`, not `{id}`",
                        detail.delegation_id
                    )
                    .into());
                }
                Ok(Some(detail))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            status => Err(format!(
                "iam refused the delegation read for `{id}`: {status} — the guard fails closed"
            )
            .into()),
        }
    }
}

/// The iam API's delegation representation, `GET /v0/delegations/{id}`
/// — iam's `DelegationIntrospection`, mirrored field for field.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct DelegationDetail {
    /// The delegation id.
    pub delegation_id: Uuid,
    /// The delegator the agent acts on behalf of.
    pub delegator_id: Uuid,
    /// The agent holding the delegation.
    pub agent_id: Uuid,
    /// The delegated scopes — the strictly smaller subset.
    pub scopes: Vec<String>,
    /// When the delegation was issued.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// When the delegation expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
    /// When the delegation was revoked, when it was.
    #[serde(default)]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The iam API's principal representation, `GET /v0/principals/{id}`.
#[derive(Debug, Clone, serde::Deserialize)]
struct PrincipalDetail {
    id: Uuid,
    kind: String,
    name: String,
    disabled: bool,
    roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aioverload_iam::principal::{Actor, PrincipalKind};
    use aioverload_iam::token::{TokenAuthority, TokenRequest};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    /// A locally issued token round-trips through the verifier: the same
    /// claims iam's own authority would issue parse back identically — the
    /// interop proof without a server.
    #[test]
    fn tokens_issued_by_the_authority_verify_with_the_public_key_only() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let (secret, public) = authority.to_config();
        assert!(!secret.is_empty());
        let verifier = TokenVerifier::from_public_key(&public)?;
        assert_eq!(verifier.public_key_b64(), public);

        let subject = Uuid::now_v7();
        let issued = authority.issue(TokenRequest {
            audience: None,
            payload_hash: None,
            subject,
            kind: PrincipalKind::Human,
            scopes: &["events.sandbox".into()],
            on_behalf_of: None,
            ttl: Duration::from_secs(60),
        })?;
        let claims = verifier.verify(&issued.token)?;
        assert_eq!(claims.subject, subject);
        assert_eq!(claims.kind, PrincipalKind::Human);
        assert_eq!(claims.scopes, vec!["events.sandbox".to_string()]);
        assert_eq!(claims.token_id, issued.token_id);
        assert_eq!(claims.expires_at, issued.expires_at);
        assert!(claims.on_behalf_of.is_none());
        Ok(())
    }

    /// The act claim parses into the platform's Actor — the wire names
    /// (delegator_id, delegator_kind, delegation_id) map onto the
    /// platform's (id, kind, delegation_id).
    #[test]
    fn delegated_actor_claims_parse_into_the_platform_actor() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let (_, public) = authority.to_config();
        let verifier = TokenVerifier::from_public_key(&public)?;
        let delegator = Uuid::now_v7();
        let delegation = Uuid::now_v7();
        let issued = authority.issue(TokenRequest {
            audience: None,
            payload_hash: None,
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Agent,
            scopes: &[],
            on_behalf_of: Some(Actor {
                id: delegator,
                kind: PrincipalKind::Human,
                delegation_id: Some(delegation),
            }),
            ttl: Duration::from_secs(60),
        })?;
        let claims = verifier.verify(&issued.token)?;
        let actor = claims.on_behalf_of.expect("the act claim");
        assert_eq!(actor.id, delegator);
        assert_eq!(actor.kind, PrincipalKind::Human);
        assert_eq!(actor.delegation_id, Some(delegation));
        Ok(())
    }

    /// Everything a guard must refuse: the wrong key, garbage, and a token
    /// signed for a different authority all fail with the one opaque error.
    #[test]
    fn foreign_and_garbage_tokens_fail_verification() -> SharedResult<()> {
        let other = TokenAuthority::generate()?;
        let (_, public) = other.to_config();
        let verifier = TokenVerifier::from_public_key(&public)?;

        // signed by a different authority
        let authority = TokenAuthority::generate()?;
        let issued = authority.issue(TokenRequest {
            audience: None,
            payload_hash: None,
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Machine,
            scopes: &[],
            on_behalf_of: None,
            ttl: Duration::from_secs(60),
        })?;
        assert!(verifier.verify(&issued.token).is_err());
        // not a token at all
        assert!(verifier.verify("v4.public.garbage").is_err());
        assert!(verifier.verify("").is_err());
        Ok(())
    }

    /// A bad public key is a configuration error, not a runtime surprise.
    #[test]
    fn malformed_public_keys_are_refused_at_construction() {
        assert!(TokenVerifier::from_public_key("not base64!").is_err());
        assert!(TokenVerifier::from_public_key("").is_err());
        use base64::Engine;
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 5]);
        assert!(TokenVerifier::from_public_key(&short).is_err());
    }

    /// The shared service name for audit attribution.
    #[test]
    fn the_service_name_is_the_sandbox_service() {
        assert_eq!(SERVICE, "sandbox-service");
    }

    /// Arc-friendliness: the verifier travels inside the guard state.
    #[test]
    fn the_verifier_is_shareable() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let (_, public) = authority.to_config();
        let verifier: Arc<TokenVerifier> = Arc::new(TokenVerifier::from_public_key(&public)?);
        assert_eq!(verifier.public_key_b64(), public);
        Ok(())
    }

    /// A mock iam API for the source tests: one known principal, one
    /// missing id, one refused read.
    async fn mock_iam() -> SharedResult<(String, Uuid, Uuid, Uuid)> {
        use axum::Json;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let known = Uuid::now_v7();
        let missing = Uuid::now_v7();
        let refused = Uuid::now_v7();
        let app = axum::Router::new().route(
            "/v0/principals/{id}",
            axum::routing::get(move |Path(id): Path<Uuid>| async move {
                if id == known {
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({
                            "id": known.to_string(),
                            "kind": "human",
                            "name": "alice",
                            "disabled": false,
                            "roles": ["dev"],
                            "scopes": ["events.sandbox"],
                            "delegations": [],
                        })),
                    )
                        .into_response()
                } else if id == missing {
                    (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "unknown principal" })),
                    )
                        .into_response()
                } else {
                    assert!(id == refused);
                    (
                        axum::http::StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": "denied" })),
                    )
                        .into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("the mock iam cannot bind: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("the mock iam has no address: {e}"))?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((format!("http://{addr}"), known, missing, refused))
    }

    /// The source reads the caller's fresh record with the caller's token.
    #[tokio::test]
    async fn fresh_principals_load_with_the_callers_token() -> SharedResult<()> {
        let (base, known, _, _) = mock_iam().await?;
        let source =
            IamPrincipalSource::new(&base, Duration::from_secs(2), Duration::from_secs(5))?;
        let record = source
            .load(known, "a-bearer-token")
            .await?
            .expect("the known principal loads");
        assert_eq!(record.id, known);
        assert_eq!(record.kind, PrincipalKind::Human);
        assert_eq!(record.name, "alice");
        assert_eq!(record.roles, vec!["dev".to_string()]);
        assert_eq!(record.scopes, vec!["events.sandbox".to_string()]);
        assert!(!record.disabled);
        Ok(())
    }

    /// An unknown principal is `None`, a refused read is an error the
    /// guard fails closed on.
    #[tokio::test]
    async fn unknown_principals_are_none_and_refusals_are_errors() -> SharedResult<()> {
        let (base, _, missing, refused) = mock_iam().await?;
        let source =
            IamPrincipalSource::new(&base, Duration::from_secs(2), Duration::from_secs(5))?;
        assert!(
            source.load(missing, "a-bearer-token").await?.is_none(),
            "iam's 404 means no such principal"
        );
        let error = source.load(refused, "a-bearer-token").await.unwrap_err();
        assert!(
            error.to_string().contains("fails closed"),
            "the refusal names the fail-closed path: {error}"
        );
        Ok(())
    }

    /// A bad iam URL is a configuration error, and the base URL is kept
    /// for observability.
    #[test]
    fn the_source_needs_a_valid_iam_url() {
        assert!(
            IamPrincipalSource::new("not a url", Duration::from_secs(2), Duration::from_secs(5))
                .is_err()
        );
        let source = IamPrincipalSource::new(
            "http://127.0.0.1:8080/",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(source.base().as_str(), "http://127.0.0.1:8080/");
        assert_eq!(source.connect_timeout(), Duration::from_secs(2));
        assert_eq!(source.timeout(), Duration::from_secs(5));
    }

    /// A hung iam fails fast: the read times out, the error names the
    /// unreachable API, and the guard fails closed — never stalls.
    #[tokio::test]
    async fn a_hung_iam_fails_fast_per_request() -> SharedResult<()> {
        use axum::Json;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let id = Uuid::now_v7();
        let app = axum::Router::new().route(
            "/v0/principals/{id}",
            axum::routing::get(move |Path(_): Path<Uuid>| async move {
                tokio::time::sleep(Duration::from_secs(600)).await;
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({ "never": "reached" })),
                )
                    .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let source = IamPrincipalSource::new(
            &format!("http://{addr}"),
            Duration::from_millis(250),
            Duration::from_millis(250),
        )?;
        let started = std::time::Instant::now();
        let error = source.load(id, "a-bearer-token").await.unwrap_err();
        assert!(
            error.to_string().contains("the iam API is unreachable"),
            "the timeout surfaces as an unreachable iam: {error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the hung read failed fast ({} ms), not stalled",
            started.elapsed().as_millis()
        );
        Ok(())
    }

    /// The committed Cedar artifacts load, cover every route action, and
    /// actually parse under cedar-policy — the loader's own proof.
    #[test]
    fn the_committed_cedar_baseline_loads_and_covers_every_action() -> SharedResult<()> {
        let (schema, policies) = committed_cedar()?;
        let schema_actions = schema
            .pointer("/AiOverload/actions")
            .and_then(|actions| actions.as_object())
            .map(|actions| actions.len())
            .unwrap_or(0);
        assert_eq!(schema_actions, 7, "one schema action per route");
        assert_eq!(policies.len(), 7, "one baseline policy per route");

        // the ids are the route actions, and every policy parses
        let contracts = crate::openapi::contracts()?;
        let actions: std::collections::BTreeSet<&str> = contracts
            .iter()
            .map(|contract| contract.action.as_str())
            .collect();
        for policy in &policies {
            assert!(
                actions.contains(policy.id.as_str()),
                "the policy `{}` matches no route action",
                policy.id
            );
        }
        let store = aioverload_iam::policy::PolicyStore::new();
        store.reload(&schema, &policies)?;
        assert_eq!(store.snapshot().policy_count(), 7);
        Ok(())
    }

    /// The committed artifacts are exactly what iam's generator produces
    /// from this service's contracts — drift in this repo's routes or in
    /// iam's generator both fail here. `UPDATE_CONTRACTS=1 cargo test`
    /// regenerates.
    #[test]
    fn the_committed_cedar_baseline_matches_the_policy_generator() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = aioverload_iam_server::policy_gen::generate(&contracts)?;
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            aioverload_iam_server::policy_gen::write_contracts(&root, &generated)?;
            return Ok(());
        }
        let committed_schema = std::fs::read_to_string(root.join("contracts/cedar/schema.json"))
            .map_err(|e| format!("the committed Cedar schema is missing: {e}"))?;
        let generated_schema = format!(
            "{}\n",
            serde_json::to_string_pretty(&generated.schema)
                .map_err(|e| format!("the generated schema cannot be serialized: {e}"))?
        );
        assert_eq!(
            committed_schema, generated_schema,
            "the committed Cedar schema drifted from the generator — UPDATE_CONTRACTS=1 cargo test regenerates"
        );
        let committed_baseline =
            std::fs::read_to_string(root.join("contracts/cedar/baseline.cedar"))
                .map_err(|e| format!("the committed Cedar baseline is missing: {e}"))?;
        let generated_baseline =
            aioverload_iam_server::policy_gen::render_baseline(&generated.policies);
        assert_eq!(
            committed_baseline, generated_baseline,
            "the committed Cedar baseline drifted from the generator — UPDATE_CONTRACTS=1 cargo test regenerates"
        );
        Ok(())
    }

    /// The baseline parser: iam's block format parses, and every
    /// malformation bites.
    #[test]
    fn the_baseline_parser_reads_the_generator_format() {
        let rendered = aioverload_iam_server::policy_gen::render_baseline(&[
            aioverload_iam::policy::PolicyText {
                id: "test.one".into(),
                cedar: "permit(principal);".into(),
            },
            aioverload_iam::policy::PolicyText {
                id: "test.two".into(),
                cedar: "permit(principal)\nwhen { true };".into(),
            },
        ]);
        let parsed = parse_baseline(&rendered).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "test.one");
        assert_eq!(parsed[0].cedar, "permit(principal);");
        assert_eq!(parsed[1].id, "test.two");
        assert_eq!(parsed[1].cedar, "permit(principal)\nwhen { true };");

        assert!(parse_baseline("").is_err(), "no policies is an error");
        assert!(
            parse_baseline("@id(\"x\")\npermit(principal);").is_err(),
            "a block without its id comment is an error"
        );
        let mismatched = "// good\n@id(\"other\")\npermit(principal);\n";
        assert!(parse_baseline(mismatched).is_err(), "the ids must agree");
    }

    /// An audit sink that records every event it is asked to carry.
    struct RecordingSink(std::sync::Mutex<Vec<AuditEvent>>);

    impl aioverload_iam::audit::AuditSink for RecordingSink {
        fn audit<'a>(
            &'a self,
            event: &'a AuditEvent,
        ) -> aioverload_iam::audit::BoxFuture<'a, SharedResult<()>> {
            self.0
                .lock()
                .expect("the recording lock")
                .push(event.clone());
            Box::pin(async { Ok(()) })
        }
    }

    /// An audit sink that refuses everything — for the fail-closed proof.
    struct FailingSink;

    impl aioverload_iam::audit::AuditSink for FailingSink {
        fn audit<'a>(
            &'a self,
            _event: &'a AuditEvent,
        ) -> aioverload_iam::audit::BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { Err("the sink is broken".into()) })
        }
    }

    /// A mock iam serving two principals: one org-admin, one plain.
    async fn mock_iam_two_principals() -> SharedResult<(String, Uuid, Uuid)> {
        use axum::Json;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let admin = Uuid::now_v7();
        let plain = Uuid::now_v7();
        let app = axum::Router::new().route(
            "/v0/principals/{id}",
            axum::routing::get(move |Path(id): Path<Uuid>| async move {
                let (kind, name, roles) = if id == admin {
                    ("human", "admin", vec!["org-admin"])
                } else if id == plain {
                    ("human", "alice", Vec::<&str>::new())
                } else {
                    return (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "unknown principal" })),
                    )
                        .into_response();
                };
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({
                        "id": id.to_string(),
                        "kind": kind,
                        "name": name,
                        "disabled": false,
                        "roles": roles,
                        "scopes": [],
                        "delegations": [],
                    })),
                )
                    .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("the mock iam cannot bind: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("the mock iam has no address: {e}"))?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((format!("http://{addr}"), admin, plain))
    }

    /// A mock iam serving three principals: an org-admin, a plain
    /// principal (the owner in the posture tests), and a stranger.
    async fn mock_iam_three_principals() -> SharedResult<(String, Uuid, Uuid, Uuid)> {
        use axum::Json;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let admin = Uuid::now_v7();
        let plain = Uuid::now_v7();
        let stranger = Uuid::now_v7();
        let app = axum::Router::new().route(
            "/v0/principals/{id}",
            axum::routing::get(move |Path(id): Path<Uuid>| async move {
                let roles = if id == admin {
                    vec!["org-admin"]
                } else if id == plain || id == stranger {
                    Vec::<&str>::new()
                } else {
                    return (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "unknown principal" })),
                    )
                        .into_response();
                };
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({
                        "id": id.to_string(),
                        "kind": "human",
                        "name": "posture",
                        "disabled": false,
                        "roles": roles,
                        "scopes": [],
                        "delegations": [],
                    })),
                )
                    .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((format!("http://{addr}"), admin, plain, stranger))
    }

    /// One guard-state assembly: the committed policies, the committed
    /// contracts, a locally generated token authority, the mock iam.
    async fn test_guard(
        iam_base: &str,
        sink: Arc<dyn aioverload_iam::audit::AuditSink>,
        attributes: Option<Arc<dyn aioverload_iam::AttributeResolver>>,
    ) -> SharedResult<(Arc<GuardState>, Arc<TokenAuthority>)> {
        let (schema, policies) = committed_cedar()?;
        let store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        store.reload(&schema, &policies)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(store));
        let authority = TokenAuthority::generate()?;
        let (_, public) = authority.to_config();
        let state = Arc::new(
            GuardState::new(
                crate::openapi::contracts()?,
                TokenVerifier::from_public_key(&public)?,
                IamPrincipalSource::new(iam_base, Duration::from_secs(2), Duration::from_secs(5))?,
                IamDelegationSource::new(iam_base, Duration::from_secs(2), Duration::from_secs(5))?,
                authorizer,
                sink,
                public_routes(),
            )
            .attributes(attributes),
        );
        Ok((state, Arc::new(authority)))
    }

    /// The middleware's whole decision table, in process: allow with the
    /// audit event, deny with the audit event, undeclared, no token —
    /// and the fail-closed withdrawal when the allow cannot be audited.
    #[tokio::test]
    async fn the_guard_decides_allows_denies_and_failures() -> SharedResult<()> {
        use axum::routing::{get, post};
        let (iam_base, admin, plain) = mock_iam_two_principals().await?;
        let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
        let (state, authority) = test_guard(&iam_base, sink.clone(), None).await?;

        let token_for = |id: Uuid| -> SharedResult<String> {
            Ok(authority
                .issue(aioverload_iam::token::TokenRequest {
                    audience: None,
                    payload_hash: None,
                    subject: id,
                    kind: aioverload_iam::principal::PrincipalKind::Human,
                    scopes: &[],
                    on_behalf_of: None,
                    ttl: Duration::from_secs(60),
                })?
                .token)
        };
        let admin_token = token_for(admin)?;
        let plain_token = token_for(plain)?;

        // the guarded router: the real declared route shapes with stub
        // handlers, plus one undeclared graft — exactly the test seam
        let app = axum::Router::new()
            .route("/v0/envs", post(|| async { "created" }))
            .route("/v0/envs", get(|| async { "listed" }))
            .route("/v0/undeclared", get(|| async { "never" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                guard_middleware,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("the test server cannot bind: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("the test server has no address: {e}"))?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // allow: the org-admin lists (the committed baseline demands
        // org-admin for sandbox.envs.list)
        let response = http
            .get(format!("{base}/v0/envs"))
            .bearer_auth(&admin_token)
            .send()
            .await?;
        assert_eq!(response.status(), 200, "the org-admin is allowed");
        assert_eq!(response.text().await?, "listed");

        // deny: the plain principal may not list
        let response = http
            .get(format!("{base}/v0/envs"))
            .bearer_auth(&plain_token)
            .send()
            .await?;
        assert_eq!(response.status(), 403, "the plain principal is denied");

        // allow: any authenticated principal may create (empty conditions)
        let response = http
            .post(format!("{base}/v0/envs"))
            .bearer_auth(&plain_token)
            .send()
            .await?;
        assert_eq!(response.status(), 200, "create is any authenticated");

        // undeclared: no contract, no handler logic
        let response = http
            .get(format!("{base}/v0/undeclared"))
            .bearer_auth(&admin_token)
            .send()
            .await?;
        assert_eq!(response.status(), 403, "undeclared routes are denied");

        // no token: authentication comes first
        let response = http.get(format!("{base}/v0/envs")).send().await?;
        assert_eq!(response.status(), 401, "no token means no entry");

        // a delegated agent token naming a delegation this iam does not
        // know: the chain cannot be verified, so it is denied fail-closed
        let delegated = authority
            .issue(aioverload_iam::token::TokenRequest {
                audience: None,
                payload_hash: None,
                subject: admin,
                kind: aioverload_iam::principal::PrincipalKind::Agent,
                scopes: &["events.sandbox".to_string()],
                on_behalf_of: Some(aioverload_iam::principal::Actor {
                    id: admin,
                    kind: aioverload_iam::principal::PrincipalKind::Human,
                    delegation_id: Some(Uuid::now_v7()),
                }),
                ttl: Duration::from_secs(60),
            })?
            .token;
        let response = http
            .get(format!("{base}/v0/envs"))
            .bearer_auth(&delegated)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            403,
            "a delegated agent token over an unknown delegation is denied"
        );
        let body: serde_json::Value = response.json().await?;
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("no longer exists")),
            "the denial names the chain failure: {body}"
        );

        // bad token: a token from a foreign authority
        let foreign = TokenAuthority::generate()?;
        let forged = foreign
            .issue(aioverload_iam::token::TokenRequest {
                audience: None,
                payload_hash: None,
                subject: admin,
                kind: aioverload_iam::principal::PrincipalKind::Human,
                scopes: &[],
                on_behalf_of: None,
                ttl: Duration::from_secs(60),
            })?
            .token;
        let response = http
            .get(format!("{base}/v0/envs"))
            .bearer_auth(&forged)
            .send()
            .await?;
        assert_eq!(response.status(), 401, "a foreign token fails verification");

        // the audit trail: the allow, the deny, the undeclared and the
        // authentication failures all landed, in order of decision
        let recorded = sink.0.lock().expect("the recording lock").clone();
        assert_eq!(recorded.len(), 7, "every decision is audited");
        let kinds: Vec<&str> = recorded
            .iter()
            .map(|event| match event.kind {
                aioverload_iam::audit::AuditKind::Allow => "allow",
                aioverload_iam::audit::AuditKind::Deny => "deny",
                _ => "other",
            })
            .collect();
        assert_eq!(
            kinds,
            ["allow", "deny", "allow", "deny", "deny", "deny", "deny"]
        );
        assert_eq!(recorded[0].action, "sandbox.envs.list");
        assert!(
            recorded[0]
                .reason
                .as_deref()
                .expect("the allow names its satisfying policy")
                .contains("sandbox.envs.list")
        );
        assert_eq!(recorded[1].action, "sandbox.envs.list");
        assert!(
            recorded[1]
                .reason
                .as_deref()
                .expect("the deny names why")
                .contains("no policy permits")
        );
        assert_eq!(recorded[3].action, "iam.route.undeclared");
        assert_eq!(recorded[0].source, SERVICE);
        assert_eq!(recorded[0].principal_id, Some(admin));
        // the delegated-chain denial: audited with the attempted action
        // and the named chain failure
        assert_eq!(recorded[5].action, "sandbox.envs.list");
        assert!(
            recorded[5]
                .reason
                .as_deref()
                .expect("the delegated denial names itself")
                .contains("no longer exists"),
            "the denial names the chain failure: {:?}",
            recorded[5].reason
        );
        assert_eq!(recorded[5].principal_id, Some(admin));
        assert!(
            recorded[5]
                .context
                .get("delegation_id")
                .is_some_and(|id| !id.is_empty()),
            "the denial names the delegation record it refused"
        );
        assert_eq!(recorded[6].action, "iam.route.authentication");

        server.abort();
        Ok(())
    }

    /// The delegation chain, decision by decision: a valid chain passes
    /// (and the handler receives the delegator — the substitution), every
    /// broken chain denies with the reason naming the break, and the
    /// substituted principal carries no roles, so a delegation can never
    /// escalate to admin.
    #[tokio::test]
    async fn the_guard_verifies_delegation_chains_and_substitutes_the_delegator() -> SharedResult<()>
    {
        use axum::Json;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        use serde_json::json;

        let admin = Uuid::now_v7();
        let agent = Uuid::now_v7();
        let plain = Uuid::now_v7();
        let valid = Uuid::now_v7();
        let revoked = Uuid::now_v7();
        let expired = Uuid::now_v7();
        let wrong_agent = Uuid::now_v7();
        let wrong_delegator = Uuid::now_v7();
        let narrow = Uuid::now_v7();

        let expired_at = chrono::Utc::now() - chrono::Duration::seconds(60);
        let live_until = chrono::Utc::now() + chrono::Duration::seconds(3600);
        let delegation_json = move |id: Uuid, delegator: Uuid, agent_id: Uuid, revoked: bool| {
            json!({
                "delegation_id": id.to_string(),
                "delegator_id": delegator.to_string(),
                "agent_id": agent_id.to_string(),
                "scopes": if id == narrow {
                    Vec::<&str>::new()
                } else {
                    vec!["events.sandbox"]
                },
                "created_at": chrono::Utc::now().to_rfc3339(),
                "expires_at": if id == expired {
                    expired_at.to_rfc3339()
                } else {
                    live_until.to_rfc3339()
                },
                "revoked": revoked,
                "revoked_at": if revoked {
                    Some(chrono::Utc::now().to_rfc3339())
                } else {
                    None
                },
            })
        };

        let app = axum::Router::new()
            .route(
                "/v0/principals/{id}",
                axum::routing::get(move |Path(id): Path<Uuid>| async move {
                    let (kind, name, roles) = if id == admin {
                        ("human", "admin", vec!["org-admin"])
                    } else if id == agent {
                        ("agent", "the-agent", Vec::<&str>::new())
                    } else if id == plain {
                        ("human", "alice", Vec::<&str>::new())
                    } else {
                        return (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(json!({ "error": "unknown principal" })),
                        )
                            .into_response();
                    };
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({
                            "id": id.to_string(),
                            "kind": kind,
                            "name": name,
                            "disabled": false,
                            "roles": roles,
                            "scopes": [],
                            "delegations": [],
                        })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/v0/delegations/{id}",
                axum::routing::get(move |Path(id): Path<Uuid>| async move {
                    let body = match id {
                        id if id == valid => delegation_json(id, admin, agent, false),
                        id if id == revoked => delegation_json(id, admin, agent, true),
                        id if id == expired => delegation_json(id, admin, agent, false),
                        id if id == wrong_agent => delegation_json(id, admin, plain, false),
                        id if id == wrong_delegator => delegation_json(id, plain, agent, false),
                        id if id == narrow => delegation_json(id, admin, agent, false),
                        _ => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(json!({ "error": "unknown delegation" })),
                            )
                                .into_response();
                        }
                    };
                    (axum::http::StatusCode::OK, Json(body)).into_response()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let iam_base = format!("http://{addr}");

        let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
        let (state, authority) = test_guard(&iam_base, sink.clone(), None).await?;

        // the guarded router: create (any authenticated) answers with the
        // principal the guard handed the handler; list stays org-admin
        let app = axum::Router::new()
            .route(
                "/v0/envs",
                axum::routing::post(
                    |axum::Extension(principal): axum::Extension<
                        aioverload_iam::principal::Principal,
                    >| async move { principal.id.to_string() },
                ),
            )
            .route("/v0/envs", axum::routing::get(|| async { "listed" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                guard_middleware,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        let mint = |subject: Uuid,
                    actor: Option<aioverload_iam::principal::Actor>,
                    scopes: &[String]|
         -> SharedResult<String> {
            Ok(authority
                .issue(aioverload_iam::token::TokenRequest {
                    audience: None,
                    payload_hash: None,
                    subject,
                    kind: aioverload_iam::principal::PrincipalKind::Agent,
                    scopes,
                    on_behalf_of: actor,
                    ttl: Duration::from_secs(60),
                })?
                .token)
        };
        let actor_on = |delegation: Uuid| aioverload_iam::principal::Actor {
            id: admin,
            kind: aioverload_iam::principal::PrincipalKind::Human,
            delegation_id: Some(delegation),
        };
        let sandbox_scope = ["events.sandbox".to_string()];

        // a valid chain passes create, and the handler receives the
        // DELEGATOR — the substitution, proven downstream
        let token = mint(agent, Some(actor_on(valid)), &sandbox_scope)?;
        let response = http
            .post(format!("{base}/v0/envs"))
            .bearer_auth(&token)
            .send()
            .await?;
        assert_eq!(response.status(), 200, "a valid chain passes create");
        assert_eq!(
            response.text().await?,
            admin.to_string(),
            "the handler receives the delegator: environments an agent \
             creates are owned by its delegator"
        );

        // ...but the substituted principal carries no roles: even a
        // delegation from the org-admin does not carry org-admin
        let response = http
            .get(format!("{base}/v0/envs"))
            .bearer_auth(&token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            403,
            "roles are never delegated — no admin escalation through a chain"
        );

        // every broken chain denies, with the reason naming the break
        for (_delegation, subject, actor, reason) in [
            (
                revoked,
                agent,
                actor_on(revoked),
                "the delegation was revoked",
            ),
            (expired, agent, actor_on(expired), "the delegation expired"),
            (
                wrong_agent,
                agent,
                actor_on(wrong_agent),
                "the token's agent does not match its delegation",
            ),
            (
                wrong_delegator,
                agent,
                {
                    let mut actor = actor_on(wrong_delegator);
                    actor.id = admin;
                    actor
                },
                "the token's delegator does not match its delegation",
            ),
            (
                narrow,
                agent,
                actor_on(narrow),
                "the token's scopes exceed its delegation",
            ),
        ] {
            let token = mint(subject, Some(actor), &sandbox_scope)?;
            let response = http
                .post(format!("{base}/v0/envs"))
                .bearer_auth(&token)
                .send()
                .await?;
            let status = response.status();
            let body: serde_json::Value = response.json().await?;
            assert_eq!(status, 403, "the broken chain `{reason}` denies: {body}");
            assert!(
                body["error"]
                    .as_str()
                    .is_some_and(|error| error.contains(reason)),
                "the denial names `{reason}`: {body}"
            );
        }

        // an agent token without a chain at all, and an actor without a
        // delegation record id: both unverifiable, both denied
        let token = mint(agent, None, &sandbox_scope)?;
        let response = http
            .post(format!("{base}/v0/envs"))
            .bearer_auth(&token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            403,
            "an agent always acts through a delegation"
        );
        let token = mint(
            agent,
            Some(aioverload_iam::principal::Actor {
                id: admin,
                kind: aioverload_iam::principal::PrincipalKind::Human,
                delegation_id: None,
            }),
            &sandbox_scope,
        )?;
        let response = http
            .post(format!("{base}/v0/envs"))
            .bearer_auth(&token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            403,
            "an actor without a delegation record id cannot be verified"
        );

        // the audit trail: the allow names the agent as the principal,
        // the delegator as the actor, and the delegation record
        let recorded = sink.0.lock().expect("the recording lock").clone();
        let allow = recorded
            .iter()
            .find(|event| event.kind == aioverload_iam::audit::AuditKind::Allow)
            .expect("the valid chain's allow");
        assert_eq!(allow.principal_id, Some(agent), "the agent is the caller");
        assert_eq!(
            allow.context.get("actor_id").map(String::as_str),
            Some(admin.to_string().as_str()),
            "the delegator is the actor"
        );
        assert_eq!(
            allow.context.get("delegation_id").map(String::as_str),
            Some(valid.to_string().as_str()),
            "the delegation record is named"
        );

        server.abort();
        Ok(())
    }

    /// The ownership postures, mirroring iam's own six: only the
    /// resolved owner passes an owner-gated route, and every resolver
    /// trouble denies — missing resolver, failing resolver, unknown
    /// resource, empty owner — while the admin's role arm never depends
    /// on the resolver at all.
    #[tokio::test]
    async fn the_owner_postures_hold() -> SharedResult<()> {
        use tower::util::ServiceExt;
        // the fakes: a fixed owner, a failing source, an unknown-everything
        // source, and an empty owner set
        struct Owned(Uuid);
        impl aioverload_iam::AttributeResolver for Owned {
            fn resolve(
                &self,
                kind: &str,
                _id: &str,
            ) -> aioverload_iam::BoxFuture<
                '_,
                SharedResult<Option<aioverload_iam::ResourceAttributes>>,
            > {
                let kind = kind.to_string();
                Box::pin(async move {
                    if kind != crate::orchestrator::ENV_KIND {
                        return Err("no resource attributes are served".into());
                    }
                    Ok(Some(aioverload_iam::ResourceAttributes::owned_by([self.0])))
                })
            }
        }
        struct Failing;
        impl aioverload_iam::AttributeResolver for Failing {
            fn resolve(
                &self,
                _kind: &str,
                _id: &str,
            ) -> aioverload_iam::BoxFuture<
                '_,
                SharedResult<Option<aioverload_iam::ResourceAttributes>>,
            > {
                Box::pin(std::future::ready(Err(
                    "the owning service's store is unreachable".into(),
                )))
            }
        }
        struct Unknown;
        impl aioverload_iam::AttributeResolver for Unknown {
            fn resolve(
                &self,
                _kind: &str,
                _id: &str,
            ) -> aioverload_iam::BoxFuture<
                '_,
                SharedResult<Option<aioverload_iam::ResourceAttributes>>,
            > {
                Box::pin(std::future::ready(Ok(None)))
            }
        }
        struct Nobody;
        impl aioverload_iam::AttributeResolver for Nobody {
            fn resolve(
                &self,
                _kind: &str,
                _id: &str,
            ) -> aioverload_iam::BoxFuture<
                '_,
                SharedResult<Option<aioverload_iam::ResourceAttributes>>,
            > {
                Box::pin(std::future::ready(Ok(Some(
                    aioverload_iam::ResourceAttributes::empty(),
                ))))
            }
        }

        let (iam_base, admin, owner, stranger) = mock_iam_three_principals().await?;
        let env_id = Uuid::now_v7();
        let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));

        // one request against one resolver posture
        async fn read(
            state: Arc<GuardState>,
            authority: Arc<TokenAuthority>,
            subject: Uuid,
            env_id: Uuid,
        ) -> SharedResult<(reqwest::StatusCode, serde_json::Value)> {
            let token = authority
                .issue(aioverload_iam::token::TokenRequest {
                    audience: None,
                    payload_hash: None,
                    subject,
                    kind: aioverload_iam::principal::PrincipalKind::Human,
                    scopes: &[],
                    on_behalf_of: None,
                    ttl: Duration::from_secs(60),
                })?
                .token;
            let app = axum::Router::new()
                .route(
                    "/v0/envs/{id}",
                    axum::routing::get(|| async { "the environment" }),
                )
                .layer(axum::middleware::from_fn_with_state(
                    state,
                    guard_middleware,
                ));
            let mut request = axum::http::Request::builder()
                .method("GET")
                .uri(format!("/v0/envs/{env_id}"))
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())?;
            // the in-process request carries its origin the way the
            // serving stack would, so the audit trail names a source
            request.extensions_mut().insert(axum::extract::ConnectInfo(
                "127.0.0.1:42424".parse::<std::net::SocketAddr>()?,
            ));
            let response = app.oneshot(request).await?;
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            Ok((status, body))
        }

        // 1. the resolved owner passes; everyone else is denied by policy
        let (state, authority) =
            test_guard(&iam_base, sink.clone(), Some(Arc::new(Owned(owner)))).await?;
        let (status, _) = read(state.clone(), authority.clone(), owner, env_id).await?;
        assert_eq!(status, 200, "the resolved owner reads its environment");
        let (status, body) = read(state, authority, stranger, env_id).await?;
        assert_eq!(status, 403, "a stranger is denied");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("no policy permits")),
            "the deny is Cedar's: {body}"
        );

        // 2. a failing resolver is a source error: 503, the attempted
        // action, and the reason named on the trail
        let sink2 = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
        let (state, authority) =
            test_guard(&iam_base, sink2.clone(), Some(Arc::new(Failing))).await?;
        let (status, body) = read(state, authority, stranger, env_id).await?;
        assert_eq!(status, 503, "a failing resolver fails closed");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("could not be resolved")),
            "the denial names the attribute trouble: {body}"
        );
        let recorded = sink2.0.lock().expect("the recording lock").clone();
        assert_eq!(
            recorded[0].action, "sandbox.envs.read",
            "the attempted action is named"
        );
        assert!(
            recorded[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("could not be resolved")),
            "the audit row names the resolver failure"
        );

        // 3. no resolver at all: the owner gate denies, loudly
        let (state, authority) = test_guard(&iam_base, sink.clone(), None).await?;
        let (status, body) = read(state, authority, stranger, env_id).await?;
        assert_eq!(status, 403, "an owner route without a resolver denies");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("no attribute resolver is registered")),
            "the denial says what is missing: {body}"
        );

        // 4. an unknown resource denies
        let (state, authority) =
            test_guard(&iam_base, sink.clone(), Some(Arc::new(Unknown))).await?;
        let (status, body) = read(state, authority, stranger, env_id).await?;
        assert_eq!(status, 403, "an unknown resource denies");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("unknown to the attribute resolver")),
            "the denial names the unknown resource: {body}"
        );

        // 5. an empty owner set denies the stranger...
        let (state, authority) =
            test_guard(&iam_base, sink.clone(), Some(Arc::new(Nobody))).await?;
        let (status, _) = read(state.clone(), authority.clone(), owner, env_id).await?;
        assert_eq!(status, 403, "an empty owner set cannot match");
        // ...but the admin's role arm never depends on the resolver:
        // attribute trouble never locks the administrators out
        let (status, _) = read(state, authority, admin, env_id).await?;
        assert_eq!(status, 200, "the admin passes through an empty owner set");

        Ok(())
    }

    /// Fail closed the other way: an allow whose audit fails is withdrawn.
    #[tokio::test]
    async fn an_allow_that_cannot_be_audited_is_withdrawn() -> SharedResult<()> {
        use axum::routing::post;
        let (iam_base, admin, _) = mock_iam_two_principals().await?;
        let (state, authority) = test_guard(&iam_base, Arc::new(FailingSink), None).await?;
        let token = authority
            .issue(aioverload_iam::token::TokenRequest {
                audience: None,
                payload_hash: None,
                subject: admin,
                kind: aioverload_iam::principal::PrincipalKind::Human,
                scopes: &[],
                on_behalf_of: None,
                ttl: Duration::from_secs(60),
            })?
            .token;
        let app = axum::Router::new()
            .route("/v0/envs", post(|| async { "created" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                guard_middleware,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("the test server cannot bind: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("the test server has no address: {e}"))?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let response = reqwest::Client::new()
            .post(format!("http://{addr}/v0/envs"))
            .bearer_auth(&token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            503,
            "an unauditable allow does not stand"
        );
        let body: serde_json::Value = response.json().await?;
        assert!(
            body["error"]
                .as_str()
                .expect("the error message")
                .contains("withdrawn"),
            "the withdrawal names itself: {body}"
        );
        server.abort();
        Ok(())
    }
}
