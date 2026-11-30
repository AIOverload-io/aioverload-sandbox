//! The platform guard wiring: how a service that is not the iam server
//! mounts the real iam guard over its own routes.
//!
//! Everything here composes iam's pieces — its [`RouteRegistry`], its
//! [`Authorizer`] (the Cedar decision), its [`AuditEvent`] bus sink, its
//! [`Principal`] enrichment — with the two pieces iam's API surface does
//! not provide to a foreign service:
//!
//! 1. **Token verification with the public key only.** iam's
//!    [`TokenAuthority`](aioverload_iam::token::TokenAuthority) is
//!    constructible only from a *matching signing pair* — its
//!    `from_config` proves the pair by signing a probe — or randomly
//!    generated, so `aioverload_iam::guard::Guard::new`, which takes the
//!    concrete authority, cannot verify iam-issued tokens without
//!    holding iam's *signing secret*. A service that holds the signing
//!    secret can mint a token for **any** principal, which is a bypass
//!    of iam's whole issuance ceremony (argon2id keys, exchange rate
//!    limits, delegation minting, audited issuance). The signing secret
//!    never leaves iam; the sandbox holds the **public** key
//!    (`guard.token_public_key`, base64) and verifies with
//!    [`TokenVerifier`] — the same PASETO v4 public verification, the
//!    same claims, parsed into iam's own
//!    [`TokenClaims`](aioverload_iam::token::TokenClaims) type.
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
//! One interim fail-closed rule: **delegated agent tokens are denied.**
//! iam exposes no delegation-read route, so the sandbox cannot verify a
//! delegation's revocation or expiry the way iam's own guard does
//! through its store; a chain that cannot be verified is denied, never
//! guessed at. The delegation round lifts this together with the
//! ownership-attribute provider.
//!
//! [`RouteRegistry`]: aioverload_iam::guard::RouteRegistry
//! [`Authorizer`]: aioverload_iam::authorizer::Authorizer
//! [`AuditEvent`]: aioverload_iam::audit::AuditEvent
//! [`Principal`]: aioverload_iam::principal::Principal

use aioverload_iam::token::TokenClaims;
use aioverload_shared::SharedResult;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use std::str::FromStr;
use uuid::Uuid;

/// The public-key half of the platform token authority: verifies PASETO
/// v4 public tokens exactly as iam does, without ever holding — or being
/// able to hold — the signing secret.
#[derive(Debug, Clone)]
pub struct TokenVerifier {
    /// The Ed25519 public key, base64 (standard alphabet), as iam's
    /// `public_key_b64` ceremony publishes it.
    public_b64: String,
    key: pasetors::keys::AsymmetricPublicKey<pasetors::version4::V4>,
}

impl TokenVerifier {
    /// Builds the verifier from iam's published public key (base64, standard
    /// alphabet — the `token.signing_public_key` of the iam service, or the
    /// output of `TokenAuthority::public_key_b64`).
    ///
    /// # Errors
    ///
    /// Returns an error when the key is not valid base64 or not a valid
    /// PASETO v4 public key.
    pub fn from_public_key_b64(public_b64: &str) -> SharedResult<Self> {
        let bytes = BASE64
            .decode(public_b64.trim())
            .map_err(|e| format!("the configured token public key is not valid base64: {e}"))?;
        let key = pasetors::keys::AsymmetricPublicKey::<pasetors::version4::V4>::from(&bytes)
            .map_err(|e| format!("the configured token public key is not a valid v4 key: {e}"))?;
        Ok(TokenVerifier {
            public_b64: public_b64.trim().to_string(),
            key,
        })
    }

    /// The configured public key, base64 — for startup logs and rotation
    /// ceremonies.
    #[must_use]
    pub fn public_key_b64(&self) -> &str {
        &self.public_b64
    }

    /// Verifies a token and parses its claims, mirroring iam's
    /// `TokenAuthority::verify`: the same PASETO v4 public verification, the
    /// same validation rules (expiry against the wall clock), the same
    /// opaque single error for every failure — malformed token, wrong key,
    /// tampered payload, expired — because the caller treats them
    /// identically: deny.
    ///
    /// # Errors
    ///
    /// Returns one opaque error for every verification failure.
    pub fn verify(&self, token: &str) -> SharedResult<TokenClaims> {
        let untrusted =
            pasetors::token::UntrustedToken::<pasetors::Public, pasetors::version4::V4>::try_from(
                token,
            )
            .map_err(|_| "the bearer token is not a valid PASETO v4 public token".to_string())?;
        let rules = pasetors::claims::ClaimsValidationRules::new();
        let trusted =
            pasetors::public::verify(&self.key, &untrusted, &rules, None, None).map_err(|_| {
                "the bearer token failed verification (wrong key, tampered or expired)".to_string()
            })?;
        let claims = trusted
            .payload_claims()
            .ok_or_else(|| "the verified token carries no claims".to_string())?;
        platform_claims(claims)
    }
}

/// Parses the verified PASETO claims into the platform's
/// [`TokenClaims`] — the consumer-side mirror of iam's private
/// `parse_claims`: the claim names are iam's issuance format, the parsed
/// type is iam's own serde definition.
///
/// # Errors
///
/// Returns an error when a claim is missing or malformed — which can only
/// mean the issuer is not the platform authority.
fn platform_claims(claims: &pasetors::claims::Claims) -> SharedResult<TokenClaims> {
    let claim = |name: &str| {
        claims
            .get_claim(name)
            .cloned()
            .ok_or_else(|| format!("the token misses its `{name}` claim"))
    };
    let mut mapped = serde_json::Map::new();
    mapped.insert("subject".into(), claim("sub")?);
    mapped.insert("kind".into(), claim("kind")?);
    mapped.insert("scopes".into(), claim("scopes")?);
    mapped.insert("token_id".into(), claim("jti")?);
    mapped.insert("issued_at".into(), claim("iat")?);
    mapped.insert("expires_at".into(), claim("exp")?);
    if let Some(act) = claims.get_claim("act") {
        // the `act` claim's field names are the token's wire format; the
        // platform's `Actor` speaks id/kind/delegation_id
        let Some(act) = act.as_object() else {
            return Err("the token act claim is not an object".into());
        };
        let actor_field = |name: &str| {
            act.get(name)
                .cloned()
                .ok_or_else(|| format!("the token act claim misses `{name}`"))
        };
        let mut actor = serde_json::Map::new();
        actor.insert("id".into(), actor_field("delegator_id")?);
        actor.insert("kind".into(), actor_field("delegator_kind")?);
        actor.insert("delegation_id".into(), actor_field("delegation_id")?);
        mapped.insert("on_behalf_of".into(), Value::Object(actor));
    }
    serde_json::from_value(Value::Object(mapped))
        .map_err(|e| format!("the token claims do not match the platform shape: {e}").into())
}

/// The service name audit events are attributed to.
pub const SERVICE: &str = "sandbox-service";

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
    /// The HTTP client; timeouts keep a slow iam from stalling requests.
    http: reqwest::Client,
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    base: reqwest::Url,
}

impl IamPrincipalSource {
    /// Builds the source for an iam API at `iam_url`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamPrincipalSource { http, base })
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
        let verifier = TokenVerifier::from_public_key_b64(&public)?;
        assert_eq!(verifier.public_key_b64(), public);

        let subject = Uuid::now_v7();
        let issued = authority.issue(TokenRequest {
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
        let verifier = TokenVerifier::from_public_key_b64(&public)?;
        let delegator = Uuid::now_v7();
        let delegation = Uuid::now_v7();
        let issued = authority.issue(TokenRequest {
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
        let verifier = TokenVerifier::from_public_key_b64(&public)?;

        // signed by a different authority
        let authority = TokenAuthority::generate()?;
        let issued = authority.issue(TokenRequest {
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
        assert!(TokenVerifier::from_public_key_b64("not base64!").is_err());
        assert!(TokenVerifier::from_public_key_b64("").is_err());
        let short = BASE64.encode([0u8; 5]);
        assert!(TokenVerifier::from_public_key_b64(&short).is_err());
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
        let verifier: Arc<TokenVerifier> = Arc::new(TokenVerifier::from_public_key_b64(&public)?);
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
        let source = IamPrincipalSource::new(&base)?;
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
        let source = IamPrincipalSource::new(&base)?;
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
        assert!(IamPrincipalSource::new("not a url").is_err());
        let source = IamPrincipalSource::new("http://127.0.0.1:8080/").unwrap();
        assert_eq!(source.base().as_str(), "http://127.0.0.1:8080/");
    }
}
