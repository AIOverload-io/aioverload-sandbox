//! Environment lifecycle events on the event backbone.
//!
//! Every environment emits the canonical lifecycle events of the platform —
//! `env.created`, `env.ready`, `env.destroyed` — on the versioned subjects
//! `sandbox.v0.env.*`, in the shared envelope, through [`aioverload_events`].
//! Other services react to environments without polling.
//!
//! Publishing is *best effort by design*: the environment is the source of
//! truth, the events are its broadcast. A NATS hiccup logs a warning and
//! never fails the environment operation that triggered the event — the
//! daemon's NATS connection is optional ([`EnvEvents::disabled`]), so a
//! sandbox without an event backbone still works.
//!
//! The payloads are the canonical ones from [`aioverload_events::lifecycle`]:
//! [`EnvCreated`](aioverload_events::lifecycle::EnvCreated),
//! [`EnvReady`](aioverload_events::lifecycle::EnvReady) and
//! [`EnvDestroyed`](aioverload_events::lifecycle::EnvDestroyed).

use aioverload_events::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle;
use aioverload_events::subject::Subject;
use aioverload_shared::tracing;

use crate::orchestrator::EnvRecord;

/// The source name the sandbox daemon emits events as.
pub const SOURCE: &str = "sandbox-service";

/// The lifecycle publisher of the sandbox daemon.
#[derive(Clone)]
pub struct EnvEvents {
    bus: Option<EventBus>,
    source: String,
}

impl EnvEvents {
    /// A publisher connected to the event backbone.
    #[must_use]
    pub fn connected(bus: EventBus) -> Self {
        EnvEvents {
            bus: Some(bus),
            source: SOURCE.to_string(),
        }
    }

    /// A publisher without a backbone: events become debug logs. The daemon
    /// works without NATS; environments do not require it.
    #[must_use]
    pub fn disabled() -> Self {
        EnvEvents {
            bus: None,
            source: SOURCE.to_string(),
        }
    }

    /// Whether events are actually published.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.bus.is_some()
    }

    /// Publishes `sandbox.v0.env.created`: the environment was accepted and
    /// its id minted.
    ///
    /// # Errors
    ///
    /// Never fails the caller: publish problems are logged, not propagated.
    pub async fn created(&self, env: &EnvRecord) {
        let payload = lifecycle::EnvCreated {
            env_id: env.env_id,
            name: env.name.clone(),
            image: env
                .toolsets
                .first()
                .map(|toolset| toolset.image.clone())
                .unwrap_or_default(),
            metadata: env_metadata(env),
        };
        self.publish_spec(&lifecycle::ENV_CREATED, payload).await;
    }

    /// Publishes `sandbox.v0.env.ready`: the environment finished booting,
    /// its services are up.
    ///
    /// # Errors
    ///
    /// Never fails the caller: publish problems are logged, not propagated.
    pub async fn ready(&self, env: &EnvRecord) {
        let payload = lifecycle::EnvReady {
            env_id: env.env_id,
            services: env
                .services
                .iter()
                .map(|service| service.service.clone())
                .collect(),
            metadata: env_metadata(env),
        };
        self.publish_spec(&lifecycle::ENV_READY, payload).await;
    }

    /// Publishes `sandbox.v0.env.destroyed`: the environment is torn down.
    ///
    /// # Errors
    ///
    /// Never fails the caller: publish problems are logged, not propagated.
    pub async fn destroyed(&self, env_id: uuid::Uuid, reason: &str) {
        let payload = lifecycle::EnvDestroyed {
            env_id,
            reason: Some(reason.to_string()),
            metadata: std::collections::BTreeMap::new(),
        };
        self.publish_spec(&lifecycle::ENV_DESTROYED, payload).await;
    }

    /// Publishes one payload on the subject of one lifecycle spec, best
    /// effort.
    async fn publish_spec<T: serde::Serialize>(
        &self,
        spec: &lifecycle::LifecycleEventSpec,
        payload: T,
    ) {
        let subject = match spec.subject() {
            Ok(subject) => subject,
            Err(e) => {
                // unreachable in practice: the events crate's own tests pin
                // the registry subjects — but a broken registry must never
                // panic the daemon
                tracing::error!(
                    error = %e,
                    subject = spec.subject,
                    "the lifecycle registry declares an invalid subject; skipping the event"
                );
                return;
            }
        };
        self.publish(&subject, payload).await;
    }

    /// Publishes one payload on one subject, best effort.
    async fn publish<T: serde::Serialize>(&self, subject: &Subject, payload: T) {
        let Some(bus) = &self.bus else {
            tracing::debug!(subject = %subject, "lifecycle event skipped: no event bus configured");
            return;
        };
        let envelope = EventEnvelope::new(self.source.clone(), payload);
        if let Err(e) = bus.publish(subject, &envelope).await {
            tracing::warn!(
                error = %e,
                subject = %subject,
                "failed to publish a lifecycle event (the environment operation itself succeeded)"
            );
        }
    }
}

/// The environment metadata every lifecycle payload carries.
fn env_metadata(env: &EnvRecord) -> std::collections::BTreeMap<String, String> {
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("name".into(), env.name.clone());
    metadata.insert("owner".into(), env.owner.clone());
    metadata.insert("network".into(), env.network.name.clone());
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchestrator::NetworkInfo;

    fn env() -> EnvRecord {
        EnvRecord {
            env_id: uuid::Uuid::now_v7(),
            name: "demo".into(),
            owner: "launcher".into(),
            created_at: chrono::Utc::now(),
            status: crate::orchestrator::EnvStatus::Ready,
            network: NetworkInfo {
                name: "aioverload-net-00000000".into(),
                internal: true,
            },
            workspace_volume: "aioverload-ws-00000000".into(),
            primary_container: "aioverload-demo-00000000-toolset-node".into(),
            toolsets: vec![],
            services: vec![],
        }
    }

    #[tokio::test]
    async fn disabled_publishing_never_fails_and_reports_disabled() {
        let events = EnvEvents::disabled();
        assert!(!events.is_enabled());
        // these complete without a bus and without panicking
        let record = env();
        events.created(&record).await;
        events.ready(&record).await;
    }

    #[test]
    fn metadata_carries_name_owner_and_network() {
        let record = env();
        let metadata = env_metadata(&record);
        assert_eq!(metadata.get("name").map(String::as_str), Some("demo"));
        assert_eq!(metadata.get("owner").map(String::as_str), Some("launcher"));
        assert_eq!(
            metadata.get("network").map(String::as_str),
            Some("aioverload-net-00000000")
        );
    }
}
