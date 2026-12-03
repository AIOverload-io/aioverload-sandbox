//! The reusable NATS command client (ADR-0013, ADR-0016): how the
//! launcher, the harness — any service — drives the sandbox's durable
//! command face and gets its result back, without touching the HTTP API
//! and without ever seeing a redelivery.
//!
//! One call is one envelope:
//!
//! 1. the client subscribes to the environment's correlated reply subject
//!    (`sandbox.v0.env.<env_id>.evt.reply`, see
//!    [`crate::commands::reply_subject`]) **before** publishing;
//! 2. it serializes the envelope (whose id is the caller-chosen command
//!    id — the idempotence key), hashes the exact bytes, mints a fresh
//!    proof through the [`ProofMinter`] port (the production
//!    [`IamProofMinter`] calls iam's `POST /v0/command-proofs`), and
//!    publishes on the command subject with the proof header and
//!    `Nats-Msg-Id` set to the command id;
//! 3. it waits, bounded, for the reply whose correlation id matches; an
//!    `Ok` outcome maps to the verb's typed result, an `Err` outcome is
//!    the service's honest error.
//!
//! **Honest republication.** A missing reply (a transient the face
//! naks, a lost reply event) is retried by republishing the *same
//! envelope bytes* — same command id, so the store replays or safely
//! resumes — with a *fresh proof* (proofs are single-subject,
//! sixty-second credentials) and a *new* `Nats-Msg-Id` (suffixed per
//! attempt, so the stream's duplicate window does not filter the retry).
//! The store arbitrates: never a second effect, always the identical
//! result. The proof is a credential until expiry: it is never logged,
//! never persisted, never part of an error message.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use uuid::Uuid;

use aioverload_events::command::{
    CommandOutcome, CommandReply, PROOF_HEADER, ProofMinter, payload_hash,
};
use aioverload_events::subject::Subject;
use aioverload_events::{EventBus, EventEnvelope, SharedResult};

use crate::commands::{
    self, CommandFile, CopyInCommand, CopyOutCommand, CreateEnvCommand, DestroyCommand, ExecCommand,
};
use crate::exec::ExecOutcome;
use crate::manifest::Manifest;
use crate::orchestrator::EnvRecord;

/// The default total wait for one command's reply.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// The default number of publications of one envelope (the first plus
/// honest republications).
const DEFAULT_ATTEMPTS: u32 = 3;

/// The production proof minter: iam's `POST /v0/command-proofs`, called
/// with the publishing principal's own credential. The proof binds to the
/// authenticated caller, the exact subject and the exact payload hash,
/// for at most sixty seconds. The proof is never logged or persisted.
pub struct IamProofMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: reqwest::Url,
    /// The publisher's credential.
    token: String,
}

impl IamProofMinter {
    /// Builds the minter for an iam API at `iam_base`, presenting `token`
    /// as the publisher's credential.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid.
    pub fn new(iam_base: &str, token: impl Into<String>) -> SharedResult<Self> {
        let mut iam_base = reqwest::Url::parse(iam_base)
            .map_err(|e| format!("the iam URL `{iam_base}` is invalid: {e}"))?;
        iam_base
            .path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .pop_if_empty();
        Ok(IamProofMinter {
            http: reqwest::Client::new(),
            iam_base,
            token: token.into(),
        })
    }
}

impl std::fmt::Debug for IamProofMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the credential never prints
        f.debug_struct("IamProofMinter")
            .field("iam_base", &self.iam_base.as_str())
            .field("token", &"(redacted)")
            .finish()
    }
}

impl ProofMinter for IamProofMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> aioverload_events::command::BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let mut url = self.iam_base.clone();
            url.path_segments_mut()
                .map_err(|_| "the iam URL has no path segments".to_string())?
                .extend(["v0", "command-proofs"]);
            let response = self
                .http
                .post(url)
                .bearer_auth(&self.token)
                .json(&serde_json::json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("the iam API is unreachable: {e}"))?;
            let status = response.status();
            let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the command proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// The reusable NATS command client of the sandbox face. Cloning is
/// cheap; the bus connection is shared.
#[derive(Clone)]
pub struct CommandClient {
    /// The bus.
    bus: EventBus,
    /// The proof minter (the IAM port).
    minter: Arc<dyn ProofMinter>,
    /// The envelope source.
    source: String,
    /// The total bounded wait for one command's reply.
    timeout: Duration,
    /// How many times one envelope is published (first try plus honest
    /// republications).
    attempts: u32,
}

impl CommandClient {
    /// A client over the bus with the given proof minter, the default
    /// source (`sandbox-client`), a 30-second bounded wait and up to
    /// three publications per envelope.
    #[must_use]
    pub fn new(bus: EventBus, minter: Arc<dyn ProofMinter>) -> Self {
        CommandClient {
            bus,
            minter,
            source: "sandbox-client".to_string(),
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
        }
    }

    /// Sets the envelope source (the calling service's name).
    #[must_use]
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = source.into();
        self
    }

    /// Sets the total bounded wait for one command's reply.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets how many times one envelope is published before the wait is
    /// declared an honest timeout.
    #[must_use]
    pub fn with_attempts(mut self, attempts: u32) -> Self {
        self.attempts = attempts.max(1);
        self
    }

    /// The one primitive: publish the envelope for `verb` on `env_id`,
    /// wait bounded for the correlated reply, and return its `Ok` value —
    /// or the service's honest error, or an honest timeout.
    async fn call(
        &self,
        verb: &str,
        env_id: Uuid,
        command_id: Uuid,
        payload: serde_json::Value,
    ) -> SharedResult<serde_json::Value> {
        let subject = aioverload_events::command::command_subject(
            commands::DOMAIN,
            commands::VERSION,
            commands::KIND,
            env_id.to_string(),
            verb,
        )?;
        let reply_subject = commands::reply_subject(env_id)?;
        let mut envelope = EventEnvelope::new(self.source.clone(), payload);
        envelope.id = command_id;
        envelope = envelope.with_correlation_id(command_id);
        let bytes = serde_json::to_vec(&envelope)
            .map_err(|e| format!("the `{verb}` command does not serialize: {e}"))?;
        let hash = payload_hash(&bytes);
        // subscribe BEFORE publishing: no reply can slip between the
        // publish and the subscription
        let mut replies = self
            .bus
            .client()
            .subscribe(reply_subject.to_string())
            .await
            .map_err(|e| format!("subscribing to `{reply_subject}` failed: {e}"))?;
        let per_attempt = (self.timeout / self.attempts).max(Duration::from_secs(1));
        for attempt in 0..self.attempts {
            // a fresh proof per publication — single-subject, short-lived —
            // and a fresh Nats-Msg-Id so the duplicate window does not
            // filter the republication; the envelope id never changes
            let proof = self.minter.mint(&subject, &hash).await?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert(PROOF_HEADER, proof.as_str());
            let message_id = if attempt == 0 {
                command_id.to_string()
            } else {
                format!("{command_id}-r{attempt}")
            };
            headers.insert(async_nats::header::NATS_MESSAGE_ID, message_id.as_str());
            self.bus
                .jetstream()
                .publish_with_headers(&subject, headers, bytes.clone())
                .await
                .map_err(|e| format!("publishing the `{verb}` command failed: {e}"))?;
            let deadline = tokio::time::Instant::now() + per_attempt;
            loop {
                let received =
                    tokio::time::timeout_at(deadline, futures::StreamExt::next(&mut replies)).await;
                let message = match received {
                    Ok(Some(message)) => message,
                    Ok(None) => {
                        return Err("the reply subscription ended unexpectedly"
                            .to_string()
                            .into());
                    }
                    Err(_elapsed) => break, // republish honestly
                };
                let Ok(envelope) =
                    serde_json::from_slice::<EventEnvelope<serde_json::Value>>(&message.payload)
                else {
                    continue; // not an envelope: not ours
                };
                if envelope.correlation_id != Some(command_id) {
                    continue; // another command's reply on this environment
                }
                let reply: CommandReply<serde_json::Value> =
                    serde_json::from_value(envelope.payload).map_err(|e| {
                        format!("the reply for command {command_id} does not parse: {e}")
                    })?;
                return match reply.outcome {
                    CommandOutcome::Ok(value) => Ok(value),
                    CommandOutcome::Err(reason) => Err(reason.into()),
                };
            }
        }
        Err(format!(
            "no reply for command {command_id} (`{subject}`) after {} publications; \
             the command may still complete — redelivering the same envelope replays \
             its recorded reply, and the audit trail names any denial",
            self.attempts
        )
        .into())
    }

    /// Creates (or gets) the environment `env_id` — the subject carries
    /// the caller-generated id, the verified publisher owns what it
    /// creates. `command_id` is the caller's idempotence key for this
    /// call.
    ///
    /// A manifest carrying a bridge spec is **refused before anything is
    /// serialized or published** (ADR-0019): the spec's env carries the
    /// deployment's secrets, and a JetStream-carried command would persist
    /// them in the stream. Secret-bearing environments are composed through
    /// the sandbox HTTP face — the documented ADR-0013 synchronous
    /// exception. Non-sensitive manifests keep this face by default.
    ///
    /// # Errors
    ///
    /// Returns the refusal for a secret-bearing manifest, the service's
    /// honest error (conflict, in-progress, failure) or an honest timeout.
    pub async fn create_env(
        &self,
        env_id: Uuid,
        command_id: Uuid,
        manifest: &Manifest,
    ) -> SharedResult<EnvRecord> {
        if manifest.carries_secrets() {
            return Err(
                "a manifest carrying a bridge spec is secret-bearing: it is never \
                        published on the NATS command face (JetStream would persist the \
                        secrets) — compose it through the sandbox HTTP face (ADR-0013's \
                        documented synchronous exception, ADR-0019)"
                    .into(),
            );
        }
        let payload = serde_json::to_value(CreateEnvCommand {
            manifest: manifest.clone(),
        })
        .map_err(|e| format!("the create command does not serialize: {e}"))?;
        let value = self.call("create", env_id, command_id, payload).await?;
        serde_json::from_value(value)
            .map_err(|e| format!("the create reply does not parse: {e}").into())
    }

    /// Executes a command in the environment's primary container, exactly
    /// once per `command_id`.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error or an honest timeout.
    pub async fn exec(
        &self,
        env_id: Uuid,
        command_id: Uuid,
        cmd: Vec<String>,
        working_dir: Option<String>,
    ) -> SharedResult<ExecOutcome> {
        let payload = serde_json::to_value(ExecCommand { cmd, working_dir })
            .map_err(|e| format!("the exec command does not serialize: {e}"))?;
        let value = self.call("exec", env_id, command_id, payload).await?;
        let decode = |field: &str| -> SharedResult<Vec<u8>> {
            BASE64
                .decode(value[field].as_str().unwrap_or_default())
                .map_err(|e| format!("the exec reply's {field} is corrupt: {e}").into())
        };
        Ok(ExecOutcome {
            exit_code: value["exit_code"]
                .as_i64()
                .ok_or("the exec reply has no exit code")? as i32,
            stdout: decode("stdout_b64")?,
            stderr: decode("stderr_b64")?,
        })
    }

    /// Copies files into the environment workspace, exactly once per
    /// `command_id`.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error or an honest timeout.
    pub async fn copy_in(
        &self,
        env_id: Uuid,
        command_id: Uuid,
        files: Vec<CommandFile>,
    ) -> SharedResult<usize> {
        let payload = serde_json::to_value(CopyInCommand { files })
            .map_err(|e| format!("the copy-in command does not serialize: {e}"))?;
        let value = self.call("copy-in", env_id, command_id, payload).await?;
        value["copied"]
            .as_u64()
            .map(|copied| copied as usize)
            .ok_or_else(|| "the copy-in reply has no count".to_string().into())
    }

    /// Reads files out of the environment workspace, exactly once per
    /// `command_id`.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error or an honest timeout.
    pub async fn copy_out(
        &self,
        env_id: Uuid,
        command_id: Uuid,
        paths: Vec<String>,
    ) -> SharedResult<Vec<CommandFile>> {
        let payload = serde_json::to_value(CopyOutCommand { paths })
            .map_err(|e| format!("the copy-out command does not serialize: {e}"))?;
        let value = self.call("copy-out", env_id, command_id, payload).await?;
        let files = value["files"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|file| CommandFile {
                path: file["path"].as_str().unwrap_or_default().to_string(),
                content_base64: file["content_b64"].as_str().unwrap_or_default().to_string(),
            })
            .collect();
        Ok(files)
    }

    /// Destroys the environment, exactly once per `command_id`; a
    /// redelivery replays the recorded success.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error (including already-gone) or an
    /// honest timeout.
    pub async fn destroy_env(&self, env_id: Uuid, command_id: Uuid) -> SharedResult<()> {
        let payload = serde_json::to_value(DestroyCommand {})
            .map_err(|e| format!("the destroy command does not serialize: {e}"))?;
        self.call("destroy", env_id, command_id, payload).await?;
        Ok(())
    }
}

impl std::fmt::Debug for CommandClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the minter holds a credential: nothing of it prints
        f.debug_struct("CommandClient")
            .field("source", &self.source)
            .field("timeout", &self.timeout)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}
