//! Signed webhook and cron trigger ingress.
//!
//! An external event — a signed GitHub delivery, or a cron slot coming due —
//! admits a workflow through the SAME checked `SourceBundle` admission every
//! `POST /api/v1/executions` takes (`rest::workflows::create_execution`: the
//! confined eval-child compile, then `submit_execution_program_with_inputs`).
//! This module adds no compile site and no submit path of its own; what it adds
//! is in front of that seam:
//!
//! * [`github`] — HMAC-SHA256 `X-Hub-Signature-256` verification over the raw
//!   bytes, delivery-id validation, and the typed event parser;
//! * [`trigger`] — the registered rules that map an event onto a pinned bundle
//!   and its invocation params;
//! * [`store`] — `webhooks.db`, whose `webhook_deliveries` claim makes every
//!   `(delivery, trigger)` admit at most once, however often GitHub redelivers
//!   or a cron sweep repeats;
//! * [`cron`] — the 5-field UTC cron bridge onto the same ledger;
//! * [`reporter`] — the ADR 0002 decision 4 observer-first marked PR comment
//!   and Check Run per admitted execution.
//!
//! The operator and security contract is `docs/dev/webhooks.md`.

pub mod cron;
pub mod github;
pub(crate) mod ingress;
pub mod reporter;
pub mod store;
pub mod trigger;

use std::path::PathBuf;

pub use github::WebhookSecret;
pub use ingress::{CronFire, SweepReport, spawn_sweeper, sweep};
pub use reporter::{GitHubReporter, GitHubReporterConfig};
pub use store::{PutTrigger, WebhookStore};
pub use trigger::{TriggerRule, ValidatedTrigger};

/// Cut `text` to at most `max_bytes`, at the last character boundary at or
/// before it. `String::truncate` at a raw byte index panics inside a multi-byte
/// character, and the texts cut here (execution errors, GitHub error bodies) are
/// arbitrary UTF-8.
pub(crate) fn truncate_on_char_boundary(text: &mut String, max_bytes: usize) {
    let cut = text.floor_char_boundary(max_bytes);
    text.truncate(cut);
}

/// A webhook-subsystem failure, classed by what the caller should do.
#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    /// The subsystem is misconfigured (state path, schema version, reporter).
    #[error("webhook configuration: {0}")]
    Config(String),
    /// A request (trigger definition) is refused.
    #[error("{0}")]
    Invalid(String),
    /// The request conflicts with recorded state.
    #[error("{0}")]
    Conflict(String),
    /// `webhooks.db` failed.
    #[error("webhook store: {0}")]
    Storage(String),
}

/// How the webhook subsystem is wired on this main.
#[derive(Debug)]
pub struct WebhookConfig {
    /// The directory holding `webhooks.db` (created owner-only when absent).
    pub state_dir: PathBuf,
    /// The GitHub hook's shared secret. `None`: `POST /api/v1/webhooks/github`
    /// refuses every delivery `503` (fail closed); cron triggers still fire.
    pub github_secret: Option<WebhookSecret>,
    /// Where admitted executions are reported. `None`: no reports.
    pub reporter: Option<GitHubReporterConfig>,
}

/// The webhook subsystem: its secret, store and reporter.
#[derive(Debug)]
pub struct WebhookService {
    secret: Option<WebhookSecret>,
    store: WebhookStore,
    reporter: Option<GitHubReporter>,
    /// Serialises report reconciliation process-wide: the observer's "absent"
    /// answer is only sound if no other reconciler can write between it and
    /// the `POST` it licenses.
    report_lock: tokio::sync::Mutex<()>,
}

impl WebhookService {
    /// Open the subsystem.
    ///
    /// # Errors
    ///
    /// [`WebhookError::Config`] for a refused state path or schema version, or
    /// a reporter configuration [`GitHubReporter::new`] refuses.
    pub fn open(config: WebhookConfig) -> Result<Self, WebhookError> {
        let store = WebhookStore::open(&config.state_dir)?;
        let reporter = config
            .reporter
            .map(GitHubReporter::new)
            .transpose()
            .map_err(|e| WebhookError::Config(e.to_string()))?;
        Ok(Self {
            secret: config.github_secret,
            store,
            reporter,
            report_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// The state store.
    #[must_use]
    pub fn store(&self) -> &WebhookStore {
        &self.store
    }

    pub(crate) fn secret(&self) -> Option<&WebhookSecret> {
        self.secret.as_ref()
    }

    pub(crate) fn reporter(&self) -> Option<&GitHubReporter> {
        self.reporter.as_ref()
    }

    pub(crate) fn report_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.report_lock
    }

    /// Validate and register `rule`.
    ///
    /// # Errors
    ///
    /// [`WebhookError::Invalid`] for a rule [`TriggerRule::validate`] refuses,
    /// [`WebhookError::Conflict`] when a different rule holds its id.
    pub fn register_trigger(&self, rule: &TriggerRule) -> Result<PutTrigger, WebhookError> {
        rule.validate().map_err(WebhookError::Invalid)?;
        self.store.put_trigger(rule)
    }

    /// Every registered rule, validated.
    ///
    /// # Errors
    ///
    /// A store failure, or a stored rule this build no longer accepts.
    pub fn triggers(&self) -> Result<Vec<ValidatedTrigger>, WebhookError> {
        self.store
            .triggers()?
            .iter()
            .map(|rule| {
                rule.validate().map_err(|e| {
                    WebhookError::Storage(format!("stored trigger {:?} is invalid: {e}", rule.id))
                })
            })
            .collect()
    }

    /// Unregister trigger `id`; `false` when none was registered.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn remove_trigger(&self, id: &str) -> Result<bool, WebhookError> {
        self.store.remove_trigger(id)
    }
}
