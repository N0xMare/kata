//! The worker's side of the node's [`NodeIntakeJournal`] (ADR 0003 §4).
//!
//! A remote node journals every attempt it admits, in its own SQLite file, BEFORE
//! anything about the attempt becomes durable anywhere else: ACCEPTED before the
//! worker's start checkpoint, STARTED right before the stage's process is assigned.
//! After a crash, the next incarnation's `NodeHello` reports each journaled attempt
//! as a `PriorOpenAttempt`, and the control plane settles it. Entries are never
//! deleted when an attempt completes mid-incarnation — only a verified
//! `ControlWelcome` for a fresh `Hello` prunes what it settled
//! ([`NodeIntakeJournal::prune_before`]).
//!
//! Every journal write is a synchronous SQLite transaction, so it runs on the
//! blocking pool, and its clock is `CLOCK_BOOTTIME` — the clock the lease is in.

use std::sync::Arc;

use kata_node_session::NodeIntakeJournal;
use kata_types::error::{KataError, KataResult};

/// The journal and the node incarnation every attempt this session admits is
/// recorded under.
#[derive(Clone, Debug)]
pub struct NodeIntakeContext {
    journal: Arc<NodeIntakeJournal>,
    incarnation: u64,
    generation: u64,
}

impl NodeIntakeContext {
    #[must_use]
    pub fn new(journal: Arc<NodeIntakeJournal>, incarnation: u64, generation: u64) -> Self {
        Self {
            journal,
            incarnation,
            generation,
        }
    }

    /// Journal `attempt_id` ACCEPTED under this incarnation. Fail-closed: a negative
    /// lease epoch, or a journal that cannot be written, is an error the caller must
    /// refuse the attempt on.
    pub async fn record_accepted(
        &self,
        attempt_id: ulid::Ulid,
        lease_epoch: i64,
    ) -> KataResult<()> {
        let attempt = self.for_attempt(attempt_id, lease_epoch)?;
        spawn_journal_write(move || {
            attempt.journal.record_accepted(
                &attempt.attempt_id,
                attempt.incarnation,
                attempt.generation,
                attempt.lease_epoch,
                kata_node_session::boottime_ms(),
            )
        })
        .await
    }

    /// The handle a stage driver marks `attempt_id` STARTED through.
    pub fn for_attempt(
        &self,
        attempt_id: ulid::Ulid,
        lease_epoch: i64,
    ) -> KataResult<AttemptIntake> {
        let lease_epoch = u64::try_from(lease_epoch).map_err(|_| {
            KataError::Protocol(format!(
                "node intake: attempt {attempt_id} carries a negative lease epoch \
                 ({lease_epoch}); refusing it rather than journaling a lease no control \
                 plane granted"
            ))
        })?;
        Ok(AttemptIntake {
            journal: Arc::clone(&self.journal),
            attempt_id: attempt_id.to_string(),
            incarnation: self.incarnation,
            generation: self.generation,
            lease_epoch,
        })
    }
}

/// One admitted attempt's journal entry, as a stage driver marks it STARTED.
#[derive(Clone, Debug)]
pub struct AttemptIntake {
    journal: Arc<NodeIntakeJournal>,
    /// The attempt's ULID string — exactly `PriorOpenAttempt::attempt_id`.
    attempt_id: String,
    incarnation: u64,
    generation: u64,
    lease_epoch: u64,
}

impl AttemptIntake {
    /// Journal this attempt STARTED: called right before its stage is assigned to a
    /// process, never before a pre-container refusal.
    pub async fn record_started(&self) -> KataResult<()> {
        let attempt = self.clone();
        spawn_journal_write(move || {
            attempt.journal.record_started(
                &attempt.attempt_id,
                attempt.incarnation,
                attempt.generation,
                attempt.lease_epoch,
                kata_node_session::boottime_ms(),
            )
        })
        .await
    }

    /// The attempt's ULID string as journaled.
    #[must_use]
    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
}

async fn spawn_journal_write<F>(write: F) -> KataResult<()>
where
    F: FnOnce() -> Result<(), kata_node_session::SessionError> + Send + 'static,
{
    tokio::task::spawn_blocking(write)
        .await
        .map_err(|join| {
            KataError::Protocol(format!("node intake: journal write task failed: {join}"))
        })?
        .map_err(|error| {
            KataError::Protocol(format!("node intake: journal write refused: {error}"))
        })
}
