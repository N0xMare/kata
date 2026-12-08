//! Incoming events: acceptance into the event inbox and its watermark helpers.

use kata_types::error::{KataError, KataResult};
use kata_types::identity_algebra::converge_accepted_event_content;
use kata_types::primitives::ContentHash;
use rusqlite::{OptionalExtension, Transaction, params};
use ulid::Ulid;

use crate::operational::attempt_payload::finalize_attempt_delivery;
use crate::operational::{
    ATTEMPT_TERMINAL_STATES, EventAcceptance, OperationalDb, TransitionEffect, TransitionWrite,
    now_ms, record_transition,
};

impl OperationalDb {
    // -- incoming event ----------------------------------------------------

    /// Accept a CONTIGUOUS incoming attempt event: dedupe against the inbox, fold
    /// the `event_accepted` transition + attempt projection, promote the inbox slot
    /// to `accepted`, and advance the inbox watermark — all atomically.
    ///
    /// # Invariant
    ///
    /// Acceptance folds own `event_inbox.accepted = 1` and its watermark. The
    /// arrival gate (`buffer_worker_failure`) only buffers. Worker failures use [`Self::adjudicate_worker_failure`] instead,
    /// because their policy resolution and effect disposition must commit here
    /// too, not after a prematurely accepted failed state.
    ///
    /// # Failure
    ///
    /// - A redelivery of `(stream, seq)` with the SAME digest is an idempotent
    ///   [`EventAcceptance::IdempotentAck`].
    /// - A redelivery with a DIFFERENT digest is a
    ///   [`KataError::Validation`] carrying the identity-algebra divergence —
    ///   including when the slot is a BUFFERED row being promoted (promote
    ///   converges digests; it never adopts conflicting content).
    /// - A non-contiguous `event_seq` (a gap above the watermark) is refused;
    ///   a worker input stream carries exactly one slot.
    ///
    /// A fixture door: production reaches the same fold,
    /// `accept_incoming_event_in_tx`, only through `accept_worker_completion_with`,
    /// and this door lets a cell drive that fold with any stream, sequence and
    /// resulting state.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn accept_incoming_event(
        &self,
        execution_id: Ulid,
        attempt_id: Ulid,
        stream_id: &[u8],
        event_seq: i64,
        event_digest: ContentHash,
        resulting_state: &str,
        payload_json: &[u8],
    ) -> KataResult<EventAcceptance> {
        self.in_writer_txn(|tx| {
            Self::accept_incoming_event_in_tx(
                tx,
                execution_id,
                attempt_id,
                stream_id,
                event_seq,
                event_digest,
                resulting_state,
                payload_json,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::operational) fn accept_incoming_event_in_tx(
        tx: &Transaction<'_>,
        execution_id: Ulid,
        attempt_id: Ulid,
        stream_id: &[u8],
        event_seq: i64,
        event_digest: ContentHash,
        resulting_state: &str,
        payload_json: &[u8],
    ) -> KataResult<EventAcceptance> {
        let watermark = inbox_watermark(tx, stream_id)?;
        // Already-accepted region: this is a redelivery — dedupe, never fold.
        if event_seq <= watermark {
            return dedupe_accepted_event(tx, stream_id, event_seq, event_digest);
        }
        // Contiguity precondition: the raw accept advances exactly one slot.
        if event_seq != watermark + 1 {
            return Err(KataError::Validation(format!(
                "operational.db accept_incoming_event refuses a non-contiguous event: \
                     stream watermark is {watermark} but event seq is {event_seq}"
            )));
        }
        // Converge BEFORE folding: a buffered slot whose digest disagrees with
        // the presented one refuses without reserving a sequence.
        promote_event_slot(
            tx,
            execution_id,
            stream_id,
            event_seq,
            event_digest,
            payload_json,
        )?;
        let seq = record_transition(
            tx,
            &TransitionWrite {
                execution_id,
                kind: "event_accepted",
                // The inbox fold IS the ATTEMPT lifecycle advance for a worker
                // terminal frame: `state` here is an attempt-lifecycle state
                // from the vocabulary `attempt_projection.state` stamps,
                // not effect bookkeeping. It is attempt-scoped, so it can never
                // reach the EXECUTION lifecycle projection — and the CHECK
                // enforces it rather than the doc merely asking, which also refuses
                // a frame KIND (`progress`, `produced`) folded into the lifecycle
                // projection, the same axis defect one scope down.
                //
                // The attempt's `(stage_id, attempt_ordinal)` are RESOLVED from
                // its row here, never derived from the assignment's `stage_name` or
                // from its re-run counter.
                effect: TransitionEffect::Attempt {
                    attempt_id,
                    state: resulting_state,
                },
                payload_json,
                idempotency_key: None,
            },
        )?;
        advance_inbox_watermark(tx, execution_id, stream_id, event_seq)?;
        if ATTEMPT_TERMINAL_STATES.contains(&resulting_state) {
            tx.execute(
                    "UPDATE attempts SET finished_at_ms=(SELECT recorded_at_ms FROM transitions WHERE seq=?1)
                      WHERE attempt_id=?2",
                    params![seq, attempt_id.to_bytes().as_slice()],
                ).map_err(|error| KataError::Storage(format!("stamp accepted terminal timing: {error}")))?;
        }
        finalize_attempt_delivery(tx, seq, attempt_id)?;
        Ok(EventAcceptance::Accepted { seq })
    }
}

/// The contiguous accepted-prefix watermark for a stream (0 when none accepted).
pub(in crate::operational) fn inbox_watermark(
    tx: &Transaction<'_>,
    stream_id: &[u8],
) -> KataResult<i64> {
    tx.query_row(
        "SELECT accepted_through_seq FROM event_inbox_watermark WHERE stream_id = ?1",
        params![stream_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| KataError::Storage(format!("read inbox watermark: {error}")))
    .map(Option::unwrap_or_default)
}

/// Dedupe a redelivered event in the already-accepted region: same digest is an
/// idempotent ACK, a different digest is an identity-algebra divergence refusal.
pub(in crate::operational) fn dedupe_accepted_event(
    tx: &Transaction<'_>,
    stream_id: &[u8],
    event_seq: i64,
    event_digest: ContentHash,
) -> KataResult<EventAcceptance> {
    let stored = stored_event_digest(tx, stream_id, event_seq)?.ok_or_else(|| {
        KataError::Storage(format!(
            "operational.db inbox watermark claims event seq {event_seq} accepted but no row exists"
        ))
    })?;
    converge_accepted_event_content(Some(stored), Some(event_digest))
        .map(|_| EventAcceptance::IdempotentAck)
        .map_err(|divergence| KataError::Validation(divergence.to_string()))
}

/// Promote the `(stream, seq)` slot to `accepted = 1`, CONVERGING digests first.
///
/// A buffered row keeps its stored digest and payload: promotion never adopts
/// conflicting content, it refuses. A slot with no row yet (the fold running
/// without a prior arrival-gate offer) is inserted already accepted.
pub(in crate::operational) fn promote_event_slot(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    stream_id: &[u8],
    event_seq: i64,
    event_digest: ContentHash,
    payload_json: &[u8],
) -> KataResult<()> {
    if let Some(stored) = stored_event_digest(tx, stream_id, event_seq)? {
        converge_accepted_event_content(Some(stored), Some(event_digest))
            .map_err(|divergence| KataError::Validation(divergence.to_string()))?;
        // `execution_id` is deliberately NOT re-written on promotion. The gate
        // wrote it when the slot was buffered, promotion never adopts conflicting
        // CONTENT, and the scope is content — a slot that arrived under one
        // execution and is promoted under another is a caller defect, not a value
        // to reconcile. Leaving it alone means the FK still names the execution
        // that owns the row rather than the last one to touch it.
        tx.execute(
            "UPDATE event_inbox SET accepted = 1 WHERE stream_id = ?1 AND event_seq = ?2",
            params![stream_id, event_seq],
        )
        .map_err(|error| KataError::Storage(format!("promote buffered event: {error}")))?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO event_inbox
             (stream_id, event_seq, execution_id, event_digest, accepted, payload_json,
              received_at_ms)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
        params![
            stream_id,
            event_seq,
            execution_id.to_bytes().as_ref(),
            event_digest.as_bytes(),
            payload_json,
            now_ms()
        ],
    )
    .map_err(|error| KataError::Storage(format!("insert accepted event: {error}")))?;
    Ok(())
}

/// The stored content digest of an inbox slot, if the slot exists.
pub(in crate::operational) fn stored_event_digest(
    tx: &Transaction<'_>,
    stream_id: &[u8],
    event_seq: i64,
) -> KataResult<Option<ContentHash>> {
    let stored: Option<Vec<u8>> = tx
        .query_row(
            "SELECT event_digest FROM event_inbox WHERE stream_id = ?1 AND event_seq = ?2",
            params![stream_id, event_seq],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read inbox slot: {error}")))?;
    stored
        .map(|bytes| content_hash_from_bytes(&bytes))
        .transpose()
}

/// Advance the inbox contiguous-prefix watermark for a stream.
///
/// The `DO UPDATE` sets ONLY the sequence: `execution_id` is written once, by the
/// INSERT that created the row, and is never moved afterwards. It is the stream's
/// retention scope, and a stream cannot change execution — its key is derived from
/// an attempt, which belongs to exactly one.
pub(in crate::operational) fn advance_inbox_watermark(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    stream_id: &[u8],
    through_seq: i64,
) -> KataResult<()> {
    tx.execute(
        "INSERT INTO event_inbox_watermark (stream_id, execution_id, accepted_through_seq)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(stream_id) DO UPDATE SET accepted_through_seq = excluded.accepted_through_seq
          WHERE excluded.accepted_through_seq > event_inbox_watermark.accepted_through_seq",
        params![stream_id, execution_id.to_bytes().as_ref(), through_seq],
    )
    .map_err(|error| KataError::Storage(format!("advance inbox watermark: {error}")))?;
    Ok(())
}

/// Decode a 32-byte stored digest into a [`ContentHash`].
fn content_hash_from_bytes(bytes: &[u8]) -> KataResult<ContentHash> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        KataError::Storage(format!(
            "operational.db stored event digest must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(ContentHash::new(array))
}
