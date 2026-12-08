//! The bounded in-RAM progress ring an operator's `observe` reads.
//!
//! Process-local and observational, like every other surface on
//! [`InFlightLedger`]: a restart forgets it, and nothing durable reads it. Each
//! tracked attempt keeps its latest byte offset and drop count plus at most
//! [`LIVE_PROGRESS_RING_CAPACITY`] previews of at most
//! [`LIVE_PROGRESS_PREVIEW_MAX_BYTES`] bytes each; at most
//! [`MAX_TRACKED_PROGRESS_ATTEMPTS`] attempts are tracked at once — a hard cap:
//! admitting a new attempt (evict-then-insert) is serialised under one lock,
//! while a frame for an attempt already tracked updates its ring without it.
//! An attempt's entry is dropped when a terminal ledger event for it commits. A
//! progress frame that arrives AFTER that commit (a late frame racing the
//! terminal event) re-admits the attempt; nothing drops it again but eviction,
//! so such stale entries are bounded by the cap and read only by an `observe`
//! that asks for that attempt, which a terminal execution never does.

use std::collections::VecDeque;

use ulid::Ulid;

use super::{InFlightLedger, ProgressEvent};

/// Previews kept per attempt; the oldest is evicted first.
pub const LIVE_PROGRESS_RING_CAPACITY: usize = 5;
/// Byte bound on one kept preview, cut on a UTF-8 character boundary.
pub const LIVE_PROGRESS_PREVIEW_MAX_BYTES: usize = 512;
/// Attempts tracked at once; a new attempt past the cap evicts the attempt whose
/// latest frame is oldest.
pub const MAX_TRACKED_PROGRESS_ATTEMPTS: usize = 1024;

/// One attempt's progress ring.
#[derive(Debug, Default)]
pub(super) struct AttemptProgressBuffer {
    byte_offset: u64,
    dropped: u64,
    last_event_at_ms: u64,
    previews: VecDeque<String>,
}

impl AttemptProgressBuffer {
    /// Fold one frame in; a frame behind the highest offset seen is ignored.
    fn fold(&mut self, event: &ProgressEvent) {
        if event.byte_offset < self.byte_offset {
            return;
        }
        self.byte_offset = event.byte_offset;
        self.dropped = event.dropped;
        self.last_event_at_ms = event.at_ms;
        if !event.preview.is_empty() {
            self.previews.push_back(truncate_preview(&event.preview));
            while self.previews.len() > LIVE_PROGRESS_RING_CAPACITY {
                self.previews.pop_front();
            }
        }
    }
}

/// A copy of one attempt's progress ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProgressSnapshot {
    /// Highest byte offset seen.
    pub byte_offset: u64,
    /// The worker's cumulative drop count, as of the latest frame.
    pub dropped: u64,
    /// The latest frame's emission time, unix millis.
    pub last_event_at_ms: u64,
    /// The kept previews, oldest first.
    pub recent_previews: Vec<String>,
}

/// `preview` cut to at most [`LIVE_PROGRESS_PREVIEW_MAX_BYTES`] bytes on a
/// character boundary.
fn truncate_preview(preview: &str) -> String {
    if preview.len() <= LIVE_PROGRESS_PREVIEW_MAX_BYTES {
        return preview.to_owned();
    }
    let mut end = LIVE_PROGRESS_PREVIEW_MAX_BYTES;
    while !preview.is_char_boundary(end) {
        end -= 1;
    }
    preview[..end].to_owned()
}

impl InFlightLedger {
    /// Fold one progress frame into its attempt's ring, admitting the attempt
    /// (and evicting the attempt whose latest frame is oldest, at the cap) when
    /// it is not yet tracked.
    pub(super) fn record_live_progress(&self, event: &ProgressEvent) {
        if let Some(mut buf) = self.live_progress.get_mut(&event.assignment_id) {
            buf.fold(event);
            return;
        }
        // Every insert of a new key happens under this lock, so the length
        // checked here cannot grow before this insert lands: the cap is hard.
        let _admission = self.live_progress_admission.lock();
        if self.live_progress.len() >= MAX_TRACKED_PROGRESS_ATTEMPTS
            && !self.live_progress.contains_key(&event.assignment_id)
        {
            let oldest = self
                .live_progress
                .iter()
                .min_by_key(|entry| entry.value().last_event_at_ms)
                .map(|entry| *entry.key());
            if let Some(oldest) = oldest {
                self.live_progress.remove(&oldest);
            }
        }
        self.live_progress
            .entry(event.assignment_id)
            .or_default()
            .fold(event);
    }

    /// A copy of `attempt_id`'s progress ring, when a frame for it has arrived
    /// since this process started and no terminal event for it has committed.
    #[must_use]
    pub fn live_progress_snapshot(&self, attempt_id: Ulid) -> Option<LiveProgressSnapshot> {
        self.live_progress
            .get(&attempt_id)
            .map(|buf| LiveProgressSnapshot {
                byte_offset: buf.byte_offset,
                dropped: buf.dropped,
                last_event_at_ms: buf.last_event_at_ms,
                recent_previews: buf.previews.iter().cloned().collect(),
            })
    }
}

#[cfg(test)]
mod tests {
    use smol_str::SmolStr;

    use super::*;
    use crate::operational::delivery::{DeliveryDisposition, DeliveryFrame};
    use kata_types::event::Event;
    use kata_types::ledger::{AssignmentStatus, LedgerEventV1, LedgerLogEvent};

    fn frame(attempt: Ulid, byte_offset: u64, at_ms: u64, preview: &str) -> ProgressEvent {
        ProgressEvent {
            execution_id: Ulid::nil(),
            assignment_id: attempt,
            stage_name: SmolStr::new("stage"),
            byte_offset,
            preview: preview.to_owned(),
            dropped: 0,
            at_ms,
        }
    }

    fn delivery(
        source_seq: i64,
        attempt: Ulid,
        new_status: AssignmentStatus,
    ) -> DeliveryDisposition {
        DeliveryDisposition::Publish(DeliveryFrame {
            source_seq,
            execution_id: Ulid::nil(),
            event: Event {
                timestamp: chrono::Utc::now(),
                sequence: 0,
                payload: serde_json::to_value(LedgerLogEvent::V1(Box::new(LedgerEventV1 {
                    execution_id: Ulid::nil(),
                    assignment_id: attempt,
                    stage_name: SmolStr::new("stage"),
                    new_status,
                    output: None,
                    started_at_ms: None,
                    last_checkpoint: None,
                    terminal_charge: None,
                })))
                .unwrap(),
            },
        })
    }

    #[test]
    fn the_ring_keeps_the_newest_five_previews_in_order() {
        let ledger = InFlightLedger::in_memory();
        let attempt = Ulid::new();
        for n in 0..8_u64 {
            ledger.emit_progress(frame(attempt, n * 10, 100 + n, &format!("p{n}")));
        }
        let snap = ledger.live_progress_snapshot(attempt).unwrap();
        assert_eq!(snap.recent_previews, ["p3", "p4", "p5", "p6", "p7"]);
        assert_eq!(snap.byte_offset, 70);
        assert_eq!(snap.last_event_at_ms, 107);
    }

    #[test]
    fn an_empty_preview_advances_the_offset_without_a_ring_entry() {
        let ledger = InFlightLedger::in_memory();
        let attempt = Ulid::new();
        ledger.emit_progress(frame(attempt, 5, 1, "first"));
        let mut quiet = frame(attempt, 9, 2, "");
        quiet.dropped = 3;
        ledger.emit_progress(quiet);
        let snap = ledger.live_progress_snapshot(attempt).unwrap();
        assert_eq!(snap.recent_previews, ["first"]);
        assert_eq!(
            (snap.byte_offset, snap.dropped, snap.last_event_at_ms),
            (9, 3, 2)
        );
    }

    #[test]
    fn a_long_preview_is_cut_to_512_bytes_on_a_char_boundary() {
        let ledger = InFlightLedger::in_memory();
        let attempt = Ulid::new();
        // 511 ASCII bytes then a 3-byte char straddling the 512-byte bound.
        let preview = format!("{}€tail", "a".repeat(511));
        ledger.emit_progress(frame(attempt, 1, 1, &preview));
        let kept = &ledger
            .live_progress_snapshot(attempt)
            .unwrap()
            .recent_previews[0];
        assert_eq!(kept.len(), 511);
        assert_eq!(kept.as_str(), "a".repeat(511));

        let exact = "é".repeat(256); // exactly 512 bytes
        ledger.emit_progress(frame(attempt, 2, 2, &exact));
        let kept = &ledger
            .live_progress_snapshot(attempt)
            .unwrap()
            .recent_previews[1];
        assert_eq!(kept, &exact);

        let over = "é".repeat(300);
        ledger.emit_progress(frame(attempt, 3, 3, &over));
        let kept = &ledger
            .live_progress_snapshot(attempt)
            .unwrap()
            .recent_previews[2];
        assert_eq!(kept.len(), LIVE_PROGRESS_PREVIEW_MAX_BYTES);
        assert_eq!(kept, &"é".repeat(256));
    }

    #[test]
    fn an_out_of_order_frame_is_ignored() {
        let ledger = InFlightLedger::in_memory();
        let attempt = Ulid::new();
        ledger.emit_progress(frame(attempt, 100, 10, "new"));
        ledger.emit_progress(frame(attempt, 50, 20, "stale"));
        let snap = ledger.live_progress_snapshot(attempt).unwrap();
        assert_eq!(snap.byte_offset, 100);
        assert_eq!(snap.last_event_at_ms, 10);
        assert_eq!(snap.recent_previews, ["new"]);
    }

    #[test]
    fn a_terminal_ledger_event_drops_the_attempts_ring() {
        let ledger = InFlightLedger::in_memory();
        let running = Ulid::new();
        let finished = Ulid::new();
        ledger.emit_progress(frame(running, 1, 1, "r"));
        ledger.emit_progress(frame(finished, 1, 1, "f"));
        ledger
            .commit_delivery_batch(&[delivery(
                1,
                running,
                AssignmentStatus::Running {
                    worker_id: SmolStr::new("w"),
                },
            )])
            .unwrap();
        assert!(ledger.live_progress_snapshot(running).is_some());
        ledger
            .commit_delivery_batch(&[delivery(
                2,
                finished,
                AssignmentStatus::Completed { worker_id: None },
            )])
            .unwrap();
        assert!(ledger.live_progress_snapshot(finished).is_none());
        assert!(ledger.live_progress_snapshot(running).is_some());
    }

    #[test]
    fn tracking_is_capped_at_1024_attempts_evicting_the_stalest() {
        let ledger = InFlightLedger::in_memory();
        let attempts: Vec<Ulid> = (0..MAX_TRACKED_PROGRESS_ATTEMPTS)
            .map(|_| Ulid::new())
            .collect();
        for (n, attempt) in attempts.iter().enumerate() {
            // attempts[7] is the stalest.
            let at_ms = if n == 7 { 1 } else { 1_000 + n as u64 };
            ledger.emit_progress(frame(*attempt, 1, at_ms, "x"));
        }
        assert_eq!(ledger.live_progress.len(), MAX_TRACKED_PROGRESS_ATTEMPTS);
        // A tracked attempt's frame never evicts.
        ledger.emit_progress(frame(attempts[0], 2, 5_000, "y"));
        assert_eq!(ledger.live_progress.len(), MAX_TRACKED_PROGRESS_ATTEMPTS);
        assert!(ledger.live_progress_snapshot(attempts[7]).is_some());

        let newcomer = Ulid::new();
        ledger.emit_progress(frame(newcomer, 1, 6_000, "z"));
        assert_eq!(ledger.live_progress.len(), MAX_TRACKED_PROGRESS_ATTEMPTS);
        assert!(ledger.live_progress_snapshot(newcomer).is_some());
        assert!(ledger.live_progress_snapshot(attempts[7]).is_none());
    }

    #[test]
    fn concurrent_new_attempts_never_push_tracking_past_the_cap() {
        let ledger = InFlightLedger::in_memory();
        for n in 0..MAX_TRACKED_PROGRESS_ATTEMPTS as u64 {
            ledger.emit_progress(frame(Ulid::new(), 1, n, "seed"));
        }
        std::thread::scope(|scope| {
            for thread in 0..8_u64 {
                let ledger = &ledger;
                scope.spawn(move || {
                    for n in 0..200_u64 {
                        ledger.emit_progress(frame(
                            Ulid::new(),
                            1,
                            10_000 + thread * 1_000 + n,
                            "new",
                        ));
                        // `DashMap::len()` sums shard counts one shard at a time without
                        // a global lock, so an unlocked reader can observe both an evicted
                        // key in an earlier shard and its replacement in a later shard
                        // (`cap + 1`) even though true cardinality never exceeds the cap.
                        let _admission = ledger.live_progress_admission.lock();
                        assert!(ledger.live_progress.len() <= MAX_TRACKED_PROGRESS_ATTEMPTS);
                    }
                });
            }
        });
        assert_eq!(ledger.live_progress.len(), MAX_TRACKED_PROGRESS_ATTEMPTS);
    }

    #[test]
    fn a_late_frame_after_the_terminal_event_re_admits_its_attempt() {
        let ledger = InFlightLedger::in_memory();
        let attempt = Ulid::new();
        ledger.emit_progress(frame(attempt, 1, 1, "before"));
        ledger
            .commit_delivery_batch(&[delivery(
                1,
                attempt,
                AssignmentStatus::Completed { worker_id: None },
            )])
            .unwrap();
        assert!(ledger.live_progress_snapshot(attempt).is_none());
        // The documented, cap-bounded residue: a late frame re-admits it.
        ledger.emit_progress(frame(attempt, 2, 2, "late"));
        let snap = ledger.live_progress_snapshot(attempt).unwrap();
        assert_eq!(snap.recent_previews, ["late"]);
    }
}
