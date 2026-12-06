//! `CLOCK_BOOTTIME` monotonic clock and ADR 0003 §4 lease/settlement math.
//!
//! Why `CLOCK_BOOTTIME` instead of `CLOCK_MONOTONIC` or wall-clock `SystemTime`:
//! * Immune to NTP / operator wall-clock jumps.
//! * Continues ticking across host suspend (`CLOCK_MONOTONIC` pauses on
//!   suspend), closing `capsule_timing`'s suspend loophole (ADR 0003 §4).
//!
//! # Lease invariants (ADR 0003 §4)
//!
//! * Node renews every `T_renew = 5 s` (`LEASE_RENEW_INTERVAL_MS`).
//! * On each renewal sent at node boottime `t_send`, a granted renewal extends
//!   the node's local lease deadline to `D = t_send + L` (`L = 20 s`).
//! * `kata-control` records `t_recv` (its own `CLOCK_BOOTTIME`) when granting
//!   the renewal, and settles a silent node's attempts ONLY after:
//!   `t_recv + L * (1 + ρ) + K + slack` where `ρ = 10⁻³` (`CLOCK_DRIFT_PPM`).
//! * Because `t_send <= t_recv` in real time, every capsule's provider-side
//!   `cgroup.kill` fires at `D` strictly BEFORE `kata-control` settles,
//!   regardless of clock offset between the two hosts.

use rustix::time::{ClockId, clock_gettime};

/// Node-wide lease renewal cadence (`T_renew = 5 s`).
pub const LEASE_RENEW_INTERVAL_MS: u64 = 5_000;

/// Node-wide lease TTL (`L = 20 s`).
pub const LEASE_TTL_MS: u64 = 20_000;

/// Maximum bounded clock drift (`ρ = 10⁻³` = 1,000 parts per million).
pub const CLOCK_DRIFT_PPM: u64 = 1_000;

/// Provider-side `CLOCK_BOOTTIME` check cadence (`WATCH_INTERVAL = 50 ms`).
pub const PROVIDER_WATCH_INTERVAL_MS: u64 = 50;

const NS_PER_MS: u64 = 1_000_000;

/// Current host `CLOCK_BOOTTIME` in nanoseconds (monotonic, ticks through suspend).
#[must_use]
pub fn boottime_ns() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec.max(0)).unwrap_or(0);
    let nsec = u64::try_from(ts.tv_nsec.max(0)).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nsec)
}

/// Current host `CLOCK_BOOTTIME` in milliseconds.
#[must_use]
pub fn boottime_ms() -> u64 {
    boottime_ns() / NS_PER_MS
}

/// Host kernel boot UUID from `/proc/sys/kernel/random/boot_id` on Linux.
#[must_use]
pub fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Node-side lease deadline tracker anchored on the node's own `CLOCK_BOOTTIME`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeLeaseWindow {
    lease_ttl_ms: u64,
    /// Current monotonic deadline `D = t_send + L` in node `CLOCK_BOOTTIME` ns.
    deadline_ns: u64,
}

impl NodeLeaseWindow {
    /// Initialize a node lease window from the `Hello`/`Resume` send timestamp.
    #[must_use]
    pub const fn new(t_send_ns: u64, lease_ttl_ms: u64) -> Self {
        Self {
            lease_ttl_ms,
            deadline_ns: t_send_ns.saturating_add(lease_ttl_ms.saturating_mul(NS_PER_MS)),
        }
    }

    /// Advance the lease deadline upon receiving a grant for a renewal sent at
    /// `t_send_ns`. Never moves the deadline backwards.
    pub fn advance_from_grant(&mut self, t_send_ns: u64, granted_ttl_ms: u64) -> u64 {
        let ttl = if granted_ttl_ms == 0 {
            self.lease_ttl_ms
        } else {
            granted_ttl_ms
        };
        let candidate = t_send_ns.saturating_add(ttl.saturating_mul(NS_PER_MS));
        if candidate > self.deadline_ns {
            self.deadline_ns = candidate;
        }
        self.deadline_ns
    }

    /// Current `D` in node `CLOCK_BOOTTIME` nanoseconds (sent to provider via
    /// `AssignStage::lease_until_boottime_ns` / `SupervisorFrame::LeaseUntil`).
    #[must_use]
    pub const fn deadline_ns(&self) -> u64 {
        self.deadline_ns
    }

    /// Whether the lease has expired at `now_ns` (`now_ns >= D`).
    #[must_use]
    pub const fn is_expired(&self, now_ns: u64) -> bool {
        now_ns >= self.deadline_ns
    }

    /// Remaining nanoseconds until `D`, or `0` if expired.
    #[must_use]
    pub const fn remaining_ns(&self, now_ns: u64) -> u64 {
        self.deadline_ns.saturating_sub(now_ns)
    }
}

/// Control-plane lease tracker anchored on `kata-control`'s own `CLOCK_BOOTTIME`.
///
/// Computes the settlement threshold `t_recv + L * (1 + ρ) + K + slack` so a
/// silent node's attempts are never settled while a live capsule can still run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlLeaseTracker {
    lease_ttl_ms: u64,
    kill_bound_ms: u64,
    slack_ms: u64,
    last_grant_recv_ns: u64,
    lapsed: bool,
}

impl ControlLeaseTracker {
    /// Start tracking a node from the moment `kata-control` received its
    /// `Hello`/`Resume` or initial grant (`t_recv_ns` in control `CLOCK_BOOTTIME`).
    #[must_use]
    pub const fn new(t_recv_ns: u64, lease_ttl_ms: u64, kill_bound_ms: u64, slack_ms: u64) -> Self {
        Self {
            lease_ttl_ms,
            kill_bound_ms,
            slack_ms,
            last_grant_recv_ns: t_recv_ns,
            lapsed: false,
        }
    }

    /// Record a granted lease renewal received at `t_recv_ns`.
    ///
    /// Returns `false` if this lease has already been latched lapsed by the
    /// settlement sweep (`try_mark_lapsed`), preventing any `LeaseGranted` from
    /// being issued after settlement begins (`LeaseOrder.tla::NoCapsuleAfterSettlement`).
    pub fn record_grant(&mut self, t_recv_ns: u64) -> bool {
        if self.lapsed {
            return false;
        }
        if t_recv_ns > self.last_grant_recv_ns {
            self.last_grant_recv_ns = t_recv_ns;
        }
        true
    }

    /// Atomically latch this lease as lapsed if `now_ns >= settle_after_ns()`.
    ///
    /// Once latched, subsequent [`Self::record_grant`] calls return `false`.
    pub fn try_mark_lapsed(&mut self, now_ns: u64) -> bool {
        if self.lapsed {
            return true;
        }
        if self.may_settle(now_ns) {
            self.lapsed = true;
            return true;
        }
        false
    }

    /// Whether this tracker has already been latched lapsed.
    #[must_use]
    pub const fn is_lapsed(&self) -> bool {
        self.lapsed
    }

    /// Settlement threshold `t_recv + L * (1 + ρ) + K + slack` in control
    /// `CLOCK_BOOTTIME` nanoseconds.
    #[must_use]
    pub const fn settle_after_ns(&self) -> u64 {
        // Ceiling integer division for `L * ρ` (`ρ = CLOCK_DRIFT_PPM / 1_000_000`).
        let drift_ms = self
            .lease_ttl_ms
            .saturating_mul(CLOCK_DRIFT_PPM)
            .div_ceil(1_000_000);
        let total_ms = self
            .lease_ttl_ms
            .saturating_add(drift_ms)
            .saturating_add(self.kill_bound_ms)
            .saturating_add(self.slack_ms);
        self.last_grant_recv_ns
            .saturating_add(total_ms.saturating_mul(NS_PER_MS))
    }

    /// Whether `kata-control` may now settle this silent node's open attempts.
    #[must_use]
    pub const fn may_settle(&self, now_ns: u64) -> bool {
        now_ns >= self.settle_after_ns()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boottime_is_monotonic_and_nonzero() {
        let a = boottime_ns();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = boottime_ns();
        assert!(a > 0);
        assert!(b >= a + 1_000_000, "boottime did not advance: {a} -> {b}");
    }

    #[test]
    fn control_settlement_strictly_outlives_node_deadline_plus_drift_and_kill_bound() {
        let t_send = 1_000_000_000_000_u64;
        // Network latency means `t_recv >= t_send` in wall time; even with equal
        // raw instants, control's settle threshold exceeds node's `D` by drift + K + slack.
        let t_recv = t_send + 5 * NS_PER_MS;

        let mut node = NodeLeaseWindow::new(t_send, LEASE_TTL_MS);
        let control = ControlLeaseTracker::new(t_recv, LEASE_TTL_MS, 500, 1_000);

        let d = node.deadline_ns();
        let settle = control.settle_after_ns();
        // L = 20_000 ms, drift = 20 ms, K = 500 ms, slack = 1_000 ms -> +1_520 ms + 5 ms latency.
        assert_eq!(settle - d, (1_520 + 5) * NS_PER_MS);
        assert!(!node.is_expired(d - 1));
        assert!(node.is_expired(d));
        assert!(!control.may_settle(d));
        assert!(!control.may_settle(settle - 1));
        assert!(control.may_settle(settle));

        // Out-of-order older grant never moves node deadline backwards.
        let before = node.deadline_ns();
        assert_eq!(
            node.advance_from_grant(t_send - 10 * NS_PER_MS, LEASE_TTL_MS),
            before
        );
        // Newer grant advances deadline monotonically.
        let extended = node.advance_from_grant(t_send + 5_000 * NS_PER_MS, LEASE_TTL_MS);
        assert_eq!(extended, before + 5_000 * NS_PER_MS);

        // Once latched lapsed, no subsequent renewal may be granted.
        let mut latched = control;
        assert!(!latched.try_mark_lapsed(settle - 1));
        assert!(latched.record_grant(t_recv + 1_000 * NS_PER_MS));
        let new_settle = latched.settle_after_ns();
        assert!(latched.try_mark_lapsed(new_settle));
        assert!(latched.is_lapsed());
        assert!(!latched.record_grant(new_settle + NS_PER_MS));
    }
}
