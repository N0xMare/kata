//! Atomic observability counters and cumulative per-attempt write-budget
//! enforcement for [`crate::BuildCacheProxy`].

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Immutable point-in-time snapshot of a scoped proxy's traffic and policy counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCacheMetricsSnapshot {
    /// Successful cache reads (`GET` 200 OK).
    pub hits: u64,
    /// Cache misses (`GET` 404 Not Found).
    pub misses: u64,
    /// Successful cache writes (`PUT` committed to backend store).
    pub puts: u64,
    /// Total object payload bytes served on `GET` hits.
    pub bytes_read: u64,
    /// Total object payload bytes committed via `PUT`.
    pub bytes_written: u64,
    /// Writes refused by stage policy (`403 ReadOnly` or `413` size/budget ceiling).
    pub refused_writes: u64,
    /// Backend blobs refused due to SHA-256 verification failure (`502 Bad Gateway`).
    pub corrupt_reads: u64,
    /// Malformed, traversal, or digest-mismatch requests refused with `400` / `405`.
    pub bad_requests: u64,
}

/// Lock-free atomic metrics shared across all connections of one attempt proxy.
#[derive(Debug, Default)]
pub struct BuildCacheMetrics {
    hits: AtomicU64,
    misses: AtomicU64,
    puts: AtomicU64,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
    refused_writes: AtomicU64,
    corrupt_reads: AtomicU64,
    bad_requests: AtomicU64,
}

impl BuildCacheMetrics {
    /// Create zeroed metrics.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            refused_writes: AtomicU64::new(0),
            corrupt_reads: AtomicU64::new(0),
            bad_requests: AtomicU64::new(0),
        }
    }

    pub(crate) fn record_hit(&self, bytes: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_put(&self, bytes: u64) {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.bytes_written.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_refused_write(&self) {
        self.refused_writes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_corrupt_read(&self) {
        self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_bad_request(&self) {
        self.bad_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Capture a point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> BuildCacheMetricsSnapshot {
        BuildCacheMetricsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            refused_writes: self.refused_writes.load(Ordering::Relaxed),
            corrupt_reads: self.corrupt_reads.load(Ordering::Relaxed),
            bad_requests: self.bad_requests.load(Ordering::Relaxed),
        }
    }
}

/// Atomic cumulative byte budget shared across all concurrent `PUT` connections
/// of a single attempt.
#[derive(Debug)]
pub(crate) struct WriteBudget {
    limit: u64,
    used: AtomicU64,
}

impl WriteBudget {
    pub(crate) const fn new(limit: u64) -> Self {
        Self {
            limit,
            used: AtomicU64::new(0),
        }
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used.load(Ordering::Acquire))
    }

    fn try_reserve(&self, delta: u64) -> bool {
        if delta == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, amount: u64) {
        if amount > 0 {
            self.used.fetch_sub(amount, Ordering::AcqRel);
        }
    }
}

/// RAII byte reservation against a [`WriteBudget`].
///
/// Releases its reserved bytes automatically on drop unless [`Self::commit`]
/// is called after the backend store confirms persistence, so aborted streams,
/// digest mismatches, or backend failures never leak attempt quota.
pub(crate) struct WriteReservation<'a> {
    budget: &'a WriteBudget,
    reserved: u64,
    committed: bool,
}

impl<'a> WriteReservation<'a> {
    pub(crate) const fn new(budget: &'a WriteBudget) -> Self {
        Self {
            budget,
            reserved: 0,
            committed: false,
        }
    }

    pub(crate) fn try_extend(&mut self, delta: u64) -> bool {
        if self.budget.try_reserve(delta) {
            self.reserved = self.reserved.saturating_add(delta);
            true
        } else {
            false
        }
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for WriteReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.release(self.reserved);
        }
    }
}
