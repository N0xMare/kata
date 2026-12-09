//! Remote execution node `CLOCK_BOOTTIME` lease settlement, restart hold `W`,
//! restore dispatch hold (M0 F5), and `Hello`/`Resume` reconciliation
//! (ADR 0003 §4, `LeaseOrder.tla`, `Restore.tla`).
//!
//! Kept dependency-free from `kata-node-session` by accepting a `CLOCK_BOOTTIME`
//! clock callback and per-session `may_settle(now_ns)` predicate wired by
//! `bin/kata-control`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use kata_core::operational::AttemptArm;
use kata_transport::WorkerTransport;
use kata_types::error::KataResult;
use parking_lot::Mutex;
use smol_str::SmolStr;
use tracing::{info, warn};
use ulid::Ulid;

use super::Dispatcher;
use super::capsule_settlement::{
    SettledAs, SettlementPremise, SettlementReport, SettlementVerdict,
};

/// Maximum clock drift bound `ρ = 10⁻³` (1,000 ppm), matching ADR 0003 §4 and
/// `kata_node_session::clock::CLOCK_DRIFT_PPM`.
const CLOCK_DRIFT_PPM: u64 = 1_000;
const NS_PER_MS: u64 = 1_000_000;

/// Compute the conservative control-plane settlement wait window
/// `W = L * (1 + ρ) + K + slack` in nanoseconds (`LeaseOrder.tla`).
#[must_use]
pub fn settlement_window_ns(
    lease_ttl_ms: u64,
    kill_bound_ms: u64,
    settlement_slack_ms: u64,
) -> u64 {
    let drift_ms = lease_ttl_ms
        .saturating_mul(CLOCK_DRIFT_PPM)
        .div_ceil(1_000_000);
    let total_ms = lease_ttl_ms
        .saturating_add(drift_ms)
        .saturating_add(kill_bound_ms)
        .saturating_add(settlement_slack_ms);
    total_ms.saturating_mul(NS_PER_MS)
}

/// Configuration activating ADR 0003 §4 lease-managed remote node settlement
/// and restart/restore hold `W` on a [`Dispatcher`].
#[derive(Clone)]
pub struct RemoteLeaseConfig {
    /// Granted lease TTL `L` in milliseconds (default 20_000 ms).
    pub lease_ttl_ms: u64,
    /// Measured provider kill bound `K` in milliseconds (default 2_000 ms).
    pub kill_bound_ms: u64,
    /// Extra safety slack in milliseconds (default 3_000 ms).
    pub settlement_slack_ms: u64,
    /// `true` when booting from an offline `kata-control restore` whose
    /// `control_plane_meta.restored_at_ms` is still set (arms M0 F5 dispatch hold `W`).
    pub is_restored_boot: bool,
    /// Monotonic `CLOCK_BOOTTIME` clock in nanoseconds (`kata_node_session::boottime_ns`).
    pub boottime_ns: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Durable intake phase reported by a remote node on `Resume`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteIntakePhase {
    /// Fsync'd before dispatch ack; container never started.
    Accepted,
    /// Fsync'd before container create; execution may have started.
    Started,
}

/// Neutral per-attempt verdict computed during `Hello` intake reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteHelloVerdict {
    /// Proven container never started (safe to retry).
    ProvenNotPerformed,
    /// Execution may have started; no authoritative gateway marks cover it.
    ProvenAmbiguous,
    /// Agent turn covered by Model Gateway marks (deferred to slice close).
    DeferToMarks,
    /// Pure `NetPolicy::Offline` non-agent shell capsule lost on a disconnected
    /// or expired node with zero external effects (ADR 0008): settles without
    /// freezing budgets and allows automatic re-dispatch on another eligible worker.
    LostWithoutExternalEffect,
}

/// Prior admitted node identity seeded from `admission.db` before recovery so
/// a control-plane restart knows `(node_id, generation, incarnation)` for any
/// live remote attempt before the node reconnects.
#[derive(Clone, Debug)]
pub struct PriorRemoteNodeSeed {
    /// Worker pool id (`remote:<name>:<node_id>`).
    pub worker_id: SmolStr,
    /// Stable node ULID.
    pub node_id: String,
    /// Committed node storage generation.
    pub node_generation: u64,
    /// Committed node incarnation.
    pub node_incarnation: u64,
}

struct TrackedRemoteLease {
    session_token: u64,
    node_id: String,
    node_generation: u64,
    node_incarnation: u64,
    may_settle_at_ns: Arc<dyn Fn(u64) -> bool + Send + Sync>,
    connected: bool,
    transport: Option<Arc<dyn WorkerTransport>>,
}

pub(super) struct RemoteLeaseHold {
    config: RemoteLeaseConfig,
    boot_deadline_ns: u64,
    restored_hold_cleared: AtomicBool,
    next_session_token: AtomicU64,
    prior_seeds: Mutex<HashMap<SmolStr, PriorRemoteNodeSeed>>,
    nodes: Mutex<HashMap<SmolStr, TrackedRemoteLease>>,
    node_ops: Mutex<HashMap<SmolStr, Arc<tokio::sync::Mutex<()>>>>,
    /// Attempts dispatched in THIS control-plane process whose frame has NOT
    /// yet been handed to the transport (`frame_written = false`). Cleared
    /// immediately before wire write, and starts empty on every boot so any
    /// attempt from before a restart defaults conservatively to `frame_written = true`
    /// (closing M0 `lost_frame_not_performed`).
    known_unsent_in_this_boot: Mutex<HashSet<Ulid>>,
}

impl RemoteLeaseHold {
    pub(super) fn new(config: RemoteLeaseConfig) -> Self {
        let boot_now_ns = (config.boottime_ns)();
        let w_ns = settlement_window_ns(
            config.lease_ttl_ms,
            config.kill_bound_ms,
            config.settlement_slack_ms,
        );
        Self {
            restored_hold_cleared: AtomicBool::new(!config.is_restored_boot),
            config,
            boot_deadline_ns: boot_now_ns.saturating_add(w_ns),
            next_session_token: AtomicU64::new(1),
            prior_seeds: Mutex::new(HashMap::new()),
            nodes: Mutex::new(HashMap::new()),
            node_ops: Mutex::new(HashMap::new()),
            known_unsent_in_this_boot: Mutex::new(HashSet::new()),
        }
    }

    pub(super) fn now_ns(&self) -> u64 {
        (self.config.boottime_ns)()
    }

    pub(super) fn boot_hold_elapsed(&self) -> bool {
        self.now_ns() >= self.boot_deadline_ns
    }

    pub(super) fn is_restore_dispatch_hold_active(&self) -> bool {
        !self.restored_hold_cleared.load(Ordering::Acquire) && !self.boot_hold_elapsed()
    }
}

impl Dispatcher {
    /// Arm ADR 0003 §4 lease-managed remote settlement and restart/restore hold `W`.
    #[must_use]
    pub fn with_remote_lease_hold(mut self, config: RemoteLeaseConfig) -> Self {
        self.remote_lease_hold = Some(Arc::new(RemoteLeaseHold::new(config)));
        self
    }

    /// Whether ADR 0003 §4 remote lease hold is armed on this dispatcher.
    #[must_use]
    pub fn is_remote_lease_hold_active(&self) -> bool {
        self.remote_lease_hold.is_some()
    }

    /// Whether `worker_id` is governed by `CLOCK_BOOTTIME` remote lease settlement
    /// (`RemoteLeaseHold` / `W`) rather than local `HeartbeatMonitor` or start-deadline sweeps.
    #[must_use]
    pub fn is_remote_lease_managed_worker(&self, worker_id: &str) -> bool {
        self.remote_lease_hold.is_some() && worker_id.starts_with("remote:")
    }

    /// Whether a post-restore dispatch hold `W` is currently active (M0 F5).
    #[must_use]
    pub fn is_restore_dispatch_hold_active(&self) -> bool {
        self.remote_lease_hold
            .as_ref()
            .is_some_and(|hold| hold.is_restore_dispatch_hold_active())
    }

    /// Return the per-node async lifecycle mutex serializing `Hello`/`Resume`
    /// handshakes and lease registration against `sweep_expired_remote_leases_once`.
    #[must_use]
    pub fn remote_node_lifecycle_lock(&self, worker_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let Some(hold) = &self.remote_lease_hold else {
            return Arc::new(tokio::sync::Mutex::new(()));
        };
        let mut ops = hold.node_ops.lock();
        Arc::clone(
            ops.entry(SmolStr::new(worker_id))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Seed previously admitted remote nodes from `admission.db` BEFORE
    /// `recover_in_flight_runs` runs so deferred restart settlement knows each
    /// node's `(node_id, node_generation, node_incarnation)`.
    pub fn seed_prior_remote_nodes(&self, seeds: Vec<PriorRemoteNodeSeed>) {
        let Some(hold) = &self.remote_lease_hold else {
            return;
        };
        let mut map = hold.prior_seeds.lock();
        for seed in seeds {
            map.insert(seed.worker_id.clone(), seed);
        }
    }

    /// Record that `attempt_id` was committed `dispatched` in this boot and its
    /// wire frame has not yet been written (`frame_written = false`).
    pub(crate) fn mark_attempt_known_unsent(&self, attempt_id: Ulid) {
        if let Some(hold) = &self.remote_lease_hold {
            hold.known_unsent_in_this_boot.lock().insert(attempt_id);
        }
    }

    /// Mark `attempt_id` as having entered transport wire transmission
    /// (`frame_written = true`).
    pub(crate) fn clear_attempt_known_unsent(&self, attempt_id: Ulid) {
        if let Some(hold) = &self.remote_lease_hold {
            hold.known_unsent_in_this_boot.lock().remove(&attempt_id);
        }
    }

    /// Whether `attempt_id` is proven never to have reached any transport write
    /// in this control-plane boot (`frame_written == false`).
    #[must_use]
    pub fn is_attempt_known_unsent(&self, attempt_id: Ulid) -> bool {
        self.remote_lease_hold
            .as_ref()
            .is_some_and(|hold| hold.known_unsent_in_this_boot.lock().contains(&attempt_id))
    }

    /// Defer settlement of a live dispatched remote capsule attempt during boot
    /// recovery until either the node reconnects via `Resume`/`Hello` or the
    /// boot hold `W` expires (`LeaseOrder.tla`, `Restore.tla`).
    ///
    /// Returns `true` if deferred (caller MUST NOT settle immediately at boot).
    pub(crate) fn defer_remote_attempt_on_restart(
        &self,
        worker_id: Option<&str>,
        worker_incarnation: u64,
    ) -> bool {
        let Some(hold) = &self.remote_lease_hold else {
            return false;
        };
        let Some(worker_id) = worker_id else {
            return false;
        };
        if !worker_id.starts_with("remote:") {
            return false;
        }
        let worker_smol = SmolStr::new(worker_id);
        let mut nodes = hold.nodes.lock();
        if let Some(existing) = nodes.get_mut(&worker_smol) {
            existing.node_incarnation = existing.node_incarnation.max(worker_incarnation);
            return true;
        }
        nodes.insert(worker_smol.clone(), {
            let seed = hold.prior_seeds.lock().get(&worker_smol).cloned();
            let node_id = seed
                .as_ref()
                .map(|s| s.node_id.clone())
                .or_else(|| worker_id.rsplit(':').next().map(str::to_owned))
                .unwrap_or_else(|| worker_id.to_owned());
            let node_generation = seed.as_ref().map_or(1, |s| s.node_generation.max(1));
            let incarnation = if worker_incarnation > 0 {
                worker_incarnation
            } else {
                seed.as_ref().map_or(1, |s| s.node_incarnation.max(1))
            };
            let deadline_ns = hold.boot_deadline_ns;
            let token = hold.next_session_token.fetch_add(1, Ordering::AcqRel);
            info!(
                %worker_id,
                %node_id,
                node_generation,
                node_incarnation = incarnation,
                "deferring remote capsule attempt settlement across boot restart hold W"
            );
            TrackedRemoteLease {
                session_token: token,
                node_id,
                node_generation,
                node_incarnation: incarnation,
                may_settle_at_ns: Arc::new(move |now_ns| now_ns >= deadline_ns),
                connected: false,
                transport: None,
            }
        });
        true
    }

    /// Block any new capsule or workspace-effect dispatch during the post-restore
    /// dispatch hold `W` (M0 F5 / `Restore.tla::NoDispatchDuringRestoreHold`).
    pub async fn await_restore_dispatch_hold(&self) {
        let Some(hold) = &self.remote_lease_hold else {
            return;
        };
        if !hold.is_restore_dispatch_hold_active() {
            return;
        }
        info!("restore dispatch hold W active: deferring new capsule dispatch until W elapses");
        while hold.is_restore_dispatch_hold_active() {
            let now = hold.now_ns();
            let remaining_ns = hold.boot_deadline_ns.saturating_sub(now);
            let step = Duration::from_nanos(remaining_ns).min(Duration::from_millis(200));
            if step.is_zero() {
                break;
            }
            tokio::time::sleep(step).await;
        }
        self.clear_restore_hold_if_elapsed();
    }

    fn clear_restore_hold_if_elapsed(&self) {
        let Some(hold) = &self.remote_lease_hold else {
            return;
        };
        if hold.boot_hold_elapsed()
            && hold
                .restored_hold_cleared
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            if let Err(err) = self.execution_lifecycle().db().clear_restored_hold_marker() {
                warn!(error = %err, "failed to clear control_plane_meta.restored_at_ms after hold W");
            } else {
                info!("post-restore dispatch hold W elapsed; cleared restored_at_ms marker");
            }
        }
    }

    /// Register a newly authenticated or resumed remote node's live lease
    /// tracker, cancelling any pending silent-disconnect settlement for that node.
    pub fn register_remote_node_lease(
        &self,
        worker_id: SmolStr,
        node_id: String,
        node_generation: u64,
        node_incarnation: u64,
        may_settle_at_ns: Arc<dyn Fn(u64) -> bool + Send + Sync>,
        transport: Arc<dyn WorkerTransport>,
    ) {
        let Some(hold) = &self.remote_lease_hold else {
            return;
        };
        let token = hold.next_session_token.fetch_add(1, Ordering::AcqRel);
        hold.nodes.lock().insert(
            worker_id,
            TrackedRemoteLease {
                session_token: token,
                node_id,
                node_generation,
                node_incarnation,
                may_settle_at_ns,
                connected: true,
                transport: Some(transport),
            },
        );
    }

    /// Record that a lease-managed remote transport disconnected without
    /// immediately settling its in-flight attempts: the lease sweep will wait
    /// until `may_settle_at_ns` fires unless the node `Resume`s or `Hello`s first.
    pub fn mark_remote_node_disconnected(&self, worker_id: &str, node_incarnation: u64) {
        let Some(hold) = &self.remote_lease_hold else {
            return;
        };
        let mut nodes = hold.nodes.lock();
        if let Some(entry) = nodes.get_mut(worker_id)
            && entry.node_incarnation == node_incarnation
        {
            entry.connected = false;
            entry.transport = None;
        }
    }

    /// Reconcile still-live dispatched attempts on `worker_id` after a successful
    /// `HelloMode::Resume` handshake (ADR 0003 §4).
    ///
    /// * Any attempt named in `held_attempts` stays live (running or about to
    ///   flush its buffered terminal).
    /// * Any attempt NOT in `held_attempts` with intake `Started` settles
    ///   `ProvenAmbiguous`.
    /// * Any attempt NOT in `held_attempts` with absent or `Accepted` intake
    ///   settles `ProvenNotPerformed` immediately.
    pub async fn reconcile_resumed_remote_node(
        &self,
        worker_id: &str,
        node_incarnation: u64,
        held_attempts: &HashSet<String>,
        prior_intake: &HashMap<String, RemoteIntakePhase>,
    ) -> KataResult<Vec<Ulid>> {
        let live = self.execution_lifecycle().db().live_attempts()?;
        let mut settled = Vec::new();
        for recovered in live {
            if recovered.row.dispatched_at_ms.is_none()
                || recovered.row.worker_id.as_deref() != Some(worker_id)
            {
                continue;
            }
            if recovered.row.worker_incarnation != node_incarnation {
                continue;
            }
            if !matches!(recovered.arm(), Ok(AttemptArm::Capsule(_))) {
                continue;
            }
            let attempt_id = recovered.row.attempt_id;
            let id_str = attempt_id.to_string();
            if held_attempts.contains(&id_str) {
                self.clear_attempt_known_unsent(attempt_id);
                continue;
            }
            let (verdict, cause) = match prior_intake.get(&id_str) {
                Some(RemoteIntakePhase::Started) => {
                    if self.attempt_is_offline_without_external_effects(attempt_id) {
                        (
                            SettlementVerdict::LostWithoutExternalEffect,
                            format!(
                                "remote node {worker_id} resumed incarnation {node_incarnation} \
                                 without holding previously started offline attempt {attempt_id}"
                            ),
                        )
                    } else {
                        (
                            SettlementVerdict::ProvenAmbiguous,
                            format!(
                                "remote node {worker_id} resumed incarnation {node_incarnation} \
                                 without holding previously started attempt {attempt_id}"
                            ),
                        )
                    }
                }
                None | Some(RemoteIntakePhase::Accepted) => (
                    SettlementVerdict::ProvenNotPerformed,
                    format!(
                        "remote node {worker_id} resumed incarnation {node_incarnation} without \
                         starting attempt {attempt_id}"
                    ),
                ),
            };
            self.clear_attempt_known_unsent(attempt_id);
            let _settlement_guard = self.lock_attempt_settlement(attempt_id).await;
            if self.attempt_is_terminal(attempt_id)? {
                continue;
            }
            let gateway_outcome = self
                .close_gateway_slice_before_settlement(attempt_id, false, &cause)
                .await;
            match self.settle_capsule_attempt_with_gateway(
                attempt_id,
                &cause,
                Some(worker_id),
                verdict,
                SettlementReport::Unreported,
                SettlementPremise::Live,
                SettledAs::FailedUnlessStopped,
                Some(&gateway_outcome),
            ) {
                Ok(Some(_)) => settled.push(attempt_id),
                Ok(None) => {}
                Err(err) => {
                    warn!(%attempt_id, %worker_id, error = %err, "resume reconciliation settlement failed");
                }
            }
        }
        Ok(settled)
    }

    /// Commit prior-incarnation attempt settlements computed during `Hello`
    /// BEFORE `ControlWelcome` is sent to the node (ADR 0003 §4, §5).
    ///
    /// Non-mark-judged verdicts (`ProvenNotPerformed`, `ProvenAmbiguous`) commit
    /// synchronously before `Welcome`; mark-judged attempts (`DeferToMarks`)
    /// settle asynchronously when their gateway slice closes or at `G` so a
    /// down gateway never delays `Welcome`.
    pub async fn settle_hello_prior_attempts(
        &self,
        worker_id: &str,
        verdicts: &[(Ulid, RemoteHelloVerdict)],
    ) -> KataResult<Vec<Ulid>> {
        let mut settled = Vec::new();
        for &(attempt_id, hello_verdict) in verdicts {
            self.clear_attempt_known_unsent(attempt_id);
            if hello_verdict == RemoteHelloVerdict::DeferToMarks {
                let disp = self.clone();
                let worker_owned = worker_id.to_owned();
                tokio::spawn(async move {
                    let _settlement_guard = disp.lock_attempt_settlement(attempt_id).await;
                    if disp.attempt_is_terminal(attempt_id).unwrap_or(false) {
                        return;
                    }
                    let cause = format!(
                        "remote node {worker_owned} reconnected with fresh Hello after prior \
                         incarnation lost sight of gateway-sliced attempt {attempt_id}"
                    );
                    let gateway_outcome = disp
                        .close_gateway_slice_before_settlement(attempt_id, false, &cause)
                        .await;
                    if let Err(err) = disp.settle_capsule_attempt_with_gateway(
                        attempt_id,
                        &cause,
                        Some(&worker_owned),
                        SettlementVerdict::ProvenAmbiguous,
                        SettlementReport::Unreported,
                        SettlementPremise::Live,
                        SettledAs::FailedUnlessStopped,
                        Some(&gateway_outcome),
                    ) {
                        warn!(
                            %attempt_id,
                            worker_id = %worker_owned,
                            error = %err,
                            "deferred Hello mark-judged prior-attempt settlement failed"
                        );
                    }
                });
                continue;
            }
            let (verdict, cause) = match hello_verdict {
                RemoteHelloVerdict::ProvenNotPerformed => (
                    SettlementVerdict::ProvenNotPerformed,
                    format!(
                        "remote node {worker_id} reconnected with fresh Hello and durable intake \
                         proved attempt {attempt_id} never started"
                    ),
                ),
                RemoteHelloVerdict::LostWithoutExternalEffect => {
                    if self.attempt_is_offline_without_external_effects(attempt_id) {
                        (
                            SettlementVerdict::LostWithoutExternalEffect,
                            format!(
                                "remote node {worker_id} reconnected with fresh Hello after prior \
                                 incarnation lost offline attempt {attempt_id} without external \
                                 effects"
                            ),
                        )
                    } else {
                        (
                            SettlementVerdict::ProvenAmbiguous,
                            format!(
                                "remote node {worker_id} reconnected with fresh Hello after prior \
                                 incarnation lost sight of attempt {attempt_id}"
                            ),
                        )
                    }
                }
                RemoteHelloVerdict::ProvenAmbiguous => (
                    SettlementVerdict::ProvenAmbiguous,
                    format!(
                        "remote node {worker_id} reconnected with fresh Hello after prior \
                         incarnation lost sight of attempt {attempt_id}"
                    ),
                ),
                RemoteHelloVerdict::DeferToMarks => unreachable!(),
            };
            let _settlement_guard = self.lock_attempt_settlement(attempt_id).await;
            if self.attempt_is_terminal(attempt_id)? {
                continue;
            }
            let gateway_outcome = self
                .close_gateway_slice_before_settlement(attempt_id, false, &cause)
                .await;
            match self.settle_capsule_attempt_with_gateway(
                attempt_id,
                &cause,
                Some(worker_id),
                verdict,
                SettlementReport::Unreported,
                SettlementPremise::Live,
                SettledAs::FailedUnlessStopped,
                Some(&gateway_outcome),
            ) {
                Ok(Some(_)) => settled.push(attempt_id),
                Ok(None) => {}
                Err(err) => {
                    warn!(%attempt_id, %worker_id, error = %err, "Hello prior-attempt settlement failed");
                }
            }
        }
        Ok(settled)
    }

    /// Background sweep enforcing `LeaseOrder.tla::NoCapsuleAfterSettlement`
    /// and clearing expired restore dispatch holds `W` (ticked every ~250 ms).
    pub async fn run_lease_settlement_sweep(self: Arc<Self>, interval: Duration) {
        self.wait_for_startup_recovery_dispatch().await;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = self.sweep_expired_remote_leases_once().await {
                warn!(error = %err, "remote lease settlement sweep tick failed");
            }
        }
    }

    /// Execute one deterministic pass of the remote lease settlement sweep.
    pub async fn sweep_expired_remote_leases_once(&self) -> KataResult<Vec<Ulid>> {
        let Some(hold) = &self.remote_lease_hold else {
            return Ok(Vec::new());
        };
        if !self.startup_recovery_dispatch_is_open() {
            return Ok(Vec::new());
        }
        self.clear_restore_hold_if_elapsed();

        let candidates: Vec<(SmolStr, u64)> = {
            let nodes = hold.nodes.lock();
            nodes
                .iter()
                .map(|(worker_id, tracked)| (worker_id.clone(), tracked.session_token))
                .collect()
        };

        let mut settled = Vec::new();
        for (worker_id, token) in candidates {
            // Serialize lapse + settlement against any concurrent `Hello`/`Resume`
            // for this node so neither can interleave with `mark_node_incarnation_lapsed`
            // or a wiped-node generation jump (`LeaseOrder.tla::NoCapsuleAfterSettlement`).
            let _node_guard = self
                .remote_node_lifecycle_lock(&worker_id)
                .lock_owned()
                .await;

            let now_ns = hold.now_ns();
            let (node_id, node_generation, node_incarnation, stalled_transport) = {
                let nodes = hold.nodes.lock();
                let Some(tracked) = nodes.get(&worker_id) else {
                    continue;
                };
                if tracked.session_token != token {
                    continue;
                }
                if !(tracked.may_settle_at_ns)(now_ns) {
                    continue;
                }
                (
                    tracked.node_id.clone(),
                    tracked.node_generation,
                    tracked.node_incarnation,
                    if tracked.connected {
                        tracked.transport.clone()
                    } else {
                        None
                    },
                )
            };

            if let Some(transport) = stalled_transport {
                warn!(
                    %worker_id,
                    %node_id,
                    node_incarnation,
                    "remote node lease expired while socket remained open; closing stalled transport"
                );
                let _ = transport.shutdown().await;
            }

            let lapsed_at_ms = i64::try_from(super::dispatcher_now_ms()).unwrap_or(i64::MAX);
            if !node_id.is_empty()
                && node_generation > 0
                && node_incarnation > 0
                && let Err(err) = self
                    .execution_lifecycle()
                    .db()
                    .mark_node_incarnation_lapsed(
                        &node_id,
                        node_generation,
                        node_incarnation,
                        lapsed_at_ms,
                    )
            {
                warn!(
                    %worker_id,
                    %node_id,
                    node_generation,
                    node_incarnation,
                    error = %err,
                    "failed to durably mark lapsed node incarnation before settlement; skipping until next tick"
                );
                continue;
            }

            let live = self.execution_lifecycle().db().live_attempts()?;
            let mut had_settlement_error = false;
            for recovered in live {
                if recovered.row.dispatched_at_ms.is_none()
                    || recovered.row.worker_id.as_deref() != Some(worker_id.as_str())
                {
                    continue;
                }
                if recovered.row.worker_incarnation > node_incarnation {
                    continue;
                }
                if !matches!(recovered.arm(), Ok(AttemptArm::Capsule(_))) {
                    continue;
                }
                let attempt_id = recovered.row.attempt_id;
                let was_unsent = hold.known_unsent_in_this_boot.lock().remove(&attempt_id);
                let verdict = if was_unsent {
                    SettlementVerdict::ProvenNotPerformed
                } else if self.attempt_is_offline_without_external_effects(attempt_id) {
                    SettlementVerdict::LostWithoutExternalEffect
                } else {
                    SettlementVerdict::ProvenAmbiguous
                };
                let cause = format!(
                    "remote node {worker_id} incarnation ({node_generation}, {node_incarnation}) \
                     lease window W elapsed without Resume or Hello"
                );
                let _settlement_guard = self.lock_attempt_settlement(attempt_id).await;
                if self.attempt_is_terminal(attempt_id)? {
                    continue;
                }
                let gateway_outcome = self
                    .close_gateway_slice_before_settlement(attempt_id, false, &cause)
                    .await;
                match self.settle_capsule_attempt_with_gateway(
                    attempt_id,
                    &cause,
                    Some(worker_id.as_str()),
                    verdict,
                    SettlementReport::Unreported,
                    SettlementPremise::Live,
                    SettledAs::FailedUnlessStopped,
                    Some(&gateway_outcome),
                ) {
                    Ok(Some(_)) => {
                        info!(
                            %attempt_id,
                            %worker_id,
                            node_incarnation,
                            ?verdict,
                            "settled remote capsule attempt after lease window W elapsed"
                        );
                        settled.push(attempt_id);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        had_settlement_error = true;
                        warn!(
                            %attempt_id,
                            %worker_id,
                            error = %err,
                            "lease-expiry settlement of remote capsule attempt failed"
                        );
                    }
                }
            }

            if !had_settlement_error {
                let mut nodes = hold.nodes.lock();
                if nodes
                    .get(&worker_id)
                    .is_some_and(|cur| cur.session_token == token)
                {
                    nodes.remove(&worker_id);
                }
            }
        }
        Ok(settled)
    }
}
