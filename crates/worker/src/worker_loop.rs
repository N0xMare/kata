//! Generic worker loop -- runs the recv-execute-send cycle over any
//! `WorkerSideTransport`.
//!
//! This decouples the loop logic from the concrete transport: production runs it
//! over `LocalSocketTransport`, and the rigs over the `InProcessTransport` test
//! double.
//!
//! THIS IS THE ONLY LOOP PRODUCTION RUNS: every `kata-worker` — the node `kata
//! serve` supervises (`bin/kata/src/supervised_node.rs`) and each standalone
//! daemon — reaches this function through `daemon.rs`, over a socket. The main
//! hosts no worker.
//!
//! ## Slots
//!
//! A worker runs up to `slots` capsule attempts CONCURRENTLY — the count it
//! advertised (`NodeHelloPayload::slots` for a remote node, `1` for a local
//! daemon). One coordinator owns the in-flight set, the recovery session and the
//! remembered stops; each attempt runs in its own task, its own provider, sweep
//! root and attempt root, and sends its own terminal frame. A fenced stop cancels
//! exactly the slot it names. A lost control channel cancels every slot, and the
//! loop returns only after each one's teardown finished.
//!
//! ## Heartbeat emission
//!
//! The worker loop spawns a child task that sends `WorkerMessage::Heartbeat`
//! to the main side every `heartbeat_period`. Without it the main-side
//! `HeartbeatMonitor` sweep would have no data to work with, and a worker
//! whose transport stayed nominally open but whose process had wedged would
//! silently orphan its in-flight stages.
//!
//! The period is the MAIN's, never this worker's: it is
//! `kata_transport::heartbeat::worker_send_period` of the main's
//! `heartbeat_interval_ms` — half of it — bound into every worker's enrollment
//! (a rig's in-process double is handed it directly). A single beat that
//! leaves late is then jitter, and only silence past `interval + grace_window`
//! marks the worker dead and triggers the dispatcher's worker-death
//! settlement. A
//! cadence of the worker's own would be measured against a deadline it never
//! saw: a 5 s cadence under a main configured at `heartbeat_interval_ms =
//! 1000`, `heartbeat_grace_ms = 5000` leaves one second of slack, and a 2 s
//! pause of either process then settles a live worker's turn.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// One-arm dispatch: the only frame left IS the capsule, so this destructure is
/// irrefutable and refuses nothing.
#[must_use]
pub fn capsule_of(
    frame: kata_transport::types::DispatchFrame,
) -> Box<kata_transport::types::CapsuleAssignment> {
    let kata_transport::types::DispatchFrame::Capsule(capsule) = frame;
    capsule
}

use kata_transport::WorkerSideTransport;
use kata_transport::control_fence::{CommandedAttempt, HeldAttempt, fence_inbound_control_frame};
use kata_transport::types::{
    AttemptFence, CapsuleAssignment, StageCheckpoint, WorkerControl, WorkerMessage,
};
use kata_types::effect::DeliveryFailureProvenance;
use kata_types::error::{KataError, KataResult};
use parking_lot::Mutex;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};
use ulid::Ulid;

use crate::capsule_route::CapsuleRoute;
use crate::health::WorkerHealthSampler;
use crate::start_deadline::SLOT_NEVER_OCCUPIED;

/// Optional hooks binding [`worker_loop_with_hooks`] to a resumable remote
/// node session (ADR 0003 §4).
#[derive(Clone, Default)]
pub struct WorkerLoopHooks {
    /// Live `(control_generation, max_seen_control_incarnation)` updated on
    /// every verified `ControlWelcome` across `Resume`s so the worker-side
    /// control fence enforces [`kata_transport::control_fence::ControlRefusal::StaleControlPlane`].
    pub control_identity_rx: Option<watch::Receiver<(u64, u64)>>,
    /// Live set of attempt ULIDs currently executing in worker slots (read by
    /// `ResumableNodeTransport` when constructing `HelloMode::Resume::held_attempts`).
    pub active_attempts: Option<Arc<Mutex<HashSet<Ulid>>>>,
    /// Attempt ULIDs buffered between `ResumableNodeTransport` and `worker_loop::admit`
    /// so `Resume.held_attempts` never omits a queued dispatch frame.
    pub queued_attempts: Option<Arc<Mutex<HashSet<Ulid>>>>,
    /// Attempt ULIDs explicitly reported settled in `ControlWelcome` so `admit`
    /// never launches a container for an already-settled attempt.
    pub settled_attempts: Option<Arc<Mutex<HashSet<Ulid>>>>,
}

/// Run the worker loop: receive capsule frames, execute up to `slots` of them
/// CONCURRENTLY via the admitted route, send results back through the transport.
///
/// ONE COORDINATOR owns every piece of per-worker state — the in-flight slots, the
/// recovery session, the remembered stops, the start-deadline anchor — and is the
/// only reader of the transport's frame and control channels. Each admitted attempt
/// runs as its own task (the route spawns a dedicated provider, sweep root and attempt
/// root per attempt) and reports its own terminal frame; the coordinator only
/// admits, routes stops to the ONE slot they fence, and reaps finished slots. A frame
/// is not even received while every slot is occupied, so the queue that builds up
/// is the transport's, which is what the start-deadline exemption measures.
///
/// Also spawns a child task that emits `WorkerMessage::Heartbeat` every
/// `heartbeat_period` — the period the main set (see the module docs) — so the
/// main-side heartbeat monitor has a liveness signal for this worker. The child
/// task is aborted when the main loop exits.
///
/// Returns `Ok(())` when the transport connection closes cleanly
/// (e.g. the main shuts down or the worker receives a
/// shutdown signal), and only after every in-flight attempt was cancelled and its
/// teardown finished. Returns `Err` only on fatal send failures (or an attempt task
/// that panicked), again after draining every other slot.
pub async fn worker_loop(
    transport: Arc<dyn WorkerSideTransport>,
    capsule_route: Arc<CapsuleRoute>,
    heartbeat_period: Duration,
    recovery_binding: (
        Option<kata_types::identity::WorkerEffectDomain>,
        Option<Arc<kata_core::IdempotencyStore>>,
    ),
    slots: u32,
) -> KataResult<()> {
    worker_loop_with_hooks(
        transport,
        capsule_route,
        heartbeat_period,
        recovery_binding,
        slots,
        WorkerLoopHooks::default(),
    )
    .await
}

/// [`worker_loop`] extended with [`WorkerLoopHooks`] for resumable remote node
/// sessions (`Resume` held-attempt tracking and `StaleControlPlane` fencing).
pub async fn worker_loop_with_hooks(
    transport: Arc<dyn WorkerSideTransport>,
    capsule_route: Arc<CapsuleRoute>,
    heartbeat_period: Duration,
    recovery_binding: (
        Option<kata_types::identity::WorkerEffectDomain>,
        Option<Arc<kata_core::IdempotencyStore>>,
    ),
    slots: u32,
    hooks: WorkerLoopHooks,
) -> KataResult<()> {
    // The containment posture is reported HERE because this is the one funnel
    // every worker passes through (`daemon.rs` reports earlier as well, before
    // it dials). Reporting only from one caller would leave an inherited
    // containment lever on another with no log line, no record and no refusal.
    //
    // Placed before the loop's own "started" line, and before any assignment can
    // be received, so the posture precedes every stage this worker will run.
    // Costs nothing on the second call: `log_containment_posture_once` is
    // `Once`-guarded and `observe()` reads `OnceLock`-pinned measurements.
    crate::sandbox_posture::log_containment_posture_once();

    let max_slots = usize::try_from(slots.max(1)).unwrap_or(1);
    info!(?heartbeat_period, max_slots, "worker loop started");

    // Shared telemetry sampler. The periodic heartbeat task
    // emits liveness/load telemetry; assignment start is reported
    // separately with a sequence-0 checkpoint so the home ledger
    // can mark exactly one assignment Running at the point its
    // timeout budget actually begins.
    let sampler = Arc::new(WorkerHealthSampler::new());
    let active_stages = sampler.active_stages_handle();

    // Heartbeat emitter. Holds its own Arc clone of the transport so
    // the main loop and the heartbeat task can send concurrently —
    // the transport's internal send mutex serializes the two
    // without any contention on the main path. Aborted via
    // `hb_handle.abort()` below when the main loop exits.
    let hb_transport = Arc::clone(&transport);
    let hb_sampler = Arc::clone(&sampler);
    let hb_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(heartbeat_period);
        // Consume the first (immediate) tick so we don't fire a
        // heartbeat the instant the worker starts — the first
        // heartbeat lands one `heartbeat_period` after the start.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let payload = hb_sampler.sample();
            if let Err(e) = hb_transport
                .send_result(WorkerMessage::Heartbeat(payload))
                .await
            {
                // Send failure on the heartbeat path is usually
                // "channel closed" or "transport shut down" — both
                // mean the main loop is about to exit anyway.
                // Log and bail.
                warn!("heartbeat send failed, exiting emitter: {e}");
                return;
            }
            debug!(?payload, "heartbeat sent");
        }
    });

    // The dispatch body pinned on the heap: the coordinator's select state grew it
    // past clippy's 16 KiB future threshold, and boxing the block — not shrinking
    // the arms — is what keeps the arms readable.
    let result = Box::pin(coordinate(
        &transport,
        &capsule_route,
        &active_stages,
        recovery_binding,
        max_slots,
        hooks,
    ))
    .await;

    // Stop the heartbeat task on our way out.
    hb_handle.abort();
    result
}

/// How long a shutting-down worker waits for its loop to drain — every in-flight
/// slot cancelled and its container torn down — before it aborts the loop.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(15);

/// AWAIT a worker loop the signal path just shut the transport under, bounded by
/// [`SHUTDOWN_DRAIN`]: the closed transport makes the loop cancel every in-flight
/// slot and wait for each teardown, and exiting the process first would orphan the
/// containers mid-teardown. A loop that does not drain in time is aborted.
pub(crate) async fn drain_worker_loop(mut loop_handle: tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(SHUTDOWN_DRAIN, &mut loop_handle)
        .await
        .is_err()
    {
        warn!(
            drain_secs = SHUTDOWN_DRAIN.as_secs(),
            "worker loop did not drain its in-flight attempts in time; aborting it"
        );
        loop_handle.abort();
    }
}

/// One occupied slot, as the coordinator holds it: the fence its stops must pass and
/// the cancel its driver races its container against (taken on first use).
struct ActiveAttempt {
    fence: AttemptFence,
    cancel_tx: Option<oneshot::Sender<String>>,
    _steer_slot: crate::harness_adapter::AttemptSteerSlotGuard,
}

/// What a finished attempt task hands back: which slot it held, and the error of a
/// terminal frame the transport refused — the loop's own fatal transport error.
struct AttemptDone {
    attempt_id: Ulid,
    send_error: Option<KataError>,
}

/// THE SLOT OCCUPANCY the heartbeat reports, held for exactly one attempt. The
/// counter is what makes a worker's reported load true — a capsule that ran outside
/// it would make a busy worker look idle to the main's placement — and dropping the
/// guard is the ONE release, so an attempt that errors early or panics still frees
/// its count.
struct ActiveStageGuard(Arc<AtomicU32>);

impl ActiveStageGuard {
    fn occupy(active_stages: &Arc<AtomicU32>) -> Self {
        active_stages.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(active_stages))
    }
}

impl Drop for ActiveStageGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The coordinator's slots: the attempts in flight, keyed by attempt id, and the
/// tasks running them, keyed back by task id so a PANICKED task — whose
/// [`AttemptDone`] never arrives — still frees the slot it held.
struct Slots {
    in_flight: HashMap<Ulid, ActiveAttempt>,
    task_attempts: HashMap<tokio::task::Id, Ulid>,
    tasks: JoinSet<AttemptDone>,
}

impl Slots {
    fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            task_attempts: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    /// Fire the cancel of EVERY in-flight attempt, then wait for each task to finish
    /// — its driver's teardown (`ProviderSupervisor::kill_and_contain`) included — so
    /// the loop never returns with a container still being torn down behind it. A
    /// terminal frame the transport refuses during the drain is logged, not
    /// propagated: the loop is already ending on its own reason.
    async fn cancel_all_and_drain(&mut self, reason: &str) {
        for (attempt_id, active) in &mut self.in_flight {
            if let Some(tx) = active.cancel_tx.take() {
                debug!(%attempt_id, "cancelling in-flight capsule attempt: {reason}");
                // A closed receiver means the attempt already finished.
                let _ = tx.send(reason.to_owned());
            }
        }
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok(AttemptDone {
                    attempt_id,
                    send_error: Some(send_err),
                }) => {
                    warn!(%attempt_id, "capsule terminal undeliverable while draining: {send_err}");
                }
                Ok(_) => {}
                Err(join_err) => {
                    error!("capsule attempt task failed while draining: {join_err}");
                }
            }
        }
        self.in_flight.clear();
        self.task_attempts.clear();
    }
}

/// The coordinator loop itself; see [`worker_loop`].
async fn coordinate(
    transport: &Arc<dyn WorkerSideTransport>,
    capsule_route: &Arc<CapsuleRoute>,
    active_stages: &Arc<AtomicU32>,
    recovery_binding: (
        Option<kata_types::identity::WorkerEffectDomain>,
        Option<Arc<kata_core::IdempotencyStore>>,
    ),
    max_slots: usize,
    hooks: WorkerLoopHooks,
) -> KataResult<()> {
    let mut slot_free_since_ms = SLOT_NEVER_OCCUPIED;
    let mut recovery = crate::recovery::RecoverySession::new(recovery_binding);
    let mut pending_stops = PendingStops::default();
    let mut pending_steers = PendingSteers::default();
    let mut slots = Slots::new();
    let current_control_plane = |hooks: &WorkerLoopHooks| -> (u64, u64) {
        hooks
            .control_identity_rx
            .as_ref()
            .map_or((0, 0), |rx| *rx.borrow())
    };
    loop {
        let held = recovery.held();
        tokio::select! {
            frame = transport.recv_frame(),
                if !held && slots.in_flight.len() < max_slots =>
            {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(e) => {
                        debug!("assignment channel closed, shutting down: {e}");
                        slots
                            .cancel_all_and_drain("worker assignment channel closed")
                            .await;
                        clear_hook_attempts(&hooks);
                        return Ok(());
                    }
                };
                if let Err(error) = admit(
                    capsule_of(frame),
                    transport,
                    capsule_route,
                    active_stages,
                    slot_free_since_ms,
                    current_control_plane(&hooks),
                    &hooks,
                    &mut pending_stops,
                    &mut pending_steers,
                    &mut slots,
                )
                .await
                {
                    slots
                        .cancel_all_and_drain("worker transport refused a frame")
                        .await;
                    clear_hook_attempts(&hooks);
                    return Err(error);
                }
            }
            Some(joined) = slots.tasks.join_next_with_id(), if !slots.tasks.is_empty() => {
                // Read BEFORE the finished slot is released: only a saturated worker's
                // freed slot anchors the start-deadline exemption.
                let was_full = slots.in_flight.len() == max_slots;
                let (task_id, outcome) = match joined {
                    Ok((task_id, done)) => (task_id, Ok(done)),
                    Err(join_err) => (join_err.id(), Err(join_err)),
                };
                if let Some(attempt_id) = slots.task_attempts.remove(&task_id) {
                    slots.in_flight.remove(&attempt_id);
                    if let Some(active) = &hooks.active_attempts {
                        active.lock().remove(&attempt_id);
                    }
                }
                if was_full {
                    slot_free_since_ms = kata_types::time::now_ms();
                }
                match outcome {
                    Ok(AttemptDone { send_error: None, .. }) => {}
                    Ok(AttemptDone { attempt_id, send_error: Some(send_err) }) => {
                        error!(%attempt_id, "failed to send the capsule terminal: {send_err}");
                        slots
                            .cancel_all_and_drain("worker transport refused a capsule terminal")
                            .await;
                        clear_hook_attempts(&hooks);
                        return Err(send_err);
                    }
                    Err(join_err) => {
                        // The attempt's terminal was never sent, so the main can only
                        // settle it off this connection's end: the loop ends, after
                        // every sibling slot's teardown.
                        error!("capsule attempt task failed: {join_err}");
                        slots
                            .cancel_all_and_drain("a sibling capsule attempt task failed")
                            .await;
                        clear_hook_attempts(&hooks);
                        return Err(KataError::Protocol(format!(
                            "capsule attempt task failed: {join_err}"
                        )));
                    }
                }
            }
            control = transport.recv_control() => {
                match control {
                    Ok(WorkerControl::Recovery(command)) => {
                        let busy = !slots.in_flight.is_empty();
                        let reply = recovery.handle(command, busy).await;
                        if let Err(error) =
                            transport.send_result(WorkerMessage::Recovery(reply)).await
                        {
                            slots
                                .cancel_all_and_drain("worker transport refused a recovery reply")
                                .await;
                            clear_hook_attempts(&hooks);
                            return Err(error);
                        }
                    }
                    Ok(stop @ WorkerControl::Stop { .. }) => {
                        if let WorkerControl::Stop { assignment_id, .. } = &stop {
                            pending_steers.discard(*assignment_id);
                        }
                        route_stop(
                            stop,
                            current_control_plane(&hooks),
                            &mut slots.in_flight,
                            &mut pending_stops,
                        );
                    }
                    Ok(WorkerControl::Steer {
                        attempt_id,
                        seq,
                        guidance,
                    }) => {
                        route_steer(
                            &attempt_id,
                            seq,
                            guidance,
                            &slots.in_flight,
                            &mut pending_steers,
                        );
                    }
                    Ok(WorkerControl::Enrollment(_)) => {
                        slots
                            .cancel_all_and_drain("enrollment frame after admission")
                            .await;
                        clear_hook_attempts(&hooks);
                        return Err(KataError::Network(
                            "enrollment frame after admission".into(),
                        ));
                    }
                    Err(e) => {
                        if !slots.in_flight.is_empty() {
                            error!(
                                in_flight = slots.in_flight.len(),
                                "control channel lost mid-stage ({e}); ending every \
                                 in-flight attempt rather than running on against a \
                                 main that cannot hear the result"
                            );
                        }
                        slots
                            .cancel_all_and_drain(&format!(
                                "worker lost its control channel to the main mid-stage: {e}"
                            ))
                            .await;
                        clear_hook_attempts(&hooks);
                        return Ok(());
                    }
                }
            }
            () = tokio::time::sleep(Duration::from_millis(25)), if held => {}
        }
    }
}

fn clear_hook_attempts(hooks: &WorkerLoopHooks) {
    if let Some(active) = &hooks.active_attempts {
        active.lock().clear();
    }
    if let Some(queued) = &hooks.queued_attempts {
        queued.lock().clear();
    }
}

/// ADMIT one capsule frame into a free slot, or refuse it PROVEN NOT PERFORMED.
///
/// # Errors
///
/// Only the transport's refusal of a frame this function sends — the loop's own
/// fatal error. Nothing was launched for the frame when it errors.
#[allow(clippy::too_many_arguments)]
async fn admit(
    capsule: Box<CapsuleAssignment>,
    transport: &Arc<dyn WorkerSideTransport>,
    capsule_route: &Arc<CapsuleRoute>,
    active_stages: &Arc<AtomicU32>,
    slot_free_since_ms: u64,
    control_plane: (u64, u64),
    hooks: &WorkerLoopHooks,
    pending_stops: &mut PendingStops,
    pending_steers: &mut PendingSteers,
    slots: &mut Slots,
) -> KataResult<()> {
    let attempt_id = capsule.attempt_id;
    let remove_queued = || {
        if let Some(queued) = &hooks.queued_attempts {
            queued.lock().remove(&attempt_id);
        }
    };
    if let Some(settled) = &hooks.settled_attempts
        && settled.lock().contains(&attempt_id)
    {
        pending_steers.discard(attempt_id);
        remove_queued();
        warn!(%attempt_id, "dropping queued capsule attempt already reported settled by kata-control");
        return Ok(());
    }
    let fence = AttemptFence::echoing_capsule(&capsule);
    // THE START DEADLINE, on the capsule's own field, and FIRST: an attempt that
    // waited past it with a free slot is refused before anything is asked of the
    // route, so nothing ran.
    if let Some(reason) = crate::start_deadline::expired_start_deadline_reason_at(
        capsule.start_deadline_ms,
        slot_free_since_ms,
    ) {
        pending_steers.discard(attempt_id);
        warn!(%attempt_id, %reason, "capsule start deadline elapsed");
        let res = send_not_performed(transport, attempt_id, reason, fence)
            .await
            .inspect_err(|send_err| {
                error!(%attempt_id, "failed to send the capsule start-deadline failure: {send_err}");
            });
        remove_queued();
        return res;
    }
    // A STOP THAT ARRIVED WHILE THIS ATTEMPT WAS QUEUED — remembered by
    // [`route_stop`] — and that passes the worker-side fence for THIS generation: the
    // attempt is refused here, before its start is reported or a container is
    // planned, so nothing ran.
    if let Some(reason) = pending_stops.take_for_control(attempt_id, &fence, control_plane) {
        pending_steers.discard(attempt_id);
        warn!(%attempt_id, %reason, "refusing to launch a capsule stopped while it was queued");
        let res = send_not_performed(
            transport,
            attempt_id,
            format!("capsule attempt stopped while queued, before launch: {reason}"),
            fence,
        )
        .await
        .inspect_err(|send_err| {
            error!(%attempt_id, "failed to send the queued-stop refusal: {send_err}");
        });
        remove_queued();
        return res;
    }
    // THE PREPARE ANCHOR, taken BEFORE the checkpoint is sent, so it precedes the
    // main's fold of it: the worker's assignment deadline and the main's wall-time
    // leg are then ordered by `kata_types::capsule_timing`.
    let started = std::time::Instant::now();
    // The slot is OCCUPIED from here for the whole capsule attempt.
    let stage_guard = ActiveStageGuard::occupy(active_stages);
    // THE NODE INTAKE JOURNAL (ADR 0003 §4), BEFORE the start checkpoint: once the
    // main can fold this attempt `running`, a crash of this node incarnation must be
    // able to report it in its next `NodeHello`. Fail-closed — an attempt the journal
    // could not record is refused here, before anything was started, so nothing ran.
    if let Some(intake) = capsule_route.intake()
        && let Err(error) = intake
            .record_accepted(attempt_id, capsule.lease_epoch)
            .await
    {
        pending_steers.discard(attempt_id);
        drop(stage_guard);
        warn!(%attempt_id, %error, "refusing a capsule the node intake journal could not record");
        let res = send_not_performed(
            transport,
            attempt_id,
            format!("node intake journal refused the attempt before launch: {error}"),
            fence,
        )
        .await
        .inspect_err(|send_err| {
            error!(%attempt_id, "failed to send the intake-journal refusal: {send_err}");
        });
        remove_queued();
        return res;
    }
    // Hand off `queued_attempts` -> `active_attempts` atomically with zero gap
    // BEFORE sending the start checkpoint so any concurrent `Resume` handshake
    // continuously includes `attempt_id`.
    if let Some(active) = &hooks.active_attempts {
        active.lock().insert(attempt_id);
    }
    remove_queued();
    if let Err(error) = transport
        .send_result(WorkerMessage::Checkpoint(StageCheckpoint::capsule_started(
            &capsule,
        )))
        .await
    {
        pending_steers.discard(attempt_id);
        if let Some(active) = &hooks.active_attempts {
            active.lock().remove(&attempt_id);
        }
        drop(stage_guard);
        error!(%attempt_id, "failed to send the capsule start checkpoint, so no container was launched: {error}");
        return Err(error);
    }
    let (cancel_tx, cancel_rx) = oneshot::channel::<String>();
    let steer_slot = crate::harness_adapter::register_attempt_steer_slot(attempt_id);
    for (seq, guidance) in pending_steers.take(attempt_id) {
        let _ = crate::harness_adapter::deliver_attempt_steer(attempt_id, seq, guidance);
    }
    slots.in_flight.insert(
        attempt_id,
        ActiveAttempt {
            fence: fence.clone(),
            cancel_tx: Some(cancel_tx),
            _steer_slot: steer_slot,
        },
    );
    let handle = slots.tasks.spawn(run_attempt(
        capsule,
        fence,
        Arc::clone(transport),
        Arc::clone(capsule_route),
        started,
        cancel_rx,
        stage_guard,
    ));
    slots.task_attempts.insert(handle.id(), attempt_id);
    Ok(())
}

/// RUN one admitted attempt in its own slot and send its terminal frame.
async fn run_attempt(
    capsule: Box<CapsuleAssignment>,
    fence: AttemptFence,
    transport: Arc<dyn WorkerSideTransport>,
    route: Arc<CapsuleRoute>,
    started: std::time::Instant,
    cancel_rx: oneshot::Receiver<String>,
    stage_guard: ActiveStageGuard,
) -> AttemptDone {
    let attempt_id = capsule.attempt_id;
    // The attempt's progress emitter, started after its start checkpoint so the
    // first frame the main can attribute precedes every frame it could carry.
    // `None` when the checked stage authored `progress_visibility = "off"` — the
    // authored knob is read off the frame the dispatcher stamped, and an emitter that
    // does not exist can emit nothing, which is the authored semantic kept by
    // construction.
    let progress =
        crate::capsule_progress::CapsuleProgress::start(&capsule, Arc::clone(&transport));
    let reported = route
        .execute(&capsule, started, cancel_rx, progress.as_ref())
        .await;
    // The emitter's drain is flushed BEFORE the terminal frame below, so the last
    // progress the main can attribute to this attempt lands ahead of the frame that
    // settles it.
    if let Some(progress) = progress {
        progress.finish().await;
    }
    drop(stage_guard);
    let message = match reported {
        Ok(message) => message,
        Err(refusal) => {
            warn!(
                %attempt_id,
                reason = %refusal.reason,
                performed = ?refusal.performed,
                "capsule attempt refused"
            );
            WorkerMessage::Failed {
                assignment_id: attempt_id,
                reason: refusal.reason,
                fence,
                // CARRIED, never inferred here: the loop cannot see whether the
                // container started, and `CapsuleRoute::execute` draws that line where
                // it happens.
                verdict: refusal.performed,
                // The charge the route decided where the capsule is known
                // (`execute_capsule_frame`): a cancelled turn's burn, a lost agent
                // turn's `Unavailable` naming its adapter and declared model, a shell
                // capsule's authoritative `0`, or `None` for a refusal that proves
                // nothing ran.
                usage: refusal.usage.map(|usage| *usage),
                // The model provider's failure class, stated only by an agent turn's
                // settlement beside a not-performed verdict
                // (`agent_turn::run_session_and_settle`).
                provider_failure: refusal.provider_failure,
            }
        }
    };
    AttemptDone {
        attempt_id,
        send_error: transport.send_result(message).await.err(),
    }
}

/// Send the PROVEN NOT PERFORMED refusal of an attempt that was never launched.
async fn send_not_performed(
    transport: &Arc<dyn WorkerSideTransport>,
    assignment_id: Ulid,
    reason: String,
    fence: AttemptFence,
) -> KataResult<()> {
    transport
        .send_result(WorkerMessage::Failed {
            assignment_id,
            reason,
            fence,
            verdict: DeliveryFailureProvenance::ProvenNotPerformed,
            usage: None,
            provider_failure: None,
        })
        .await
}

/// ROUTE ONE STOP to the slot it names, and to no other.
///
/// A stop for an attempt in flight must pass the worker-side fence
/// ([`fence_inbound_control_frame`] against THAT slot's held fence) before it fires
/// that slot's cancel, once; a refused stop is dropped and COUNTED, and no sibling
/// slot is touched either way.
///
/// A refused control frame is dropped, not failed: it is satisfied by definition (a
/// stop for a generation that already ended) or it is not this worker's to act on,
/// and obeying it would be a cross-generation or cross-worker kill. Two coordinates
/// (`target == assignment_id && fence_seen.lease_epoch == fence.lease_epoch`) are
/// not enough: a fence that never read `protocol_version` would OBEY a stop claiming
/// version 0 or 99, and one that never read `fence.worker_id` would let a stop
/// addressed to another worker be obeyed by whichever worker received it. See
/// `kata_transport::control_fence`.
///
/// A stop for an attempt NOT in flight is for one this worker does not hold — one
/// still queued in the transport, most often — and is REMEMBERED in
/// [`PendingStops`], so the attempt is refused at launch instead of the stop being lost.
fn route_stop(
    stop: WorkerControl,
    control_plane: (u64, u64),
    in_flight: &mut HashMap<Ulid, ActiveAttempt>,
    pending_stops: &mut PendingStops,
) {
    let Some(commanded) = CommandedAttempt::from_frame(&stop) else {
        return;
    };
    let stop_for = commanded.assignment_id;
    let Some(active) = in_flight.get_mut(&stop_for) else {
        pending_stops.remember(stop);
        return;
    };
    let held = HeldAttempt::holding(stop_for, &active.fence)
        .with_control_plane(control_plane.0, control_plane.1);
    match fence_inbound_control_frame(commanded, held) {
        Ok(()) => {
            let WorkerControl::Stop { reason, .. } = stop else {
                return;
            };
            if let Some(tx) = active.cancel_tx.take() {
                // The receiver lives inside the attempt's task; a send failure means
                // the attempt already finished, which is not an error.
                let _ = tx.send(reason);
            }
        }
        Err(refusal) => {
            metrics::counter!(
                "kata_worker_control_refused_total",
                "reason" => refusal.as_str()
            )
            .increment(1);
            warn!(
                %stop_for,
                reason = refusal.as_str(),
                "refusing a control frame: {refusal}"
            );
        }
    }
}

/// Route one live operator steering frame to the active in-capsule harness
/// holding `attempt_id`, or buffer it in [`PendingSteers`] if the dispatched
/// attempt is still queued on the transport ahead of [`admit`].
fn route_steer(
    attempt_id_str: &str,
    seq: u64,
    guidance: String,
    in_flight: &HashMap<Ulid, ActiveAttempt>,
    pending_steers: &mut PendingSteers,
) {
    let Ok(attempt_id) = Ulid::from_string(attempt_id_str) else {
        warn!(attempt_id = %attempt_id_str, seq, "dropping steer control frame with malformed attempt id");
        return;
    };
    if !in_flight.contains_key(&attempt_id) {
        debug!(%attempt_id, seq, "buffering steer control frame for queued/not-yet-admitted attempt");
        pending_steers.remember(attempt_id, seq, guidance);
        return;
    }
    let delivered = crate::harness_adapter::deliver_attempt_steer(attempt_id, seq, guidance);
    if !delivered {
        warn!(%attempt_id, seq, "live steer control frame could not be delivered to in-capsule harness");
    }
}

/// Bounded buffer of live steering instructions that arrived on `recv_control`
/// while the target `"dispatched"` capsule attempt was still queued ahead of
/// `admit()`, drained FIFO into `ATTEMPT_STEERS` as soon as the attempt is
/// admitted and discarded on every refusal/stop path.
#[derive(Debug, Default)]
pub(crate) struct PendingSteers {
    order: std::collections::VecDeque<ulid::Ulid>,
    steers: std::collections::HashMap<ulid::Ulid, std::collections::VecDeque<(u64, String)>>,
}

impl PendingSteers {
    pub(crate) const MAX_ATTEMPTS: usize = 64;
    pub(crate) const MAX_PER_ATTEMPT: usize = 64;

    pub(crate) fn remember(&mut self, attempt_id: ulid::Ulid, seq: u64, guidance: String) {
        if kata_types::steering::validate_steering_guidance(&guidance).is_err() {
            return;
        }
        let is_new = !self.steers.contains_key(&attempt_id);
        let queue = self.steers.entry(attempt_id).or_default();
        if queue.len() >= Self::MAX_PER_ATTEMPT {
            warn!(%attempt_id, seq, "dropping steer frame: per-attempt pending steer queue full");
            return;
        }
        queue.push_back((seq, guidance));
        if is_new {
            self.order.push_back(attempt_id);
            while self.order.len() > Self::MAX_ATTEMPTS {
                if let Some(oldest) = self.order.pop_front() {
                    self.steers.remove(&oldest);
                }
            }
        }
    }

    pub(crate) fn take(
        &mut self,
        attempt_id: ulid::Ulid,
    ) -> std::collections::VecDeque<(u64, String)> {
        let Some(queue) = self.steers.remove(&attempt_id) else {
            return std::collections::VecDeque::new();
        };
        if let Some(pos) = self.order.iter().position(|id| *id == attempt_id) {
            self.order.remove(pos);
        }
        queue
    }

    pub(crate) fn discard(&mut self, attempt_id: ulid::Ulid) {
        let _ = self.take(attempt_id);
    }
}

/// STOPS FOR ATTEMPTS THIS WORKER DOES NOT (YET) HOLD.
///
/// A stop the main sends for a capsule attempt still QUEUED on this worker (the
/// start-deadline leg settles one and stops it) must not be dropped: while idle the loop
/// has no attempt to stop, and while busy the worker-side fence refuses it as another
/// attempt's — and the queued frame would then launch a container for an attempt the
/// main had already settled. Such a stop is REMEMBERED here, keyed by attempt id, and the capsule
/// arm consults it immediately before launch: a stop that passes the worker-side fence
/// for the attempt's own generation refuses the launch, PROVEN NOT PERFORMED.
///
/// BOUNDED to [`Self::CAPACITY`] entries, oldest evicted first: a stop for an attempt
/// that never arrives here (it was placed elsewhere, or already finished) must not grow
/// the worker without limit, and an evicted entry costs exactly that — the settled
/// attempt's container launches. The main's legs do not see it (they read only live
/// attempts, and this one is settled), so what bounds that container is this worker's
/// own provider budget (`wall_time_ms` plus `PROVIDER_FRAME_MARGIN`), and its report is
/// refused by the fence against a terminal attempt. An entry is removed when its attempt
/// is taken at launch.
#[derive(Debug, Default)]
pub(crate) struct PendingStops {
    order: std::collections::VecDeque<ulid::Ulid>,
    stops: std::collections::HashMap<ulid::Ulid, kata_transport::types::WorkerControl>,
}

impl PendingStops {
    /// The most stops remembered at once.
    pub(crate) const CAPACITY: usize = 1024;

    /// Remember a `Stop` (anything else is ignored). A stale/older `Stop`
    /// never overwrites a newer valid `Stop` for the same attempt.
    pub(crate) fn remember(&mut self, stop: kata_transport::types::WorkerControl) {
        let kata_transport::types::WorkerControl::Stop {
            assignment_id,
            fence,
            ..
        } = &stop
        else {
            return;
        };
        if fence.protocol_version < kata_transport::control_fence::MIN_FENCED_COMMAND_VERSION
            || fence.protocol_version > kata_transport::control_fence::MAX_SUPPORTED_COMMAND_VERSION
        {
            return;
        }
        let attempt = *assignment_id;
        if let Some(kata_transport::types::WorkerControl::Stop {
            fence: existing, ..
        }) = self.stops.get(&attempt)
        {
            let incoming_key = (
                fence.control_generation,
                fence.control_incarnation,
                fence.lease_epoch,
            );
            let existing_key = (
                existing.control_generation,
                existing.control_incarnation,
                existing.lease_epoch,
            );
            if incoming_key < existing_key {
                return;
            }
        }
        if self.stops.insert(attempt, stop).is_none() {
            self.order.push_back(attempt);
        }
        while self.order.len() > Self::CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.stops.remove(&oldest);
            }
        }
    }

    /// Take the remembered stop for `attempt`, if it passes the worker-side fence for
    /// the generation this worker was handed (`fence`) and the live `(control_generation,
    /// control_incarnation)` pair, and answer its reason. A stop the fence refuses
    /// (another generation, another worker, an unfenced commander, or a stale control
    /// plane) is discarded, exactly as it would have been refused while the attempt ran.
    pub(crate) fn take_for_control(
        &mut self,
        attempt: ulid::Ulid,
        fence: &AttemptFence,
        control_plane: (u64, u64),
    ) -> Option<String> {
        let stop = self.stops.remove(&attempt)?;
        self.order.retain(|queued| *queued != attempt);
        let commanded = CommandedAttempt::from_frame(&stop)?;
        let held = HeldAttempt::holding(attempt, fence)
            .with_control_plane(control_plane.0, control_plane.1);
        fence_inbound_control_frame(commanded, held).ok()?;
        let kata_transport::types::WorkerControl::Stop { reason, .. } = stop else {
            return None;
        };
        Some(reason)
    }
}

#[cfg(test)]
mod tests {
    //! The coordinator's slot semantics, host-free: an in-process transport pair, a
    //! stand-in route, and every assertion read off the MAIN side of the pair or the
    //! stand-in's own record — never off the loop's state.

    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicUsize;

    use kata_transport::InProcessTransport;
    use kata_transport::WorkerTransport;
    use kata_transport::types::{CapsuleRef, CheckedDispatchFrame, DispatchFrame, TraceContext};
    use kata_types::execution_contract::{ArtifactPrivacy, ArtifactRef, CapsuleId, OccurrenceId};
    use kata_types::primitives::FixedBytes;
    use kata_types::recovery::{RecoveryCommand, RecoveryRefusal, RecoveryReply, RecoveryRequest};
    use kata_types::workflow::ProgressVisibility;
    use tokio::sync::{Barrier, mpsc};

    use super::*;
    use crate::capsule_execution::CapsuleAttemptRefusal;
    use crate::capsule_route::StandInExecution;

    const WORKER: &str = "worker-1";
    const LEASE_EPOCH: i64 = 7;
    /// The stand-in's teardown after a cancel: long enough that a loop which
    /// returned without awaiting it would be observed doing so.
    const TEARDOWN: Duration = Duration::from_millis(100);
    const WAIT: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        Started(Ulid),
        Cancelled(Ulid, String),
        TornDown(Ulid),
    }

    /// What the stand-in does with one attempt: an optional rendezvous it must reach
    /// first, then run until the test releases it or the loop cancels it. An attempt
    /// with no gate completes at once.
    struct Gate {
        barrier: Option<Arc<Barrier>>,
        release: oneshot::Receiver<()>,
    }

    /// The stand-in route: records every execution, the concurrent peak, and the
    /// order of starts, cancels and teardowns.
    struct Scripted {
        running: AtomicUsize,
        peak: AtomicUsize,
        executed: StdMutex<Vec<Ulid>>,
        torn_down: AtomicUsize,
        gates: StdMutex<HashMap<Ulid, Gate>>,
        panic_on: StdMutex<std::collections::HashSet<Ulid>>,
        events: mpsc::UnboundedSender<Event>,
        /// When set, the node intake journal file each execution reads its own
        /// attempt's row out of, through a SECOND, read-only SQLite connection.
        journal: Option<std::path::PathBuf>,
        /// What that read saw, per attempt: `(phase, lease_epoch, incarnation)`.
        journal_seen: StdMutex<HashMap<Ulid, Option<IntakeRow>>>,
    }

    impl Scripted {
        fn gate(&self, attempt: Ulid, barrier: Option<Arc<Barrier>>) -> oneshot::Sender<()> {
            let (release_tx, release) = oneshot::channel();
            self.gates
                .lock()
                .expect("gates")
                .insert(attempt, Gate { barrier, release });
            release_tx
        }

        fn panic_on(&self, attempt: Ulid) {
            self.panic_on.lock().expect("panic_on").insert(attempt);
        }

        fn executed(&self) -> Vec<Ulid> {
            self.executed.lock().expect("executed").clone()
        }
    }

    #[async_trait::async_trait]
    impl StandInExecution for Scripted {
        async fn execute(
            &self,
            frame: &CapsuleAssignment,
            mut cancel: oneshot::Receiver<String>,
            _progress: Option<&crate::capsule_progress::CapsuleProgress>,
        ) -> Result<WorkerMessage, CapsuleAttemptRefusal> {
            let attempt = frame.attempt_id;
            if let Some(path) = &self.journal {
                self.journal_seen
                    .lock()
                    .expect("journal_seen")
                    .insert(attempt, read_intake_row(path, attempt));
            }
            let now_running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now_running, Ordering::SeqCst);
            self.executed.lock().expect("executed").push(attempt);
            let _ = self.events.send(Event::Started(attempt));
            let gate = self.gates.lock().expect("gates").remove(&attempt);
            let mut cancelled = None;
            if let Some(Gate { barrier, release }) = gate {
                if let Some(barrier) = barrier {
                    barrier.wait().await;
                }
                tokio::select! {
                    _ = release => {}
                    Ok(reason) = &mut cancel => {
                        let _ = self.events.send(Event::Cancelled(attempt, reason.clone()));
                        tokio::time::sleep(TEARDOWN).await;
                        self.torn_down.fetch_add(1, Ordering::SeqCst);
                        let _ = self.events.send(Event::TornDown(attempt));
                        cancelled = Some(reason);
                    }
                }
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
            assert!(
                !self.panic_on.lock().expect("panic_on").remove(&attempt),
                "simulated attempt task panic for {attempt}"
            );
            if let Some(reason) = cancelled {
                return Err(CapsuleAttemptRefusal {
                    reason: format!("cancelled: {reason}"),
                    performed: DeliveryFailureProvenance::ProvenAmbiguous,
                    usage: None,
                    provider_failure: None,
                });
            }
            let blob = ArtifactRef::new(FixedBytes([9u8; 32]), 0, ArtifactPrivacy::Private);
            Ok(WorkerMessage::CompletedCapsule {
                attempt_id: attempt,
                fence: AttemptFence::echoing_capsule(frame),
                result: blob.clone(),
                work_delta: None,
                exit_code: Some(0),
                stdout: blob.clone(),
                stderr: blob,
                capture_exceeded: false,
                agent: None,
                provenance:
                    kata_types::execution_provenance::ExecutionProvenance::local_oci_runtime(
                        "stand-in",
                    ),
                egress_refusals: Vec::new(),
            })
        }
    }

    struct Rig {
        main: InProcessTransport,
        script: Arc<Scripted>,
        events: mpsc::UnboundedReceiver<Event>,
        worker: tokio::task::JoinHandle<KataResult<()>>,
    }

    impl Rig {
        fn start(
            slots: u32,
            recovery_binding: (
                Option<kata_types::identity::WorkerEffectDomain>,
                Option<Arc<kata_core::IdempotencyStore>>,
            ),
        ) -> Self {
            Self::start_with_intake(slots, recovery_binding, None)
        }

        fn start_with_intake(
            slots: u32,
            recovery_binding: (
                Option<kata_types::identity::WorkerEffectDomain>,
                Option<Arc<kata_core::IdempotencyStore>>,
            ),
            intake: Option<(std::path::PathBuf, crate::node_intake::NodeIntakeContext)>,
        ) -> Self {
            let (main, worker_side) = InProcessTransport::pair(16);
            let (events_tx, events) = mpsc::unbounded_channel();
            let script = Arc::new(Scripted {
                running: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                executed: StdMutex::new(Vec::new()),
                torn_down: AtomicUsize::new(0),
                gates: StdMutex::new(HashMap::new()),
                panic_on: StdMutex::new(std::collections::HashSet::new()),
                events: events_tx,
                journal: intake.as_ref().map(|(path, _)| path.clone()),
                journal_seen: StdMutex::new(HashMap::new()),
            });
            let route = Arc::new(CapsuleRoute::stand_in_for_test(
                Arc::clone(&script) as Arc<dyn StandInExecution>
            ));
            if let Some((_, context)) = intake {
                route.bind_remote_intake(context);
            }
            let worker = tokio::spawn(worker_loop(
                Arc::new(worker_side),
                route,
                Duration::from_secs(3600),
                recovery_binding,
                slots,
            ));
            Self {
                main,
                script,
                events,
                worker,
            }
        }

        fn capsule(start_deadline_ms: Option<u64>) -> CapsuleAssignment {
            CapsuleAssignment {
                attempt_id: Ulid::new(),
                execution_id: Ulid::new(),
                occurrence_id: OccurrenceId(FixedBytes([3u8; 32])),
                capsule: CapsuleRef {
                    id: CapsuleId(FixedBytes([4u8; 32])),
                    object: FixedBytes([5u8; 32]),
                    size_bytes: 128,
                },
                lease_epoch: LEASE_EPOCH,
                placed_on: smol_str::SmolStr::new(WORKER),
                command_id: None,
                effect_domain: None,
                start_deadline_ms,
                progress_visibility: ProgressVisibility::Off,
                trace: TraceContext::default(),
                isolation: None,
                worker_incarnation: 0,
                control_generation: 0,
                control_incarnation: 0,
            }
        }

        async fn dispatch(&self, capsule: &CapsuleAssignment) {
            let frame = DispatchFrame::Capsule(Box::new(capsule.clone()));
            WorkerTransport::dispatch(&self.main, CheckedDispatchFrame::new(frame).unwrap())
                .await
                .unwrap();
        }

        /// The next non-heartbeat message the worker sent.
        async fn next_message(&self) -> WorkerMessage {
            loop {
                let message = tokio::time::timeout(WAIT, WorkerTransport::recv(&self.main))
                    .await
                    .expect("the worker sent nothing in time")
                    .expect("the worker side closed");
                if !matches!(message, WorkerMessage::Heartbeat(_)) {
                    return message;
                }
            }
        }

        async fn next_event(&mut self) -> Event {
            tokio::time::timeout(WAIT, self.events.recv())
                .await
                .expect("the stand-in recorded nothing in time")
                .expect("the stand-in's event channel closed")
        }

        /// Wait for the stand-in to have started every attempt in `attempts`.
        async fn await_started(&mut self, attempts: &[Ulid]) {
            let mut pending: Vec<Ulid> = attempts.to_vec();
            while !pending.is_empty() {
                match self.next_event().await {
                    Event::Started(id) => pending.retain(|p| *p != id),
                    other => panic!("expected only starts, got {other:?}"),
                }
            }
        }

        /// Assert the stand-in records nothing more for a while.
        async fn assert_quiet(&mut self) {
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(self.events.try_recv().ok(), None);
        }

        async fn send_control(&self, control: WorkerControl) {
            WorkerTransport::send_control(&self.main, control)
                .await
                .unwrap();
        }

        async fn recovery(&self, command: RecoveryCommand) -> RecoveryReply {
            self.send_control(WorkerControl::Recovery(command)).await;
            loop {
                if let WorkerMessage::Recovery(reply) = self.next_message().await {
                    return reply;
                }
            }
        }

        /// A CONTROL-CHANNEL BARRIER: control frames are handled in order, so once the
        /// reply to this unbound recovery command is back, every control frame sent
        /// before it was handled.
        async fn control_barrier(&self) {
            let request = RecoveryRequest {
                artifact_id: Ulid::new(),
                request_nonce: Ulid::new(),
                domain: kata_types::identity::WorkerEffectDomain {
                    source_main: "main".into(),
                    membrane: kata_types::identity::WorkerMembraneId(Ulid::new()),
                    enrollment: Ulid::new(),
                },
            };
            let reply = self
                .recovery(RecoveryCommand::Begin {
                    request,
                    hold_ms: 1000,
                    max_bytes: 1024,
                })
                .await;
            assert!(matches!(reply, RecoveryReply::Refused { .. }), "{reply:?}");
        }

        fn stop(attempt: Ulid, worker_id: &str, reason: &str) -> WorkerControl {
            WorkerControl::Stop {
                assignment_id: attempt,
                fence: AttemptFence::commanding(LEASE_EPOCH, worker_id.into()),
                reason: reason.to_owned(),
            }
        }

        async fn finish(self) {
            WorkerTransport::shutdown(&self.main).await.unwrap();
            tokio::time::timeout(WAIT, self.worker)
                .await
                .expect("worker loop did not return")
                .expect("worker loop panicked")
                .expect("worker loop errored");
        }
    }

    /// `(phase, lease_epoch, incarnation)` of one intake journal row.
    type IntakeRow = (String, i64, i64);

    /// One attempt's intake row, read through a SECOND, read-only connection to the
    /// journal file — never through the journal the loop writes with.
    fn read_intake_row(path: &std::path::Path, attempt: Ulid) -> Option<IntakeRow> {
        use rusqlite::OptionalExtension as _;
        let observer = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("open the intake journal read-only");
        observer
            .query_row(
                "SELECT phase, lease_epoch, incarnation FROM intake_entries WHERE attempt_id = ?1",
                [attempt.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .expect("read the intake row")
    }

    #[tokio::test]
    async fn multi_slot_intake_journal_records_accepted_before_start_checkpoint_for_all_slots() {
        const INCARNATION: u64 = 11;
        const GENERATION: u64 = 3;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("intake_journal.db");
        let journal = Arc::new(kata_node_session::NodeIntakeJournal::open(&path).unwrap());
        let context = crate::node_intake::NodeIntakeContext::new(
            Arc::clone(&journal),
            INCARNATION,
            GENERATION,
        );
        let mut rig = Rig::start_with_intake(2, (None, None), Some((path.clone(), context)));

        // TWO SLOTS AT ONCE: both attempts run concurrently (a two-party rendezvous
        // inside execution), and each saw its own ACCEPTED row while running.
        let [a, b] = [Rig::capsule(None), Rig::capsule(None)];
        let barrier = Arc::new(Barrier::new(2));
        let release_a = rig.script.gate(a.attempt_id, Some(Arc::clone(&barrier)));
        let release_b = rig.script.gate(b.attempt_id, Some(barrier));
        rig.dispatch(&a).await;
        rig.dispatch(&b).await;
        // Each start checkpoint is preceded by its ACCEPTED row: read when the
        // checkpoint arrives, off the file.
        let mut checkpointed = Vec::new();
        while checkpointed.len() < 2 {
            if let WorkerMessage::Checkpoint(checkpoint) = rig.next_message().await {
                let row = read_intake_row(&path, checkpoint.assignment_id);
                assert!(
                    row.is_some(),
                    "{} checkpointed before its intake row was journaled",
                    checkpoint.assignment_id
                );
                checkpointed.push(checkpoint.assignment_id);
            }
        }
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;
        assert_eq!(rig.script.peak.load(Ordering::SeqCst), 2);
        {
            let seen = rig.script.journal_seen.lock().unwrap();
            for attempt in [a.attempt_id, b.attempt_id] {
                assert_eq!(
                    seen.get(&attempt),
                    Some(&Some((
                        "accepted".to_owned(),
                        LEASE_EPOCH,
                        i64::try_from(INCARNATION).unwrap()
                    ))),
                    "attempt {attempt} ran without its ACCEPTED intake row"
                );
            }
        }
        release_a.send(()).unwrap();
        release_b.send(()).unwrap();
        let mut completed = 0;
        while completed < 2 {
            if completed_id(&rig.next_message().await).is_some() {
                completed += 1;
            }
        }
        // A completion mid-incarnation deletes nothing: a crash after it must still
        // be able to report the attempt.
        for attempt in [a.attempt_id, b.attempt_id] {
            assert!(
                read_intake_row(&path, attempt).is_some(),
                "{attempt} was pruned"
            );
        }

        // REFUSALS BEFORE THE JOURNAL write nothing: an expired start deadline ...
        tokio::time::sleep(Duration::from_millis(30)).await;
        let expired = Rig::capsule(Some(kata_types::time::now_ms().saturating_sub(10)));
        rig.dispatch(&expired).await;
        let message = rig.next_message().await;
        assert_eq!(
            failed(&message),
            Some((
                expired.attempt_id,
                DeliveryFailureProvenance::ProvenNotPerformed
            )),
            "{message:?}"
        );
        assert_eq!(read_intake_row(&path, expired.attempt_id), None);

        // ... and a Stop that arrived while the attempt was queued.
        let blocker_a = Rig::capsule(None);
        let blocker_b = Rig::capsule(None);
        let release_blocker_a = rig.script.gate(blocker_a.attempt_id, None);
        let release_blocker_b = rig.script.gate(blocker_b.attempt_id, None);
        let stopped = Rig::capsule(None);
        for capsule in [&blocker_a, &blocker_b, &stopped] {
            rig.dispatch(capsule).await;
        }
        rig.await_started(&[blocker_a.attempt_id, blocker_b.attempt_id])
            .await;
        rig.send_control(Rig::stop(
            stopped.attempt_id,
            WORKER,
            "stopped while queued",
        ))
        .await;
        rig.control_barrier().await;
        release_blocker_a.send(()).unwrap();
        let mut blockers_done = 0;
        loop {
            let message = rig.next_message().await;
            if completed_id(&message).is_some() {
                blockers_done += 1;
            }
            if let Some((id, verdict)) = failed(&message) {
                assert_eq!(id, stopped.attempt_id);
                assert_eq!(verdict, DeliveryFailureProvenance::ProvenNotPerformed);
                break;
            }
        }
        assert_eq!(read_intake_row(&path, stopped.attempt_id), None);
        release_blocker_b.send(()).unwrap();
        while blockers_done < 2 {
            if completed_id(&rig.next_message().await).is_some() {
                blockers_done += 1;
            }
        }

        // FAIL-CLOSED: a negative lease epoch the journal cannot record ...
        let mut negative = Rig::capsule(None);
        negative.lease_epoch = -1;
        rig.dispatch(&negative).await;
        let message = rig.next_message().await;
        assert_eq!(
            failed(&message),
            Some((
                negative.attempt_id,
                DeliveryFailureProvenance::ProvenNotPerformed
            )),
            "{message:?}"
        );
        assert_eq!(read_intake_row(&path, negative.attempt_id), None);

        // ... and a journal that refuses to regress a STARTED entry to ACCEPTED.
        let regressed = Rig::capsule(None);
        let attempt_str = regressed.attempt_id.to_string();
        let epoch = u64::try_from(LEASE_EPOCH).unwrap();
        journal
            .record_accepted(&attempt_str, INCARNATION, GENERATION, epoch, 1)
            .unwrap();
        journal
            .record_started(&attempt_str, INCARNATION, GENERATION, epoch, 2)
            .unwrap();
        rig.dispatch(&regressed).await;
        let message = rig.next_message().await;
        assert_eq!(
            failed(&message),
            Some((
                regressed.attempt_id,
                DeliveryFailureProvenance::ProvenNotPerformed
            )),
            "{message:?}"
        );
        assert_eq!(
            read_intake_row(&path, regressed.attempt_id).map(|row| row.0),
            Some("started".to_owned())
        );

        let executed = rig.script.executed();
        for refused in [
            expired.attempt_id,
            stopped.attempt_id,
            negative.attempt_id,
            regressed.attempt_id,
        ] {
            assert!(!executed.contains(&refused), "{refused} ran");
        }
        rig.finish().await;
    }

    fn completed_id(message: &WorkerMessage) -> Option<Ulid> {
        match message {
            WorkerMessage::CompletedCapsule { attempt_id, .. } => Some(*attempt_id),
            _ => None,
        }
    }

    fn failed(message: &WorkerMessage) -> Option<(Ulid, DeliveryFailureProvenance)> {
        match message {
            WorkerMessage::Failed {
                assignment_id,
                verdict,
                ..
            } => Some((*assignment_id, *verdict)),
            _ => None,
        }
    }

    #[tokio::test]
    async fn multi_slot_worker_executes_concurrently_up_to_slots_cap() {
        let mut rig = Rig::start(2, (None, None));
        let [a, b, c] = [Rig::capsule(None), Rig::capsule(None), Rig::capsule(None)];
        // A and B meet at a two-party rendezvous INSIDE execution: neither passes it
        // unless both are running at once.
        let barrier = Arc::new(Barrier::new(2));
        let release_a = rig.script.gate(a.attempt_id, Some(Arc::clone(&barrier)));
        let release_b = rig.script.gate(b.attempt_id, Some(barrier));
        let release_c = rig.script.gate(c.attempt_id, None);
        for capsule in [&a, &b, &c] {
            rig.dispatch(capsule).await;
        }
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;
        // Both slots are full: C is not started while A and B run.
        rig.assert_quiet().await;
        assert_eq!(rig.script.peak.load(Ordering::SeqCst), 2);
        release_a.send(()).unwrap();
        rig.await_started(&[c.attempt_id]).await;
        release_b.send(()).unwrap();
        release_c.send(()).unwrap();

        let mut started = Vec::new();
        let mut completed = Vec::new();
        while completed.len() < 3 {
            let message = rig.next_message().await;
            match &message {
                WorkerMessage::Checkpoint(checkpoint) => {
                    assert_eq!(checkpoint.sequence, 0);
                    started.push(checkpoint.assignment_id);
                }
                other => {
                    let id = completed_id(other).unwrap_or_else(|| panic!("{other:?}"));
                    assert!(
                        started.contains(&id),
                        "{id} completed before its start checkpoint"
                    );
                    completed.push(id);
                }
            }
        }
        assert_eq!(
            rig.script.peak.load(Ordering::SeqCst),
            2,
            "never more than slots"
        );
        let mut executed = rig.script.executed();
        executed.sort();
        let mut expected = vec![a.attempt_id, b.attempt_id, c.attempt_id];
        expected.sort();
        assert_eq!(executed, expected);
        rig.finish().await;
    }

    #[tokio::test]
    async fn stop_cancels_only_target_slot_while_sibling_completes() {
        let mut rig = Rig::start(2, (None, None));
        let [a, b] = [Rig::capsule(None), Rig::capsule(None)];
        let _release_a = rig.script.gate(a.attempt_id, None);
        let release_b = rig.script.gate(b.attempt_id, None);
        rig.dispatch(&a).await;
        rig.dispatch(&b).await;
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;

        // Addressed to another worker: refused, and no slot is touched.
        rig.send_control(Rig::stop(a.attempt_id, "worker-2", "misaddressed"))
            .await;
        rig.control_barrier().await;
        rig.assert_quiet().await;

        rig.send_control(Rig::stop(a.attempt_id, WORKER, "operator stop"))
            .await;
        assert_eq!(
            rig.next_event().await,
            Event::Cancelled(a.attempt_id, "operator stop".into())
        );
        assert_eq!(rig.next_event().await, Event::TornDown(a.attempt_id));
        release_b.send(()).unwrap();

        let mut a_failed = None;
        let mut b_completed = false;
        while a_failed.is_none() || !b_completed {
            let message = rig.next_message().await;
            if let Some((id, verdict)) = failed(&message) {
                assert_eq!(id, a.attempt_id, "only A may fail");
                a_failed = Some(verdict);
            } else if let Some(id) = completed_id(&message) {
                assert_eq!(id, b.attempt_id, "A was stopped, it cannot complete");
                b_completed = true;
            }
        }
        assert_eq!(a_failed, Some(DeliveryFailureProvenance::ProvenAmbiguous));
        assert_eq!(rig.script.torn_down.load(Ordering::SeqCst), 1);
        rig.finish().await;
    }

    #[tokio::test]
    async fn queued_stop_refuses_third_attempt_while_two_slots_busy() {
        let mut rig = Rig::start(2, (None, None));
        let [a, b, c] = [Rig::capsule(None), Rig::capsule(None), Rig::capsule(None)];
        let release_a = rig.script.gate(a.attempt_id, None);
        let release_b = rig.script.gate(b.attempt_id, None);
        for capsule in [&a, &b, &c] {
            rig.dispatch(capsule).await;
        }
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;
        // C is still queued in the transport: the stop is remembered.
        rig.send_control(Rig::stop(c.attempt_id, WORKER, "stopped while queued"))
            .await;
        rig.control_barrier().await;
        release_a.send(()).unwrap();

        let mut c_verdict = None;
        while c_verdict.is_none() {
            let message = rig.next_message().await;
            if let Some((id, verdict)) = failed(&message) {
                assert_eq!(id, c.attempt_id);
                c_verdict = Some(verdict);
            } else if let WorkerMessage::Checkpoint(checkpoint) = &message {
                assert_ne!(checkpoint.assignment_id, c.attempt_id, "C must never start");
            }
        }
        assert_eq!(
            c_verdict,
            Some(DeliveryFailureProvenance::ProvenNotPerformed)
        );
        release_b.send(()).unwrap();
        rig.assert_quiet().await;
        assert!(!rig.script.executed().contains(&c.attempt_id));
        rig.finish().await;
    }

    #[tokio::test]
    async fn start_deadline_exemption_tracks_saturated_to_free_transition() {
        let mut rig = Rig::start(2, (None, None));
        let [a, b] = [Rig::capsule(None), Rig::capsule(None)];
        let release_a = rig.script.gate(a.attempt_id, None);
        let release_b = rig.script.gate(b.attempt_id, None);
        rig.dispatch(&a).await;
        rig.dispatch(&b).await;
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;

        // (a) C's deadline elapses while BOTH slots are busy: backpressure, exempt.
        let c = Rig::capsule(Some(kata_types::time::now_ms() + 50));
        let release_c = rig.script.gate(c.attempt_id, None);
        rig.dispatch(&c).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        release_a.send(()).unwrap();
        rig.await_started(&[c.attempt_id]).await;

        // (b) The worker is saturated again (B, C). C finishing frees a slot
        // (saturated -> free); from then on a slot sits idle while B runs.
        release_c.send(()).unwrap();
        loop {
            if completed_id(&rig.next_message().await) == Some(c.attempt_id) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        // D's deadline elapses while a slot is idle ...
        let d_deadline = kata_types::time::now_ms();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // ... and B's finish (1 -> 0) proves nothing about D's wait.
        release_b.send(()).unwrap();
        loop {
            if completed_id(&rig.next_message().await) == Some(b.attempt_id) {
                break;
            }
        }
        let d = Rig::capsule(Some(d_deadline));
        rig.dispatch(&d).await;
        let message = rig.next_message().await;
        assert_eq!(
            failed(&message),
            Some((d.attempt_id, DeliveryFailureProvenance::ProvenNotPerformed)),
            "{message:?}"
        );
        assert!(!rig.script.executed().contains(&d.attempt_id));
        rig.finish().await;
    }

    #[tokio::test]
    async fn control_channel_loss_cancels_all_in_flight_slots_and_waits_for_teardown() {
        let mut rig = Rig::start(2, (None, None));
        let [a, b] = [Rig::capsule(None), Rig::capsule(None)];
        let _release_a = rig.script.gate(a.attempt_id, None);
        let _release_b = rig.script.gate(b.attempt_id, None);
        rig.dispatch(&a).await;
        rig.dispatch(&b).await;
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;

        WorkerTransport::shutdown(&rig.main).await.unwrap();
        tokio::time::timeout(WAIT, &mut rig.worker)
            .await
            .expect("worker loop did not return")
            .expect("worker loop panicked")
            .expect("a lost main is a clean end");
        // The loop returned only after BOTH teardowns finished.
        assert_eq!(rig.script.torn_down.load(Ordering::SeqCst), 2);
        let mut cancelled = Vec::new();
        while let Ok(event) = rig.events.try_recv() {
            if let Event::Cancelled(id, _) = event {
                cancelled.push(id);
            }
        }
        cancelled.sort();
        let mut expected = vec![a.attempt_id, b.attempt_id];
        expected.sort();
        assert_eq!(cancelled, expected);
    }

    #[tokio::test]
    async fn recovery_begin_reports_busy_while_any_slot_is_active() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(
            kata_core::IdempotencyStore::open(directory.path().join("idempotency.db")).unwrap(),
        );
        let domain = kata_types::identity::WorkerEffectDomain {
            source_main: "main".into(),
            membrane: store.membrane_id().unwrap(),
            enrollment: Ulid::new(),
        };
        let mut rig = Rig::start(2, (Some(domain.clone()), Some(store)));
        let begin = || RecoveryCommand::Begin {
            request: RecoveryRequest {
                artifact_id: Ulid::new(),
                request_nonce: Ulid::new(),
                domain: domain.clone(),
            },
            hold_ms: 1000,
            max_bytes: 64 * 1024 * 1024,
        };
        let a = Rig::capsule(None);
        let release_a = rig.script.gate(a.attempt_id, None);
        rig.dispatch(&a).await;
        rig.await_started(&[a.attempt_id]).await;

        // One slot busy, one free: still busy.
        let reply = rig.recovery(begin()).await;
        assert!(
            matches!(
                reply,
                RecoveryReply::Refused {
                    reason: RecoveryRefusal::Busy,
                    ..
                }
            ),
            "{reply:?}"
        );

        release_a.send(()).unwrap();
        loop {
            if completed_id(&rig.next_message().await) == Some(a.attempt_id) {
                break;
            }
        }
        let reply = rig.recovery(begin()).await;
        assert!(matches!(reply, RecoveryReply::Ready { .. }), "{reply:?}");
        rig.finish().await;
    }

    #[tokio::test]
    async fn panicking_slot_cancels_and_drains_sibling_cleanly() {
        let mut rig = Rig::start(2, (None, None));
        let a = Rig::capsule(None);
        let b = Rig::capsule(None);
        let barrier = Arc::new(Barrier::new(2));
        let release_a = rig.script.gate(a.attempt_id, Some(Arc::clone(&barrier)));
        let _release_b = rig.script.gate(b.attempt_id, Some(barrier));
        rig.script.panic_on(a.attempt_id);
        rig.dispatch(&a).await;
        rig.dispatch(&b).await;
        rig.await_started(&[a.attempt_id, b.attempt_id]).await;

        // Release slot A so it panics while slot B is still held at its gate.
        release_a.send(()).unwrap();
        let outcome = tokio::time::timeout(WAIT, &mut rig.worker)
            .await
            .expect("worker loop did not return after panic")
            .expect("worker loop coordinator itself did not panic");
        let err =
            outcome.expect_err("a panicking attempt task ends the loop with a protocol error");
        assert!(
            matches!(err, KataError::Protocol(_)),
            "expected KataError::Protocol, got {err:?}"
        );
        // Slot B must have been cancelled and torn down before worker_loop returned.
        assert_eq!(rig.script.torn_down.load(Ordering::SeqCst), 1);
        let mut cancelled_b = false;
        while let Ok(event) = rig.events.try_recv() {
            if let Event::Cancelled(id, _) = event
                && id == b.attempt_id
            {
                cancelled_b = true;
            }
        }
        assert!(
            cancelled_b,
            "sibling slot B was not cancelled after slot A panicked"
        );
    }

    #[test]
    fn route_steer_buffers_for_dispatched_attempt_before_admit_and_drains_fifo() {
        let attempt_id = Ulid::new();
        let in_flight: HashMap<Ulid, ActiveAttempt> = HashMap::new();
        let mut pending = PendingSteers::default();

        // Steer arrives while the dispatched attempt is still queued ahead of `admit()`.
        route_steer(
            &attempt_id.to_string(),
            1,
            "first queued guidance".to_owned(),
            &in_flight,
            &mut pending,
        );
        route_steer(
            &attempt_id.to_string(),
            2,
            "second queued guidance".to_owned(),
            &in_flight,
            &mut pending,
        );

        // Once admitted, `register_attempt_steer_slot` + drain forwards both FIFO
        // into `ATTEMPT_STEERS` so attaching the harness sender receives them in order.
        let _slot = crate::harness_adapter::register_attempt_steer_slot(attempt_id);
        for (seq, guidance) in pending.take(attempt_id) {
            assert!(
                crate::harness_adapter::deliver_attempt_steer(attempt_id, seq, guidance),
                "drained queued steer #{seq} must deliver to admitted slot"
            );
        }
        assert!(pending.take(attempt_id).is_empty());

        // Eviction bound: exceeding MAX_ATTEMPTS evicts oldest attempt cleanly.
        let mut bounded = PendingSteers::default();
        let first = Ulid::new();
        bounded.remember(first, 1, "oldest".to_owned());
        for i in 0..PendingSteers::MAX_ATTEMPTS {
            bounded.remember(Ulid::new(), i as u64 + 2, "entry".to_owned());
        }
        assert!(
            bounded.take(first).is_empty(),
            "oldest buffered attempt must evict once MAX_ATTEMPTS is exceeded"
        );
    }
}
