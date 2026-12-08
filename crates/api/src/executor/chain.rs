//! Authority-chain witnesses: what the durable chain says about how an execution
//! ended, and the workflow-level failure recorded when a run errors before any
//! real stage lands.

#[allow(clippy::wildcard_imports)]
use super::*;

/// What one parked assignment's chain row carries.
pub(super) struct DecidingPlaneAssignment {
    pub(super) execution_id: Ulid,
    stage_name: SmolStr,
    state: String,
}

impl DecidingPlaneAssignment {
    fn is(&self, state: &str) -> bool {
        self.state == state
    }

    fn is_terminal(&self) -> bool {
        kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&self.state.as_str())
    }
}

/// Resolve both attempt and workerless admissions from the authority chain.
pub(super) fn deciding_plane_assignment(
    dispatcher: &Dispatcher,
    assignment_id: Ulid,
) -> KataResult<Option<DecidingPlaneAssignment>> {
    let face = dispatcher.execution_lifecycle();
    let db = face.db();
    if let Some(row) = db.attempt(assignment_id)? {
        return Ok(Some(DecidingPlaneAssignment {
            execution_id: row.execution_id,
            stage_name: smol_str::SmolStr::new(row.stage_id.as_str()),
            state: "live".to_string(),
        }));
    }
    Ok(db
        .undispatched_stage_admission(assignment_id)?
        .map(|admission| DecidingPlaneAssignment {
            execution_id: admission.execution_id,
            stage_name: smol_str::SmolStr::new(admission.stage_name.as_str()),
            state: "parked".to_string(),
        }))
}

/// Report the actual admitted authority when a workflow sentinel id collides.
fn workflow_level_failure_collision(
    execution_id: Ulid,
    existing: &DecidingPlaneAssignment,
    which: &str,
) -> KataError {
    KataError::Storage(format!(
        "workflow-level failure assignment id collision ({which}) for execution {execution_id}: \
         existing execution={} stage={} state={}",
        existing.execution_id, existing.stage_name, existing.state,
    ))
}

#[doc(hidden)]
pub fn persist_workflow_level_failure_for_program(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
    program: &ExecutionProgram,
    error: &str,
) -> kata_types::error::KataResult<()> {
    let assignment_id = workflow_level_failure_assignment_id(execution_id, program);
    if let Some(existing) = deciding_plane_assignment(dispatcher, assignment_id)? {
        // THE IDENTITY CONJUNCTS BOTH PLANES CARRY. `stage_id` is
        // `StageId(stage_name)` for a synthetic-metadata authority, so this pair is
        // exactly what `admit_undispatched_stage` records for the sentinel class.
        if existing.execution_id != execution_id
            || existing.stage_name.as_str() != WORKFLOW_LEVEL_STAGE_NAME
        {
            return Err(workflow_level_failure_collision(
                execution_id,
                &existing,
                "identity",
            ));
        }
        if existing.is("failed") {
            // Already the terminal this function records. Nothing to do.
        } else if existing.is_terminal() {
            return Err(KataError::Storage(format!(
                "workflow-level failure assignment {assignment_id} is terminal but not failed (status={})",
                existing.state
            )));
        } else {
            // The complete admission already exists on the authority chain.
            dispatcher.mark_failed_and_fold_attempt(assignment_id, error.to_string())?;
        }
        return Ok(());
    }

    dispatcher.admit_undispatched_stage(
        execution_id,
        assignment_id,
        WORKFLOW_LEVEL_STAGE_NAME,
        WORKFLOW_LEVEL_STAGE_NAME,
    )?;
    dispatcher.mark_failed_and_fold_attempt(assignment_id, error.to_string())?;
    Ok(())
}

/// Does the DECIDING plane already hold this execution's workflow-level failure
/// sentinel, so the incomplete one can be repaired?
///
/// # Polarity: FAIL CLOSED on a plane that cannot be read
///
/// `?` rather than "treat unreadable as absent", and the caller
/// (`prepare_in_flight_recovery`'s `Resume` arm) already maps it to
/// `ExecutorError::DurabilityFailed`, which refuses the whole recovery batch. That is
/// the direction the existing signature had already chosen and it is the right one:
/// reading an unreadable plane as "there is no sentinel" would resume an execution
/// whose durable failure record is half written, and the repair below is the only
/// thing that finishes it.
pub(super) fn repair_workflow_level_failure_if_present(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
    program: &ExecutionProgram,
) -> kata_types::error::KataResult<bool> {
    let assignment_id = workflow_level_failure_assignment_id(execution_id, program);
    if deciding_plane_assignment(dispatcher, assignment_id)?.is_some() {
        persist_workflow_level_failure_for_program(
            dispatcher,
            execution_id,
            program,
            "main restart repaired incomplete workflow-level failure sentinel",
        )?;
        return Ok(true);
    }
    Ok(false)
}

/// The AUTHORITY chain's view of one execution's stages.
///
/// # Why kata-api has this at all
///
/// The recovery, closeout and isolated-resume paths below each DECIDE from an
/// execution's stage history: whether an `Admitting` row dispatched before it was
/// authorized, whether a `Terminalizing` closeout may finish, and whether a missing
/// workspace is the benign pre-dispatch window or a lost isolated candidate. A read
/// that changes a decision is an authority consultation and belongs on the chain.
///
/// Every one of these predicates reads an empty history as "nothing happened yet",
/// so a read that answered EMPTY for an execution it cannot see would fail them all
/// in the SAME direction: the `Admitting` refusal would stop refusing, and the
/// `Terminalizing` closeout would stop finding the non-terminal stage that must
/// block it.
///
/// # Invariant
///
/// FAILS CLOSED, via [`Dispatcher::execution_stage_states`], which refuses an
/// execution the nucleus does not hold rather than answering "no stages". That
/// polarity is the whole point: an absence read as an empty history is exactly the
/// mistake above. Production reaches these paths only for
/// executions enumerated FROM the operational `execution_lifecycle` table, so the
/// refusal is production-inert.
///
/// # What that invariant does NOT cover
///
/// It separates an ABSENT EXECUTION (`Err`) from a present one. It says nothing
/// about the difference between "this execution has no stages" and "this
/// execution's stages are not on this plane", because from the chain alone those
/// are the same `Ok(vec![])`.
///
/// So every consumer of this function owes its own reading of the EMPTY vector,
/// stated at the call site. Composing it with `.find(|s| !s.is_terminal())` and
/// treating `None` as "all terminal" is the one reading that is always wrong;
/// [`ChainTerminalWitness`] makes the third answer unignorable.
fn execution_chain_stage_states(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> KataResult<Vec<kata_core::operational::ChainStageState>> {
    dispatcher.execution_stage_states(execution_id)
}

/// Does the AUTHORITY chain hold NO stage history at all for `execution_id`?
///
/// `Ok(true)`, `Ok(false)` and `Err` are different answers and are kept
/// different: an empty chain is an ordinary state (nothing dispatched yet), an
/// unreadable one is a refusal that reaches the caller.
pub(super) fn execution_chain_history_is_empty(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> KataResult<bool> {
    Ok(execution_chain_stage_states(dispatcher, execution_id)?.is_empty())
}

/// What the AUTHORITY chain can WITNESS about one execution's stage terminality.
///
/// # Three answers, not two
///
/// `WorkflowExecutor::repair_terminalizing_execution` asks "does any stage still
/// hold non-terminal assignment authority?". Answering it with
/// `.find(|s| !s.is_terminal())` over [`execution_chain_stage_states`] is correct
/// per ROW — `ChainStageState::is_terminal` treats an absent state as NOT
/// terminal, which is the fail-closed direction — and wrong for the empty SET:
/// `find` over no rows returns `None`, which reads as "every stage is terminal". A
/// chain holding nothing for the execution would then SATISFY the contradiction
/// check whose entire purpose is to catch a terminal intent standing beside live
/// stage authority.
///
/// The rule: collapsing terminal to `None` would make "finished" and "never
/// existed" the same answer at the exact seam where they must differ.
/// `ChainStageState` already keeps `None` apart from a
/// terminal state per row; nothing kept the empty COLLECTION apart from an
/// all-terminal one, so this type does — and it is an enum rather than a second
/// boolean precisely so a caller cannot fall through the third case by writing no
/// code for it: the mistake is unrepresentable, not merely tested.
///
/// # This is NOT a mixed-plane consultation
///
/// The distinction it restores is chain-internal: "the chain holds no row" is a fact
/// about the chain. What each caller then DOES with `NoHistory` is its own
/// fail-safe polarity to choose, stated at the call site.
///
/// # Absent EXECUTION is still a different answer again
///
/// `Err` — [`Dispatcher::execution_stage_states`] gates on
/// [`Dispatcher::attempt_chain_nucleus`] and refuses an execution the nucleus does
/// not hold. So the three variants here all presuppose an execution this plane
/// speaks for; they never stand in for one it does not.
#[derive(Debug)]
pub(super) enum ChainTerminalWitness {
    /// The chain holds at least one stage for the execution and EVERY one of them
    /// is terminal. This is the only value that positively witnesses a coherent
    /// closeout.
    AllTerminal,
    /// The chain holds a stage that is NOT terminal, and names it. The `state` is
    /// the folded chain state — `None` here means a row exists whose lifecycle
    /// could not be read, which `ChainStageState::state` documents as CORRUPTION
    /// rather than "not started", and which is non-terminal for the same reason.
    NonTerminal {
        assignment_id: Ulid,
        state: Option<String>,
    },
    /// The chain holds NO stage for the execution at all, so it witnesses NEITHER
    /// terminality nor its absence. Callers must decide this case explicitly; it is
    /// never `AllTerminal` by default.
    NoHistory,
}

/// Ask the AUTHORITY chain whether every stage of `execution_id` is terminal,
/// keeping the empty answer distinct. See
/// [`ChainTerminalWitness`].
pub(super) fn chain_terminal_witness(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> KataResult<ChainTerminalWitness> {
    let stages = execution_chain_stage_states(dispatcher, execution_id)?;
    if let Some(non_terminal) = stages.iter().find(|stage| !stage.is_terminal()) {
        return Ok(ChainTerminalWitness::NonTerminal {
            assignment_id: non_terminal.assignment_id,
            state: non_terminal.state.clone(),
        });
    }
    if stages.is_empty() {
        return Ok(ChainTerminalWitness::NoHistory);
    }
    Ok(ChainTerminalWitness::AllTerminal)
}

/// Did any stage of `execution_id` end in FAILURE on the authority chain, ignoring
/// the workflow-level failure sentinel?
///
/// # The sentinel discriminator is the NAME alone
///
/// The chain records the sentinel through [`Dispatcher::admit_undispatched_stage`]
/// — it is structurally undispatchable — and the undispatched-stage admission
/// carries the stage id and the stage NAME, not the dispatch kind. So the
/// dispatch kind has no durable home on this plane for this class.
///
/// It does not need one: `WORKFLOW_LEVEL_STAGE_NAME`
/// is a kata-RESERVED sentinel (`__workflow__`, chosen for a prefix "no
/// operator-authored workflow would collide with"), `persist_workflow_level_failure_for_program`
/// is its only producer, and `repair_workflow_level_failure_if_present`'s sibling
/// check discriminates on the name ALONE. The name IS the class here; the
/// dispatch kind would be a second spelling of one fact, not a stricter test.
pub(super) fn execution_has_real_stage_that_ended_without_completing(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> KataResult<bool> {
    Ok(execution_chain_stage_states(dispatcher, execution_id)?
        .iter()
        .any(|stage| {
            chain_stage_ended_without_completing(stage)
                && stage.stage_name != WORKFLOW_LEVEL_STAGE_NAME
        }))
}

/// Did any stage of `execution_id` reach a NON-COMPLETION terminal on the
/// authority chain, sentinel included?
pub(super) fn execution_has_stage_that_ended_without_completing(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> KataResult<bool> {
    Ok(execution_chain_stage_states(dispatcher, execution_id)?
        .iter()
        .any(chain_stage_ended_without_completing))
}

/// EVERY terminal that is not a completion, in the chain's stamped state
/// vocabulary — `failed`, `cancelled`, `orphaned`.
///
/// The tags are [`kata_types::ledger::AssignmentStatus::tag`]'s, which is what
/// `MainSideTransition::state` carries — a rename-free carry rather than a mapping
/// table that could disagree with the column's CHECK. Spelled once so the two
/// predicates above cannot drift into two definitions of "did not complete".
///
/// # Why `cancelled` is here, and why the NAME says "without completing"
///
/// Without `cancelled`, both callers would misread the cancelled population: the
/// closeout would write a workflow-level failure SENTINEL beside a cancel that
/// already has a real terminal, and the resume path would not recognize the
/// post-park pre-terminal crash window for it. A name like "failed" over this
/// set would be ambiguous, so the name states the question the callers actually
/// ask.
fn chain_stage_ended_without_completing(stage: &kata_core::operational::ChainStageState) -> bool {
    stage.is("failed") || stage.is("cancelled") || stage.is("orphaned")
}

/// THE EXECUTION'S DURABLE TERMINAL, decided once for both run tasks.
///
/// Spelled once for the live task and the resumed task: a decision this
/// consequential (it is what
/// `WorkflowExecutor::require_terminal_lifecycle_for_parking` later branches on)
/// with two copies is two places for the next reader to fix only one of.
///
/// `run_label` names the caller in the diagnostic.
///
/// # Ordering
///
/// CANCELLED WINS over the run's own `Ok`/`Err`. An operator stop that the worker
/// honoured can leave the runner returning either — the stage's terminal is what
/// says the operator ended this run, not the runner's return value.
///
/// # NAMED RESIDUE: `Ok` + `Cancelled` reaches no workspace path
///
/// Both run tasks put their candidate-park block inside the `Err(e)` arm of
/// `match run_result`, so an execution this function calls `Cancelled` on a run
/// that returned `Ok` neither parks nor becomes promotable —
/// `WorkflowExecutor::promote` requires `Completed` — and the live isolated
/// worktree is left with no operator path to it.
///
/// The combination is NOT unreachable, and the ordering paragraph directly above
/// is the argument that it is not: a cancelled stage normally fails its run
/// (`WorkflowRunner`'s fold routes `FoldOutcome::Cancelled` through the same
/// `fail_stage` as `Failed`, and kata authors no tolerated-stage-failure policy),
/// but a failed child invocation whose `required` is false is recorded only as an
/// advisory failure (`attach_child_invocation_rows` in the workflow crate's
/// `runner::dispatch::executable_child`) — so an operator cancel that catches
/// only an OPTIONAL child invocation live leaves the parent stage completing, the
/// run returning `Ok`, and this function answering `Cancelled`.
///
/// # The open decision, so the next reader can act instead of re-deriving
///
/// The symptom is a stranded worktree; the OPEN QUESTION is what an operator is
/// entitled to do with the output of a run that completed while an operator
/// cancel landed on part of it. Exactly one of two answers has to be chosen, and
/// this function's `Cancelled` label is correct under BOTH — which is why the
/// repair does not belong here:
///
/// 1. **PARK IT.** Move the candidate-park block out of the `Err(e)` arm of
///    `match run_result` in both run tasks so it runs on any non-`Completed`
///    terminal. The operator gets a `parked/<label>` ref and replays from it.
///    Cost: `WorkflowExecutor::park_candidate` is destructive, so it must clear
///    `require_terminal_lifecycle_for_parking` — which reads the stop-ack
///    evidence on this terminal too, so a park on a
///    still-outstanding stop refuses and the run task must treat that refusal as
///    a retained worktree rather than a failure to report.
/// 2. **MAKE IT PROMOTABLE.** Widen `WorkflowExecutor::promote`'s
///    `Completed`-only guard to admit a `Cancelled` execution whose every
///    REQUIRED stage completed. Cost: `promote` merges into the base branch, so
///    this hands an operator a one-step path from "I cancelled it" to "it is
///    merged", and the guard would then have to distinguish a cancel that caught
///    only an optional child from one that caught a required stage — a
///    distinction the chain does not currently project.
///
/// (1) is the smaller change and preserves the invariant that only a fully
/// completed execution merges; (2) is what an operator who cancelled a
/// best-effort child probably WANTS. It is a product judgement about what a
/// cancel means for work already done, not an engineering one.
///
/// Left as residue rather than repaired here: the repair is the
/// workspace-lifecycle decision above rather than a terminal-labelling one, and
/// no test in this tree constructs the optional-child fanout program that
/// reaches it — so a fix would land unexercised.
pub(super) fn terminal_lifecycle_for_run(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
    run_succeeded: bool,
    run_label: &str,
) -> Result<ExecutionLifecycleState, String> {
    let cancelled =
        execution_has_cancelled_assignment(dispatcher, execution_id).map_err(|error| {
            format!(
                "read the authority chain's assignment states before deciding {run_label} \
                 {execution_id}'s terminal outcome: {error}"
            )
        })?;
    Ok(if cancelled {
        ExecutionLifecycleState::Cancelled
    } else if run_succeeded {
        ExecutionLifecycleState::Completed
    } else {
        ExecutionLifecycleState::Failed
    })
}

/// Did any stage of `execution_id` end in a CANCELLATION on the authority chain?
///
/// # A LIFECYCLE read, never a REASON PREFIX
///
/// A test like
/// `state.failure_reason().is_some_and(|r| r.starts_with("cancelled:"))`
/// would be an authority consultation keyed on prose — and wrong:
/// `Dispatcher::handle_stage_failure`\'s standing-stop branch REWRITES the
/// worker\'s reason before terminalizing ("stage failed under a standing operator
/// stop, … Underlying failure: {reason}"), so a `"cancelled:"` prefix
/// is not at the front of the string.
///
/// The consequence would not be legibility. This predicate decides the
/// execution\'s durable terminal, so a missed cancel writes
/// [`ExecutionLifecycleState::Failed`] — and
/// [`WorkflowExecutor::require_terminal_lifecycle_for_parking`] reads the stop-ack
/// evidence on that terminal too, but the recorded outcome is wrong.
///
/// # Which cancels can park over a live worker
///
/// The reactor discharges an attempt\'s stop from that attempt\'s own terminal
/// frame before the frame reaches `handle_stage_failure`, so a single-attempt
/// honoured cancel meets both of the evidence arm\'s facts by the time parking is
/// asked. The evidence-free arm is destructive on the narrower population where
/// the EXECUTION still holds an unanswered stop — `WorkflowExecutor::cancel` asks
/// every live attempt, the ack is keyed per attempt-generation, and the gate\'s
/// read is execution-scoped, so a sibling attempt on a wedged worker leaves a stop
/// standing that the answering terminal never touches.
///
/// The standing-stop branch writes
/// [`AssignmentStatus::Cancelled`](kata_types::ledger::AssignmentStatus::Cancelled)
/// and this asks whether a stage's folded chain state is `cancelled` (see "EVERY
/// EXECUTOR" below for which stages). The state is durable on the chain — `cancelled`
/// is in `AttemptLifecycle::ALL` and in the column\'s CHECK — so nothing is
/// approximated.
///
/// # Invariant
///
/// `Err` IS NOT `false`, AND THE CALLER MUST NOT MAKE IT ONE. An unreadable
/// chain answered `false` would write `Completed` or `Failed` as this
/// execution\'s durable, final outcome for a run that was cancelled — a wrong
/// terminal, permanently. Propagating leaves the execution mid-terminalization,
/// which recovery can revisit. Both call sites propagate into the
/// terminalization task\'s `Result<(), String>`, which the authoritative-task
/// wrapper reports as an engine fatal — the same treatment
/// `begin_terminalization`\'s own failure already gets three lines later.
///
/// # EVERY EXECUTOR
///
/// `Dispatcher::execution_assignment_states` EXCLUDES a capsule attempt and a
/// main-resolved attempt (a timer, an input wait, a subworkflow `Invoke`) by
/// construction, so an `oci` execution whose only cancelled stage was one of those —
/// a cancel reaching a parked timer, a running capsule, a parent's `Invoke` ended by
/// its cancelled child — would find nothing cancelled there and publish `failed`. This
/// reads [`execution_chain_stage_states`], the same chain reader the two
/// did-a-stage-fail predicates above read, which holds every `attempts` row whichever
/// executor resolves it, plus every undispatched stage-scope stage.
///
/// This answers `true` exactly when some stage of the execution folds to the chain state
/// `cancelled`, over every executor's stage, worker-dispatched or main-resolved. That makes one
/// consequence explicit: a parent whose child was cancelled ON ITS OWN (not through the parent)
/// holds an `Invoke` resolved `cancelled` by the child's publication, and so publishes `cancelled`
/// too.
fn execution_has_cancelled_assignment(
    dispatcher: &Dispatcher,
    execution_id: Ulid,
) -> kata_types::error::KataResult<bool> {
    Ok(execution_chain_stage_states(dispatcher, execution_id)?
        .iter()
        .any(|stage| stage.is("cancelled")))
}

fn workflow_level_failure_assignment_id(execution_id: Ulid, _program: &ExecutionProgram) -> Ulid {
    let mut bytes = execution_id.to_bytes();
    const ROTATIONS: [u32; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
    for (index, byte) in b"kata.api.workflow_level_failure.assignment.v1\0"
        .iter()
        .enumerate()
    {
        bytes[index % bytes.len()] ^= byte.rotate_left(ROTATIONS[index % ROTATIONS.len()]);
    }
    Ulid::from_bytes(bytes)
}

#[cfg(test)]
mod chain_failure_history_tests {
    //! The failure-history predicates read the AUTHORITY CHAIN, and
    //! the workflow-level sentinel is excluded by its RESERVED STAGE NAME.
    //!
    //! Both cells drive the PRODUCTION paired writers
    //! (`OperationalDb::claim_attempt`,
    //! `Dispatcher::admit_undispatched_stage`, `mark_failed_and_fold_attempt`), never a
    //! bare `InFlightLedger` mutator: a rig that seeded only the ledger projection
    //! would report coverage of a predicate that does not consult it.

    use super::*;
    use kata_core::InFlightLedger;
    use kata_transport::heartbeat::HeartbeatMonitor;

    fn one_stage_program() -> ExecutionProgram {
        kata_program::execution_program::compile_starlark_execution_program(
            "only = stage(id = \"only\", prompt = \"ok\", agent = \"shell\")\n\
             workflow(\"chain-failure-history\", root = only)\n",
            "chain-failure-history.star",
            &[],
        )
        .expect("compile the fixture program")
    }

    #[test]
    fn execution_metadata_reads_do_not_outlive_durable_program_authority() {
        let execution_id = Ulid::new();
        let (dispatcher, program, supervisor) = attached_dispatcher(execution_id);
        let executor = WorkflowExecutor::new(dispatcher, supervisor);
        assert_eq!(
            executor.workflow_name_for_execution(execution_id),
            "chain-failure-history"
        );
        assert_eq!(
            executor.execution_program_identity_for_execution(execution_id),
            Some(execution_program_identity(&program))
        );
        // This fixture has no independent ledger identity evidence. Remove the
        // durable nucleus, not a hot map, then verify reads cannot resurrect it.
        executor.execution_lifecycle.delete(execution_id).unwrap();
        assert!(
            executor
                .execution_lifecycle
                .program_json(execution_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            executor.workflow_name_for_execution(execution_id),
            "unknown"
        );
        assert!(
            executor
                .execution_program_identity_for_execution(execution_id)
                .is_none()
        );
    }

    /// The population's writer skips commit fsync: its ~200 commits were ~520
    /// fsync calls, so at FULL the cell's runtime was that count times the host
    /// disk's fsync latency. No assertion here can tell a flushed commit from an
    /// unflushed one: the raw handle and the reopens follow a clean close, not a
    /// power cut.
    #[test]
    fn historical_execution_reads_survive_reopen_without_registering_hot_authority() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("operational.db");
        let program = one_stage_program();
        let ids: Vec<_> = (0..100).map(|_| Ulid::new()).collect();
        {
            let face = ExecutionLifecycleFace::open(&path).unwrap();
            face.db().debug_skip_commit_fsync().unwrap();
            for id in &ids {
                face.put_current_program(*id, &program).unwrap();
                face.mark_terminal(*id, ExecutionLifecycleState::Completed)
                    .unwrap();
            }
        }
        let sql = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            sql.query_row(
                "SELECT COUNT(*) FROM execution_lifecycle WHERE state = 'completed'",
                [],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            ids.len()
        );
        drop(sql);
        for _ in 0..2 {
            // Reopen actual files with fresh API/dispatcher owners. These are
            // projection fixtures, not a claim of 100 executed workflow tasks.
            let face = ExecutionLifecycleFace::open(&path).unwrap();
            let supervisor = Arc::new(WorkerPoolSupervisor::new());
            let dispatcher = Arc::new(
                Dispatcher::new(
                    Arc::clone(&supervisor),
                    Arc::new(HeartbeatMonitor::new(
                        Duration::from_millis(50),
                        Duration::from_millis(50),
                    )),
                    InFlightLedger::in_memory(),
                )
                .with_execution_lifecycle(face),
            );
            let executor = WorkflowExecutor::new(Arc::clone(&dispatcher), supervisor);
            for id in &ids {
                let record = executor
                    .try_get_execution(&id.to_string())
                    .unwrap()
                    .unwrap();
                assert_eq!(record.status, ExecutionStatus::Completed);
                assert_eq!(
                    executor.workflow_name_for_execution(*id),
                    "chain-failure-history"
                );
                assert_eq!(
                    executor.execution_program_identity_for_execution(*id),
                    Some(execution_program_identity(&program))
                );
                assert_eq!(dispatcher.execution_hot_state_count_for_test(), 0);
            }
        }
    }

    /// A dispatcher over an ATTACHED in-memory nucleus that already holds the
    /// execution's program. Attachment is load-bearing rather than incidental: an
    /// UNATTACHED face routes every chain write through the rig auto-admission
    /// seam, and the predicates under test would then be reading a scratchpad
    /// instead of the plane they are supposed to have moved onto.
    fn attached_dispatcher(
        execution_id: Ulid,
    ) -> (Arc<Dispatcher>, ExecutionProgram, Arc<WorkerPoolSupervisor>) {
        let program = one_stage_program();
        let face = ExecutionLifecycleFace::in_memory().expect("open the fixture nucleus");
        face.put_current_program(execution_id, &program)
            .expect("admit the fixture execution");
        let supervisor = Arc::new(WorkerPoolSupervisor::new());
        let dispatcher = Dispatcher::new(
            Arc::clone(&supervisor),
            Arc::new(HeartbeatMonitor::new(
                Duration::from_millis(50),
                Duration::from_millis(50),
            )),
            InFlightLedger::in_memory(),
        )
        .with_execution_lifecycle(face);
        (Arc::new(dispatcher), program, supervisor)
    }

    /// A leaked CAS dir for in-crate fixture seeds — the cell owns no cleanup.
    fn fixture_cas() -> kata_core::store::cas::CasStore {
        let dir = tempfile::tempdir().expect("fixture cas dir");
        let path = dir.keep();
        kata_core::store::cas::CasStore::open(path.join("cas.db"), path.join("cas"))
            .expect("open fixture cas")
    }

    #[test]
    fn a_real_stage_failure_is_reported_by_both_chain_predicates() {
        let execution_id = Ulid::new();
        let (dispatcher, program, _supervisor) = attached_dispatcher(execution_id);

        assert!(
            !execution_has_stage_that_ended_without_completing(&dispatcher, execution_id).unwrap(),
            "control: a chain that holds no stage history reports no failure"
        );

        let cas = fixture_cas();
        let face = dispatcher.execution_lifecycle();
        let (assignment_id, frame_json) = kata_workflow::test_harness::seed_claimed_capsule_attempt(
            face.db(),
            &cas,
            execution_id,
            program.program_hash,
            "only",
        );
        face.db()
            .dispatch_claimed_attempt(
                assignment_id,
                "w-1",
                Ulid::new(),
                &kata_core::CommandSpec {
                    command_json: frame_json,
                },
            )
            .expect("place the claim");
        dispatcher
            .mark_failed_and_fold_attempt(assignment_id, "boom")
            .expect("fail the stage through the production paired writer");

        assert!(
            execution_has_stage_that_ended_without_completing(&dispatcher, execution_id).unwrap(),
            "a failed stage must be visible on the authority chain"
        );
        assert!(
            execution_has_real_stage_that_ended_without_completing(&dispatcher, execution_id)
                .unwrap(),
            "a REAL stage failure is not the workflow-level sentinel and must not be excluded"
        );
    }

    /// Schema 24 — a PARKED main-resolved wait is non-terminal stage authority to the
    /// closeout witness, so `Terminalizing` repair refuses to close out beside it; once
    /// the wait is RESOLVED it counts terminal like any other attempt.
    #[test]
    fn a_parked_main_resolved_wait_keeps_the_closeout_witness_non_terminal() {
        use kata_core::operational::{
            AttemptLifecycle, MainAttemptSpec, MainResolution, MainResolvePremise, MainWait,
            OccurrenceBinding,
        };
        let execution_id = Ulid::new();
        let (dispatcher, program, _supervisor) = attached_dispatcher(execution_id);
        let wait = Ulid::new();
        let db = Arc::clone(dispatcher.execution_lifecycle().db());
        db.claim_main_attempt(
            wait,
            &MainAttemptSpec {
                stage_id: "wait".to_string(),
                occurrence: OccurrenceBinding::new(
                    kata_types::execution_contract::OccurrenceRef::new(
                        kata_types::workflow::ExecutionId(execution_id),
                        program.program_hash,
                        kata_types::execution_contract::OperationContractId(
                            kata_types::primitives::ContentHash::new([0x6C; 32]),
                        ),
                        kata_types::execution_contract::OperationPath(vec![1]),
                    ),
                    None,
                    None,
                ),
            },
            MainWait::Input(None),
        )
        .expect("claim the parked wait");
        match chain_terminal_witness(&dispatcher, execution_id).unwrap() {
            ChainTerminalWitness::NonTerminal {
                assignment_id,
                state,
            } => {
                assert_eq!(assignment_id, wait);
                assert_eq!(state.as_deref(), Some("awaiting_input"));
            }
            other => panic!("a parked main wait is live stage authority, not {other:?}"),
        }
        let answer = serde_json::json!({"answer": "yes"});
        db.resolve_main_attempt(
            wait,
            MainResolvePremise::ParkedIn(AttemptLifecycle::AwaitingInput),
            &MainResolution::Complete { output: &answer },
        )
        .unwrap()
        .expect("the wait is still parked");
        assert!(
            matches!(
                chain_terminal_witness(&dispatcher, execution_id).unwrap(),
                ChainTerminalWitness::AllTerminal
            ),
            "a resolved main attempt is terminal"
        );
    }

    #[test]
    fn the_workflow_level_sentinel_is_excluded_by_its_reserved_stage_name() {
        let execution_id = Ulid::new();
        let (dispatcher, program, _supervisor) = attached_dispatcher(execution_id);

        persist_workflow_level_failure_for_program(
            &dispatcher,
            execution_id,
            &program,
            "pre-dispatch runner failure",
        )
        .expect("persist the workflow-level failure sentinel");

        // NON-VACUITY FIRST: the sentinel really did reach the chain. Without this
        // the exclusion below would also be produced by a plane that recorded
        // nothing at all, which is the vacuous-pass shape.
        assert!(
            execution_has_stage_that_ended_without_completing(&dispatcher, execution_id).unwrap(),
            "the sentinel must be durable on the authority chain, or the exclusion below \
             proves only that the chain is empty"
        );
        assert!(
            !execution_has_real_stage_that_ended_without_completing(&dispatcher, execution_id)
                .unwrap(),
            "the workflow-level sentinel is not a REAL stage failure; the chain-side predicate \
             discriminates on the reserved `{WORKFLOW_LEVEL_STAGE_NAME}` stage name"
        );
    }

    /// THE PROPERTY: a worker failure reported under a STANDING OPERATOR STOP is
    /// recognized as a CANCELLATION by the predicate that decides the execution's
    /// durable terminal.
    ///
    /// # Why the production path
    ///
    /// A predicate asking `reason.starts_with("cancelled:")` — the prefix the main
    /// writes on a cancelled stage's reason — would miss every honoured cancel:
    /// the standing-stop branch this test drives REWRITES the reason before
    /// terminalizing ("stage failed under a standing operator stop, … Underlying
    /// failure: …"). A cell that calls `mark_failed_and_fold_attempt`
    /// directly never routes through `handle_stage_failure`, so it cannot see
    /// that — a proof built on a rig production does not execute.
    ///
    /// So this drives the PRODUCTION path: the stop is recorded the way
    /// `WorkflowExecutor::cancel` records it, and the terminal is written by
    /// `Dispatcher::handle_stage_failure` deciding for itself, with the worker's
    /// reason passed in verbatim exactly as the reactor passes it.
    ///
    /// The `verdict` is `ProvenAmbiguous` because that is what the worker sends
    /// for a cancel — a cancelled capsule may already have acted — and passing
    /// anything else here would exercise a frame production never sends.
    #[tokio::test]
    async fn a_stage_failure_under_a_standing_stop_is_a_cancellation_not_a_failure() {
        let execution_id = Ulid::new();
        let (dispatcher, program, supervisor) = attached_dispatcher(execution_id);
        let domain = dispatcher
            .enroll_worker_membrane(
                "stop-fixture",
                kata_types::identity::WorkerMembraneId(Ulid::new()),
            )
            .unwrap();
        let (home, _worker) = kata_transport::InProcessTransport::pair(4);
        supervisor.register_worker_with_effect_domain(
            SmolStr::new("w-1"),
            Arc::new(home),
            vec!["agent:shell".into()],
            kata_workflow::test_harness::rig_worker_containment(),
            1,
            *kata_workflow::test_harness::oci_rig_executor_term().digest(),
            domain,
        );
        let cas = fixture_cas();
        let face = dispatcher.execution_lifecycle();
        let (assignment_id, frame_json) = kata_workflow::test_harness::seed_claimed_capsule_attempt(
            face.db(),
            &cas,
            execution_id,
            program.program_hash,
            "only",
        );
        face.db()
            .dispatch_claimed_attempt(
                assignment_id,
                "w-1",
                Ulid::new(),
                &kata_core::CommandSpec {
                    command_json: frame_json,
                },
            )
            .expect("record actual checked worker placement");

        assert!(
            !execution_has_cancelled_assignment(&dispatcher, execution_id).unwrap(),
            "control: an admitted stage with no stop and no terminal is not a cancellation"
        );

        let (_, fence) = dispatcher
            .attempt_command_target(assignment_id)
            .unwrap()
            .unwrap();
        dispatcher
            .execution_lifecycle()
            .db()
            .record_stop_request(
                assignment_id,
                fence.lease_epoch,
                "w-1",
                "operator asked for a stop",
            )
            .expect("record the durable ask, as `WorkflowExecutor::cancel` does");
        dispatcher
            .handle_stage_failure(
                assignment_id,
                // The reason a real honoured stop carries, so the rewrite the
                // branch performs over it is the real one.
                "cancelled: operator asked for a stop".to_string(),
                kata_types::effect::DeliveryFailureProvenance::ProvenAmbiguous,
            )
            .expect("the reactor's route for a worker-reported stage failure");

        assert!(
            execution_has_cancelled_assignment(&dispatcher, execution_id).unwrap(),
            "the stop stands against this attempt, so its terminal is a CANCELLATION — this \
             answered false while the terminal was `Failed` and the discriminator was the \
             worker's reason prefix, which this very branch rewrites away"
        );
        assert_eq!(
            terminal_lifecycle_for_run(&dispatcher, execution_id, false, "workflow").unwrap(),
            ExecutionLifecycleState::Cancelled,
            "and the execution's DURABLE TERMINAL follows it; `Failed` here is what let \
             `require_terminal_lifecycle_for_parking` take its evidence-free arm"
        );
    }
}
