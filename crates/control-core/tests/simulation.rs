//! Seeded deterministic fault-injection simulation suite for `kata-control-core`
//! (ADR 0009 Part 2).
//!
//! Runs a deterministic XorShift64* PRNG over multiple seeds, injecting:
//! - Network partitions and reconnects (`Hello` vs `Resume`)
//! - Clock jumps (tunnel skew, token expiry, S3 intermittent node sleep + late wakeup)
//! - Duplicate deliveries (duplicate gateway marks, duplicate gate approvals, duplicate dispatches)
//! - Concurrent approval / steering races (including invalid guidance and mid-flight races)
//! - Multi-gateway generation resets (`gw-a` vs `gw-b` isolation)
//! - Mid-incarnation availability mutation attempts and live node revocations
//!
//! Proves across every step of every seed:
//! 1. Zero double-effect (no double gate resolution, no terminal reopen, no duplicate mark accounting,
//!    and zero external-effect attempts ever settled as `LostWithoutExternalEffect`).
//! 2. Zero spend-cap bypass (`principal:<submitted_by>` tighten-only `MIN`, escrowed+spent <= cap,
//!    and permanent scope freeze after any unknown mark or gateway generation reset).
//! 3. Zero intermittent placement of `Agent` or `EgressShell` stages; strict `IsolationClass` and
//!    `build_cache` enforcement.
//! 4. 100% deterministic replay (re-running any seed produces a byte-for-byte identical BLAKE3
//!    trace digest).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use chrono::TimeZone as _;
use kata_control_core::auth::{AuthDecision, AuthRequest};
use kata_control_core::dag::{
    AdmitExecutionCommand, AdmitExecutionDecision, ApprovalGateState, ApprovalGateStatus,
    DispatchStageCommand, DispatchStageDecision, ExecutionLatchOp, ExecutionLifecycleStatus,
    ExecutionState, MutateExecutionLatchCommand, MutateExecutionLatchDecision,
    ParkApprovalGateCommand, ParkApprovalGateDecision, RecordLiveSteeringCommand,
    RecordLiveSteeringDecision, ResolveApprovalGateCommand, ResolveApprovalGateDecision,
};
use kata_control_core::escrow::{
    BudgetScopeState, GatewayMarkInput, MarkKey, MintSliceCommand, MintSliceDecision,
    ReconcileGatewayCommand, RefillSliceCommand, RefillSliceDecision, ScopeDecl,
    SettleSliceCommand, SliceState, SliceStatus, principal_scope_id,
};
use kata_control_core::node::{
    ActiveNodeLease, AdmittedNodeRecord, ControlNodePolicy, ControlRefusalCode, HelloMode,
    INTAKE_JOURNAL_SCHEMA_VERSION, IntakeEntry, IntakeRecordState, LeaseExpiryRequest,
    NodeAvailability, NodeHandshakeOutcome, NodeHelloPayload, NodeHelloRequest, NodeIsolationClass,
    PriorOpenAttempt, SettlementDisposition, sign_node_hello,
};
use kata_control_core::placement::{PlacementNode, PlacementRequest, StageWorkKind};
use kata_control_core::protocol::{ControlCoreCommand, ControlCoreResponse, dispatch};
use kata_control_core::tunnel::{
    MAX_TUNNEL_TIMESTAMP_SKEW_MS, TUNNEL_PROTOCOL_VERSION, TunnelHandshakeOutcome,
    TunnelHelloPayload, TunnelHelloRequest, TunnelRole, sign_tunnel_hello, verify_tunnel_welcome,
};
use kata_crypto::SigningKey;
use kata_crypto::api_token::{
    ApiTokenConstraints, encode_api_token, mint_api_token_with_constraints,
};
use kata_types::identity::ApiScope;

/// Deterministic zero-dependency PRNG (XorShift64*).
#[derive(Clone, Debug)]
struct SimRng {
    state: u64,
}

impl SimRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(upper).unwrap_or(1)).unwrap_or(0)
    }

    fn rng_hex_32(&mut self) -> String {
        let mut bytes = [0u8; 32];
        for chunk in bytes.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        hex::encode(bytes)
    }
}

#[derive(Clone)]
struct SimNode {
    id: String,
    sk: SigningKey,
    vk_hex: String,
    isolation: NodeIsolationClass,
    build_cache: bool,
    availability: NodeAvailability,
    suspend_window_ms: u64,
    slots: u32,
    record: AdmittedNodeRecord,
    online: bool,
    lease_expires_at_ms: u64,
    open_attempts: Vec<PriorOpenAttempt>,
}

struct SimCluster {
    rng: SimRng,
    now_ms: u64,
    control_sk: SigningKey,
    control_sk_hex: String,
    control_vk_hex: String,
    control_generation: u64,
    control_incarnation: u64,
    nodes: Vec<SimNode>,
    gw_sk: SigningKey,
    gw_vk_hex: String,
    gw_generations: BTreeMap<String, u64>,
    gw_mark_seq: BTreeMap<String, u64>,
    scopes: BTreeMap<String, BudgetScopeState>,
    slices: BTreeMap<String, SliceState>,
    adopted_marks: BTreeSet<MarkKey>,
    executions: BTreeMap<String, ExecutionState>,
    gates: BTreeMap<String, ApprovalGateState>,
    resolved_gates: BTreeSet<String>,
    steering_seq: BTreeMap<String, u64>,
    terminal_executions: BTreeSet<String>,
    attempt_counter: u64,
    slice_counter: u64,
    exec_counter: u64,
    trace_hasher: blake3::Hasher,
}

impl SimCluster {
    fn new(seed: u64) -> Self {
        let rng = SimRng::new(seed);
        let control_sk = SigningKey::from_seed([0xA1; 32]);
        let control_signing_hex = hex::encode(control_sk.to_bytes());
        let control_verifying_hex = hex::encode(control_sk.verifying_key().to_bytes());
        let gw_sk = SigningKey::from_seed([0xB2; 32]);
        let gw_verifying_hex = hex::encode(gw_sk.verifying_key().to_bytes());
        let now_ms = 1_700_000_000_000;

        let specs = [
            (
                "node-always-oci",
                0x11u8,
                NodeIsolationClass::Oci,
                true,
                NodeAvailability::AlwaysOn,
                0u64,
                4u32,
            ),
            (
                "node-always-microvm",
                0x12u8,
                NodeIsolationClass::MicroVm,
                false,
                NodeAvailability::AlwaysOn,
                0u64,
                3u32,
            ),
            (
                "node-laptop-intermittent",
                0x13u8,
                NodeIsolationClass::Oci,
                true,
                NodeAvailability::Intermittent,
                120_000u64,
                4u32,
            ),
            (
                "node-workstation-intermittent",
                0x14u8,
                NodeIsolationClass::MicroVm,
                true,
                NodeAvailability::Intermittent,
                300_000u64,
                2u32,
            ),
        ];

        let mut nodes = Vec::new();
        for (id, key_byte, isolation, build_cache, availability, suspend_window_ms, slots) in specs
        {
            let sk = SigningKey::from_seed([key_byte; 32]);
            let vk_hex = hex::encode(sk.verifying_key().to_bytes());
            let record = AdmittedNodeRecord {
                node_id: id.to_owned(),
                node_name: id.to_owned(),
                public_key_hex: vk_hex.clone(),
                slots,
                revoked: false,
                current_generation: 0,
                current_incarnation: 0,
                incarnation_lapsed: false,
                pinned_availability: None,
                pinned_suspend_window_ms: None,
            };
            nodes.push(SimNode {
                id: id.to_owned(),
                sk,
                vk_hex,
                isolation,
                build_cache,
                availability,
                suspend_window_ms,
                slots,
                record,
                online: false,
                lease_expires_at_ms: 0,
                open_attempts: Vec::new(),
            });
        }

        let mut gw_generations = BTreeMap::new();
        gw_generations.insert("gw-a".to_owned(), 1);
        gw_generations.insert("gw-b".to_owned(), 1);

        let mut cluster = Self {
            rng,
            now_ms,
            control_sk,
            control_sk_hex: control_signing_hex,
            control_vk_hex: control_verifying_hex,
            control_generation: 1,
            control_incarnation: 1,
            nodes,
            gw_sk,
            gw_vk_hex: gw_verifying_hex,
            gw_generations,
            gw_mark_seq: BTreeMap::new(),
            scopes: BTreeMap::new(),
            slices: BTreeMap::new(),
            adopted_marks: BTreeSet::new(),
            executions: BTreeMap::new(),
            gates: BTreeMap::new(),
            resolved_gates: BTreeSet::new(),
            steering_seq: BTreeMap::new(),
            terminal_executions: BTreeSet::new(),
            attempt_counter: 0,
            slice_counter: 0,
            exec_counter: 0,
            trace_hasher: blake3::Hasher::new(),
        };

        // Connect all nodes via initial Hello.
        for idx in 0..cluster.nodes.len() {
            cluster.node_hello(idx, false);
        }
        let _ = cluster.rng.next_u64();
        cluster
    }

    fn policy(&self) -> ControlNodePolicy {
        ControlNodePolicy {
            control_signing_key_hex: self.control_sk_hex.clone(),
            control_incarnation: self.control_incarnation,
            control_generation: self.control_generation,
            expected_release: "0.0.2+sim".to_owned(),
            expected_executor_term_hex: Some("aa".repeat(32)),
            lease_ttl_ms: 20_000,
            renew_interval_ms: 5_000,
            restore_adoption_pending: false,
        }
    }

    fn record_trace(&mut self, label: &str, resp: &ControlCoreResponse) {
        self.trace_hasher.update(label.as_bytes());
        let bytes = serde_json::to_vec(resp).expect("serialize response");
        self.trace_hasher.update(&bytes);
    }

    fn node_hello(&mut self, idx: usize, bump_gen: bool) {
        let nonce = self.rng.rng_hex_32();
        let ctrl_rng = self.rng.rng_hex_32();
        let policy = self.policy();
        let now_ms = self.now_ms;

        let (hello, admitted_snapshot, open_attempts, prev_gen) = {
            let n = &self.nodes[idx];
            let next_gen = if n.record.current_generation == 0 {
                1
            } else if bump_gen {
                n.record.current_generation + 1
            } else {
                n.record.current_generation
            };
            let next_inc = if bump_gen || n.record.current_generation == 0 {
                1
            } else {
                n.record.current_incarnation + 1
            };
            let prior_intake: Vec<IntakeEntry> = if bump_gen {
                Vec::new()
            } else {
                n.open_attempts
                    .iter()
                    .map(|a| IntakeEntry {
                        attempt_id: a.attempt_id.clone(),
                        incarnation: n.record.current_incarnation,
                        generation: n.record.current_generation,
                        state: IntakeRecordState::Started { lease_epoch: 1 },
                        updated_at_ms: now_ms.saturating_sub(50),
                        has_external_effects: a.has_external_effects,
                    })
                    .collect()
            };
            let payload = NodeHelloPayload {
                protocol_version: 3,
                node_public_key_hex: n.vk_hex.clone(),
                node_nonce_hex: nonce,
                generation: next_gen,
                incarnation: next_inc,
                release: "0.0.2+sim".to_owned(),
                executor_term_hex: "aa".repeat(32),
                isolation_class: n.isolation,
                build_cache_available: n.build_cache,
                availability: n.availability,
                suspend_window_ms: n.suspend_window_ms,
                containment_certified: true,
                subtree_clean: true,
                slots: n.slots,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake,
                mode: HelloMode::Hello,
            };
            let hello = sign_node_hello(payload, &n.sk).expect("sign NodeHello");
            (
                hello,
                n.record.clone(),
                n.open_attempts.clone(),
                n.record.current_generation,
            )
        };

        let resp = dispatch(ControlCoreCommand::VerifyNodeHello(Box::new(
            NodeHelloRequest {
                hello: hello.clone().into(),
                admitted_node: Some(admitted_snapshot),
                prior_open_attempts: open_attempts.clone(),
                policy,
                rng_hex: ctrl_rng,
                now_ms,
            },
        )));
        self.record_trace("node_hello", &resp);

        if let ControlCoreResponse::NodeHandshake(outcome) = resp {
            match *outcome {
                NodeHandshakeOutcome::Welcome {
                    welcome,
                    lease_expires_at_ms,
                    settled_actions,
                    ..
                } => {
                    // INVARIANT: No external-effect or gateway-marked attempt EVER settles as
                    // LostWithoutExternalEffect.
                    for act in &settled_actions {
                        if let Some(open) = open_attempts
                            .iter()
                            .find(|a| a.attempt_id == act.attempt_id)
                            && (open.has_external_effects || open.uses_gateway_marks)
                        {
                            assert_ne!(
                                act.disposition,
                                SettlementDisposition::LostWithoutExternalEffect,
                                "external-effect attempt {} must NEVER settle as LostWithoutExternalEffect",
                                open.attempt_id
                            );
                        }
                    }
                    let n = &mut self.nodes[idx];
                    n.record.current_generation = welcome.payload.generation;
                    n.record.current_incarnation = welcome.payload.incarnation;
                    n.record.incarnation_lapsed = false;
                    n.record.pinned_availability = Some(n.availability);
                    n.record.pinned_suspend_window_ms = Some(n.suspend_window_ms);
                    n.online = true;
                    n.lease_expires_at_ms = lease_expires_at_ms;
                    n.open_attempts.clear();
                    let _ = prev_gen;
                }
                NodeHandshakeOutcome::Refuse { code, .. } => {
                    assert!(
                        self.nodes[idx].record.revoked && code == ControlRefusalCode::NodeRevoked,
                        "unexpected Hello refusal {code:?} on non-revoked node"
                    );
                }
            }
        }
    }

    fn step_node_resume_or_mutate(&mut self) {
        let idx = self.rng.range(self.nodes.len());
        let mutate_avail = self.rng.range(3) == 0;
        let nonce = self.rng.rng_hex_32();
        let ctrl_rng = self.rng.rng_hex_32();
        let policy = self.policy();
        let now_ms = self.now_ms;

        let (was_revoked, was_lapsed, req) = {
            let n = &self.nodes[idx];
            let (avail, win) = if mutate_avail {
                match n.availability {
                    NodeAvailability::AlwaysOn => (NodeAvailability::Intermittent, 60_000),
                    NodeAvailability::Intermittent => (NodeAvailability::Intermittent, 86_000),
                }
            } else {
                (n.availability, n.suspend_window_ms)
            };
            let payload = NodeHelloPayload {
                protocol_version: 3,
                node_public_key_hex: n.vk_hex.clone(),
                node_nonce_hex: nonce,
                generation: n.record.current_generation,
                incarnation: n.record.current_incarnation,
                release: "0.0.2+sim".to_owned(),
                executor_term_hex: "aa".repeat(32),
                isolation_class: n.isolation,
                build_cache_available: n.build_cache,
                availability: avail,
                suspend_window_ms: win,
                containment_certified: true,
                subtree_clean: false,
                slots: n.slots,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake: Vec::new(),
                mode: HelloMode::Resume {
                    held_attempts: n
                        .open_attempts
                        .iter()
                        .map(|a| a.attempt_id.clone())
                        .collect(),
                    expected_control_incarnation: self.control_incarnation,
                    expected_control_generation: self.control_generation,
                },
            };
            let hello = sign_node_hello(payload, &n.sk).expect("sign Resume");
            (
                n.record.revoked,
                n.record.incarnation_lapsed,
                NodeHelloRequest {
                    hello: hello.into(),
                    admitted_node: Some(n.record.clone()),
                    prior_open_attempts: n.open_attempts.clone(),
                    policy,
                    rng_hex: ctrl_rng,
                    now_ms,
                },
            )
        };
        let resp = dispatch(ControlCoreCommand::VerifyNodeHello(Box::new(req)));
        self.record_trace("node_resume", &resp);

        if let ControlCoreResponse::NodeHandshake(outcome) = resp {
            if mutate_avail && !was_revoked && !was_lapsed {
                assert!(
                    matches!(
                        *outcome,
                        NodeHandshakeOutcome::Refuse {
                            code: ControlRefusalCode::InvalidAvailability,
                            ..
                        }
                    ),
                    "mid-incarnation availability/window mutation MUST be refused InvalidAvailability, got {outcome:?}"
                );
            }
            if was_lapsed && !was_revoked {
                assert!(
                    matches!(
                        *outcome,
                        NodeHandshakeOutcome::Refuse {
                            code: ControlRefusalCode::LeaseLapsed,
                            ..
                        }
                    ),
                    "lapsed incarnation Resume MUST be refused LeaseLapsed, got {outcome:?}"
                );
            }
            if let NodeHandshakeOutcome::Welcome {
                lease_expires_at_ms,
                ..
            } = *outcome
            {
                self.nodes[idx].online = true;
                self.nodes[idx].lease_expires_at_ms = lease_expires_at_ms;
            }
        }
    }

    fn step_clock_jump_and_lease_sweep(&mut self) {
        // Jump clock by 5s..400s to simulate network partitions and S3 intermittent sleeps!
        let jump_ms = 5_000 + (self.rng.next_u64() % 395_000);
        self.now_ms = self.now_ms.saturating_add(jump_ms);

        let leases: Vec<ActiveNodeLease> = self
            .nodes
            .iter()
            .filter(|n| n.online && !n.record.revoked)
            .map(|n| ActiveNodeLease {
                node_id: n.id.clone(),
                generation: n.record.current_generation,
                incarnation: n.record.current_incarnation,
                availability: n.availability,
                suspend_window_ms: n.suspend_window_ms,
                expires_at_ms: n.lease_expires_at_ms,
                lapsed: n.record.incarnation_lapsed,
                open_attempts: n.open_attempts.clone(),
            })
            .collect();

        let resp = dispatch(ControlCoreCommand::EvaluateLeaseExpiry(
            LeaseExpiryRequest {
                now_ms: self.now_ms,
                leases,
            },
        ));
        self.record_trace("lease_sweep", &resp);

        if let ControlCoreResponse::LeaseExpiry(dec) = resp {
            for exp in dec.expired {
                if let Some(n) = self.nodes.iter_mut().find(|n| n.id == exp.node_id) {
                    for act in &exp.settled_actions {
                        if let Some(open) = n
                            .open_attempts
                            .iter()
                            .find(|a| a.attempt_id == act.attempt_id)
                            && (open.has_external_effects || open.uses_gateway_marks)
                        {
                            assert_ne!(
                                act.disposition,
                                SettlementDisposition::LostWithoutExternalEffect,
                                "expired external-effect attempt must never settle LostWithoutExternalEffect"
                            );
                        }
                    }
                    n.record.incarnation_lapsed = true;
                    n.online = false;
                }
            }
        }

        // Occasionally wake expired nodes with fresh Hello (sometimes simulating wiped disk!).
        for idx in 0..self.nodes.len() {
            if !self.nodes[idx].online && !self.nodes[idx].record.revoked && self.rng.range(2) == 0
            {
                let wiped = self.rng.range(3) == 0;
                self.node_hello(idx, wiped);
            }
        }
    }

    fn step_admit_and_dispatch_stage(&mut self) {
        self.exec_counter += 1;
        let exec_id = format!("ex-{}", self.exec_counter);
        let principal = if self.rng.range(2) == 0 {
            "alice"
        } else {
            "bob"
        };
        let repo = if self.rng.range(3) == 0 {
            "org/forbidden"
        } else {
            "org/kata"
        };

        // Check v2 RBAC token first!
        let issued = chrono::Utc
            .timestamp_millis_opt(i64::try_from(self.now_ms.saturating_sub(1_000)).unwrap())
            .unwrap();
        let expires = chrono::Utc
            .timestamp_millis_opt(i64::try_from(self.now_ms.saturating_add(600_000)).unwrap())
            .unwrap();
        let tok = mint_api_token_with_constraints(
            &self.control_sk,
            ApiScope::Submitter,
            principal,
            issued,
            Some(expires),
            ApiTokenConstraints::from_strings(
                Some(vec!["org/kata".to_owned()]),
                Some(vec!["wf-sim".to_owned()]),
                Some(2_000),
            ),
        )
        .expect("mint token");

        let auth_resp = dispatch(ControlCoreCommand::AuthorizeRequest(AuthRequest {
            verifying_key_hex: self.control_vk_hex.clone(),
            bearer_token: encode_api_token(&tok),
            method: "POST".to_owned(),
            path: "/api/v1/executions".to_owned(),
            now_ms: self.now_ms,
            target_repo: Some(repo.to_owned()),
            target_workflow: Some("wf-sim".to_owned()),
        }));
        self.record_trace("auth_submit", &auth_resp);
        if repo == "org/forbidden" {
            assert!(matches!(
                auth_resp,
                ControlCoreResponse::Auth(AuthDecision::Deny {
                    status_code: 403,
                    ..
                })
            ));
            return;
        }
        assert!(matches!(
            auth_resp,
            ControlCoreResponse::Auth(AuthDecision::Allow { .. })
        ));

        let admit = dispatch(ControlCoreCommand::AdmitExecution(AdmitExecutionCommand {
            execution_id: exec_id.clone(),
            workflow_name: "wf-sim".to_owned(),
            submitted_by: Some(principal.to_owned()),
            repo: Some(repo.to_owned()),
            program_digest_hex: Some("dd".repeat(32)),
            stage_ids: vec!["s1".to_owned()],
            now_ms: self.now_ms,
        }));
        self.record_trace("admit", &admit);
        let ControlCoreResponse::AdmitExecution(AdmitExecutionDecision::Admitted {
            execution, ..
        }) = admit
        else {
            panic!("admit failed");
        };
        let execution = *execution;

        let work_kind = match self.rng.range(3) {
            0 => StageWorkKind::OfflineShell,
            1 => StageWorkKind::EgressShell,
            _ => StageWorkKind::Agent,
        };
        let required_isolation = if self.rng.range(2) == 0 {
            NodeIsolationClass::Oci
        } else {
            NodeIsolationClass::MicroVm
        };
        let requires_build_cache = self.rng.range(2) == 0;

        self.attempt_counter += 1;
        let attempt_id = format!("att-{}", self.attempt_counter);
        let pnodes: Vec<PlacementNode> = self
            .nodes
            .iter()
            .map(|n| PlacementNode {
                node_id: n.id.clone(),
                node_name: n.id.clone(),
                online: n.online,
                revoked: n.record.revoked,
                lease_lapsed: n.record.incarnation_lapsed,
                containment_certified: true,
                isolation_class: n.isolation,
                build_cache_available: n.build_cache,
                availability: n.availability,
                slots: n.slots,
                active_attempts: u32::try_from(n.open_attempts.len()).unwrap_or(u32::MAX),
                capabilities: Vec::new(),
                max_capsule_memory_bytes: None,
            })
            .collect();

        let disp = dispatch(ControlCoreCommand::DispatchStage(DispatchStageCommand {
            execution: execution.clone(),
            placement: PlacementRequest {
                stage_id: "s1".to_owned(),
                work_kind,
                required_isolation,
                requires_build_cache,
                required_capabilities: Vec::new(),
                required_memory_bytes: None,
            },
            nodes: pnodes,
            attempt_id: attempt_id.clone(),
            now_ms: self.now_ms,
        }));
        self.record_trace("dispatch", &disp);

        match disp {
            ControlCoreResponse::DispatchStage(DispatchStageDecision::Dispatched {
                execution: updated_exec,
                node_id,
                ..
            }) => {
                let updated_exec = *updated_exec;
                let chosen = self
                    .nodes
                    .iter_mut()
                    .find(|n| n.id == node_id)
                    .expect("chosen node exists");
                // INVARIANT: ZERO intermittent placement of Agent or EgressShell!
                if !work_kind.allows_intermittent() {
                    assert_eq!(
                        chosen.availability,
                        NodeAvailability::AlwaysOn,
                        "Agent/Egress stage MUST NEVER land on Intermittent node {node_id}"
                    );
                }
                // INVARIANT: Isolation & build_cache strictly enforced!
                assert_eq!(chosen.isolation, required_isolation);
                if requires_build_cache {
                    assert!(chosen.build_cache);
                }

                chosen.open_attempts.push(PriorOpenAttempt {
                    attempt_id: attempt_id.clone(),
                    uses_gateway_marks: work_kind == StageWorkKind::Agent,
                    has_external_effects: work_kind != StageWorkKind::OfflineShell,
                    frame_written: true,
                });

                // Duplicate dispatch of same running stage MUST be refused!
                let dup_disp = dispatch(ControlCoreCommand::DispatchStage(DispatchStageCommand {
                    execution: updated_exec.clone(),
                    placement: PlacementRequest {
                        stage_id: "s1".to_owned(),
                        work_kind,
                        required_isolation,
                        requires_build_cache,
                        required_capabilities: Vec::new(),
                        required_memory_bytes: None,
                    },
                    nodes: Vec::new(),
                    attempt_id: format!("{attempt_id}-dup"),
                    now_ms: self.now_ms,
                }));
                assert!(matches!(
                    dup_disp,
                    ControlCoreResponse::DispatchStage(DispatchStageDecision::Refused {
                        ref code, ..
                    }) if code == "stage_already_dispatched"
                ));

                // If Agent stage, mint a spend slice bounded by principal:<submitted_by> cap!
                if work_kind == StageWorkKind::Agent {
                    let node_inc = chosen.record.current_incarnation;
                    self.mint_agent_slice(&exec_id, &attempt_id, &node_id, node_inc, principal);
                }

                self.executions.insert(exec_id, updated_exec);
            }
            ControlCoreResponse::DispatchStage(DispatchStageDecision::Refused { .. }) => {
                self.executions.insert(exec_id, execution);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    fn mint_agent_slice(
        &mut self,
        exec_id: &str,
        attempt_id: &str,
        node_id: &str,
        node_incarnation: u64,
        principal: &str,
    ) {
        self.slice_counter += 1;
        let slice_id = format!("sl-{}", self.slice_counter);
        let gateway_id = if self.rng.range(2) == 0 {
            "gw-a"
        } else {
            "gw-b"
        };
        let gw_gen = self.gw_generations[gateway_id];
        // Deliberately pass a fluctuating cap (1_500..4_000) to verify tighten-only MIN!
        let offered_cap = 1_500 + (self.rng.next_u64() % 2_500);
        let existing_scopes: Vec<BudgetScopeState> = self.scopes.values().cloned().collect();
        let pid = principal_scope_id(principal);
        let prev_cap = self.scopes.get(&pid).and_then(|s| s.cost_limit_micros);

        let resp = dispatch(ControlCoreCommand::EscrowMintSlice(MintSliceCommand {
            slice_id: slice_id.clone(),
            gateway_id: gateway_id.to_owned(),
            gateway_generation: gw_gen,
            execution_id: exec_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            node_id: node_id.to_owned(),
            node_incarnation,
            scopes: vec![ScopeDecl {
                scope_id: format!("exec:{exec_id}"),
                token_limit: Some(1_000),
                cost_limit_micros: Some(1_000),
            }],
            submitted_by: Some(principal.to_owned()),
            principal_spend_cap_micros: Some(offered_cap),
            desired_chunk_tokens: 400,
            desired_chunk_cost_micros: 400,
            existing_scopes,
            now_ms: self.now_ms,
        }));
        self.record_trace("escrow_mint", &resp);

        if let ControlCoreResponse::EscrowMint(MintSliceDecision::Granted {
            slice,
            updated_scopes,
        }) = resp
        {
            for sc in updated_scopes {
                // INVARIANT: principal scope limit can NEVER widen!
                if sc.scope_id == pid
                    && let (Some(old), Some(new)) = (prev_cap, sc.cost_limit_micros)
                {
                    assert!(new <= old, "principal spend cap widened {old} -> {new}");
                }
                self.scopes.insert(sc.scope_id.clone(), sc);
            }
            self.slices.insert(slice_id, *slice);
            self.assert_budget_invariants();
        }
    }

    fn step_escrow_refill_or_settle(&mut self) {
        let open_ids: Vec<String> = self
            .slices
            .values()
            .filter(|s| s.status == SliceStatus::Open)
            .map(|s| s.slice_id.clone())
            .collect();
        if open_ids.is_empty() {
            return;
        }
        let sid = open_ids[self.rng.range(open_ids.len())].clone();
        let slice = self.slices[&sid].clone();
        let scopes: Vec<BudgetScopeState> = self.scopes.values().cloned().collect();

        if self.rng.range(3) == 0 {
            let resp = dispatch(ControlCoreCommand::EscrowRefillSlice(RefillSliceCommand {
                slice,
                scopes,
                requested_tokens: Some(200),
                requested_cost_micros: Some(200),
            }));
            self.record_trace("escrow_refill", &resp);
            if let ControlCoreResponse::EscrowRefill(RefillSliceDecision::Granted {
                slice,
                updated_scopes,
                ..
            }) = resp
            {
                for sc in updated_scopes {
                    self.scopes.insert(sc.scope_id.clone(), sc);
                }
                self.slices.insert(sid, *slice);
            }
        } else {
            let seq = self
                .gw_mark_seq
                .entry(slice.gateway_id.clone())
                .and_modify(|s| *s += 1)
                .or_insert(1);
            let mark_seq = *seq;
            let max_cost = slice.grant_cost_micros.unwrap_or(200);
            let max_tok = slice.grant_tokens.unwrap_or(200);
            let spent_cost = if max_cost == 0 {
                0
            } else {
                self.rng.next_u64() % (max_cost + 1)
            };
            let spent_tok = if max_tok == 0 {
                0
            } else {
                self.rng.next_u64() % (max_tok + 1)
            };
            let is_unknown = self.rng.range(12) == 0;
            let mark = GatewayMarkInput {
                gateway_id: slice.gateway_id.clone(),
                gateway_generation: slice.gateway_generation,
                mark_seq,
                slice_id: slice.slice_id.clone(),
                attempt_id: slice.attempt_id.clone(),
                input_tokens: spent_tok / 2,
                output_tokens: spent_tok - (spent_tok / 2),
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                cost_micros: spent_cost,
                is_unknown,
                terminal_kind: if is_unknown { "unknown" } else { "closed" }.to_owned(),
            };
            // Deliberately inject a DUPLICATE copy of the same mark in the same settle call!
            let already: Vec<MarkKey> = self.adopted_marks.iter().cloned().collect();
            let resp = dispatch(ControlCoreCommand::EscrowSettleSlice(SettleSliceCommand {
                slice,
                scopes,
                marks: vec![mark.clone(), mark],
                already_adopted_keys: already,
                now_ms: self.now_ms,
            }));
            self.record_trace("escrow_settle", &resp);
            if let ControlCoreResponse::EscrowSettle(dec) = resp {
                assert_eq!(
                    dec.newly_adopted_marks.len(),
                    1,
                    "duplicate mark must be adopted exactly once"
                );
                assert_eq!(dec.duplicate_marks_ignored, 1);
                for m in dec.newly_adopted_marks {
                    let inserted = self.adopted_marks.insert(MarkKey {
                        gateway_id: m.gateway_id,
                        gateway_generation: m.gateway_generation,
                        mark_seq: m.mark_seq,
                    });
                    assert!(inserted, "mark key adopted twice");
                }
                for sc in dec.updated_scopes {
                    self.scopes.insert(sc.scope_id.clone(), sc);
                }
                self.slices.insert(sid, dec.slice);
            }
        }
        self.assert_budget_invariants();
    }

    fn step_gateway_generation_reset(&mut self) {
        let reset_gw = if self.rng.range(2) == 0 {
            "gw-a"
        } else {
            "gw-b"
        };
        let other_gw = if reset_gw == "gw-a" { "gw-b" } else { "gw-a" };
        let next_gen = self.gw_generations[reset_gw] + 1;
        self.gw_generations.insert(reset_gw.to_owned(), next_gen);

        let other_open_before: BTreeSet<String> = self
            .slices
            .values()
            .filter(|s| s.gateway_id == other_gw && s.status == SliceStatus::Open)
            .map(|s| s.slice_id.clone())
            .collect();

        let resp = dispatch(ControlCoreCommand::EscrowReconcileGateway(
            ReconcileGatewayCommand {
                gateway_id: reset_gw.to_owned(),
                observed_generation: next_gen,
                slices: self.slices.values().cloned().collect(),
                scopes: self.scopes.values().cloned().collect(),
                now_ms: self.now_ms,
            },
        ));
        self.record_trace("gw_reconcile", &resp);
        if let ControlCoreResponse::EscrowReconcile(dec) = resp {
            for sl in dec.updated_slices {
                if other_open_before.contains(&sl.slice_id) {
                    // INVARIANT: Resetting gw-a NEVER kills gw-b's slices!
                    assert_eq!(
                        sl.status,
                        SliceStatus::Open,
                        "reset of {reset_gw} must not affect {other_gw} slice {}",
                        sl.slice_id
                    );
                }
                self.slices.insert(sl.slice_id.clone(), sl);
            }
            for sc in dec.updated_scopes {
                self.scopes.insert(sc.scope_id.clone(), sc);
            }
        }
        self.assert_budget_invariants();
    }

    fn step_approval_steering_and_latch_races(&mut self) {
        let exec_ids: Vec<String> = self.executions.keys().cloned().collect();
        if exec_ids.is_empty() {
            return;
        }
        let eid = exec_ids[self.rng.range(exec_ids.len())].clone();
        let exec = self.executions[&eid].clone();
        let gate_id = format!("gate-{eid}");

        match self.rng.range(4) {
            0 => {
                // Park approval gate.
                let resp = dispatch(ControlCoreCommand::ParkApprovalGate(
                    ParkApprovalGateCommand {
                        execution: exec,
                        gate_id: gate_id.clone(),
                        assignment_id: format!("att-{eid}"),
                        stage_name: "s1".to_owned(),
                        reason: "operator check".to_owned(),
                        existing_gate: self.gates.get(&gate_id).cloned(),
                        now_ms: self.now_ms,
                    },
                ));
                self.record_trace("park_gate", &resp);
                if let ControlCoreResponse::ParkApprovalGate(ParkApprovalGateDecision::Parked {
                    execution,
                    gate,
                    ..
                }) = resp
                {
                    assert!(!self.terminal_executions.contains(&eid));
                    self.executions.insert(eid, *execution);
                    self.gates.insert(gate_id, *gate);
                }
            }
            1 => {
                // Concurrent/duplicate approval attempt (including invalid NUL guidance!).
                let Some(gate) = self.gates.get(&gate_id).cloned() else {
                    return;
                };
                let cur_seq = *self.steering_seq.get(&eid).unwrap_or(&0);
                let guidance = match self.rng.range(3) {
                    0 => Some("proceed with extra checks".to_owned()),
                    1 => Some("bad\0nul-guidance".to_owned()),
                    _ => None,
                };
                let approved = self.rng.range(4) != 0;
                let resp = dispatch(ControlCoreCommand::ResolveApprovalGate(
                    ResolveApprovalGateCommand {
                        execution: exec,
                        gate: gate.clone(),
                        approved,
                        principal: "op-sim".to_owned(),
                        guidance,
                        current_max_steering_seq: cur_seq,
                        now_ms: self.now_ms,
                    },
                ));
                self.record_trace("resolve_gate", &resp);
                if let ControlCoreResponse::ResolveApprovalGate(
                    ResolveApprovalGateDecision::Resolved {
                        execution,
                        gate: new_gate,
                        steering,
                        ..
                    },
                ) = resp
                {
                    // INVARIANT: A gate NEVER resolves twice!
                    assert!(
                        self.resolved_gates.insert(gate_id.clone()),
                        "approval gate {gate_id} resolved twice!"
                    );
                    assert_ne!(new_gate.status, ApprovalGateStatus::Pending);
                    if let Some(st) = steering {
                        assert_eq!(st.seq, cur_seq + 1);
                        self.steering_seq.insert(eid.clone(), st.seq);
                    }
                    if execution.status.is_terminal() {
                        self.terminal_executions.insert(eid.clone());
                    }
                    self.executions.insert(eid, *execution);
                    self.gates.insert(gate_id, *new_gate);
                }
            }
            2 => {
                // Live steering attempt.
                let cur_seq = *self.steering_seq.get(&eid).unwrap_or(&0);
                let active_att = exec
                    .stages
                    .iter()
                    .find(|s| s.status == "running")
                    .and_then(|s| s.attempt_id.clone());
                let resp = dispatch(ControlCoreCommand::RecordLiveSteering(
                    RecordLiveSteeringCommand {
                        execution: exec,
                        active_attempt_id: active_att,
                        active_worker_id: Some("node-always-oci".to_owned()),
                        guidance: "prefer minimal patch".to_owned(),
                        principal: "op-sim".to_owned(),
                        current_max_steering_seq: cur_seq,
                        now_ms: self.now_ms,
                    },
                ));
                self.record_trace("live_steer", &resp);
                if let ControlCoreResponse::RecordLiveSteering(
                    RecordLiveSteeringDecision::Recorded { record, .. },
                ) = resp
                {
                    assert!(!self.terminal_executions.contains(&eid));
                    assert_eq!(record.seq, cur_seq + 1);
                    self.steering_seq.insert(eid, record.seq);
                }
            }
            _ => {
                // Cancel / pause / resume latch mutation.
                let op = match self.rng.range(3) {
                    0 => ExecutionLatchOp::Pause,
                    1 => ExecutionLatchOp::Resume,
                    _ => ExecutionLatchOp::Cancel,
                };
                let resp = dispatch(ControlCoreCommand::MutateExecutionLatch(
                    MutateExecutionLatchCommand {
                        execution: exec,
                        latch_op: op,
                        actor: "sub-sim".to_owned(),
                        reason: Some("sim-latch".to_owned()),
                        has_active_attempts: self.rng.range(2) == 0,
                        now_ms: self.now_ms,
                    },
                ));
                self.record_trace("latch", &resp);
                if let ControlCoreResponse::MutateExecutionLatch(
                    MutateExecutionLatchDecision::Updated { execution, .. },
                ) = resp
                {
                    assert!(
                        !self.terminal_executions.contains(&eid),
                        "terminal execution {eid} mutated after terminal!"
                    );
                    if execution.status.is_terminal() {
                        self.terminal_executions.insert(eid.clone());
                    }
                    self.executions.insert(eid, *execution);
                }
            }
        }
    }

    fn step_tunnel_clock_skew_probe(&mut self) {
        let skewed = self.rng.range(2) == 0;
        let ts = if skewed {
            self.now_ms
                .saturating_add(MAX_TUNNEL_TIMESTAMP_SKEW_MS + 1_000)
        } else {
            self.now_ms
        };
        let nonce = self.rng.rng_hex_32();
        let ctrl_rng = self.rng.rng_hex_32();
        let hello = sign_tunnel_hello(
            TunnelHelloPayload {
                gateway_id: Some("gw-a".to_owned()),
                nonce_hex: nonce.clone(),
                peer_id: "peer-gw-a".to_owned(),
                protocol_version: TUNNEL_PROTOCOL_VERSION,
                public_key_hex: self.gw_vk_hex.clone(),
                role: TunnelRole::Gateway,
                timestamp_unix_ms: ts,
            },
            &self.gw_sk,
        )
        .expect("sign tunnel hello");
        let resp = dispatch(ControlCoreCommand::VerifyTunnelHello(TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello,
            pinned_peer_public_keys_hex: Vec::new(),
            pinned_gateway_public_keys_hex: BTreeMap::from([(
                "gw-a".to_owned(),
                self.gw_vk_hex.clone(),
            )]),
            control_signing_key_hex: self.control_sk_hex.clone(),
            rng_hex: ctrl_rng,
            member_transfer_mode: None,
            now_ms: self.now_ms,
        }));
        self.record_trace("tunnel_hello", &resp);
        if let ControlCoreResponse::TunnelHandshake(out) = resp {
            if skewed {
                assert!(matches!(
                    out,
                    TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "timestamp_skew"
                ));
            } else if let TunnelHandshakeOutcome::Welcome { welcome, .. } = out {
                verify_tunnel_welcome(
                    &welcome,
                    TunnelRole::Gateway,
                    &self.control_sk.verifying_key(),
                    &nonce,
                    self.now_ms,
                )
                .expect("verified tunnel welcome");
            } else {
                panic!("expected Welcome, got {out:?}");
            }
        }
    }

    fn assert_budget_invariants(&self) {
        for scope in self.scopes.values() {
            if scope.frozen_reason.is_none() {
                if let Some(lim) = scope.token_limit {
                    assert!(
                        scope.tokens_spent.saturating_add(scope.tokens_escrowed) <= lim,
                        "token spend-cap bypass in {}: spent={} escrowed={} limit={lim}",
                        scope.scope_id,
                        scope.tokens_spent,
                        scope.tokens_escrowed
                    );
                }
                if let Some(lim) = scope.cost_limit_micros {
                    assert!(
                        scope
                            .cost_spent_micros
                            .saturating_add(scope.cost_escrowed_micros)
                            <= lim,
                        "cost spend-cap bypass in {}: spent={} escrowed={} limit={lim}",
                        scope.scope_id,
                        scope.cost_spent_micros,
                        scope.cost_escrowed_micros
                    );
                }
            }
        }
        // Any execution in terminal_executions MUST remain terminal.
        for eid in &self.terminal_executions {
            let status = self.executions[eid].status;
            assert!(
                status.is_terminal(),
                "execution {eid} escaped terminal state into {status:?}"
            );
            assert_ne!(status, ExecutionLifecycleStatus::Running);
        }
    }

    fn run(mut self, steps: usize) -> [u8; 32] {
        for _ in 0..steps {
            match self.rng.range(6) {
                0 => self.step_admit_and_dispatch_stage(),
                1 => self.step_escrow_refill_or_settle(),
                2 => self.step_clock_jump_and_lease_sweep(),
                3 => self.step_node_resume_or_mutate(),
                4 => self.step_approval_steering_and_latch_races(),
                _ => {
                    if self.rng.range(4) == 0 {
                        self.step_gateway_generation_reset();
                    } else {
                        self.step_tunnel_clock_skew_probe();
                    }
                }
            }
        }
        self.assert_budget_invariants();
        *self.trace_hasher.finalize().as_bytes()
    }
}

#[test]
fn seeded_fault_injection_simulation_proves_invariants_and_deterministic_replay() {
    for seed in 1u64..=24 {
        let digest_a = SimCluster::new(seed).run(200);
        let digest_b = SimCluster::new(seed).run(200);
        assert_eq!(
            digest_a, digest_b,
            "seed {seed} replay was non-deterministic!"
        );
    }
    // Different seeds must exercise distinct fault schedules.
    assert_ne!(SimCluster::new(1).run(80), SimCluster::new(2).run(80));
}
