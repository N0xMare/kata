//! Single sans-IO command dispatch boundary for native Rust and `control-wasm`.
//!
//! Every command carries explicit timestamps (`now_ms`) and entropy (`rng_hex`)
//! with zero ambient clock, RNG, environment, or I/O dependencies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::auth::{AuthDecision, AuthRequest, authorize_request};
use crate::capsule::{
    AssembleCapsuleDispatchCommand, AssembleCapsuleDispatchDecision, assemble_capsule_dispatch,
};
use crate::dag::{
    AdmitExecutionCommand, AdmitExecutionDecision, CompareExecutionsCommand,
    CompareExecutionsDecision, DispatchStageCommand, DispatchStageDecision,
    MutateExecutionLatchCommand, MutateExecutionLatchDecision, ParkApprovalGateCommand,
    ParkApprovalGateDecision, RecordLiveSteeringCommand, RecordLiveSteeringDecision,
    ResolveApprovalGateCommand, ResolveApprovalGateDecision, admit_execution, compare_executions,
    dispatch_stage, mutate_execution_latch, park_approval_gate, record_live_steering,
    resolve_approval_gate,
};
use crate::escrow::{
    MintSliceCommand, MintSliceDecision, ReconcileGatewayCommand, ReconcileGatewayDecision,
    RefillSliceCommand, RefillSliceDecision, SettleSliceCommand, SettleSliceDecision, mint_slice,
    reconcile_gateway_generation, refill_slice, settle_slice,
};
use crate::node::{
    LeaseExpiryDecision, LeaseExpiryRequest, NodeHandshakeOutcome, NodeHelloRequest,
    compute_compile_bundle_digest_full, evaluate_lease_expiry, verify_node_hello,
};
use crate::placement::{PlacementDecision, PlacementNode, PlacementRequest, place_stage};
use crate::schema::{ControlSchemaSpec, control_schema_spec};
use crate::stepper::state::{
    InitDagCommand, InitDagDecision, ReplayDagCommand, ReplayDagDecision, StepDagCommand,
    StepDagDecision,
};
use crate::stepper::{
    NextCronFireCommand, NextCronFireDecision, VerifyCompiledProgramCommand,
    VerifyCompiledProgramDecision, init_dag, next_cron_fire, replay_dag, step_dag,
    verify_compiled_program,
};
use crate::tunnel::{TunnelHandshakeOutcome, TunnelHelloRequest, verify_tunnel_hello};

/// Placement command combining stage demand with candidate node inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceStageCommand {
    pub request: PlacementRequest,
    pub nodes: Vec<PlacementNode>,
}

/// Command to compute canonical sorted BLAKE3 `CompileBundle` digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBundleDigestCommand {
    pub source_files: BTreeMap<String, String>,
    pub entry_file: String,
    #[serde(default)]
    pub subworkflows: BTreeMap<String, String>,
    #[serde(default)]
    pub expected_program_hash: Option<String>,
    #[serde(default)]
    pub deployment_facts_json: Option<String>,
}

/// Complete tagged command surface accepted by [`dispatch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlCoreCommand {
    GetSchema,
    AuthorizeRequest(AuthRequest),
    VerifyNodeHello(Box<NodeHelloRequest>),
    EvaluateLeaseExpiry(LeaseExpiryRequest),
    ComputeBundleDigest(ComputeBundleDigestCommand),
    VerifyTunnelHello(TunnelHelloRequest),
    PlaceStage(PlaceStageCommand),
    EscrowMintSlice(MintSliceCommand),
    EscrowRefillSlice(RefillSliceCommand),
    EscrowSettleSlice(SettleSliceCommand),
    EscrowReconcileGateway(ReconcileGatewayCommand),
    AdmitExecution(AdmitExecutionCommand),
    DispatchStage(DispatchStageCommand),
    ParkApprovalGate(ParkApprovalGateCommand),
    ResolveApprovalGate(ResolveApprovalGateCommand),
    RecordLiveSteering(RecordLiveSteeringCommand),
    MutateExecutionLatch(MutateExecutionLatchCommand),
    CompareExecutions(CompareExecutionsCommand),
    InitDag(Box<InitDagCommand>),
    StepDag(Box<StepDagCommand>),
    ReplayDag(Box<ReplayDagCommand>),
    VerifyCompiledProgram(Box<VerifyCompiledProgramCommand>),
    NextCronFire(NextCronFireCommand),
    AssembleCapsuleDispatch(Box<AssembleCapsuleDispatchCommand>),
}

/// Complete tagged response surface emitted by [`dispatch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControlCoreResponse {
    Schema(ControlSchemaSpec),
    Auth(AuthDecision),
    NodeHandshake(Box<NodeHandshakeOutcome>),
    LeaseExpiry(LeaseExpiryDecision),
    BundleDigest { bundle_digest_hex: String },
    TunnelHandshake(TunnelHandshakeOutcome),
    Placement(PlacementDecision),
    EscrowMint(MintSliceDecision),
    EscrowRefill(RefillSliceDecision),
    EscrowSettle(SettleSliceDecision),
    EscrowReconcile(ReconcileGatewayDecision),
    AdmitExecution(AdmitExecutionDecision),
    DispatchStage(DispatchStageDecision),
    ParkApprovalGate(ParkApprovalGateDecision),
    ResolveApprovalGate(ResolveApprovalGateDecision),
    RecordLiveSteering(RecordLiveSteeringDecision),
    MutateExecutionLatch(MutateExecutionLatchDecision),
    CompareExecutions(CompareExecutionsDecision),
    InitDag(InitDagDecision),
    StepDag(StepDagDecision),
    ReplayDag(ReplayDagDecision),
    VerifyCompiledProgram(VerifyCompiledProgramDecision),
    NextCronFire(NextCronFireDecision),
    AssembleCapsuleDispatch(AssembleCapsuleDispatchDecision),
    Error { code: String, message: String },
}

/// Pure, deterministic sans-IO dispatch entrypoint shared by native Rust and
/// `wasm32-wasip1` `ControlDO`.
#[must_use]
pub fn dispatch(cmd: ControlCoreCommand) -> ControlCoreResponse {
    match cmd {
        ControlCoreCommand::GetSchema => ControlCoreResponse::Schema(control_schema_spec()),
        ControlCoreCommand::AuthorizeRequest(req) => {
            ControlCoreResponse::Auth(authorize_request(&req))
        }
        ControlCoreCommand::VerifyNodeHello(req) => {
            ControlCoreResponse::NodeHandshake(Box::new(verify_node_hello(&req)))
        }
        ControlCoreCommand::EvaluateLeaseExpiry(req) => {
            ControlCoreResponse::LeaseExpiry(evaluate_lease_expiry(&req))
        }
        ControlCoreCommand::ComputeBundleDigest(req) => ControlCoreResponse::BundleDigest {
            bundle_digest_hex: compute_compile_bundle_digest_full(
                &req.source_files,
                &req.entry_file,
                &req.subworkflows,
                req.expected_program_hash.as_deref(),
                req.deployment_facts_json.as_deref(),
            ),
        },
        ControlCoreCommand::VerifyTunnelHello(req) => {
            ControlCoreResponse::TunnelHandshake(verify_tunnel_hello(&req))
        }
        ControlCoreCommand::PlaceStage(cmd) => {
            ControlCoreResponse::Placement(place_stage(&cmd.request, &cmd.nodes))
        }
        ControlCoreCommand::EscrowMintSlice(cmd) => {
            ControlCoreResponse::EscrowMint(mint_slice(&cmd))
        }
        ControlCoreCommand::EscrowRefillSlice(cmd) => {
            ControlCoreResponse::EscrowRefill(refill_slice(&cmd))
        }
        ControlCoreCommand::EscrowSettleSlice(cmd) => {
            ControlCoreResponse::EscrowSettle(settle_slice(&cmd))
        }
        ControlCoreCommand::EscrowReconcileGateway(cmd) => {
            ControlCoreResponse::EscrowReconcile(reconcile_gateway_generation(&cmd))
        }
        ControlCoreCommand::AdmitExecution(cmd) => {
            ControlCoreResponse::AdmitExecution(admit_execution(&cmd))
        }
        ControlCoreCommand::DispatchStage(cmd) => {
            ControlCoreResponse::DispatchStage(dispatch_stage(&cmd))
        }
        ControlCoreCommand::ParkApprovalGate(cmd) => {
            ControlCoreResponse::ParkApprovalGate(park_approval_gate(&cmd))
        }
        ControlCoreCommand::ResolveApprovalGate(cmd) => {
            ControlCoreResponse::ResolveApprovalGate(resolve_approval_gate(&cmd))
        }
        ControlCoreCommand::RecordLiveSteering(cmd) => {
            ControlCoreResponse::RecordLiveSteering(record_live_steering(&cmd))
        }
        ControlCoreCommand::MutateExecutionLatch(cmd) => {
            ControlCoreResponse::MutateExecutionLatch(mutate_execution_latch(&cmd))
        }
        ControlCoreCommand::CompareExecutions(cmd) => {
            ControlCoreResponse::CompareExecutions(compare_executions(&cmd))
        }
        ControlCoreCommand::InitDag(cmd) => match init_dag(&cmd) {
            Ok(dec) => ControlCoreResponse::InitDag(dec),
            Err(message) => ControlCoreResponse::Error {
                code: "init_dag_failed".to_owned(),
                message,
            },
        },
        ControlCoreCommand::StepDag(cmd) => match step_dag(&cmd) {
            Ok(dec) => ControlCoreResponse::StepDag(dec),
            Err(message) => ControlCoreResponse::Error {
                code: "step_dag_failed".to_owned(),
                message,
            },
        },
        ControlCoreCommand::ReplayDag(cmd) => match replay_dag(&cmd) {
            Ok(dec) => ControlCoreResponse::ReplayDag(dec),
            Err(message) => ControlCoreResponse::Error {
                code: "replay_dag_failed".to_owned(),
                message,
            },
        },
        ControlCoreCommand::VerifyCompiledProgram(cmd) => {
            ControlCoreResponse::VerifyCompiledProgram(verify_compiled_program(&cmd))
        }
        ControlCoreCommand::NextCronFire(cmd) => {
            ControlCoreResponse::NextCronFire(next_cron_fire(&cmd))
        }
        ControlCoreCommand::AssembleCapsuleDispatch(cmd) => {
            ControlCoreResponse::AssembleCapsuleDispatch(assemble_capsule_dispatch(&cmd))
        }
    }
}
