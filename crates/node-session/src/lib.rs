//! Remote Node Session protocol (ADR 0003 §3–§4, ADR 0005 Layer 3).
//!
//! Provides the complete session layer between `kata-control` and remote
//! `kata-node` execution hosts across both Topology A (all-Linux) and
//! Topology B (Cloudflare/hybrid):
//!
//! * [`clock`] — `CLOCK_BOOTTIME` monotonic clock (resilient to wall-clock
//!   adjustments and host suspend) and ADR 0003 §4 lease/settlement arithmetic.
//! * [`enrollment`] — Single-use Ed25519 join tokens (stored only as BLAKE3
//!   digests), durable node admission registry, and immediate revocation with
//!   gateway-mirror tracking (M0 F4).
//! * [`intake`] — Fsync-durable node intake journal (`Accepted` before
//!   dispatch ack, `Started` before OCI container create) and the TLA+-checked
//!   settlement rule.
//! * [`protocol`] — `schemars`-backed wire contract (`NodeHello`,
//!   `ControlWelcome`, `ControlRefuse`, `LeaseRenew`, `LeaseGranted`) with
//!   mutual Ed25519 challenge-response authentication.
//! * [`ws_transport`] — Outbound WebSocket session client (zero inbound ports
//!   on `kata-node`) and server implementing [`kata_transport::WorkerTransport`]
//!   and [`kata_transport::WorkerSideTransport`], exporting live `CLOCK_BOOTTIME`
//!   lease deadlines to feed provider-side `cgroup.kill` teardown.

#![forbid(unsafe_code)]

pub mod clock;
pub mod enrollment;
pub mod intake;
pub mod join_token;
pub mod protocol;
pub mod ws_transport;

pub use clock::{
    CLOCK_DRIFT_PPM, ControlLeaseTracker, LEASE_RENEW_INTERVAL_MS, LEASE_TTL_MS, NodeLeaseWindow,
    PROVIDER_WATCH_INTERVAL_MS, boot_id, boottime_ms, boottime_ns,
};
pub use enrollment::{
    AdmittedNode, JOIN_TOKEN_TTL_SECS, JoinToken, MirrorAdoptionOutcome, MirrorRevocationInput,
    NODE_REGISTRY_SCHEMA_VERSION, NodeRegistry, NodeState, RevocationOutcome, RevocationRecord,
    SessionError,
};
pub use intake::{
    AttemptEffectClass, INTAKE_JOURNAL_SCHEMA_VERSION, IntakeEntry, IntakeRecordState,
    NodeIntakeJournal, SettlementVerdict, settle_open_attempt,
};
pub use join_token::{
    MAX_SIGNED_JOIN_TOKEN_BYTES, SIGNED_JOIN_TOKEN_DOMAIN, SIGNED_JOIN_TOKEN_PREFIX,
    SIGNED_JOIN_TOKEN_VERSION, SignedJoinToken, SignedJoinTokenParams, SignedJoinTokenPayload,
};
pub use kata_types::identity_dir;
pub use protocol::{
    COMPILE_BUNDLE_DIGEST_DOMAIN, COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN, CompileBundleRequest,
    CompileBundleResult, ControlJoinAccepted, ControlJoinAcceptedPayload, ControlJoinResponse,
    ControlRefusalCode, ControlToNodeFrame, ControlWelcome,
    DEFAULT_INTERMITTENT_SUSPEND_WINDOW_SECS, GatewaySliceGrant, HelloMode,
    MAX_COMPILE_BUNDLE_DEPLOYMENT_FACTS_BYTES, MAX_COMPILE_BUNDLE_FILES,
    MAX_COMPILE_BUNDLE_TOTAL_BYTES, MAX_SUSPEND_WINDOW_MS, MAX_WS_COMPILE_BUNDLE_RESULT_BYTES,
    NODE_JOIN_FRAME_TAG, NODE_SESSION_DOMAIN, NODE_SESSION_PROTOCOL_VERSION, NodeAvailability,
    NodeHello, NodeIsolationClass, NodeJoinPayload, NodeJoinRequest, NodeToControlFrame,
    SettledAttempt, SliceRefillOutcome, compile_bundle_result_signing_bytes, compute_bundle_digest,
    compute_bundle_digest_full, validate_compile_bundle, validate_compile_bundle_full,
    validate_compile_bundle_request, validate_node_availability,
};
pub use ws_transport::{
    ConnectedNodeSession, ControlSessionConfig, GatewaySliceMinter, GatewaySliceRefiller,
    IncomingNodeStream, NodeSessionClientConfig, PriorOpenAttempt, RemoteNodeClient,
    RemoteNodeSessionServer, RemoteNodeTransport, RemoteSliceRefillHandle, SessionAuthorityHook,
    effective_session_slots,
};
