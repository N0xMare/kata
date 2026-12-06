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
    INTAKE_JOURNAL_SCHEMA_VERSION, IntakeEntry, IntakeRecordState, NodeIntakeJournal,
    SettlementVerdict, settle_open_attempt,
};
pub use kata_types::identity_dir;
pub use protocol::{
    ControlRefusalCode, ControlToNodeFrame, ControlWelcome, GatewaySliceGrant, HelloMode,
    NODE_SESSION_DOMAIN, NODE_SESSION_PROTOCOL_VERSION, NodeHello, NodeIsolationClass,
    NodeToControlFrame, SettledAttempt, SliceRefillOutcome,
};
pub use ws_transport::{
    ConnectedNodeSession, ControlSessionConfig, GatewaySliceMinter, GatewaySliceRefiller,
    NodeSessionClientConfig, PriorOpenAttempt, RemoteNodeClient, RemoteNodeSessionServer,
    RemoteNodeTransport, RemoteSliceRefillHandle, SessionAuthorityHook, effective_session_slots,
};
