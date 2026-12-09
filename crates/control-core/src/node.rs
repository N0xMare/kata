//! Remote node Ed25519 `NodeHello` v3 handshake, `ControlWelcome` signing,
//! `Hello`/`Resume` incarnation fencing, and ADR 0003/0008 settlement.
//!
//! Wire types match `crates/node-session/src/protocol.rs` and
//! `crates/node-session/src/intake.rs` field-for-field (including struct field
//! serialization order) so real `kata-worker` daemons mutually authenticate
//! byte-for-byte with `ControlDO` WASM.

use std::collections::BTreeMap;

use kata_crypto::SigningKey;
use serde::{Deserialize, Deserializer, Serialize};

/// Deserialize a `u64` from either a JSON integer or an exact decimal string so
/// JavaScript / `workerd` callers can pass 63-bit storage generations (> `2^53 - 1`)
/// without IEEE-754 floating-point rounding.
fn deserialize_u64_or_str<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum U64OrStr {
        Num(u64),
        Str(String),
    }

    match U64OrStr::deserialize(deserializer)? {
        U64OrStr::Num(v) => Ok(v),
        U64OrStr::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| serde::de::Error::custom(format!("invalid u64 string {s:?}: {e}"))),
    }
}

use crate::tunnel::{
    decode_signature, decode_signing_key, decode_verifying_key, is_valid_32_byte_hex,
};

/// Wire version of the Remote Node Session protocol (ADR 0008).
pub const NODE_SESSION_PROTOCOL_VERSION: u32 = 3;

/// Domain separation prefix for Ed25519 session handshake signatures (ADR 0008).
pub const NODE_SESSION_DOMAIN: &[u8] = b"kata.node.session.v3\0";

/// Hard upper bound for an intermittent node's suspend window (24 h = 86_400_000 ms).
pub const MAX_SUSPEND_WINDOW_MS: u64 = 86_400_000;

/// Default node lease TTL (`L`, 20 seconds).
pub const DEFAULT_LEASE_TTL_MS: u64 = 20_000;

/// Default lease renewal cadence (`T_renew`, 5 seconds).
pub const DEFAULT_RENEW_INTERVAL_MS: u64 = 5_000;

/// Default node intake journal schema version.
pub const INTAKE_JOURNAL_SCHEMA_VERSION: i64 = 1;

/// Domain prefix for digest-verified `CompileBundle` offload frames (ADR 0009).
pub const COMPILE_BUNDLE_DIGEST_DOMAIN: &[u8] = b"kata.compile_bundle.v1\0";

/// Domain prefix for Ed25519 signatures over `CompileBundleResult` /
/// `BundleCompiled` responses (ADR 0009).
pub const COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN: &[u8] = b"kata-compile-bundle-result-v1\0";

/// Maximum serialized WebSocket frame size for `BundleCompiled` (900 KiB),
/// leaving safe margin under Cloudflare's 1 MiB WebSocket message cap.
pub const MAX_WS_COMPILE_BUNDLE_RESULT_BYTES: usize = 900 * 1024;

const fn default_intake_schema_version() -> i64 {
    INTAKE_JOURNAL_SCHEMA_VERSION
}

/// Isolation class advertised by a remote execution node (ADR 0006).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeIsolationClass {
    #[default]
    Oci,
    MicroVm,
}

/// Availability class advertised by a remote execution node (ADR 0008).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeAvailability {
    #[default]
    AlwaysOn,
    Intermittent,
}

impl NodeAvailability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysOn => "always_on",
            Self::Intermittent => "intermittent",
        }
    }
}

/// Validate `(availability, suspend_window_ms)` fail-closed (ADR 0008).
pub fn validate_node_availability(
    availability: NodeAvailability,
    suspend_window_ms: u64,
) -> Result<(), String> {
    match availability {
        NodeAvailability::AlwaysOn => {
            if suspend_window_ms != 0 {
                return Err(format!(
                    "always_on node must advertise suspend_window_ms == 0, got {suspend_window_ms}"
                ));
            }
            Ok(())
        }
        NodeAvailability::Intermittent => {
            if suspend_window_ms == 0 || suspend_window_ms > MAX_SUSPEND_WINDOW_MS {
                return Err(format!(
                    "intermittent node suspend_window_ms must be in 1..={MAX_SUSPEND_WINDOW_MS}, \
                     got {suspend_window_ms}"
                ));
            }
            Ok(())
        }
    }
}

/// Whether a node is opening a fresh incarnation (`Hello`) or resuming an active lease (`Resume`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelloMode {
    Hello,
    Resume {
        held_attempts: Vec<String>,
        expected_control_incarnation: u64,
        expected_control_generation: u64,
    },
}

/// Durable intake phase reported by a remote node in `prior_intake`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum IntakeRecordState {
    Accepted { lease_epoch: u64 },
    Started { lease_epoch: u64 },
}

/// One durable intake journal entry reported in `Hello`/`Resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeEntry {
    pub attempt_id: String,
    pub incarnation: u64,
    pub generation: u64,
    pub state: IntakeRecordState,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub has_external_effects: bool,
}

/// Wire settlement verdict emitted inside [`ControlWelcomePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementVerdict {
    ProvenNotPerformed,
    ProvenAmbiguous,
    DeferToMarks,
    LostWithoutExternalEffect,
}

/// Control-plane execution disposition derived from [`SettlementVerdict`] (ADR 0003 / ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementDisposition {
    /// No container started: safe to re-dispatch immediately.
    ProvenNotPerformed,
    /// Offline non-agent capsule lost on dead/expired node with zero external effects:
    /// auto-retryable with zero budget freeze (ADR 0008).
    LostWithoutExternalEffect,
    /// Gateway-backed agent turn: defer settlement to adopted gateway marks (ADR 0003 §5).
    DeferToMarks,
    /// Ambiguous external-effect attempt: fail closed to `uncertain_stop` (ADR 0003 §4).
    UncertainStop,
}

impl SettlementVerdict {
    #[must_use]
    pub const fn disposition(self) -> SettlementDisposition {
        match self {
            Self::ProvenNotPerformed => SettlementDisposition::ProvenNotPerformed,
            Self::LostWithoutExternalEffect => SettlementDisposition::LostWithoutExternalEffect,
            Self::DeferToMarks => SettlementDisposition::DeferToMarks,
            Self::ProvenAmbiguous => SettlementDisposition::UncertainStop,
        }
    }
}

/// One settled prior-incarnation attempt inside [`ControlWelcomePayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledAttempt {
    pub attempt_id: String,
    pub verdict: SettlementVerdict,
}

/// Detailed settlement action for control-plane state updates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledAttemptAction {
    pub attempt_id: String,
    pub verdict: SettlementVerdict,
    pub disposition: SettlementDisposition,
}

/// Unsigned payload signed by the node in [`NodeHello`].
/// Field order matches `crates/node-session/src/protocol.rs::NodeHelloPayload` verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHelloPayload {
    pub protocol_version: u32,
    pub node_public_key_hex: String,
    pub node_nonce_hex: String,
    pub generation: u64,
    pub incarnation: u64,
    pub release: String,
    pub executor_term_hex: String,
    #[serde(default)]
    pub isolation_class: NodeIsolationClass,
    #[serde(default)]
    pub build_cache_available: bool,
    #[serde(default)]
    pub availability: NodeAvailability,
    #[serde(default)]
    pub suspend_window_ms: u64,
    pub containment_certified: bool,
    pub subtree_clean: bool,
    pub slots: u32,
    #[serde(default = "default_intake_schema_version")]
    pub intake_schema_version: i64,
    pub prior_intake: Vec<IntakeEntry>,
    pub mode: HelloMode,
}

/// Signed first frame sent by a remote `kata-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHello {
    pub payload: NodeHelloPayload,
    pub signature_hex: String,
}

/// Wire form of `NodeHello` accepted by [`NodeHelloRequest`].
///
/// Rust callers pass a typed [`NodeHello`]; JavaScript/WASM callers MUST pass
/// [`NodeHelloInput::RawJson`] (the verbatim WebSocket text frame) so 63-bit
/// `u64` storage generations (> `Number.MAX_SAFE_INTEGER`) are never rounded
/// by IEEE-754 `JSON.parse` before Ed25519 signature verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NodeHelloInput {
    RawJson(String),
    Parsed(Box<NodeHello>),
}

impl From<NodeHello> for NodeHelloInput {
    fn from(value: NodeHello) -> Self {
        Self::Parsed(Box::new(value))
    }
}

/// Machine-readable refusal codes returned on `NodeHello` rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRefusalCode {
    UnsupportedProtocol,
    UnknownNode,
    NodeRevoked,
    InvalidSignature,
    ReleaseMismatch,
    ExecutorTermMismatch,
    ContainmentUncertified,
    SubtreeNotClean,
    LeaseLapsed,
    StaleIncarnation,
    RestoreAdoptionPending,
    InvalidAvailability,
}

/// Unsigned payload signed by control plane in [`ControlWelcome`].
/// Field order matches `crates/node-session/src/protocol.rs::ControlWelcomePayload` verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlWelcomePayload {
    pub protocol_version: u32,
    pub node_id: String,
    pub node_name: String,
    pub incarnation: u64,
    pub generation: u64,
    pub control_incarnation: u64,
    pub control_generation: u64,
    pub lease_ttl_ms: u64,
    pub renew_interval_ms: u64,
    pub node_nonce_hex: String,
    pub control_nonce_hex: String,
    pub settled_attempts: Vec<SettledAttempt>,
}

/// Signed acceptance frame returned to `kata-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlWelcome {
    pub payload: ControlWelcomePayload,
    pub signature_hex: String,
}

/// Known admission record for a node from control-plane SQLite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedNodeRecord {
    pub node_id: String,
    pub node_name: String,
    pub public_key_hex: String,
    pub slots: u32,
    pub revoked: bool,
    #[serde(deserialize_with = "deserialize_u64_or_str")]
    pub current_generation: u64,
    pub current_incarnation: u64,
    #[serde(default)]
    pub incarnation_lapsed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_availability: Option<NodeAvailability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_suspend_window_ms: Option<u64>,
}

/// Open attempt from a prior incarnation or active lease requiring settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorOpenAttempt {
    pub attempt_id: String,
    pub uses_gateway_marks: bool,
    pub has_external_effects: bool,
    pub frame_written: bool,
}

/// Control-plane policy parameters passed into [`verify_node_hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlNodePolicy {
    pub control_signing_key_hex: String,
    pub control_incarnation: u64,
    pub control_generation: u64,
    pub expected_release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_executor_term_hex: Option<String>,
    pub lease_ttl_ms: u64,
    pub renew_interval_ms: u64,
    #[serde(default)]
    pub restore_adoption_pending: bool,
}

/// Input command for verifying a `NodeHello` v3 frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHelloRequest {
    pub hello: NodeHelloInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_node: Option<AdmittedNodeRecord>,
    #[serde(default)]
    pub prior_open_attempts: Vec<PriorOpenAttempt>,
    pub policy: ControlNodePolicy,
    /// Explicit 32-byte random nonce (64 hex chars) for `control_nonce_hex`.
    pub rng_hex: String,
    /// Explicit current wall-clock timestamp in Unix ms.
    pub now_ms: u64,
}

/// Outcome returned by [`verify_node_hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeHandshakeOutcome {
    Welcome {
        welcome: Box<ControlWelcome>,
        /// Exact decimal string of `welcome.payload.generation` for lossless
        /// storage in JavaScript / Cloudflare DO SQLite (> `2^53 - 1` safe).
        generation_str: String,
        /// Verbatim `ControlHandshakeResponse::Welcome` wire JSON serialized by
        /// Rust `serde_json` so JS hosts send exact 64-bit integers without
        /// IEEE-754 rounding.
        welcome_wire_json: String,
        is_resume: bool,
        effective_slots: u32,
        effective_lease_ttl_ms: u64,
        lease_expires_at_ms: u64,
        generation_changed: bool,
        settled_actions: Vec<SettledAttemptAction>,
    },
    Refuse {
        code: ControlRefusalCode,
        reason: String,
    },
}

/// Active node lease snapshot inspected during DO `alarm()` lease-expiry sweeps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveNodeLease {
    pub node_id: String,
    #[serde(deserialize_with = "deserialize_u64_or_str")]
    pub generation: u64,
    pub incarnation: u64,
    pub availability: NodeAvailability,
    pub suspend_window_ms: u64,
    pub expires_at_ms: u64,
    pub lapsed: bool,
    #[serde(default)]
    pub open_attempts: Vec<PriorOpenAttempt>,
}

/// Input to [`evaluate_lease_expiry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseExpiryRequest {
    pub now_ms: u64,
    pub leases: Vec<ActiveNodeLease>,
}

/// One node lease settled as expired during an alarm sweep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredNodeSettlement {
    pub node_id: String,
    pub generation: u64,
    pub incarnation: u64,
    pub settled_actions: Vec<SettledAttemptAction>,
}

/// Output of [`evaluate_lease_expiry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseExpiryDecision {
    pub expired: Vec<ExpiredNodeSettlement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_alarm_at_ms: Option<u64>,
}

/// Canonical signing bytes matching `crates/node-session/src/protocol.rs::hello_signing_bytes`.
pub fn hello_signing_bytes(payload: &NodeHelloPayload) -> Result<Vec<u8>, String> {
    let encoded =
        serde_json::to_vec(payload).map_err(|e| format!("serialize NodeHelloPayload: {e}"))?;
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 11 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"node-hello\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Canonical signing bytes matching `crates/node-session/src/protocol.rs::welcome_signing_bytes`.
pub fn welcome_signing_bytes(payload: &ControlWelcomePayload) -> Result<Vec<u8>, String> {
    let encoded =
        serde_json::to_vec(payload).map_err(|e| format!("serialize ControlWelcomePayload: {e}"))?;
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 16 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"control-welcome\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Sign a [`NodeHelloPayload`] with `node_key`.
pub fn sign_node_hello(
    payload: NodeHelloPayload,
    node_key: &SigningKey,
) -> Result<NodeHello, String> {
    let msg = hello_signing_bytes(&payload)?;
    let sig = node_key.sign(&msg);
    Ok(NodeHello {
        payload,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Pure ADR 0003 §4 + ADR 0008 settlement rule.
///
/// Mirrors `crates/node-session/src/intake.rs::settle_open_attempt` verbatim:
/// when `generation_changed` is `true`, the node's intake table is NEVER trusted.
#[must_use]
pub const fn settle_open_attempt(
    intake_entry: Option<&IntakeEntry>,
    attempt: &PriorOpenAttempt,
    generation_changed: bool,
) -> SettlementVerdict {
    let external = attempt.has_external_effects
        || match intake_entry {
            Some(entry) => entry.has_external_effects,
            None => false,
        };

    if generation_changed {
        if !attempt.frame_written {
            return SettlementVerdict::ProvenNotPerformed;
        }
        if attempt.uses_gateway_marks {
            return SettlementVerdict::DeferToMarks;
        }
        return if external {
            SettlementVerdict::ProvenAmbiguous
        } else {
            SettlementVerdict::LostWithoutExternalEffect
        };
    }

    match intake_entry {
        None
        | Some(IntakeEntry {
            state: IntakeRecordState::Accepted { .. },
            ..
        }) => SettlementVerdict::ProvenNotPerformed,
        Some(IntakeEntry {
            state: IntakeRecordState::Started { .. },
            ..
        }) => {
            if attempt.uses_gateway_marks {
                SettlementVerdict::DeferToMarks
            } else if external {
                SettlementVerdict::ProvenAmbiguous
            } else {
                SettlementVerdict::LostWithoutExternalEffect
            }
        }
    }
}

/// Settlement rule for an expired lease (no fresh node `Hello` intake snapshot available):
/// treats the node state as unknown (`generation_changed = true`), settling strictly from
/// control-plane authority (`frame_written`, `uses_gateway_marks`, `has_external_effects`).
#[must_use]
pub const fn settle_expired_attempt(open: &PriorOpenAttempt) -> SettlementVerdict {
    settle_open_attempt(None, open, true)
}

/// Wire payload of a `CompileBundle` offload request.
/// Matches `crates/node-session/src/protocol.rs::CompileBundleRequest` field-for-field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileBundleRequest {
    pub request_id: String,
    pub bundle_digest_hex: String,
    pub source_files: BTreeMap<String, String>,
    pub entry_file: String,
    #[serde(default)]
    pub inputs_json: serde_json::Value,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subworkflows: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_program_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_facts_json: Option<String>,
}

/// Wire payload of a `BundleCompiled` offload response.
/// Matches `crates/node-session/src/protocol.rs::CompileBundleResult` field-for-field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileBundleResult {
    pub request_id: String,
    pub bundle_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl CompileBundleResult {
    /// Whether this result represents a successful compilation.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.error.is_none() && self.program_digest_hex.is_some()
    }

    /// Verify `signature_hex` against `pubkey_hex` fail-closed.
    pub fn verify_signature(&self, pubkey_hex: &str) -> Result<(), String> {
        if self.error.is_none() != self.program_digest_hex.is_some() {
            return Err(
                "inconsistent_compile_bundle_result: error and program_digest_hex must be mutually exclusive"
                    .to_owned(),
            );
        }
        let sig_hex = self.signature_hex.as_deref().ok_or_else(|| {
            "missing_compile_bundle_signature: signature_hex is absent".to_owned()
        })?;
        verify_compile_bundle_signature(
            pubkey_hex,
            &self.request_id,
            &self.bundle_digest_hex,
            self.is_ok(),
            self.program_digest_hex.as_deref(),
            self.error.as_deref(),
            sig_hex,
        )
    }
}

fn write_len_prefixed_blake3(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn write_opt_str_blake3(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1u8]);
            write_len_prefixed_blake3(hasher, s.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

/// Compute canonical sorted BLAKE3 bundle digest for `CompileBundle` offload frames
/// covering `entry_file`, sorted `source_files`, sorted `subworkflows`,
/// `expected_program_hash`, and `deployment_facts_json`.
///
/// Matches `crates/node-session/src/protocol.rs::compute_bundle_digest_full` byte-for-byte.
#[must_use]
pub fn compute_compile_bundle_digest_full(
    source_files: &BTreeMap<String, String>,
    entry_file: &str,
    subworkflows: &BTreeMap<String, String>,
    expected_program_hash: Option<&str>,
    deployment_facts_json: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COMPILE_BUNDLE_DIGEST_DOMAIN);
    write_len_prefixed_blake3(&mut hasher, entry_file.as_bytes());
    let count = u64::try_from(source_files.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (path, content) in source_files {
        write_len_prefixed_blake3(&mut hasher, path.as_bytes());
        write_len_prefixed_blake3(&mut hasher, content.as_bytes());
    }
    let sub_count = u64::try_from(subworkflows.len()).unwrap_or(u64::MAX);
    hasher.update(&sub_count.to_le_bytes());
    for (pack, target_path) in subworkflows {
        write_len_prefixed_blake3(&mut hasher, pack.as_bytes());
        write_len_prefixed_blake3(&mut hasher, target_path.as_bytes());
    }
    write_opt_str_blake3(&mut hasher, expected_program_hash);
    write_opt_str_blake3(&mut hasher, deployment_facts_json);
    hasher.finalize().to_hex().to_string()
}

/// Compute canonical sorted BLAKE3 bundle digest for `CompileBundle` offload frames
/// with empty `subworkflows`, `expected_program_hash = None`, and `deployment_facts_json = None`.
///
/// Delegates to [`compute_compile_bundle_digest_full`] and matches
/// `crates/node-session/src/protocol.rs::compute_bundle_digest` byte-for-byte.
#[must_use]
pub fn compute_compile_bundle_digest(
    source_files: &BTreeMap<String, String>,
    entry_file: &str,
) -> String {
    compute_compile_bundle_digest_full(source_files, entry_file, &BTreeMap::new(), None, None)
}

/// Build the canonical domain-separated byte transcript signed by a worker's Ed25519 key
/// for a `CompileBundleResult` / `BundleCompiled` response (ADR 0009).
///
/// Matches `crates/node-session/src/protocol.rs::compile_bundle_result_signing_bytes`
/// byte-for-byte.
#[must_use]
pub fn compile_bundle_result_signing_bytes(
    request_id: &str,
    bundle_digest_hex: &str,
    ok: bool,
    program_digest_hex: Option<&str>,
    error: Option<&str>,
) -> Vec<u8> {
    fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
        match value {
            Some(s) => {
                out.push(1);
                push_len_prefixed(out, s.as_bytes());
            }
            None => {
                out.push(0);
            }
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN);
    push_len_prefixed(&mut out, request_id.as_bytes());
    push_len_prefixed(&mut out, bundle_digest_hex.as_bytes());
    out.push(u8::from(ok));
    push_opt_str(&mut out, program_digest_hex);
    push_opt_str(&mut out, error);
    out
}

/// Verify an Ed25519 signature over [`compile_bundle_result_signing_bytes`] against
/// the admitted node's 64-hex-char public key (`pubkey_hex`) fail-closed.
pub fn verify_compile_bundle_signature(
    pubkey_hex: &str,
    request_id: &str,
    bundle_digest_hex: &str,
    ok: bool,
    program_digest_hex: Option<&str>,
    error: Option<&str>,
    signature_hex: &str,
) -> Result<(), String> {
    let key = decode_verifying_key(pubkey_hex)?;
    let sig = decode_signature(signature_hex)?;
    let msg = compile_bundle_result_signing_bytes(
        request_id,
        bundle_digest_hex,
        ok,
        program_digest_hex,
        error,
    );
    key.verify(&msg, &sig)
        .map_err(|err| format!("invalid_compile_bundle_signature: {err}"))
}

/// Verify `NodeHello` v3 fail-closed, compute settlements, and sign `ControlWelcome`.
#[must_use]
pub fn verify_node_hello(req: &NodeHelloRequest) -> NodeHandshakeOutcome {
    let refuse =
        |code: ControlRefusalCode, reason: String| NodeHandshakeOutcome::Refuse { code, reason };

    let parsed_hello: NodeHello = match &req.hello {
        NodeHelloInput::Parsed(h) => (**h).clone(),
        NodeHelloInput::RawJson(raw) => match serde_json::from_str::<NodeHello>(raw) {
            Ok(h) => h,
            Err(err) => {
                return refuse(
                    ControlRefusalCode::InvalidSignature,
                    format!("decode raw NodeHello JSON: {err}"),
                );
            }
        },
    };

    let p = &parsed_hello.payload;
    if p.protocol_version != NODE_SESSION_PROTOCOL_VERSION {
        return refuse(
            ControlRefusalCode::UnsupportedProtocol,
            format!(
                "unsupported protocol version {}, expected {NODE_SESSION_PROTOCOL_VERSION}",
                p.protocol_version
            ),
        );
    }
    if p.intake_schema_version != INTAKE_JOURNAL_SCHEMA_VERSION {
        return refuse(
            ControlRefusalCode::UnsupportedProtocol,
            format!(
                "unsupported intake journal schema version {}, expected {INTAKE_JOURNAL_SCHEMA_VERSION}",
                p.intake_schema_version
            ),
        );
    }
    if !is_valid_32_byte_hex(&p.node_nonce_hex) {
        return refuse(
            ControlRefusalCode::InvalidSignature,
            "node_nonce_hex must be 64 hex chars (32 bytes)".to_owned(),
        );
    }
    if req.policy.restore_adoption_pending {
        return refuse(
            ControlRefusalCode::RestoreAdoptionPending,
            "control plane is awaiting gateway revocation mirror adoption after restore".to_owned(),
        );
    }

    let node_key = match decode_verifying_key(&p.node_public_key_hex) {
        Ok(k) => k,
        Err(reason) => return refuse(ControlRefusalCode::InvalidSignature, reason),
    };
    let sig = match decode_signature(&parsed_hello.signature_hex) {
        Ok(s) => s,
        Err(reason) => return refuse(ControlRefusalCode::InvalidSignature, reason),
    };
    let msg = match hello_signing_bytes(p) {
        Ok(m) => m,
        Err(reason) => return refuse(ControlRefusalCode::InvalidSignature, reason),
    };
    if let Err(err) = node_key.verify(&msg, &sig) {
        return refuse(
            ControlRefusalCode::InvalidSignature,
            format!("invalid NodeHello signature: {err}"),
        );
    }

    let Some(admitted) = req.admitted_node.as_ref() else {
        return refuse(
            ControlRefusalCode::UnknownNode,
            "node public key is not admitted".to_owned(),
        );
    };
    let Ok(admitted_key) = decode_verifying_key(&admitted.public_key_hex) else {
        return refuse(
            ControlRefusalCode::UnknownNode,
            "stored admitted node public key is malformed".to_owned(),
        );
    };
    if admitted_key != node_key {
        return refuse(
            ControlRefusalCode::UnknownNode,
            "node public key does not match admitted record".to_owned(),
        );
    }
    if admitted.revoked {
        return refuse(
            ControlRefusalCode::NodeRevoked,
            format!("node {} has been revoked", admitted.node_id),
        );
    }

    if p.release != req.policy.expected_release {
        return refuse(
            ControlRefusalCode::ReleaseMismatch,
            format!(
                "node release {:?} != control release {:?}",
                p.release, req.policy.expected_release
            ),
        );
    }
    if p.executor_term_hex.trim().is_empty() {
        return refuse(
            ControlRefusalCode::ExecutorTermMismatch,
            "executor_term_hex must not be empty".to_owned(),
        );
    }
    if let Some(ref expected_term) = req.policy.expected_executor_term_hex
        && !expected_term.eq_ignore_ascii_case(&p.executor_term_hex)
    {
        return refuse(
            ControlRefusalCode::ExecutorTermMismatch,
            format!(
                "executor_term_hex {:?} != expected {:?}",
                p.executor_term_hex, expected_term
            ),
        );
    }
    if !p.containment_certified {
        return refuse(
            ControlRefusalCode::ContainmentUncertified,
            "node containment_certified must be true".to_owned(),
        );
    }
    if let Err(reason) = validate_node_availability(p.availability, p.suspend_window_ms) {
        return refuse(ControlRefusalCode::InvalidAvailability, reason);
    }

    let is_resume = match &p.mode {
        HelloMode::Hello => {
            if !p.subtree_clean {
                return refuse(
                    ControlRefusalCode::SubtreeNotClean,
                    "node must confirm its kata cgroup subtree empty before Hello".to_owned(),
                );
            }
            if p.generation == 0 || p.incarnation == 0 {
                return refuse(
                    ControlRefusalCode::StaleIncarnation,
                    "Hello requires positive generation and incarnation".to_owned(),
                );
            }
            if admitted.current_generation > 0 {
                let gen_advanced = p.generation > admitted.current_generation;
                let same_gen_inc_advanced = p.generation == admitted.current_generation
                    && p.incarnation > admitted.current_incarnation;
                if !gen_advanced && !same_gen_inc_advanced {
                    return refuse(
                        ControlRefusalCode::StaleIncarnation,
                        format!(
                            "Hello (gen={}, inc={}) must strictly advance past committed (gen={}, inc={})",
                            p.generation,
                            p.incarnation,
                            admitted.current_generation,
                            admitted.current_incarnation
                        ),
                    );
                }
            }
            false
        }
        HelloMode::Resume {
            expected_control_incarnation,
            expected_control_generation,
            ..
        } => {
            if *expected_control_generation != req.policy.control_generation
                || *expected_control_incarnation > req.policy.control_incarnation
            {
                return refuse(
                    ControlRefusalCode::LeaseLapsed,
                    format!(
                        "Resume targeted control (gen={expected_control_generation}, inc={expected_control_incarnation}) \
                         but current control is (gen={}, inc={})",
                        req.policy.control_generation, req.policy.control_incarnation
                    ),
                );
            }
            if admitted.incarnation_lapsed {
                return refuse(
                    ControlRefusalCode::LeaseLapsed,
                    format!(
                        "node {} incarnation ({}, {}) was already lapsed and settled",
                        admitted.node_id, p.generation, p.incarnation
                    ),
                );
            }
            if admitted.current_generation == 0
                || p.generation != admitted.current_generation
                || p.incarnation != admitted.current_incarnation
            {
                return refuse(
                    ControlRefusalCode::StaleIncarnation,
                    format!(
                        "Resume (gen={}, inc={}) does not match active (gen={}, inc={})",
                        p.generation,
                        p.incarnation,
                        admitted.current_generation,
                        admitted.current_incarnation
                    ),
                );
            }
            if let (Some(pinned_avail), Some(pinned_win)) = (
                admitted.pinned_availability,
                admitted.pinned_suspend_window_ms,
            ) {
                if (pinned_avail, pinned_win) != (p.availability, p.suspend_window_ms) {
                    return refuse(
                        ControlRefusalCode::InvalidAvailability,
                        format!(
                            "Resume cannot mutate availability/suspend_window_ms mid-incarnation: \
                             Hello pinned ({}, {}ms), Resume sent ({}, {}ms)",
                            pinned_avail.as_str(),
                            pinned_win,
                            p.availability.as_str(),
                            p.suspend_window_ms
                        ),
                    );
                }
            } else if p.availability == NodeAvailability::Intermittent
                && req
                    .prior_open_attempts
                    .iter()
                    .any(|a| a.uses_gateway_marks || a.has_external_effects)
            {
                return refuse(
                    ControlRefusalCode::InvalidAvailability,
                    "Resume cannot advertise Intermittent availability while holding external-effect \
                     or gateway-marked attempts"
                        .to_owned(),
                );
            }
            true
        }
    };

    let generation_changed =
        admitted.current_generation > 0 && p.generation > admitted.current_generation;
    let mut settled_attempts = Vec::new();
    let mut settled_actions = Vec::new();
    if !is_resume {
        let intake_map: BTreeMap<&str, &IntakeEntry> = p
            .prior_intake
            .iter()
            .map(|e| (e.attempt_id.as_str(), e))
            .collect();
        for open in &req.prior_open_attempts {
            let verdict = settle_open_attempt(
                intake_map.get(open.attempt_id.as_str()).copied(),
                open,
                generation_changed,
            );
            settled_attempts.push(SettledAttempt {
                attempt_id: open.attempt_id.clone(),
                verdict,
            });
            settled_actions.push(SettledAttemptAction {
                attempt_id: open.attempt_id.clone(),
                verdict,
                disposition: verdict.disposition(),
            });
        }
    }

    if !is_valid_32_byte_hex(&req.rng_hex) {
        return refuse(
            ControlRefusalCode::InvalidSignature,
            "control rng_hex must be 64 hex chars (32 bytes)".to_owned(),
        );
    }
    let control_sk = match decode_signing_key(&req.policy.control_signing_key_hex) {
        Ok(k) => k,
        Err(reason) => return refuse(ControlRefusalCode::InvalidSignature, reason),
    };

    let lease_ttl_ms = if req.policy.lease_ttl_ms == 0 {
        DEFAULT_LEASE_TTL_MS
    } else {
        req.policy.lease_ttl_ms
    };
    let renew_interval_ms = if req.policy.renew_interval_ms == 0 {
        DEFAULT_RENEW_INTERVAL_MS
    } else {
        req.policy.renew_interval_ms
    };

    let effective_slots = p.slots.max(1).min(admitted.slots.max(1));
    let effective_lease_ttl_ms = match p.availability {
        NodeAvailability::AlwaysOn => lease_ttl_ms,
        NodeAvailability::Intermittent => lease_ttl_ms.saturating_add(p.suspend_window_ms),
    };
    let lease_expires_at_ms = req.now_ms.saturating_add(effective_lease_ttl_ms);

    let welcome_payload = ControlWelcomePayload {
        protocol_version: NODE_SESSION_PROTOCOL_VERSION,
        node_id: admitted.node_id.clone(),
        node_name: admitted.node_name.clone(),
        incarnation: p.incarnation,
        generation: p.generation,
        control_incarnation: req.policy.control_incarnation,
        control_generation: req.policy.control_generation,
        lease_ttl_ms,
        renew_interval_ms,
        node_nonce_hex: p.node_nonce_hex.clone(),
        control_nonce_hex: req.rng_hex.to_ascii_lowercase(),
        settled_attempts,
    };
    let welcome_msg = match welcome_signing_bytes(&welcome_payload) {
        Ok(m) => m,
        Err(reason) => return refuse(ControlRefusalCode::InvalidSignature, reason),
    };
    let welcome_sig = control_sk.sign(&welcome_msg);
    let generation_str = welcome_payload.generation.to_string();
    let welcome = ControlWelcome {
        payload: welcome_payload,
        signature_hex: hex::encode(welcome_sig.to_bytes()),
    };
    #[derive(Serialize)]
    struct WelcomeWireFrame<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        payload: &'a ControlWelcomePayload,
        signature_hex: &'a str,
    }
    let welcome_wire_json = match serde_json::to_string(&WelcomeWireFrame {
        kind: "welcome",
        payload: &welcome.payload,
        signature_hex: &welcome.signature_hex,
    }) {
        Ok(json) => json,
        Err(err) => {
            return refuse(
                ControlRefusalCode::InvalidSignature,
                format!("serialize ControlWelcome wire JSON: {err}"),
            );
        }
    };

    NodeHandshakeOutcome::Welcome {
        welcome: Box::new(welcome),
        generation_str,
        welcome_wire_json,
        is_resume,
        effective_slots,
        effective_lease_ttl_ms,
        lease_expires_at_ms,
        generation_changed,
        settled_actions,
    }
}

/// Evaluate active node leases at `req.now_ms` for DO `alarm()` sweeps.
#[must_use]
pub fn evaluate_lease_expiry(req: &LeaseExpiryRequest) -> LeaseExpiryDecision {
    let mut expired = Vec::new();
    let mut next_alarm_at_ms: Option<u64> = None;

    for lease in &req.leases {
        if lease.lapsed {
            continue;
        }
        if req.now_ms >= lease.expires_at_ms {
            let settled_actions = lease
                .open_attempts
                .iter()
                .map(|open| {
                    let verdict = settle_expired_attempt(open);
                    SettledAttemptAction {
                        attempt_id: open.attempt_id.clone(),
                        verdict,
                        disposition: verdict.disposition(),
                    }
                })
                .collect();
            expired.push(ExpiredNodeSettlement {
                node_id: lease.node_id.clone(),
                generation: lease.generation,
                incarnation: lease.incarnation,
                settled_actions,
            });
        } else {
            next_alarm_at_ms = Some(match next_alarm_at_ms {
                Some(cur) => cur.min(lease.expires_at_ms),
                None => lease.expires_at_ms,
            });
        }
    }

    LeaseExpiryDecision {
        expired,
        next_alarm_at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_resume_fencing_and_adr0008_settlement_behave_fail_closed() {
        let control_sk = SigningKey::from_seed([0x01; 32]);
        let node_sk = SigningKey::from_seed([0x02; 32]);
        let node_vk_hex = hex::encode(node_sk.verifying_key().to_bytes());
        let policy = ControlNodePolicy {
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            control_incarnation: 1,
            control_generation: 1,
            expected_release: "0.0.2+test".to_owned(),
            expected_executor_term_hex: Some("ee".repeat(32)),
            lease_ttl_ms: 20_000,
            renew_interval_ms: 5_000,
            restore_adoption_pending: false,
        };

        let admitted = AdmittedNodeRecord {
            node_id: "node-1".to_owned(),
            node_name: "laptop-1".to_owned(),
            public_key_hex: node_vk_hex.clone(),
            slots: 2,
            revoked: false,
            current_generation: 1,
            current_incarnation: 1,
            incarnation_lapsed: false,
            pinned_availability: Some(NodeAvailability::Intermittent),
            pinned_suspend_window_ms: Some(60_000),
        };

        // 1. Mid-incarnation Resume trying to mutate suspend_window_ms is refused.
        let bad_resume = sign_node_hello(
            NodeHelloPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                node_public_key_hex: node_vk_hex.clone(),
                node_nonce_hex: "11".repeat(32),
                generation: 1,
                incarnation: 1,
                release: "0.0.2+test".to_owned(),
                executor_term_hex: "ee".repeat(32),
                isolation_class: NodeIsolationClass::Oci,
                build_cache_available: false,
                availability: NodeAvailability::Intermittent,
                suspend_window_ms: 120_000,
                containment_certified: true,
                subtree_clean: false,
                slots: 2,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake: Vec::new(),
                mode: HelloMode::Resume {
                    held_attempts: vec!["att-1".to_owned()],
                    expected_control_incarnation: 1,
                    expected_control_generation: 1,
                },
            },
            &node_sk,
        )
        .unwrap();

        let res = verify_node_hello(&NodeHelloRequest {
            hello: bad_resume.into(),
            admitted_node: Some(admitted.clone()),
            prior_open_attempts: Vec::new(),
            policy: policy.clone(),
            rng_hex: "22".repeat(32),
            now_ms: 1_700_000_000_000,
        });
        assert!(matches!(
            res,
            NodeHandshakeOutcome::Refuse {
                code: ControlRefusalCode::InvalidAvailability,
                ..
            }
        ));

        // 2. Wiped-generation Hello settles offline -> LostWithoutExternalEffect,
        //    gateway -> DeferToMarks, egress -> UncertainStop.
        let fresh_hello = sign_node_hello(
            NodeHelloPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                node_public_key_hex: node_vk_hex,
                node_nonce_hex: "33".repeat(32),
                generation: 2,
                incarnation: 1,
                release: "0.0.2+test".to_owned(),
                executor_term_hex: "ee".repeat(32),
                isolation_class: NodeIsolationClass::Oci,
                build_cache_available: true,
                availability: NodeAvailability::Intermittent,
                suspend_window_ms: 60_000,
                containment_certified: true,
                subtree_clean: true,
                slots: 8,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake: Vec::new(),
                mode: HelloMode::Hello,
            },
            &node_sk,
        )
        .unwrap();

        let ok = verify_node_hello(&NodeHelloRequest {
            hello: fresh_hello.into(),
            admitted_node: Some(admitted.clone()),
            prior_open_attempts: vec![
                PriorOpenAttempt {
                    attempt_id: "att-offline".to_owned(),
                    uses_gateway_marks: false,
                    has_external_effects: false,
                    frame_written: true,
                },
                PriorOpenAttempt {
                    attempt_id: "att-agent".to_owned(),
                    uses_gateway_marks: true,
                    has_external_effects: true,
                    frame_written: true,
                },
                PriorOpenAttempt {
                    attempt_id: "att-egress".to_owned(),
                    uses_gateway_marks: false,
                    has_external_effects: true,
                    frame_written: true,
                },
            ],
            policy: policy.clone(),
            rng_hex: "44".repeat(32),
            now_ms: 1_700_000_000_000,
        });
        match ok {
            NodeHandshakeOutcome::Welcome {
                effective_slots,
                effective_lease_ttl_ms,
                generation_changed,
                settled_actions,
                ..
            } => {
                assert_eq!(effective_slots, 2); // clamped to admitted grant
                assert_eq!(effective_lease_ttl_ms, 80_000); // 20_000 + 60_000
                assert!(generation_changed);
                assert_eq!(
                    settled_actions[0].disposition,
                    SettlementDisposition::LostWithoutExternalEffect
                );
                assert_eq!(
                    settled_actions[1].disposition,
                    SettlementDisposition::DeferToMarks
                );
                assert_eq!(
                    settled_actions[2].disposition,
                    SettlementDisposition::UncertainStop
                );
            }
            NodeHandshakeOutcome::Refuse { code, reason } => {
                panic!("unexpected refuse {code:?}: {reason}")
            }
        }

        // 3. Wrong intake_schema_version refused UnsupportedProtocol.
        let bad_intake = sign_node_hello(
            NodeHelloPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                node_public_key_hex: hex::encode(node_sk.verifying_key().to_bytes()),
                node_nonce_hex: "55".repeat(32),
                generation: 2,
                incarnation: 1,
                release: "0.0.2+test".to_owned(),
                executor_term_hex: "ee".repeat(32),
                isolation_class: NodeIsolationClass::Oci,
                build_cache_available: false,
                availability: NodeAvailability::AlwaysOn,
                suspend_window_ms: 0,
                containment_certified: true,
                subtree_clean: true,
                slots: 2,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION + 1,
                prior_intake: Vec::new(),
                mode: HelloMode::Hello,
            },
            &node_sk,
        )
        .unwrap();
        assert!(matches!(
            verify_node_hello(&NodeHelloRequest {
                hello: bad_intake.into(),
                admitted_node: Some(admitted.clone()),
                prior_open_attempts: Vec::new(),
                policy: policy.clone(),
                rng_hex: "66".repeat(32),
                now_ms: 1_700_000_000_000,
            }),
            NodeHandshakeOutcome::Refuse {
                code: ControlRefusalCode::UnsupportedProtocol,
                ..
            }
        ));

        // 4. Malformed node_nonce_hex refused InvalidSignature.
        let bad_nonce = sign_node_hello(
            NodeHelloPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                node_public_key_hex: hex::encode(node_sk.verifying_key().to_bytes()),
                node_nonce_hex: "not-32-bytes".to_owned(),
                generation: 2,
                incarnation: 1,
                release: "0.0.2+test".to_owned(),
                executor_term_hex: "ee".repeat(32),
                isolation_class: NodeIsolationClass::Oci,
                build_cache_available: false,
                availability: NodeAvailability::AlwaysOn,
                suspend_window_ms: 0,
                containment_certified: true,
                subtree_clean: true,
                slots: 2,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake: Vec::new(),
                mode: HelloMode::Hello,
            },
            &node_sk,
        )
        .unwrap();
        assert!(matches!(
            verify_node_hello(&NodeHelloRequest {
                hello: bad_nonce.into(),
                admitted_node: Some(admitted.clone()),
                prior_open_attempts: Vec::new(),
                policy: policy.clone(),
                rng_hex: "77".repeat(32),
                now_ms: 1_700_000_000_000,
            }),
            NodeHandshakeOutcome::Refuse {
                code: ControlRefusalCode::InvalidSignature,
                ..
            }
        ));

        // 5. 63-bit storage generation (> JS Number.MAX_SAFE_INTEGER = 2^53 - 1)
        //    must verify losslessly via RawJson and round-trip exact decimal
        //    string + verbatim wire JSON.
        let large_gen: u64 = 117_756_266_673_860_218;
        assert!(large_gen > (1u64 << 53));
        let large_hello = sign_node_hello(
            NodeHelloPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                node_public_key_hex: hex::encode(node_sk.verifying_key().to_bytes()),
                node_nonce_hex: "88".repeat(32),
                generation: large_gen,
                incarnation: 1,
                release: "0.0.2+test".to_owned(),
                executor_term_hex: "ee".repeat(32),
                isolation_class: NodeIsolationClass::Oci,
                build_cache_available: false,
                availability: NodeAvailability::AlwaysOn,
                suspend_window_ms: 0,
                containment_certified: true,
                subtree_clean: true,
                slots: 2,
                intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
                prior_intake: Vec::new(),
                mode: HelloMode::Hello,
            },
            &node_sk,
        )
        .unwrap();
        let raw_json = serde_json::to_string(&large_hello).unwrap();
        let outcome = verify_node_hello(&NodeHelloRequest {
            hello: NodeHelloInput::RawJson(raw_json),
            admitted_node: Some(AdmittedNodeRecord {
                current_generation: 0,
                current_incarnation: 0,
                ..admitted
            }),
            prior_open_attempts: Vec::new(),
            policy,
            rng_hex: "99".repeat(32),
            now_ms: 1_700_000_000_000,
        });
        match outcome {
            NodeHandshakeOutcome::Welcome {
                welcome,
                generation_str,
                welcome_wire_json,
                ..
            } => {
                assert_eq!(welcome.payload.generation, large_gen);
                assert_eq!(generation_str, "117756266673860218");
                assert!(welcome_wire_json.contains("\"generation\":117756266673860218"));
            }
            NodeHandshakeOutcome::Refuse { code, reason } => {
                panic!("63-bit generation hello unexpectedly refused {code:?}: {reason}")
            }
        }
    }

    #[test]
    fn compile_bundle_digest_and_signature_match_node_session_golden_vectors() {
        // Golden vector 1: basic bundle (identical inputs to kata-node-session protocol test).
        let mut basic_files = BTreeMap::new();
        basic_files.insert("b.star".to_owned(), "b = 2\n".to_owned());
        basic_files.insert("a.star".to_owned(), "a = 1\n".to_owned());
        let basic_digest = compute_compile_bundle_digest(&basic_files, "a.star");
        assert_eq!(
            basic_digest,
            compute_compile_bundle_digest_full(
                &basic_files,
                "a.star",
                &BTreeMap::new(),
                None,
                None
            )
        );
        assert_eq!(
            basic_digest,
            "ae3ee83253361395934b722effabdf6a150ad2e9de4268f251046eff4970b94c"
        );

        // Golden vector 2: full bundle with subworkflows, expected_program_hash, deployment_facts_json.
        let mut full_files = BTreeMap::new();
        full_files.insert("sub/c.star".to_owned(), "c = 3\n".to_owned());
        full_files.insert("a.star".to_owned(), "a = 1\n".to_owned());
        full_files.insert("sub/b.star".to_owned(), "b = 2\n".to_owned());
        let mut subworkflows = BTreeMap::new();
        subworkflows.insert("zeta".to_owned(), "sub/c.star".to_owned());
        subworkflows.insert("alpha".to_owned(), "sub/b.star".to_owned());
        let expected_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let facts_json = "{\"schema_version\":1,\"egress_allow\":[]}";
        let full_digest = compute_compile_bundle_digest_full(
            &full_files,
            "a.star",
            &subworkflows,
            Some(expected_hash),
            Some(facts_json),
        );
        assert_eq!(
            full_digest,
            "026a10fc860c6cc18278d11fdec696910d2adc8458e306cc5df809c023f538d5"
        );

        // Mutating any single field changes the digest.
        assert_ne!(
            full_digest,
            compute_compile_bundle_digest_full(
                &full_files,
                "a.star",
                &BTreeMap::new(),
                Some(expected_hash),
                Some(facts_json),
            )
        );
        assert_ne!(
            full_digest,
            compute_compile_bundle_digest_full(
                &full_files,
                "a.star",
                &subworkflows,
                None,
                Some(facts_json),
            )
        );
        assert_ne!(
            full_digest,
            compute_compile_bundle_digest_full(
                &full_files,
                "a.star",
                &subworkflows,
                Some(expected_hash),
                None,
            )
        );

        // Golden vector 3: CompileBundleResult Ed25519 signature verification (ok + err + tamper refusals).
        let node_sk = SigningKey::from_seed([0x42; 32]);
        let node_vk_hex = hex::encode(node_sk.verifying_key().to_bytes());
        let wrong_vk_hex =
            hex::encode(SigningKey::from_seed([0x99; 32]).verifying_key().to_bytes());

        let ok_msg = compile_bundle_result_signing_bytes(
            "req-golden-1",
            &"11".repeat(32),
            true,
            Some(&"22".repeat(32)),
            None,
        );
        let ok_sig_hex = hex::encode(node_sk.sign(&ok_msg).to_bytes());
        assert_eq!(
            ok_sig_hex,
            "e8ead0d789ed940fcf22f4071f8525032f715f547e08a950cfbe33d7a7506990b206a57cd391c02414c3270cc1b9d8f75b72d0584ca0f34effebf0162d175b0a"
        );

        verify_compile_bundle_signature(
            &node_vk_hex,
            "req-golden-1",
            &"11".repeat(32),
            true,
            Some(&"22".repeat(32)),
            None,
            &ok_sig_hex,
        )
        .expect("valid ok signature verifies");

        // Tampered program_digest_hex, error, ok flag, request_id, bundle_digest, or wrong pubkey must fail.
        assert!(
            verify_compile_bundle_signature(
                &node_vk_hex,
                "req-golden-1",
                &"11".repeat(32),
                true,
                Some(&"ff".repeat(32)),
                None,
                &ok_sig_hex,
            )
            .is_err()
        );
        assert!(
            verify_compile_bundle_signature(
                &node_vk_hex,
                "req-golden-1",
                &"11".repeat(32),
                true,
                Some(&"22".repeat(32)),
                Some("injected"),
                &ok_sig_hex,
            )
            .is_err()
        );
        assert!(
            verify_compile_bundle_signature(
                &node_vk_hex,
                "req-golden-1",
                &"11".repeat(32),
                false,
                Some(&"22".repeat(32)),
                None,
                &ok_sig_hex,
            )
            .is_err()
        );
        assert!(
            verify_compile_bundle_signature(
                &wrong_vk_hex,
                "req-golden-1",
                &"11".repeat(32),
                true,
                Some(&"22".repeat(32)),
                None,
                &ok_sig_hex,
            )
            .is_err()
        );

        let ok_struct = CompileBundleResult {
            request_id: "req-golden-1".to_owned(),
            bundle_digest_hex: "11".repeat(32),
            program_digest_hex: Some("22".repeat(32)),
            program_json: Some("{\"workflow_name\":\"demo\"}".to_owned()),
            error: None,
            signature_hex: Some(ok_sig_hex),
        };
        ok_struct
            .verify_signature(&node_vk_hex)
            .expect("struct verify_signature passes");
        let mut unsigned = ok_struct;
        unsigned.signature_hex = None;
        assert!(unsigned.verify_signature(&node_vk_hex).is_err());

        let err_msg = compile_bundle_result_signing_bytes(
            "req-golden-err",
            &"33".repeat(32),
            false,
            None,
            Some("compile_bundle_result_too_large"),
        );
        let err_sig_hex = hex::encode(node_sk.sign(&err_msg).to_bytes());
        assert_eq!(
            err_sig_hex,
            "c2aa0f8cfeba7c7d88d30f5d10ac020609c5ba813aa66b91204b5e93131e5d6e497a117fed07cd50ede06067bbb8663cf66923fa29b8e902e1208913788ec104"
        );
        verify_compile_bundle_signature(
            &node_vk_hex,
            "req-golden-err",
            &"33".repeat(32),
            false,
            None,
            Some("compile_bundle_result_too_large"),
            &err_sig_hex,
        )
        .expect("valid err signature verifies");
        assert!(
            verify_compile_bundle_signature(
                &node_vk_hex,
                "req-golden-err",
                &"33".repeat(32),
                false,
                None,
                Some("tampered_error"),
                &err_sig_hex,
            )
            .is_err()
        );

        // Wire JSON omits empty subworkflows and None optional fields.
        let minimal_req = CompileBundleRequest {
            request_id: "r1".to_owned(),
            bundle_digest_hex: basic_digest,
            source_files: basic_files,
            entry_file: "a.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        };
        let encoded = serde_json::to_string(&minimal_req).unwrap();
        assert!(!encoded.contains("subworkflows"));
        assert!(!encoded.contains("expected_program_hash"));
        assert!(!encoded.contains("deployment_facts_json"));
        let decoded: CompileBundleRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, minimal_req);
    }
}
