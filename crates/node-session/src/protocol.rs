//! Remote Node Session wire contract and Ed25519 mutual authentication
//! (ADR 0003 §4, ADR 0005 Layer 3).
//!
//! All session frames derive `Serialize`, `Deserialize`, and `JsonSchema`
//! (`schemars`), serving as the single source of truth for both Topology A
//! (`kata-control` in Rust) and Topology B (optional Layer-6 `ControlDO`).

use std::collections::BTreeMap;

use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_transport::types::{DispatchFrame, WorkerControl, WorkerMessage};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::enrollment::SessionError;
use crate::intake::{INTAKE_JOURNAL_SCHEMA_VERSION, IntakeEntry, SettlementVerdict};

/// Wire version of the Remote Node Session protocol (ADR 0008).
pub const NODE_SESSION_PROTOCOL_VERSION: u32 = 3;

/// Domain separation prefix for Ed25519 session handshake signatures (ADR 0008).
pub const NODE_SESSION_DOMAIN: &[u8] = b"kata.node.session.v3\0";

/// Hard upper bound for an intermittent node's `CLOCK_BOOTTIME` suspend window
/// (24 hours = `86_400_000` ms, ADR 0008).
pub const MAX_SUSPEND_WINDOW_MS: u64 = 86_400_000;

/// Default suspend window (seconds) for `--availability intermittent` nodes (30 minutes).
pub const DEFAULT_INTERMITTENT_SUSPEND_WINDOW_SECS: u64 = 1_800;

/// Discriminator tag in [`NodeJoinRequest::frame`] distinguishing one-shot
/// node enrollment from a [`NodeHello`] session handshake on `--node-session-listen`.
pub const NODE_JOIN_FRAME_TAG: &str = "node_join";

/// Domain prefix for digest-verified Starlark `CompileBundle` offload frames (ADR 0009).
pub const COMPILE_BUNDLE_DIGEST_DOMAIN: &[u8] = b"kata.compile_bundle.v1\0";

/// Domain prefix for Ed25519 signatures over `CompileBundleResult` /
/// `NodeToControlFrame::BundleCompiled` responses (ADR 0009).
pub const COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN: &[u8] = b"kata-compile-bundle-result-v1\0";

/// Maximum aggregate UTF-8 byte length of all source files in a `CompileBundle` frame (4 MiB).
pub const MAX_COMPILE_BUNDLE_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of source files permitted in one `CompileBundle` frame.
pub const MAX_COMPILE_BUNDLE_FILES: usize = 256;

/// Maximum UTF-8 byte length of `deployment_facts_json` in a `CompileBundle` frame (1 MiB).
pub const MAX_COMPILE_BUNDLE_DEPLOYMENT_FACTS_BYTES: usize = 1024 * 1024;

/// Maximum serialized WebSocket frame size for `NodeToControlFrame::BundleCompiled` (900 KiB),
/// leaving safe margin under Cloudflare's 1 MiB WebSocket message cap.
pub const MAX_WS_COMPILE_BUNDLE_RESULT_BYTES: usize = 900 * 1024;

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

/// Compute the canonical sorted BLAKE3 digest of a full `CompileBundle` request
/// covering `entry_file`, sorted `source_files`, sorted `subworkflows`,
/// `expected_program_hash`, and `deployment_facts_json`.
///
/// Matches `kata_control_core::node::compute_compile_bundle_digest_full` byte-for-byte.
#[must_use]
pub fn compute_bundle_digest_full(
    source_files: &BTreeMap<String, String>,
    entry_file: &str,
    subworkflows: &BTreeMap<String, String>,
    expected_program_hash: Option<&str>,
    deployment_facts_json: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COMPILE_BUNDLE_DIGEST_DOMAIN);
    write_len_prefixed_blake3(&mut hasher, entry_file.as_bytes());
    hasher.update(
        &u64::try_from(source_files.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for (path, content) in source_files {
        write_len_prefixed_blake3(&mut hasher, path.as_bytes());
        write_len_prefixed_blake3(&mut hasher, content.as_bytes());
    }
    hasher.update(
        &u64::try_from(subworkflows.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for (pack, target_path) in subworkflows {
        write_len_prefixed_blake3(&mut hasher, pack.as_bytes());
        write_len_prefixed_blake3(&mut hasher, target_path.as_bytes());
    }
    write_opt_str_blake3(&mut hasher, expected_program_hash);
    write_opt_str_blake3(&mut hasher, deployment_facts_json);
    hasher.finalize().to_hex().to_string()
}

/// Compute the canonical sorted BLAKE3 digest of a `CompileBundle` source map and entry file
/// with empty `subworkflows`, `expected_program_hash = None`, and `deployment_facts_json = None`.
///
/// Delegates to [`compute_bundle_digest_full`] and matches
/// `kata_control_core::node::compute_compile_bundle_digest` byte-for-byte.
#[must_use]
pub fn compute_bundle_digest(source_files: &BTreeMap<String, String>, entry_file: &str) -> String {
    compute_bundle_digest_full(source_files, entry_file, &BTreeMap::new(), None, None)
}

fn validate_subworkflow_pack_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if !valid {
        return Err(format!(
            "bundle_subworkflow_invalid_name: {name:?} is not a valid subworkflow pack name"
        ));
    }
    Ok(())
}

/// Validate a full `CompileBundle` payload — paths, aggregate source size (`<= 4 MiB`),
/// entry presence, subworkflow targets, `expected_program_hash` syntax,
/// `deployment_facts_json` bounds, and BLAKE3 digest match — fail-closed BEFORE any
/// evaluation child is spawned.
pub fn validate_compile_bundle_full(
    source_files: &BTreeMap<String, String>,
    entry_file: &str,
    subworkflows: &BTreeMap<String, String>,
    expected_program_hash: Option<&str>,
    deployment_facts_json: Option<&str>,
    bundle_digest_hex: &str,
) -> Result<(), String> {
    kata_types::bundle::validate_bundle_path(entry_file).map_err(|err| err.to_string())?;
    if source_files.is_empty() {
        return Err("bundle_entry_missing: CompileBundle carries zero source files".to_owned());
    }
    if source_files.len() > MAX_COMPILE_BUNDLE_FILES {
        return Err(format!(
            "bundle_too_many_files: CompileBundle carries {} files, exceeding cap {MAX_COMPILE_BUNDLE_FILES}",
            source_files.len()
        ));
    }
    let mut total_bytes: usize = 0;
    for (path, content) in source_files {
        kata_types::bundle::validate_bundle_path(path).map_err(|err| err.to_string())?;
        if content.as_bytes().contains(&0) {
            return Err(format!(
                "bundle_invalid_content: source file {path:?} contains embedded NUL byte"
            ));
        }
        total_bytes = total_bytes.saturating_add(content.len());
        if total_bytes > MAX_COMPILE_BUNDLE_TOTAL_BYTES {
            return Err(format!(
                "bundle_total_bytes_exceeded: CompileBundle total size exceeds {MAX_COMPILE_BUNDLE_TOTAL_BYTES} bytes"
            ));
        }
    }
    if !source_files.contains_key(entry_file) {
        return Err(format!(
            "bundle_entry_missing: entry_file {entry_file:?} not present in source_files"
        ));
    }
    for (pack_name, target_path) in subworkflows {
        validate_subworkflow_pack_name(pack_name)?;
        kata_types::bundle::validate_bundle_path(target_path).map_err(|err| err.to_string())?;
        if !source_files.contains_key(target_path) {
            return Err(format!(
                "bundle_subworkflow_target_missing: subworkflow {pack_name:?} points to {target_path:?}, which is not in source_files"
            ));
        }
    }
    if let Some(hash) = expected_program_hash
        && (hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!(
            "bundle_invalid_expected_program_hash: expected 64 hex chars, got {hash:?}"
        ));
    }
    if let Some(facts) = deployment_facts_json {
        if facts.as_bytes().contains(&0) {
            return Err(
                "bundle_invalid_deployment_facts: deployment_facts_json contains embedded NUL byte"
                    .to_owned(),
            );
        }
        if facts.len() > MAX_COMPILE_BUNDLE_DEPLOYMENT_FACTS_BYTES {
            return Err(format!(
                "bundle_deployment_facts_too_large: deployment_facts_json ({} bytes) exceeds cap {MAX_COMPILE_BUNDLE_DEPLOYMENT_FACTS_BYTES}",
                facts.len()
            ));
        }
    }
    let expected = compute_bundle_digest_full(
        source_files,
        entry_file,
        subworkflows,
        expected_program_hash,
        deployment_facts_json,
    );
    if bundle_digest_hex.len() != 64 || !bundle_digest_hex.eq_ignore_ascii_case(&expected) {
        return Err(format!(
            "bundle_digest_mismatch: declared {bundle_digest_hex:?} != computed {expected:?}"
        ));
    }
    Ok(())
}

/// Validate `CompileBundle` paths, aggregate source size (`<= 4 MiB`), entry presence,
/// and BLAKE3 digest match (with empty `subworkflows`, `expected_program_hash = None`,
/// and `deployment_facts_json = None`) fail-closed BEFORE any evaluation child is spawned.
pub fn validate_compile_bundle(
    source_files: &BTreeMap<String, String>,
    entry_file: &str,
    bundle_digest_hex: &str,
) -> Result<(), String> {
    validate_compile_bundle_full(
        source_files,
        entry_file,
        &BTreeMap::new(),
        None,
        None,
        bundle_digest_hex,
    )
}

/// Validate a [`CompileBundleRequest`] fail-closed BEFORE any evaluation child is spawned.
pub fn validate_compile_bundle_request(req: &CompileBundleRequest) -> Result<(), String> {
    validate_compile_bundle_full(
        &req.source_files,
        &req.entry_file,
        &req.subworkflows,
        req.expected_program_hash.as_deref(),
        req.deployment_facts_json.as_deref(),
        &req.bundle_digest_hex,
    )
}

/// Build the canonical domain-separated byte transcript signed by a worker's Ed25519 key
/// for a [`CompileBundleResult`] / [`NodeToControlFrame::BundleCompiled`] response (ADR 0009).
///
/// Matches `kata_control_core::node::compile_bundle_result_signing_bytes` byte-for-byte.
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

/// Typed payload of a [`ControlToNodeFrame::CompileBundle`] request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompileBundleRequest {
    /// Correlation identifier echoed in [`CompileBundleResult`].
    pub request_id: String,
    /// Expected canonical sorted BLAKE3 hex digest of `(entry_file, source_files,
    /// subworkflows, expected_program_hash, deployment_facts_json)`.
    pub bundle_digest_hex: String,
    /// Clean relative-path Starlark source files.
    pub source_files: BTreeMap<String, String>,
    /// Root entry `.star` file path within `source_files`.
    pub entry_file: String,
    /// Optional inputs JSON attached to the compilation request.
    #[serde(default)]
    pub inputs_json: serde_json::Value,
    /// Mapping from `subworkflow(pack = "<name>")` pack name to its canonical
    /// relative path inside `source_files`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subworkflows: BTreeMap<String, String>,
    /// Optional expected `ExecutionProgram::program_hash` (64 hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_program_hash: Option<String>,
    /// Optional serialized self-verifying `DeploymentFactsDocument` JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_facts_json: Option<String>,
}

/// Typed payload of a [`NodeToControlFrame::BundleCompiled`] response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompileBundleResult {
    /// Echoed correlation identifier.
    pub request_id: String,
    /// Echoed bundle digest hex.
    pub bundle_digest_hex: String,
    /// Deterministic `ExecutionProgram::program_hash` hex on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_digest_hex: Option<String>,
    /// Serialized `ExecutionProgram` JSON on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_json: Option<String>,
    /// Structured error string on refusal or compilation failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Ed25519 signature (128 lowercase hex chars) by the worker's node signing key over
    /// [`compile_bundle_result_signing_bytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl CompileBundleResult {
    /// Whether this result represents a successful compilation.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.error.is_none() && self.program_digest_hex.is_some()
    }

    /// Sign this result in place using `node_key` over [`compile_bundle_result_signing_bytes`].
    pub fn sign(&mut self, node_key: &SigningKey) {
        let msg = compile_bundle_result_signing_bytes(
            &self.request_id,
            &self.bundle_digest_hex,
            self.is_ok(),
            self.program_digest_hex.as_deref(),
            self.error.as_deref(),
        );
        let sig = node_key.sign(&msg);
        self.signature_hex = Some(hex::encode(sig.to_bytes()));
    }

    /// Verify `signature_hex` against `node_key` fail-closed.
    pub fn verify_signature(&self, node_key: &VerifyingKey) -> Result<(), SessionError> {
        if self.error.is_none() != self.program_digest_hex.is_some() {
            return Err(SessionError::Crypto(
                "inconsistent CompileBundleResult state (error vs program_digest_hex)".to_owned(),
            ));
        }
        let sig_hex = self.signature_hex.as_deref().ok_or_else(|| {
            SessionError::Crypto("missing CompileBundleResult signature_hex".to_owned())
        })?;
        let sig = decode_signature(sig_hex)?;
        let msg = compile_bundle_result_signing_bytes(
            &self.request_id,
            &self.bundle_digest_hex,
            self.is_ok(),
            self.program_digest_hex.as_deref(),
            self.error.as_deref(),
        );
        node_key.verify(&msg, &sig).map_err(|err| {
            SessionError::Crypto(format!("invalid CompileBundleResult signature: {err}"))
        })
    }
}

const fn default_intake_schema_version() -> i64 {
    INTAKE_JOURNAL_SCHEMA_VERSION
}

/// Whether a node is opening a fresh incarnation (`Hello`) or resuming an
/// active lease after a transient transport drop (`Resume`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelloMode {
    /// Fresh node start or post-lease-expiry reconnect after emptying cgroup subtree.
    Hello,
    /// Transient transport reconnect while the node's local lease is still valid.
    Resume {
        /// Attempts whose containers the node is still actively holding.
        held_attempts: Vec<String>,
        /// Control incarnation that previously welcomed this session.
        expected_control_incarnation: u64,
        /// Control generation that previously welcomed this session (refused across restore).
        expected_control_generation: u64,
    },
}

/// Isolation class advertised by a remote execution node in [`NodeHelloPayload`]
/// (ADR 0006). Mirrors [`kata_types::sandbox::IsolationClass`] with `JsonSchema`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeIsolationClass {
    /// Rootless OCI container on pinned `youki` (default).
    #[default]
    Oci,
    /// Hardware-isolated KVM microVM on pinned `firecracker`.
    MicroVm,
}

impl From<kata_types::sandbox::IsolationClass> for NodeIsolationClass {
    fn from(value: kata_types::sandbox::IsolationClass) -> Self {
        match value {
            kata_types::sandbox::IsolationClass::Oci => Self::Oci,
            kata_types::sandbox::IsolationClass::MicroVm => Self::MicroVm,
        }
    }
}

impl From<NodeIsolationClass> for kata_types::sandbox::IsolationClass {
    fn from(value: NodeIsolationClass) -> Self {
        match value {
            NodeIsolationClass::Oci => Self::Oci,
            NodeIsolationClass::MicroVm => Self::MicroVm,
        }
    }
}

/// Availability class advertised by a remote execution node in
/// [`NodeHelloPayload`] (ADR 0008).
///
/// * [`Self::AlwaysOn`] — dedicated always-on execution server (default); must
///   advertise `suspend_window_ms == 0`.
/// * [`Self::Intermittent`] — laptop, workstation, or preemptible host that may
///   sleep/disconnect; must advertise `suspend_window_ms` in
///   `1..=MAX_SUSPEND_WINDOW_MS`, freezes active capsules via `cgroup.freeze`
///   on disconnect, and is restricted fail-closed to `NetPolicy::Offline`
///   non-agent shell capsules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeAvailability {
    /// Dedicated always-on server (default).
    #[default]
    AlwaysOn,
    /// Sleeping or intermittently connected host (ADR 0008).
    Intermittent,
}

impl NodeAvailability {
    /// Canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysOn => "always_on",
            Self::Intermittent => "intermittent",
        }
    }
}

/// Validate the `(availability, suspend_window_ms)` handshake contract
/// fail-closed (ADR 0008).
///
/// * `AlwaysOn` MUST send `suspend_window_ms == 0`.
/// * `Intermittent` MUST send `1..=MAX_SUSPEND_WINDOW_MS` (24 h).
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

/// Unsigned payload signed by the node's Ed25519 key in [`NodeHello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeHelloPayload {
    /// Protocol version (`NODE_SESSION_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// Node's Ed25519 public key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Fresh 32-byte random nonce (64 lowercase hex chars).
    pub node_nonce_hex: String,
    /// Node storage generation (incremented if node state directory is wiped).
    pub generation: u64,
    /// Node incarnation counter (incremented on every `Hello`, unchanged on `Resume`).
    pub incarnation: u64,
    /// Kata release string (`CARGO_PKG_VERSION` / release tag); must match control plane.
    pub release: String,
    /// Executor term digest (64 hex chars) naming the node's capsule/containment fence.
    pub executor_term_hex: String,
    /// Certified isolation tier provided by this node (`oci` or `microvm`).
    #[serde(default)]
    pub isolation_class: NodeIsolationClass,
    /// Whether this node has a configured build-cache store (`--build-cache-dir`
    /// or `--build-cache-r2`) and can serve scoped `build_cache(...)` stages
    /// (ADR 0007). Typed boolean so a remote node cannot spoof `isolation:*`.
    #[serde(default)]
    pub build_cache_available: bool,
    /// Node availability class (`always_on` or `intermittent`, ADR 0008).
    #[serde(default)]
    pub availability: NodeAvailability,
    /// Bounded `CLOCK_BOOTTIME` suspend window in milliseconds (`0` for
    /// `always_on`; `1..=MAX_SUSPEND_WINDOW_MS` for `intermittent`, ADR 0008).
    #[serde(default)]
    pub suspend_window_ms: u64,
    /// Whether host containment self-check passed with zero skips (a SKIP is a FAILURE).
    pub containment_certified: bool,
    /// Whether the node confirmed its kata cgroup subtree empty before dialing (`Hello`).
    pub subtree_clean: bool,
    /// Advertised execution slots.
    pub slots: u32,
    /// Node intake journal schema version (`INTAKE_JOURNAL_SCHEMA_VERSION`, ADR 0003 §9).
    #[serde(default = "default_intake_schema_version")]
    pub intake_schema_version: i64,
    /// Durable intake journal entries carried from this node's disk.
    pub prior_intake: Vec<IntakeEntry>,
    /// `Hello` vs `Resume`.
    pub mode: HelloMode,
}

/// First frame sent by an outbound-dialing `kata-node` to `kata-control`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeHello {
    /// Signed session claim payload.
    pub payload: NodeHelloPayload,
    /// Ed25519 signature over `NODE_SESSION_DOMAIN || "node-hello\0" || canonical_json(payload)`.
    pub signature_hex: String,
}

impl NodeHello {
    /// Sign `payload` with `node_key`.
    pub fn sign(payload: NodeHelloPayload, node_key: &SigningKey) -> Result<Self, SessionError> {
        let msg = hello_signing_bytes(&payload)?;
        let sig = node_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Decode the claimed node [`VerifyingKey`] and verify `signature_hex`.
    pub fn verify_signature(&self) -> Result<VerifyingKey, SessionError> {
        let key = decode_verifying_key(&self.payload.node_public_key_hex)?;
        let sig = decode_signature(&self.signature_hex)?;
        let msg = hello_signing_bytes(&self.payload)?;
        key.verify(&msg, &sig)
            .map_err(|err| SessionError::Crypto(format!("invalid NodeHello signature: {err}")))?;
        Ok(key)
    }
}

/// One open attempt from a previous incarnation settled during `Hello`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SettledAttempt {
    /// Attempt identifier.
    pub attempt_id: String,
    /// Verdict computed by ADR 0003 §4's settlement rule.
    pub verdict: SettlementVerdict,
}

/// Machine-readable refusal codes returned by `kata-control` in [`ControlRefuse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlRefusalCode {
    /// Protocol version unsupported.
    UnsupportedProtocol,
    /// Node public key is not admitted.
    UnknownNode,
    /// Node has been revoked (`node_revoked`).
    NodeRevoked,
    /// Signature verification failed.
    InvalidSignature,
    /// Release string does not match control plane.
    ReleaseMismatch,
    /// Executor term does not match policy.
    ExecutorTermMismatch,
    /// Host containment was not certified (SKIP is a FAILURE).
    ContainmentUncertified,
    /// Node's cgroup subtree was not empty before `Hello`.
    SubtreeNotClean,
    /// `Resume` refused because control generation/incarnation changed or lease settled (`lease_lapsed`).
    LeaseLapsed,
    /// Stale node generation or incarnation.
    StaleIncarnation,
    /// Control plane is restoring from backup and awaiting gateway revocation mirror adoption (M0 F6).
    RestoreAdoptionPending,
    /// Invalid `(availability, suspend_window_ms)` combination advertised in `NodeHello` (ADR 0008).
    InvalidAvailability,
}

impl ControlRefusalCode {
    /// Canonical snake_case code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedProtocol => "unsupported_protocol",
            Self::UnknownNode => "unknown_node",
            Self::NodeRevoked => "node_revoked",
            Self::InvalidSignature => "invalid_signature",
            Self::ReleaseMismatch => "release_mismatch",
            Self::ExecutorTermMismatch => "executor_term_mismatch",
            Self::ContainmentUncertified => "containment_uncertified",
            Self::SubtreeNotClean => "subtree_not_clean",
            Self::LeaseLapsed => "lease_lapsed",
            Self::StaleIncarnation => "stale_incarnation",
            Self::RestoreAdoptionPending => "restore_adoption_pending",
            Self::InvalidAvailability => "invalid_availability",
        }
    }
}

/// Unsigned payload signed by `kata-control`'s Ed25519 key in [`ControlWelcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlWelcomePayload {
    /// Protocol version (`NODE_SESSION_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// Control-assigned node ULID.
    pub node_id: String,
    /// Control-assigned node name.
    pub node_name: String,
    /// Node's committed incarnation.
    pub incarnation: u64,
    /// Node's committed generation.
    pub generation: u64,
    /// Control plane's current incarnation.
    pub control_incarnation: u64,
    /// Control plane's current durable generation (bumped on restore).
    pub control_generation: u64,
    /// Granted lease TTL in milliseconds (`L`, default 20_000).
    pub lease_ttl_ms: u64,
    /// Lease renewal cadence in milliseconds (`T_renew`, default 5_000).
    pub renew_interval_ms: u64,
    /// Echoed node nonce binding this welcome to the specific `NodeHello`.
    pub node_nonce_hex: String,
    /// Fresh 32-byte control nonce (hex).
    pub control_nonce_hex: String,
    /// Prior-incarnation attempts settled atomically with this `Hello`.
    pub settled_attempts: Vec<SettledAttempt>,
}

/// Signed acceptance frame returned by `kata-control` after committing the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlWelcome {
    /// Signed welcome payload.
    pub payload: ControlWelcomePayload,
    /// Ed25519 signature over `NODE_SESSION_DOMAIN || "control-welcome\0" || canonical_json(payload)`.
    pub signature_hex: String,
}

impl ControlWelcome {
    /// Sign `payload` with `control_key`.
    pub fn sign(
        payload: ControlWelcomePayload,
        control_key: &SigningKey,
    ) -> Result<Self, SessionError> {
        let msg = welcome_signing_bytes(&payload)?;
        let sig = control_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verify `signature_hex` against the node's pinned `expected_control_key`
    /// and confirm `node_nonce_hex` matches the nonce this node sent.
    pub fn verify_against_pinned_control(
        &self,
        expected_control_key: &VerifyingKey,
        expected_node_nonce_hex: &str,
    ) -> Result<(), SessionError> {
        if self.payload.node_nonce_hex != expected_node_nonce_hex {
            return Err(SessionError::Crypto(
                "ControlWelcome node_nonce_hex does not match our NodeHello nonce".to_owned(),
            ));
        }
        let sig = decode_signature(&self.signature_hex)?;
        let msg = welcome_signing_bytes(&self.payload)?;
        expected_control_key.verify(&msg, &sig).map_err(|err| {
            SessionError::Crypto(format!(
                "ControlWelcome signature failed against pinned control key: {err}"
            ))
        })
    }
}

/// Handshake response frame from `kata-control` (`Welcome` or `Refuse`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlHandshakeResponse {
    /// Session admitted and committed.
    Welcome(ControlWelcome),
    /// Session refused by name.
    Refuse {
        /// Machine-readable refusal code.
        code: ControlRefusalCode,
        /// Human-readable explanation.
        reason: String,
    },
}

/// Unsigned payload signed by the joining node's newly-generated Ed25519 key in
/// [`NodeJoinRequest`], proving possession of the private key for `node_public_key_hex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeJoinPayload {
    /// Protocol version (`NODE_SESSION_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// Single-use join token ULID from `kata-control node join-token`.
    pub token_id: String,
    /// Single-use 256-bit enrollment secret (64 lowercase hex chars).
    pub secret_hex: String,
    /// Joining node's Ed25519 public key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Fresh 32-byte random nonce (64 lowercase hex chars) echoed in [`ControlJoinAccepted`].
    pub node_nonce_hex: String,
    /// Kata release string of the joining worker.
    pub release: String,
}

/// First-frame enrollment request sent by `kata-worker join <token>` over the
/// `--node-session-listen` WebSocket endpoint to atomically consume a single-use
/// join token and register `node_public_key_hex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeJoinRequest {
    /// Must equal [`NODE_JOIN_FRAME_TAG`] (`"node_join"`).
    pub frame: String,
    /// Signed enrollment claim payload.
    pub payload: NodeJoinPayload,
    /// Proof-of-possession Ed25519 signature over
    /// `NODE_SESSION_DOMAIN || "node-join\0" || canonical_json(payload)`.
    pub signature_hex: String,
}

impl NodeJoinRequest {
    /// Sign `payload` with `node_key`.
    pub fn sign(payload: NodeJoinPayload, node_key: &SigningKey) -> Result<Self, SessionError> {
        let msg = node_join_signing_bytes(&payload)?;
        let sig = node_key.sign(&msg);
        Ok(Self {
            frame: NODE_JOIN_FRAME_TAG.to_owned(),
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verify `frame == NODE_JOIN_FRAME_TAG` and the proof-of-possession signature,
    /// returning the joining node's decoded [`VerifyingKey`].
    pub fn verify_signature(&self) -> Result<VerifyingKey, SessionError> {
        if self.frame != NODE_JOIN_FRAME_TAG {
            return Err(SessionError::InvalidJoinToken(format!(
                "unexpected join frame tag {:?}",
                self.frame
            )));
        }
        let key = decode_verifying_key(&self.payload.node_public_key_hex)?;
        let sig = decode_signature(&self.signature_hex)?;
        let msg = node_join_signing_bytes(&self.payload)?;
        key.verify(&msg, &sig).map_err(|err| {
            SessionError::Crypto(format!("invalid NodeJoinRequest signature: {err}"))
        })?;
        Ok(key)
    }
}

/// Unsigned acceptance payload signed by `kata-control`'s Ed25519 key in
/// [`ControlJoinAccepted`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlJoinAcceptedPayload {
    /// Protocol version (`NODE_SESSION_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// Control-assigned stable node ULID.
    pub node_id: String,
    /// Admitted node name.
    pub node_name: String,
    /// Admitted concurrent execution slot ceiling.
    pub slots: u32,
    /// Control plane's Ed25519 verifying key (64 lowercase hex chars).
    pub control_public_key_hex: String,
    /// Echoed admitted node Ed25519 verifying key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Echoed node nonce binding this acceptance to the specific [`NodeJoinRequest`].
    pub node_nonce_hex: String,
}

/// Signed acceptance frame returned by `kata-control` after atomically consuming
/// the join token and inserting the node into `admission.db`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlJoinAccepted {
    /// Signed acceptance payload.
    pub payload: ControlJoinAcceptedPayload,
    /// Ed25519 signature over
    /// `NODE_SESSION_DOMAIN || "control-join-accepted\0" || canonical_json(payload)`.
    pub signature_hex: String,
}

impl ControlJoinAccepted {
    /// Sign `payload` with `control_key`.
    pub fn sign(
        payload: ControlJoinAcceptedPayload,
        control_key: &SigningKey,
    ) -> Result<Self, SessionError> {
        let msg = control_join_accepted_signing_bytes(&payload)?;
        let sig = control_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verify `signature_hex` against the join token's pinned `expected_control_key`,
    /// confirm the echoed `node_nonce_hex`, and confirm the admitted `node_public_key_hex`.
    pub fn verify_against_pinned_control(
        &self,
        expected_control_key: &VerifyingKey,
        expected_node_nonce_hex: &str,
        expected_node_pubkey_hex: &str,
    ) -> Result<(), SessionError> {
        if self.payload.node_nonce_hex != expected_node_nonce_hex {
            return Err(SessionError::Crypto(
                "ControlJoinAccepted node_nonce_hex does not match our NodeJoinRequest nonce"
                    .to_owned(),
            ));
        }
        if self.payload.node_public_key_hex != expected_node_pubkey_hex {
            return Err(SessionError::Crypto(
                "ControlJoinAccepted node_public_key_hex does not match our node key".to_owned(),
            ));
        }
        let sig = decode_signature(&self.signature_hex)?;
        let msg = control_join_accepted_signing_bytes(&self.payload)?;
        expected_control_key.verify(&msg, &sig).map_err(|err| {
            SessionError::Crypto(format!(
                "ControlJoinAccepted signature failed against pinned control key: {err}"
            ))
        })
    }
}

/// Server response frame answering [`NodeJoinRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlJoinResponse {
    /// Join token consumed and node Ed25519 key durably admitted.
    Accepted(ControlJoinAccepted),
    /// Enrollment refused fail-closed.
    Refused {
        /// Machine-readable refusal code (e.g. `invalid_join_token`, `invalid_signature`).
        code: String,
        /// Human-readable explanation.
        reason: String,
    },
}

/// Post-handshake frames sent from `kata-node` -> `kata-control`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum NodeToControlFrame {
    /// Request renewal of the node-wide lease on `CLOCK_BOOTTIME`.
    LeaseRenew {
        /// Monotonic renewal sequence number.
        seq: u64,
        /// Node's `CLOCK_BOOTTIME` ns at the moment the renewal was sent (`t_send`).
        node_boottime_ns: u64,
    },
    /// Existing kata worker-to-main protocol frame (`CompletedCapsule`, `Failed`, `Heartbeat`, etc.).
    WorkerMessage(Box<WorkerMessage>),
    /// Request an incremental spend refill for an open gateway slice (ADR 0003 §5).
    SliceRefillRequest {
        /// Unique correlation id echoed in [`ControlToNodeFrame::SliceRefillResult`].
        request_id: String,
        /// Slice identifier (`slice-<attempt_id>`).
        slice_id: String,
        /// Attempt identifier (ULID string).
        attempt_id: String,
        /// Requested additional tokens, if token-budgeted.
        requested_tokens: Option<u64>,
        /// Requested additional cost micro-USD, if cost-budgeted.
        requested_cost_micros: Option<u64>,
    },
    /// Result of a digest-verified Starlark bundle compile offload (ADR 0009).
    BundleCompiled {
        /// Echoed correlation id from [`ControlToNodeFrame::CompileBundle`].
        request_id: String,
        /// Echoed canonical sorted BLAKE3 bundle digest hex.
        bundle_digest_hex: String,
        /// Deterministic compiled program digest hex on success.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program_digest_hex: Option<String>,
        /// Compiled `ExecutionProgram` JSON on success.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program_json: Option<String>,
        /// Refusal or compilation error message on failure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// Ed25519 signature (128 lowercase hex chars) by the worker's node signing key over
        /// [`compile_bundle_result_signing_bytes`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature_hex: Option<String>,
    },
}

/// Control-plane decision answering a node's [`NodeToControlFrame::SliceRefillRequest`]
/// (ADR 0003 §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SliceRefillOutcome {
    /// Additional spend was escrowed from the attempt's scopes and pushed to the gateway.
    Granted {
        /// Additional tokens granted to the slice, if any.
        granted_tokens: Option<u64>,
        /// Additional cost micro-USD granted to the slice, if any.
        granted_cost_micros: Option<u64>,
    },
    /// Refill was denied (budget exhausted, slice closed, or unknown attempt).
    Denied {
        /// Machine-readable refusal code (e.g. `"budget_exhausted"`, `"slice_closed"`).
        code: String,
        /// Human-readable reason.
        reason: String,
    },
}

/// Credential-free Model Gateway slice assignment sent immediately ahead of a
/// `Dispatch` frame for an `Agent` stage (ADR 0003 §5, ADR 0005 Layer 4).
///
/// Carries ZERO provider credentials — only the gateway URL, slice ID, and
/// login mode. The remote node signs its model HTTP requests with its own
/// Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewaySliceGrant {
    /// Attempt ULID this slice is bound to.
    pub attempt_id: String,
    /// Model Gateway base URL (Linux `kata-gateway` or `cloudflare/gateway/`).
    pub gateway_url: String,
    /// Control-granted spend slice identifier.
    pub slice_id: String,
    /// Login mode (`"api_key"` or `"kata_login"`).
    pub login_mode: String,
}

/// Post-handshake frames sent from `kata-control` -> `kata-node`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ControlToNodeFrame {
    /// Grant a lease renewal; node advances `D = t_send + lease_ttl_ms`.
    LeaseGranted {
        /// Echoed renewal sequence number.
        seq: u64,
        /// Granted lease TTL in milliseconds (`L`).
        lease_ttl_ms: u64,
        /// Control plane's `CLOCK_BOOTTIME` ns when the renewal was received (`t_recv`).
        control_boottime_ns: u64,
    },
    /// Credential-free Model Gateway slice reference bound to the next `Dispatch`
    /// frame's `attempt_id`.
    GatewaySlice(GatewaySliceGrant),
    /// Checked dispatch frame carrying a stage/capsule assignment.
    Dispatch(DispatchFrame),
    /// Fenced main-to-worker control frame (e.g. `Stop`).
    Control(WorkerControl),
    /// Decision answering [`NodeToControlFrame::SliceRefillRequest`] (ADR 0003 §5).
    SliceRefillResult {
        /// Echoed correlation id.
        request_id: String,
        /// Echoed slice identifier.
        slice_id: String,
        /// Refill outcome (`Granted` or `Denied`).
        outcome: SliceRefillOutcome,
    },
    /// Digest-verified Starlark bundle compilation offload request (ADR 0009).
    CompileBundle {
        /// Correlation id echoed in [`NodeToControlFrame::BundleCompiled`].
        request_id: String,
        /// Expected canonical sorted BLAKE3 bundle digest hex.
        bundle_digest_hex: String,
        /// Relative-path Starlark source map (`<= 4 MiB` total).
        source_files: BTreeMap<String, String>,
        /// Root entry `.star` file path within `source_files`.
        entry_file: String,
        /// Optional inputs JSON bound to the compile request.
        #[serde(default)]
        inputs_json: serde_json::Value,
        /// Mapping from `subworkflow(pack = "<name>")` pack name to its relative path in `source_files`.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        subworkflows: BTreeMap<String, String>,
        /// Optional expected `ExecutionProgram::program_hash` (64 hex chars).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_program_hash: Option<String>,
        /// Optional serialized self-verifying `DeploymentFactsDocument` JSON.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deployment_facts_json: Option<String>,
    },
    /// Server-initiated immediate teardown (e.g. live revocation).
    Revoked {
        /// Human-readable reason.
        reason: String,
    },
}

fn hello_signing_bytes(payload: &NodeHelloPayload) -> Result<Vec<u8>, SessionError> {
    let encoded = serde_json::to_vec(payload)
        .map_err(|err| SessionError::Crypto(format!("serialize NodeHelloPayload: {err}")))?;
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 11 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"node-hello\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn welcome_signing_bytes(payload: &ControlWelcomePayload) -> Result<Vec<u8>, SessionError> {
    let encoded = serde_json::to_vec(payload)
        .map_err(|err| SessionError::Crypto(format!("serialize ControlWelcomePayload: {err}")))?;
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 16 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"control-welcome\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn node_join_signing_bytes(payload: &NodeJoinPayload) -> Result<Vec<u8>, SessionError> {
    let value = serde_json::to_value(payload)
        .map_err(|err| SessionError::Crypto(format!("serialize NodeJoinPayload: {err}")))?;
    let encoded = kata_types::idempotency::canonicalize_args(&value);
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 10 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"node-join\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn control_join_accepted_signing_bytes(
    payload: &ControlJoinAcceptedPayload,
) -> Result<Vec<u8>, SessionError> {
    let value = serde_json::to_value(payload).map_err(|err| {
        SessionError::Crypto(format!("serialize ControlJoinAcceptedPayload: {err}"))
    })?;
    let encoded = kata_types::idempotency::canonicalize_args(&value);
    let mut out = Vec::with_capacity(NODE_SESSION_DOMAIN.len() + 22 + encoded.len());
    out.extend_from_slice(NODE_SESSION_DOMAIN);
    out.extend_from_slice(b"control-join-accepted\0");
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Decode a 64-hex lowercase Ed25519 verifying key.
pub fn decode_verifying_key(hex_str: &str) -> Result<VerifyingKey, SessionError> {
    let raw = hex::decode(hex_str)
        .map_err(|_| SessionError::Crypto("invalid verifying key hex".to_owned()))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| SessionError::Crypto("verifying key must be 32 bytes".to_owned()))?;
    VerifyingKey::from_bytes(arr).map_err(|err| SessionError::Crypto(err.to_string()))
}

fn decode_signature(hex_str: &str) -> Result<Signature, SessionError> {
    let raw = hex::decode(hex_str)
        .map_err(|_| SessionError::Crypto("invalid signature hex".to_owned()))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| SessionError::Crypto("signature must be 64 bytes".to_owned()))?;
    Ok(Signature::from_bytes(arr))
}

/// Format an actionable [`ControlRefusalCode::ReleaseMismatch`] diagnostic that
/// compares `<semver>+<digest>` release identities and explicitly names which
/// side is older when versions differ (ADR 0003 §9).
#[must_use]
pub fn describe_release_mismatch(node_release: &str, control_release: &str) -> String {
    fn parse_semver(release: &str) -> Option<(u64, u64, u64, &str, &str)> {
        let ver_part = release.split('+').next().unwrap_or(release).trim();
        let (core, pre) = match ver_part.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() || p.split('.').any(str::is_empty) {
                    return None;
                }
                (c, p)
            }
            None => (ver_part, ""),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((major, minor, patch, pre, ver_part))
    }

    fn cmp_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (a.is_empty(), b.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                let mut ai = a.split('.');
                let mut bi = b.split('.');
                loop {
                    match (ai.next(), bi.next()) {
                        (None, None) => return Ordering::Equal,
                        (None, Some(_)) => return Ordering::Less,
                        (Some(_), None) => return Ordering::Greater,
                        (Some(ap), Some(bp)) => {
                            let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
                                (Ok(an), Ok(bn)) => an.cmp(&bn),
                                (Ok(_), Err(_)) => Ordering::Less,
                                (Err(_), Ok(_)) => Ordering::Greater,
                                (Err(_), Err(_)) => ap.cmp(bp),
                            };
                            if ord != Ordering::Equal {
                                return ord;
                            }
                        }
                    }
                }
            }
        }
    }

    let detail = match (parse_semver(node_release), parse_semver(control_release)) {
        (Some((nmaj, nmin, npat, npre, nver)), Some((cmaj, cmin, cpat, cpre, cver))) => {
            let ord = (nmaj, nmin, npat)
                .cmp(&(cmaj, cmin, cpat))
                .then_with(|| cmp_prerelease(npre, cpre));
            match ord {
                std::cmp::Ordering::Less => format!(
                    "older side: node ({nver} < {cver}); upgrade kata-worker to match kata-control"
                ),
                std::cmp::Ordering::Greater => format!(
                    "older side: control ({cver} < {nver}); upgrade kata-control to match kata-worker"
                ),
                std::cmp::Ordering::Equal => format!(
                    "same version {nver} with different build digest (rebuilt workspace sources, Cargo.lock, or config/youki-pin.toml); deploy matching release binaries"
                ),
            }
        }
        _ => "uncomparable release identifiers; deploy matching release binaries".to_owned(),
    };

    format!("node release {node_release:?} != control release {control_release:?} ({detail})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_ed25519_handshake_frames_sign_verify_and_emit_json_schema() {
        let node_sk = SigningKey::from_seed([10u8; 32]);
        let control_sk = SigningKey::from_seed([20u8; 32]);
        let wrong_control_sk = SigningKey::from_seed([30u8; 32]);

        let hello_payload = NodeHelloPayload {
            protocol_version: NODE_SESSION_PROTOCOL_VERSION,
            node_public_key_hex: hex::encode(node_sk.verifying_key().to_bytes()),
            node_nonce_hex: "11".repeat(32),
            generation: 1,
            incarnation: 1,
            release: "0.0.1".to_owned(),
            executor_term_hex: "aa".repeat(32),
            isolation_class: NodeIsolationClass::Oci,
            build_cache_available: false,
            availability: NodeAvailability::AlwaysOn,
            suspend_window_ms: 0,
            containment_certified: true,
            subtree_clean: true,
            slots: 4,
            intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
            prior_intake: Vec::new(),
            mode: HelloMode::Hello,
        };
        let hello = NodeHello::sign(hello_payload, &node_sk).unwrap();
        assert_eq!(hello.verify_signature().unwrap(), node_sk.verifying_key());
        assert_eq!(NODE_SESSION_PROTOCOL_VERSION, 3);
        assert_eq!(NODE_SESSION_DOMAIN, b"kata.node.session.v3\0");

        let mut tampered_hello = hello.clone();
        tampered_hello.payload.slots = 999;
        assert!(tampered_hello.verify_signature().is_err());

        // Switching isolation_class from MicroVm -> Oci (or vice versa) must break the Ed25519 signature.
        let mut microvm_payload = hello.payload.clone();
        microvm_payload.isolation_class = NodeIsolationClass::MicroVm;
        let microvm_hello = NodeHello::sign(microvm_payload, &node_sk).unwrap();
        assert_eq!(
            microvm_hello.verify_signature().unwrap(),
            node_sk.verifying_key()
        );
        let mut downgraded = microvm_hello.clone();
        downgraded.payload.isolation_class = NodeIsolationClass::Oci;
        assert!(downgraded.verify_signature().is_err());

        // Switching build_cache_available must also break the Ed25519 signature.
        let mut bc_payload = hello.payload.clone();
        bc_payload.build_cache_available = true;
        let bc_hello = NodeHello::sign(bc_payload, &node_sk).unwrap();
        assert_eq!(
            bc_hello.verify_signature().unwrap(),
            node_sk.verifying_key()
        );
        let mut tampered_bc = bc_hello;
        tampered_bc.payload.build_cache_available = false;
        assert!(tampered_bc.verify_signature().is_err());

        // Switching availability or suspend_window_ms must break the Ed25519 signature (ADR 0008).
        let mut intermittent_payload = hello.payload.clone();
        intermittent_payload.availability = NodeAvailability::Intermittent;
        intermittent_payload.suspend_window_ms = 1_800_000;
        let intermittent_hello = NodeHello::sign(intermittent_payload, &node_sk).unwrap();
        assert_eq!(
            intermittent_hello.verify_signature().unwrap(),
            node_sk.verifying_key()
        );
        let mut tampered_avail = intermittent_hello.clone();
        tampered_avail.payload.availability = NodeAvailability::AlwaysOn;
        assert!(tampered_avail.verify_signature().is_err());
        let mut tampered_window = intermittent_hello;
        tampered_window.payload.suspend_window_ms = 1_800_001;
        assert!(tampered_window.verify_signature().is_err());

        // Availability validation boundaries (ADR 0008).
        assert!(validate_node_availability(NodeAvailability::AlwaysOn, 0).is_ok());
        assert!(validate_node_availability(NodeAvailability::AlwaysOn, 1).is_err());
        assert!(validate_node_availability(NodeAvailability::Intermittent, 0).is_err());
        assert!(validate_node_availability(NodeAvailability::Intermittent, 1).is_ok());
        assert!(
            validate_node_availability(NodeAvailability::Intermittent, MAX_SUSPEND_WINDOW_MS)
                .is_ok()
        );
        assert!(
            validate_node_availability(NodeAvailability::Intermittent, MAX_SUSPEND_WINDOW_MS + 1)
                .is_err()
        );

        let welcome_payload = ControlWelcomePayload {
            protocol_version: NODE_SESSION_PROTOCOL_VERSION,
            node_id: "01JTESTNODE".to_owned(),
            node_name: "node-a".to_owned(),
            incarnation: 1,
            generation: 1,
            control_incarnation: 1,
            control_generation: 1,
            lease_ttl_ms: 20_000,
            renew_interval_ms: 5_000,
            node_nonce_hex: "11".repeat(32),
            control_nonce_hex: "22".repeat(32),
            settled_attempts: Vec::new(),
        };
        let welcome = ControlWelcome::sign(welcome_payload, &control_sk).unwrap();
        assert!(
            welcome
                .verify_against_pinned_control(&control_sk.verifying_key(), &"11".repeat(32))
                .is_ok()
        );
        // Wrong pinned control key MUST fail.
        assert!(
            welcome
                .verify_against_pinned_control(&wrong_control_sk.verifying_key(), &"11".repeat(32))
                .is_err()
        );
        // Wrong echoed nonce MUST fail.
        assert!(
            welcome
                .verify_against_pinned_control(&control_sk.verifying_key(), &"33".repeat(32))
                .is_err()
        );

        let schema = schemars::schema_for!(NodeHello);
        let schema_json = serde_json::to_string(&schema).unwrap();
        assert!(schema_json.contains("containment_certified"));
        assert!(schema_json.contains("prior_intake"));
        assert!(schema_json.contains("availability"));
        assert!(schema_json.contains("suspend_window_ms"));
    }

    #[test]
    fn release_mismatch_names_older_side_and_same_version_digest_drift() {
        let older_node = describe_release_mismatch("0.0.1+aaaa", "0.0.2+bbbb");
        assert!(older_node.contains("older side: node"), "{older_node}");

        let older_control = describe_release_mismatch("0.0.3+aaaa", "0.0.2+bbbb");
        assert!(
            older_control.contains("older side: control"),
            "{older_control}"
        );

        let same_ver_diff_digest = describe_release_mismatch("0.0.2+aaaa", "0.0.2+bbbb");
        assert!(
            same_ver_diff_digest.contains("same version 0.0.2 with different build digest"),
            "{same_ver_diff_digest}"
        );

        // SemVer 2.0.0 §11.4 numeric pre-release comparison: rc.2 < rc.10, and full
        // pre-release label appears in the diagnostic.
        let prerelease_num = describe_release_mismatch("0.0.2-rc.2+aaaa", "0.0.2-rc.10+bbbb");
        assert!(
            prerelease_num.contains("older side: node (0.0.2-rc.2 < 0.0.2-rc.10)"),
            "{prerelease_num}"
        );

        let empty_pre = describe_release_mismatch("0.0.2-+aaaa", "0.0.2+bbbb");
        assert!(
            empty_pre.contains("uncomparable release identifiers"),
            "{empty_pre}"
        );
    }

    #[test]
    fn compile_bundle_digest_and_result_signature_golden_vectors_and_refusals() {
        // Golden vector 1: basic bundle (empty subworkflows, None expected_program_hash, None facts).
        let mut basic_files = BTreeMap::new();
        basic_files.insert("b.star".to_owned(), "b = 2\n".to_owned());
        basic_files.insert("a.star".to_owned(), "a = 1\n".to_owned());
        let basic_digest = compute_bundle_digest(&basic_files, "a.star");
        assert_eq!(
            basic_digest,
            compute_bundle_digest_full(&basic_files, "a.star", &BTreeMap::new(), None, None)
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
        let full_digest = compute_bundle_digest_full(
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

        // Mutating any single field must change the digest.
        assert_ne!(
            full_digest,
            compute_bundle_digest_full(
                &full_files,
                "a.star",
                &BTreeMap::new(),
                Some(expected_hash),
                Some(facts_json),
            )
        );
        assert_ne!(
            full_digest,
            compute_bundle_digest_full(
                &full_files,
                "a.star",
                &subworkflows,
                None,
                Some(facts_json),
            )
        );
        assert_ne!(
            full_digest,
            compute_bundle_digest_full(
                &full_files,
                "a.star",
                &subworkflows,
                Some(expected_hash),
                None,
            )
        );
        // None vs Some("") must produce distinct digests.
        assert_ne!(
            compute_bundle_digest_full(&basic_files, "a.star", &BTreeMap::new(), None, None),
            compute_bundle_digest_full(&basic_files, "a.star", &BTreeMap::new(), Some(""), None),
        );
        assert_ne!(
            compute_bundle_digest_full(&basic_files, "a.star", &BTreeMap::new(), None, None),
            compute_bundle_digest_full(&basic_files, "a.star", &BTreeMap::new(), None, Some("")),
        );

        // Validation accepts valid full request and refuses tampered fields or invalid subworkflows.
        let valid_req = CompileBundleRequest {
            request_id: "req-1".to_owned(),
            bundle_digest_hex: full_digest.clone(),
            source_files: full_files.clone(),
            entry_file: "a.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: subworkflows.clone(),
            expected_program_hash: Some(expected_hash.to_owned()),
            deployment_facts_json: Some(facts_json.to_owned()),
        };
        validate_compile_bundle_request(&valid_req).expect("valid full request passes");

        let mut bad_sub_req = valid_req.clone();
        bad_sub_req
            .subworkflows
            .insert("missing".to_owned(), "sub/missing.star".to_owned());
        bad_sub_req.bundle_digest_hex = compute_bundle_digest_full(
            &bad_sub_req.source_files,
            &bad_sub_req.entry_file,
            &bad_sub_req.subworkflows,
            bad_sub_req.expected_program_hash.as_deref(),
            bad_sub_req.deployment_facts_json.as_deref(),
        );
        assert!(
            validate_compile_bundle_request(&bad_sub_req)
                .unwrap_err()
                .contains("bundle_subworkflow_target_missing")
        );

        let mut bad_hash_req = valid_req.clone();
        bad_hash_req.expected_program_hash = Some("not-hex".to_owned());
        bad_hash_req.bundle_digest_hex = compute_bundle_digest_full(
            &bad_hash_req.source_files,
            &bad_hash_req.entry_file,
            &bad_hash_req.subworkflows,
            bad_hash_req.expected_program_hash.as_deref(),
            bad_hash_req.deployment_facts_json.as_deref(),
        );
        assert!(
            validate_compile_bundle_request(&bad_hash_req)
                .unwrap_err()
                .contains("bundle_invalid_expected_program_hash")
        );

        let mut tampered_facts_req = valid_req;
        tampered_facts_req.deployment_facts_json = Some("{\"tampered\":true}".to_owned());
        assert!(
            validate_compile_bundle_request(&tampered_facts_req)
                .unwrap_err()
                .contains("bundle_digest_mismatch")
        );

        // Golden vector 3: CompileBundleResult signing transcript + Ed25519 signature (ok + err).
        let signing_key = SigningKey::from_seed([0x42; 32]);
        let verifying_key = signing_key.verifying_key();
        let wrong_key = SigningKey::from_seed([0x99; 32]).verifying_key();

        let mut ok_res = CompileBundleResult {
            request_id: "req-golden-1".to_owned(),
            bundle_digest_hex: "11".repeat(32),
            program_digest_hex: Some("22".repeat(32)),
            program_json: Some("{\"workflow_name\":\"demo\"}".to_owned()),
            error: None,
            signature_hex: None,
        };
        ok_res.sign(&signing_key);
        assert_eq!(
            ok_res.signature_hex.as_deref().unwrap(),
            "e8ead0d789ed940fcf22f4071f8525032f715f547e08a950cfbe33d7a7506990b206a57cd391c02414c3270cc1b9d8f75b72d0584ca0f34effebf0162d175b0a"
        );
        ok_res
            .verify_signature(&verifying_key)
            .expect("valid ok sig");
        assert!(ok_res.verify_signature(&wrong_key).is_err());

        let mut tampered_prog = ok_res.clone();
        tampered_prog.program_digest_hex = Some("ff".repeat(32));
        assert!(tampered_prog.verify_signature(&verifying_key).is_err());

        let mut tampered_err = ok_res.clone();
        tampered_err.program_digest_hex = None;
        tampered_err.error = Some("forged".to_owned());
        assert!(tampered_err.verify_signature(&verifying_key).is_err());

        let mut inconsistent = ok_res;
        inconsistent.error = Some("both set".to_owned());
        assert!(inconsistent.verify_signature(&verifying_key).is_err());

        let mut err_res = CompileBundleResult {
            request_id: "req-golden-err".to_owned(),
            bundle_digest_hex: "33".repeat(32),
            program_digest_hex: None,
            program_json: None,
            error: Some("compile_bundle_result_too_large".to_owned()),
            signature_hex: None,
        };
        err_res.sign(&signing_key);
        assert_eq!(
            err_res.signature_hex.as_deref().unwrap(),
            "c2aa0f8cfeba7c7d88d30f5d10ac020609c5ba813aa66b91204b5e93131e5d6e497a117fed07cd50ede06067bbb8663cf66923fa29b8e902e1208913788ec104"
        );
        err_res
            .verify_signature(&verifying_key)
            .expect("valid err sig");
        let mut tampered_err_msg = err_res;
        tampered_err_msg.error = Some("different_error".to_owned());
        assert!(tampered_err_msg.verify_signature(&verifying_key).is_err());
    }
}
