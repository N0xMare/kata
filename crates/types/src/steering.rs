//! Durable operator steering and A/B execution comparison wire types.
//!
//! Covers:
//! - Bounded operator guidance validation (`<= 16 KiB`, non-empty, no NUL).
//! - Durable steering evidence ([`ExecutionSteeringEvidence`]) persisted in
//!   `operational.db` `execution_evidence` and projected on `ExecutionRecord`
//!   and `GET /api/v1/executions/{id}/timeline`.
//! - Live agent turn steering (`POST /api/v1/executions/{id}/steer`).
//! - Multi-execution A/B comparison (`GET /api/v1/executions/compare`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::approval::ApprovalPrincipal;
use crate::execution::ExecutionStatus;

/// Maximum byte length accepted for operator steering or approval guidance (16 KiB).
pub const MAX_STEERING_GUIDANCE_BYTES: usize = 16_384;

/// Schema version for [`ExecutionSteeringEvidence`] rows persisted in `execution_evidence`.
pub const STEERING_EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// Minimum number of unique executions required by `GET /api/v1/executions/compare`.
pub const MIN_COMPARE_EXECUTIONS: usize = 2;

/// Maximum number of unique executions accepted by `GET /api/v1/executions/compare`.
pub const MAX_COMPARE_EXECUTIONS: usize = 16;

/// Canonical checked external-input channel names that automatically receive
/// durable approval guidance when declared by a workflow's checked program.
pub const APPROVAL_GUIDANCE_CHANNELS: &[&str] =
    &["approval_guidance", "operator_steering", "steering"];

/// Refusal token when live steering finds no active interactive agent attempt.
pub const STEER_NO_ACTIVE_ATTEMPT: &str = "steer_no_active_attempt";

/// Validate operator guidance for approval gates and live agent steering.
///
/// Refused set (fail-closed):
/// - empty or whitespace-only text
/// - any embedded NUL byte (`\0`)
/// - UTF-8 byte length strictly greater than [`MAX_STEERING_GUIDANCE_BYTES`] (16 KiB)
///
/// # Errors
/// Returns a human-readable refusal message describing the violated bound.
pub fn validate_steering_guidance(guidance: &str) -> Result<(), String> {
    if guidance.len() > MAX_STEERING_GUIDANCE_BYTES {
        return Err(format!(
            "steering guidance exceeds maximum size ({} bytes > {MAX_STEERING_GUIDANCE_BYTES} bytes)",
            guidance.len()
        ));
    }
    if guidance.as_bytes().contains(&0) {
        return Err("steering guidance must not contain NUL bytes".to_owned());
    }
    if guidance.trim().is_empty() {
        return Err("steering guidance must not be empty or whitespace-only".to_owned());
    }
    Ok(())
}

/// Deterministic BLAKE3 hex digest of operator guidance bytes.
///
/// Audit logs record byte length and this digest (never the unbounded raw text).
#[must_use]
pub fn steering_guidance_digest(guidance: &str) -> String {
    blake3::hash(guidance.as_bytes()).to_hex().to_string()
}

/// Compact audit detail summary carrying length and digest, never raw guidance body.
#[must_use]
pub fn steering_audit_summary(kind: SteeringKind, seq: Option<u64>, guidance: &str) -> String {
    let digest = steering_guidance_digest(guidance);
    let prefix = &digest[..16];
    match seq {
        Some(seq) => format!(
            "{} seq={seq} bytes={} blake3={prefix}",
            kind.as_str(),
            guidance.len()
        ),
        None => format!("{} bytes={} blake3={prefix}", kind.as_str(), guidance.len()),
    }
}

/// How an operator steering instruction entered an execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringKind {
    /// Guidance attached when approving a parked approval gate.
    ApprovalGuidance,
    /// Live steering injected into an active interactive agent attempt.
    LiveTurn,
}

impl SteeringKind {
    /// Stable snake_case label matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovalGuidance => "approval_guidance",
            Self::LiveTurn => "live_turn",
        }
    }
}

/// Compact steering ledger record carrying sequence, kind, byte length, and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringRecorded {
    pub seq: u64,
    pub kind: SteeringKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub guidance_bytes: u64,
    pub guidance_digest: String,
    pub recorded_at_ms: u64,
}

/// Durable operator steering record persisted in `operational.db` `execution_evidence`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSteeringEvidence {
    pub schema_version: u32,
    /// Execution-scoped monotonic sequence number (1-based).
    pub seq: u64,
    pub kind: SteeringKind,
    /// Target assignment / attempt id when bound to a gate or active agent attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    /// Bounded operator guidance text (`<= 16_384` bytes).
    pub guidance: String,
    pub guidance_bytes: u64,
    /// Full BLAKE3 hex digest of `guidance`.
    pub guidance_digest: String,
    pub recorded_at_ms: u64,
    /// Authenticated transport principal that supplied this steering instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<ApprovalPrincipal>,
    /// Worker id the live steer control frame was routed to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_to_worker: Option<String>,
}

/// Request body of `POST /api/v1/executions/{id}/steer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerExecutionRequest {
    pub guidance: String,
}

/// Response body of `POST /api/v1/executions/{id}/steer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerExecutionResponse {
    pub status: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub seq: u64,
    pub guidance_bytes: u64,
    pub guidance_digest: String,
    pub delivered: bool,
}

/// Per-stage summary row inside [`ExecutionComparisonItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionComparisonStageSummary {
    pub stage: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reported: Option<String>,
    pub cost_micro_usd: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// One execution's normalized comparison metrics in `GET /api/v1/executions/compare`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionComparisonItem {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: ExecutionStatus,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub stage_count: usize,
    pub completed_stages: usize,
    pub failed_stages: usize,
    pub cost_micro_usd: u64,
    pub gateway_settled_micro_usd: u64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub total_cache_write_tokens: u64,
    pub total_tokens: u64,
    pub steering_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<ExecutionComparisonStageSummary>,
}

/// Per-stage output comparison across the compared executions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionComparisonOutputDiff {
    pub stage: String,
    pub identical: bool,
    pub values: BTreeMap<String, serde_json::Value>,
}

/// Aggregate delta summary across compared executions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionComparisonDelta {
    pub baseline_execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowest_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_spread_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowest_cost_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_cost_execution_id: Option<String>,
    pub cost_spread_micro_usd: u64,
    pub token_spread: u64,
    pub all_same_status: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differing_output_stages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_diffs: Vec<ExecutionComparisonOutputDiff>,
}

/// Response body of `GET /api/v1/executions/compare?ids=...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionComparisonResponse {
    pub executions: Vec<ExecutionComparisonItem>,
    pub delta: ExecutionComparisonDelta,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_steering_guidance_enforces_exact_bounds() {
        assert!(validate_steering_guidance("focus on unit tests").is_ok());
        assert!(validate_steering_guidance(&"a".repeat(MAX_STEERING_GUIDANCE_BYTES)).is_ok());

        let too_long = "a".repeat(MAX_STEERING_GUIDANCE_BYTES + 1);
        let err = validate_steering_guidance(&too_long).unwrap_err();
        assert!(err.contains("16384"), "{err}");

        assert!(validate_steering_guidance("").is_err());
        assert!(validate_steering_guidance("   \n\t  ").is_err());
        assert!(validate_steering_guidance("bad\0nul").is_err());
    }

    #[test]
    fn steering_audit_summary_never_embeds_raw_guidance_body() {
        let secret_like = "switch strategy to deterministic parser alpha-998877";
        let summary = steering_audit_summary(SteeringKind::LiveTurn, Some(3), secret_like);
        assert!(summary.contains("live_turn"));
        assert!(summary.contains("seq=3"));
        assert!(summary.contains(&format!("bytes={}", secret_like.len())));
        assert!(summary.contains("blake3="));
        assert!(!summary.contains("deterministic parser"));
        assert!(!summary.contains("alpha-998877"));
    }
}
