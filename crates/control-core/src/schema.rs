//! Canonical `ControlDO` SQLite schema DDL (ADR 0009 Part 2).
//!
//! Single source of truth consumed by Cloudflare's `ControlDO` SQLite engine
//! via [`crate::protocol::ControlCoreCommand::GetSchema`].

use serde::{Deserialize, Serialize};

/// Current durable schema version of `ControlDO` SQLite storage.
pub const CONTROL_DO_SCHEMA_VERSION: u32 = 2;

/// Canonical Durable Object singleton name pinned to [`CONTROL_DO_SCHEMA_VERSION`].
pub const CONTROL_DO_SINGLETON_NAME: &str = "control-v2";

/// Schema DDL response returned by `GetSchema`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSchemaSpec {
    pub schema_version: u32,
    pub singleton_name: String,
    pub statements: Vec<String>,
}

/// Ordered DDL statements creating every `ControlDO` SQLite table and index.
pub const CONTROL_DO_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS control_schema (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        schema_version INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS control_meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        control_generation INTEGER NOT NULL DEFAULT 1,
        control_incarnation INTEGER NOT NULL DEFAULT 1,
        admission_seq INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS executions (
        execution_id TEXT PRIMARY KEY,
        workflow_name TEXT NOT NULL,
        status TEXT NOT NULL,
        submitted_by TEXT,
        repo TEXT,
        program_digest_hex TEXT,
        program_json TEXT,
        stepper_snapshot_json TEXT,
        inputs_json TEXT NOT NULL DEFAULT '{}',
        outputs_json TEXT,
        error TEXT,
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        pause_requested INTEGER NOT NULL DEFAULT 0,
        submitted_at_ms INTEGER NOT NULL,
        started_at_ms INTEGER,
        finished_at_ms INTEGER,
        cost_micro_usd INTEGER NOT NULL DEFAULT 0,
        gateway_settled_micro_usd INTEGER NOT NULL DEFAULT 0,
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        cache_read_tokens INTEGER NOT NULL DEFAULT 0,
        cache_write_tokens INTEGER NOT NULL DEFAULT 0,
        stages_json TEXT NOT NULL DEFAULT '[]',
        next_transition_seq INTEGER NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS idx_executions_status ON executions(status)",
    "CREATE TABLE IF NOT EXISTS execution_transitions (
        execution_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        from_status TEXT NOT NULL,
        to_status TEXT NOT NULL,
        reason TEXT,
        actor TEXT,
        recorded_at_ms INTEGER NOT NULL,
        PRIMARY KEY (execution_id, seq)
    )",
    "CREATE TABLE IF NOT EXISTS execution_approvals (
        gate_id TEXT PRIMARY KEY,
        execution_id TEXT NOT NULL,
        assignment_id TEXT NOT NULL,
        stage_name TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL,
        awaiting_since_ms INTEGER,
        decided_at_ms INTEGER,
        decided_by TEXT,
        guidance TEXT,
        guidance_bytes INTEGER,
        guidance_digest TEXT
    )",
    "CREATE INDEX IF NOT EXISTS idx_execution_approvals_execution ON execution_approvals(execution_id)",
    "CREATE TABLE IF NOT EXISTS execution_steering (
        execution_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        kind TEXT NOT NULL,
        assignment_id TEXT,
        guidance TEXT NOT NULL,
        guidance_bytes INTEGER NOT NULL,
        guidance_digest TEXT NOT NULL,
        principal TEXT,
        delivered_to_worker TEXT,
        recorded_at_ms INTEGER NOT NULL,
        PRIMARY KEY (execution_id, seq)
    )",
    "CREATE TABLE IF NOT EXISTS nodes (
        node_id TEXT PRIMARY KEY,
        node_name TEXT NOT NULL,
        public_key_hex TEXT NOT NULL UNIQUE,
        slots INTEGER NOT NULL,
        state TEXT NOT NULL,
        generation TEXT NOT NULL DEFAULT '0',
        incarnation INTEGER NOT NULL DEFAULT 0,
        isolation_class TEXT NOT NULL DEFAULT 'oci',
        build_cache_available INTEGER NOT NULL DEFAULT 0,
        availability TEXT NOT NULL DEFAULT 'always_on',
        suspend_window_ms INTEGER NOT NULL DEFAULT 0,
        executor_term_hex TEXT NOT NULL DEFAULT '',
        admitted_at_ms INTEGER NOT NULL,
        revoked_at_ms INTEGER
    )",
    "CREATE TABLE IF NOT EXISTS node_leases (
        node_id TEXT PRIMARY KEY,
        generation TEXT NOT NULL,
        incarnation INTEGER NOT NULL,
        availability TEXT NOT NULL,
        suspend_window_ms INTEGER NOT NULL,
        lease_ttl_ms INTEGER NOT NULL,
        last_grant_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        lapsed INTEGER NOT NULL DEFAULT 0,
        open_attempts_json TEXT NOT NULL DEFAULT '[]'
    )",
    "CREATE TABLE IF NOT EXISTS gateway_slices (
        slice_id TEXT PRIMARY KEY,
        gateway_id TEXT NOT NULL,
        gateway_generation INTEGER NOT NULL,
        execution_id TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        node_incarnation INTEGER NOT NULL,
        status TEXT NOT NULL,
        grant_tokens INTEGER,
        grant_cost_micros INTEGER,
        spent_tokens INTEGER NOT NULL DEFAULT 0,
        spent_cost_micros INTEGER NOT NULL DEFAULT 0,
        has_unknown_usage INTEGER NOT NULL DEFAULT 0,
        scopes_json TEXT NOT NULL DEFAULT '[]',
        created_at_ms INTEGER NOT NULL,
        settled_at_ms INTEGER
    )",
    "CREATE INDEX IF NOT EXISTS idx_gateway_slices_gateway_gen ON gateway_slices(gateway_id, gateway_generation)",
    "CREATE TABLE IF NOT EXISTS adopted_gateway_marks (
        gateway_id TEXT NOT NULL,
        gateway_generation INTEGER NOT NULL,
        mark_seq INTEGER NOT NULL,
        slice_id TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        cache_read_tokens INTEGER NOT NULL DEFAULT 0,
        cache_write_tokens INTEGER NOT NULL DEFAULT 0,
        cost_micros INTEGER NOT NULL DEFAULT 0,
        is_unknown INTEGER NOT NULL DEFAULT 0,
        terminal_kind TEXT NOT NULL,
        adopted_at_ms INTEGER NOT NULL,
        PRIMARY KEY (gateway_id, gateway_generation, mark_seq)
    )",
    "CREATE TABLE IF NOT EXISTS gateway_budget_scopes (
        scope_id TEXT PRIMARY KEY,
        execution_id TEXT,
        token_limit INTEGER,
        tokens_escrowed INTEGER NOT NULL DEFAULT 0,
        tokens_spent INTEGER NOT NULL DEFAULT 0,
        cost_limit_micros INTEGER,
        cost_escrowed_micros INTEGER NOT NULL DEFAULT 0,
        cost_spent_micros INTEGER NOT NULL DEFAULT 0,
        frozen_reason TEXT,
        created_at_ms INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS api_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        recorded_at_ms INTEGER NOT NULL,
        principal TEXT NOT NULL,
        scope TEXT NOT NULL,
        method TEXT NOT NULL,
        route TEXT NOT NULL,
        decision TEXT NOT NULL,
        target_id TEXT,
        detail TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_api_audit_log_recorded_at ON api_audit_log(recorded_at_ms)",
    "CREATE TABLE IF NOT EXISTS compile_requests (
        request_id TEXT PRIMARY KEY,
        bundle_digest_hex TEXT NOT NULL,
        entry_file TEXT NOT NULL,
        node_id TEXT,
        status TEXT NOT NULL,
        program_digest_hex TEXT,
        program_json TEXT,
        error TEXT,
        created_at_ms INTEGER NOT NULL,
        completed_at_ms INTEGER
    )",
    "CREATE TABLE IF NOT EXISTS execution_stepper_events (
        execution_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        event_json TEXT NOT NULL,
        recorded_at_ms INTEGER NOT NULL,
        PRIMARY KEY (execution_id, seq)
    )",
    "CREATE TABLE IF NOT EXISTS execution_timers (
        timer_id TEXT PRIMARY KEY,
        execution_id TEXT NOT NULL,
        stage_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        due_at_ms INTEGER NOT NULL,
        fired_at_ms INTEGER
    )",
    "CREATE INDEX IF NOT EXISTS idx_execution_timers_due ON execution_timers(due_at_ms) WHERE fired_at_ms IS NULL",
    "CREATE TABLE IF NOT EXISTS execution_children (
        child_execution_id TEXT PRIMARY KEY,
        parent_execution_id TEXT NOT NULL,
        parent_stage_id TEXT NOT NULL,
        occurrence_path TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        settled_at_ms INTEGER
    )",
    "CREATE INDEX IF NOT EXISTS idx_execution_children_parent ON execution_children(parent_execution_id)",
    "CREATE TABLE IF NOT EXISTS execution_input_waits (
        execution_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        stage_id TEXT NOT NULL,
        status TEXT NOT NULL,
        record_json TEXT NOT NULL,
        deadline_ms INTEGER,
        created_at_ms INTEGER NOT NULL,
        resolved_at_ms INTEGER,
        PRIMARY KEY (execution_id, request_id)
    )",
    "CREATE TABLE IF NOT EXISTS cas_objects (
        sha256 TEXT PRIMARY KEY,
        size_bytes INTEGER NOT NULL,
        r2_key TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS content_index (
        kind TEXT NOT NULL,
        content_id_hex TEXT NOT NULL,
        object_sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        privacy TEXT NOT NULL DEFAULT 'public',
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (kind, content_id_hex)
    )",
    "CREATE TABLE IF NOT EXISTS triggers (
        trigger_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        spec_json TEXT NOT NULL,
        workflow_bundle_json TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        next_fire_ms INTEGER,
        last_fired_ms INTEGER,
        created_at_ms INTEGER NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_triggers_next_fire ON triggers(next_fire_ms) WHERE enabled = 1 AND next_fire_ms IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS webhook_deliveries (
        delivery_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        trigger_id TEXT,
        execution_id TEXT,
        received_at_ms INTEGER NOT NULL
    )",
];

/// Return the canonical schema specification for `ControlDO`.
#[must_use]
pub fn control_schema_spec() -> ControlSchemaSpec {
    ControlSchemaSpec {
        schema_version: CONTROL_DO_SCHEMA_VERSION,
        singleton_name: CONTROL_DO_SINGLETON_NAME.to_owned(),
        statements: CONTROL_DO_DDL.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_spec_reports_v2_and_includes_all_v2_tables_and_indexes() {
        let spec = control_schema_spec();
        assert_eq!(spec.schema_version, 2);
        assert_eq!(spec.singleton_name, "control-v2");

        let joined = spec.statements.join("\n");
        for required in [
            "stepper_snapshot_json TEXT",
            "program_json TEXT",
            "CREATE TABLE IF NOT EXISTS execution_stepper_events",
            "CREATE TABLE IF NOT EXISTS execution_timers",
            "ON execution_timers(due_at_ms) WHERE fired_at_ms IS NULL",
            "CREATE TABLE IF NOT EXISTS execution_children",
            "ON execution_children(parent_execution_id)",
            "CREATE TABLE IF NOT EXISTS execution_input_waits",
            "CREATE TABLE IF NOT EXISTS cas_objects",
            "CREATE TABLE IF NOT EXISTS triggers",
            "ON triggers(next_fire_ms) WHERE enabled = 1 AND next_fire_ms IS NOT NULL",
            "CREATE TABLE IF NOT EXISTS webhook_deliveries",
        ] {
            assert!(
                joined.contains(required),
                "CONTROL_DO_DDL missing required fragment: {required}"
            );
        }
    }
}
