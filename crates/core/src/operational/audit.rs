//! Durable API authorization and mutation audit log in `operational.db`.
//!
//! Every mutating API request (`POST`/`PUT`/`DELETE`) and every authentication
//! or authorization refusal (`401`/`403`) on protected routes appends one
//! durable row to `api_audit_log`.
//!
//! # Invariants
//!
//! * **Bounded detail:** `detail` is truncated on a UTF-8 character boundary to
//!   at most [`MAX_API_AUDIT_DETAIL_BYTES`] (512) bytes before insertion so a
//!   noisy or adversarial error message cannot bloat `operational.db`.
//! * **No credential or body logging:** callers pass only route templates,
//!   principal labels, scope tiers, status codes, decisions, and short safe
//!   diagnostics — never raw bearer tokens or request bodies.

use std::fmt::Write as _;

use kata_types::error::{KataError, KataResult};
use rusqlite::{params, types::Value};
use serde::{Deserialize, Serialize};

use super::OperationalDb;

/// Maximum UTF-8 byte length persisted in `api_audit_log.detail`.
pub const MAX_API_AUDIT_DETAIL_BYTES: usize = 512;
/// Default page size returned by [`OperationalDb::query_api_audit_log`].
pub const DEFAULT_API_AUDIT_LIMIT: usize = 100;
/// Hard ceiling on page size returned by [`OperationalDb::query_api_audit_log`].
pub const MAX_API_AUDIT_LIMIT: usize = 500;

/// New audit event submitted for durable persistence in `api_audit_log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewApiAuditEntry {
    pub at_ms: i64,
    pub principal: String,
    pub scope: String,
    pub method: String,
    pub route_template: String,
    pub target_id: Option<String>,
    pub status_code: u16,
    pub decision: String,
    pub detail: String,
}

/// Durable audit row read back from `api_audit_log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAuditEntry {
    pub seq: i64,
    pub at_ms: i64,
    pub principal: String,
    pub scope: String,
    pub method: String,
    pub route_template: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub status_code: u16,
    pub decision: String,
    pub detail: String,
}

/// Filter parameters for [`OperationalDb::query_api_audit_log`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiAuditQuery {
    pub principal: Option<String>,
    pub method: Option<String>,
    pub since_ms: Option<i64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Truncate `input` to at most `max_bytes` UTF-8 bytes without splitting a codepoint.
#[must_use]
pub fn truncate_audit_detail(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

impl OperationalDb {
    /// Durably append one row to `api_audit_log` and return its assigned `seq`.
    pub fn append_api_audit_entry(&self, entry: &NewApiAuditEntry) -> KataResult<i64> {
        let detail = truncate_audit_detail(&entry.detail, MAX_API_AUDIT_DETAIL_BYTES);
        let status_i64 = i64::from(entry.status_code);
        self.in_writer_txn(|tx| {
            tx.execute(
                "INSERT INTO api_audit_log (
                     at_ms, principal, scope, method, route_template,
                     target_id, status_code, decision, detail
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    entry.at_ms,
                    entry.principal,
                    entry.scope,
                    entry.method,
                    entry.route_template,
                    entry.target_id,
                    status_i64,
                    entry.decision,
                    detail,
                ],
            )
            .map_err(|err| KataError::Storage(format!("insert api_audit_log: {err}")))?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// Query `api_audit_log` ordered newest-first (`at_ms DESC, seq DESC`).
    pub fn query_api_audit_log(&self, query: &ApiAuditQuery) -> KataResult<Vec<ApiAuditEntry>> {
        let limit = query
            .limit
            .unwrap_or(DEFAULT_API_AUDIT_LIMIT)
            .clamp(1, MAX_API_AUDIT_LIMIT);
        let offset = query.offset.unwrap_or(0);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let mut sql = String::from(
            "SELECT seq, at_ms, principal, scope, method, route_template,
                    target_id, status_code, decision, detail
               FROM api_audit_log
              WHERE 1 = 1",
        );
        let mut values: Vec<Value> = Vec::with_capacity(5);
        if let Some(principal) = query.principal.as_deref().filter(|s| !s.is_empty()) {
            values.push(Value::Text(principal.to_owned()));
            let _ = write!(sql, " AND principal = ?{}", values.len());
        }
        if let Some(method) = query.method.as_deref().filter(|s| !s.is_empty()) {
            values.push(Value::Text(method.to_ascii_uppercase()));
            let _ = write!(sql, " AND method = ?{}", values.len());
        }
        if let Some(since_ms) = query.since_ms {
            values.push(Value::Integer(since_ms));
            let _ = write!(sql, " AND at_ms >= ?{}", values.len());
        }
        values.push(Value::Integer(limit_i64));
        let limit_idx = values.len();
        values.push(Value::Integer(offset_i64));
        let offset_idx = values.len();
        let _ = write!(
            sql,
            " ORDER BY at_ms DESC, seq DESC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );

        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| KataError::Storage(format!("prepare query_api_audit_log: {err}")))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values.iter()), |row| {
                    let status_raw: i64 = row.get(7)?;
                    Ok(ApiAuditEntry {
                        seq: row.get(0)?,
                        at_ms: row.get(1)?,
                        principal: row.get(2)?,
                        scope: row.get(3)?,
                        method: row.get(4)?,
                        route_template: row.get(5)?,
                        target_id: row.get(6)?,
                        status_code: u16::try_from(status_raw).unwrap_or(500),
                        decision: row.get(8)?,
                        detail: row.get(9)?,
                    })
                })
                .map_err(|err| KataError::Storage(format!("query api_audit_log: {err}")))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|err| {
                    KataError::Storage(format!("decode api_audit_log row: {err}"))
                })?);
            }
            Ok(out)
        })
    }
}
