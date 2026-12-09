//! Adopted Model Gateway marks in `operational.db` (ADR 0002, ADR 0003 §5).
//!
//! The Model Gateway (`bin/kata-gateway` or `cloudflare/gateway/`) journals each
//! upstream model call as an irreversible mark `(gateway_generation, mark_seq)`
//! before forwarding the first byte upstream. When `kata-control` closes a slice
//! at attempt settlement (`POST /control/v1/slices/{id}/revoke` -> `SliceClosed`),
//! it adopts those marks durably into `operational.db` via
//! [`OperationalDb::adopt_gateway_marks`].
//!
//! # Invariants enforced
//!
//! * **Idempotent by `(gateway_generation, mark_seq)`:** re-delivering the exact
//!   same mark is a clean no-op; attempting to overwrite an already-adopted mark
//!   with a different attempt or terminal is refused (`Internal`).
//! * **Referential attribution:** `execution_id` is resolved from the `attempts`
//!   row inside the writer transaction, never trusted from the caller.
//! * **Closed terminal vocabulary:** `completed | rejected | not_forwarded | unknown`,
//!   enforced by both Rust enums and SQLite `CHECK` constraints.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

use super::OperationalDb;

/// SQL column tuple `(input, output, cache_read, cache_creation, cost_micros)` for `Completed` marks.
pub type MarkUsageSqlColumns = (
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

/// Closed terminal classification of an adopted Model Gateway mark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdoptedMarkTerminal {
    /// Upstream answered with authoritative token usage.
    Completed {
        /// Prompt + cache tokens counted by the gateway.
        input_tokens: u64,
        /// Completion tokens counted by the gateway.
        output_tokens: u64,
        /// Prompt-cache read tokens subset of input tokens.
        cache_read_tokens: u64,
        /// Prompt-cache creation tokens subset of input tokens.
        cache_creation_tokens: u64,
        /// Optional gateway-computed cost in micro-USD.
        cost_micros: Option<u64>,
        /// Whether any model output was delivered toward the node.
        delivered: bool,
    },
    /// Upstream refused cleanly before processing (`4xx` not-billed codes).
    Rejected {
        /// Whether any model output was delivered toward the node (always `false`).
        delivered: bool,
    },
    /// Gateway refused before forwarding upstream (`bound_exhausted`, `node_revoked`, etc.).
    NotForwarded,
    /// Outcome is unknown (stream cut, 5xx, gateway restart) — charged as unknown, never zero.
    Unknown {
        /// Machine-readable reason (`gateway_lost`, `stream_cut`, `upstream_5xx`, etc.).
        reason: String,
        /// Whether any model output may have reached the node.
        delivered: bool,
    },
}

impl AdoptedMarkTerminal {
    /// Canonical SQLite `terminal_kind` spelling.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Completed { .. } => "completed",
            Self::Rejected { .. } => "rejected",
            Self::NotForwarded => "not_forwarded",
            Self::Unknown { .. } => "unknown",
        }
    }

    /// Whether any model output reached (or may have reached) the node.
    #[must_use]
    pub const fn delivered(&self) -> bool {
        match self {
            Self::Completed { delivered, .. }
            | Self::Rejected { delivered }
            | Self::Unknown { delivered, .. } => *delivered,
            Self::NotForwarded => false,
        }
    }

    /// `(input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, cost_micros)` for `Completed` marks.
    #[must_use]
    pub const fn usage_fields(&self) -> MarkUsageSqlColumns {
        match self {
            Self::Completed {
                input_tokens,
                output_tokens,
                cache_read_tokens,
                cache_creation_tokens,
                cost_micros,
                ..
            } => (
                Some((*input_tokens).cast_signed()),
                Some((*output_tokens).cast_signed()),
                Some((*cache_read_tokens).cast_signed()),
                Some((*cache_creation_tokens).cast_signed()),
                match cost_micros {
                    Some(c) => Some((*c).cast_signed()),
                    None => None,
                },
            ),
            _ => (None, None, None, None, None),
        }
    }

    /// Optional unknown reason for `Unknown` marks.
    #[must_use]
    pub fn unknown_reason(&self) -> Option<&str> {
        match self {
            Self::Unknown { reason, .. } => Some(reason.as_str()),
            _ => None,
        }
    }
}

/// One Model Gateway mark submitted for durable adoption into `operational.db`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAdoptedGatewayMark {
    /// Stable gateway identifier scoping `(gateway_generation, mark_seq)`.
    pub gateway_id: String,
    /// Monotonic gateway generation counter.
    pub gateway_generation: u64,
    /// Monotonic mark sequence within `(gateway_id, gateway_generation)`.
    pub mark_seq: u64,
    /// Slice identifier under which this mark was issued.
    pub slice_id: String,
    /// Declared model identifier.
    pub model: String,
    /// Canonical protocol spelling (`anthropic_messages`, `open_ai_responses`, etc.).
    pub protocol: String,
    /// Unix timestamp (ms) when the gateway opened the mark before forwarding.
    pub opened_at_ms: u64,
    /// Optional unix timestamp (ms) when the mark reached its terminal state.
    pub closed_at_ms: Option<u64>,
    /// Closed terminal verdict of the mark.
    pub terminal: AdoptedMarkTerminal,
}

/// Durable adopted gateway mark row read back from `operational.db`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedGatewayMarkRecord {
    /// Auto-assigned monotonic adoption sequence in `operational.db`.
    pub seq: i64,
    /// Owning execution ULID.
    pub execution_id: Ulid,
    /// Owning attempt ULID.
    pub attempt_id: Ulid,
    /// Slice identifier.
    pub slice_id: String,
    /// Stable gateway identifier.
    pub gateway_id: String,
    /// Gateway generation counter.
    pub gateway_generation: u64,
    /// Mark sequence within `(gateway_id, gateway_generation)`.
    pub mark_seq: u64,
    /// Model identifier.
    pub model: String,
    /// Protocol identifier.
    pub protocol: String,
    /// Unix timestamp (ms) when the mark opened.
    pub opened_at_ms: u64,
    /// Optional unix timestamp (ms) when the mark closed.
    pub closed_at_ms: Option<u64>,
    /// Terminal verdict of the mark.
    pub terminal: AdoptedMarkTerminal,
    /// Unix timestamp (ms) when `kata-control` durably adopted this row.
    pub adopted_at_ms: u64,
}

/// Summary returned by [`OperationalDb::adopt_gateway_marks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayMarkAdoptionSummary {
    /// Number of newly inserted marks in this transaction.
    pub inserted: usize,
    /// Number of marks already present identically (idempotent redelivery).
    pub already_present: usize,
    /// Total adopted marks recorded for this attempt after commit.
    pub total_attempt_marks: usize,
    /// `true` if any adopted mark for this attempt delivered output toward the node.
    pub any_delivered: bool,
    /// `true` if any adopted mark for this attempt ended `Unknown`.
    pub any_unknown: bool,
    /// Sum of `Completed` input tokens across this attempt's adopted marks.
    pub total_input_tokens: u64,
    /// Sum of `Completed` output tokens across this attempt's adopted marks.
    pub total_output_tokens: u64,
}

type ExistingGatewayMarkRow = (
    Vec<u8>,
    String,
    String,
    i64,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

pub(super) fn adopt_gateway_marks_in_tx(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: Ulid,
    marks: &[NewAdoptedGatewayMark],
    now_ms: i64,
) -> KataResult<GatewayMarkAdoptionSummary> {
    let execution_bytes: Vec<u8> = tx
        .query_row(
            "SELECT execution_id FROM attempts WHERE attempt_id = ?1",
            [attempt_id.to_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| {
            KataError::Storage(format!(
                "lookup attempt {attempt_id} for gateway marks: {e}"
            ))
        })?
        .ok_or_else(|| {
            KataError::Validation(format!(
                "cannot adopt gateway marks for unknown attempt {attempt_id}"
            ))
        })?;

    let mut inserted = 0usize;
    let mut already_present = 0usize;
    for mark in marks {
        if mark.slice_id.trim().is_empty()
            || mark.model.trim().is_empty()
            || mark.protocol.trim().is_empty()
        {
            return Err(KataError::Validation(
                "adopted gateway mark requires non-empty slice_id, model, and protocol".to_owned(),
            ));
        }
        let gen_i64 = i64::try_from(mark.gateway_generation).map_err(|_| {
            KataError::Validation("gateway_generation exceeds i64 range".to_owned())
        })?;
        let seq_i64 = i64::try_from(mark.mark_seq)
            .map_err(|_| KataError::Validation("mark_seq exceeds i64 range".to_owned()))?;
        let opened_i64 = i64::try_from(mark.opened_at_ms).unwrap_or(i64::MAX);
        let closed_i64 = mark
            .closed_at_ms
            .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX));
        let kind = mark.terminal.kind_str();
        let delivered = i64::from(mark.terminal.delivered());
        let (in_tok, out_tok, cache_read_tok, cache_create_tok, cost_micros) =
            mark.terminal.usage_fields();
        let unknown_reason = mark.terminal.unknown_reason();

        let existing: Option<ExistingGatewayMarkRow> = tx
            .query_row(
                "SELECT attempt_id, slice_id, terminal_kind, delivered, \
                        input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, \
                        cost_micros, unknown_reason \
                 FROM adopted_gateway_marks \
                 WHERE gateway_id = ?1 AND gateway_generation = ?2 AND mark_seq = ?3",
                params![mark.gateway_id, gen_i64, seq_i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| {
                KataError::Storage(format!(
                    "query existing gateway mark ({}, {}, {}): {e}",
                    mark.gateway_id, mark.gateway_generation, mark.mark_seq
                ))
            })?;

        if let Some((
            ex_attempt,
            ex_slice,
            ex_kind,
            ex_delivered,
            ex_in,
            ex_out,
            ex_cache_read,
            ex_cache_create,
            ex_cost,
            ex_reason,
        )) = existing
        {
            if ex_attempt.as_slice() == attempt_id.to_bytes().as_slice()
                && ex_slice == mark.slice_id
                && ex_kind == kind
                && ex_delivered == delivered
                && ex_in == in_tok
                && ex_out == out_tok
                && ex_cache_read == cache_read_tok
                && ex_cache_create == cache_create_tok
                && ex_cost == cost_micros
                && ex_reason.as_deref() == unknown_reason
            {
                already_present += 1;
                continue;
            }
            return Err(KataError::Internal(format!(
                "gateway_mark_conflict: mark ({}, {}, {}) already adopted with different \
                 attempt or terminal (existing kind={ex_kind}, new kind={kind})",
                mark.gateway_id, mark.gateway_generation, mark.mark_seq
            )));
        }

        tx.execute(
            "INSERT INTO adopted_gateway_marks (
                execution_id, attempt_id, slice_id, gateway_id, gateway_generation, mark_seq,
                model, protocol, opened_at_ms, closed_at_ms, terminal_kind, delivered,
                input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens,
                cost_micros, unknown_reason, adopted_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                execution_bytes.as_slice(),
                attempt_id.to_bytes().as_slice(),
                mark.slice_id,
                mark.gateway_id,
                gen_i64,
                seq_i64,
                mark.model,
                mark.protocol,
                opened_i64,
                closed_i64,
                kind,
                delivered,
                in_tok,
                out_tok,
                cache_read_tok,
                cache_create_tok,
                cost_micros,
                unknown_reason,
                now_ms,
            ],
        )
        .map_err(|e| {
            KataError::Storage(format!(
                "insert adopted_gateway_marks ({}, {}, {}): {e}",
                mark.gateway_id, mark.gateway_generation, mark.mark_seq
            ))
        })?;
        inserted += 1;
    }

    let (total_attempt_marks, any_delivered, any_unknown, total_in, total_out): (
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = tx
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(MAX(delivered), 0),
                    COALESCE(MAX(CASE WHEN terminal_kind = 'unknown' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(COALESCE(input_tokens, 0)), 0),
                    COALESCE(SUM(COALESCE(output_tokens, 0)), 0)
             FROM adopted_gateway_marks
             WHERE attempt_id = ?1",
            [attempt_id.to_bytes().as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|e| {
            KataError::Storage(format!("summarize gateway marks for {attempt_id}: {e}"))
        })?;

    Ok(GatewayMarkAdoptionSummary {
        inserted,
        already_present,
        total_attempt_marks: usize::try_from(total_attempt_marks).unwrap_or(0),
        any_delivered: any_delivered != 0,
        any_unknown: any_unknown != 0,
        total_input_tokens: u64::try_from(total_in).unwrap_or(0),
        total_output_tokens: u64::try_from(total_out).unwrap_or(0),
    })
}

impl OperationalDb {
    /// Durably adopt a batch of closed Model Gateway marks for `attempt_id`
    /// in a single writer transaction.
    ///
    /// Idempotent by `(gateway_generation, mark_seq)`: re-adopting an identical
    /// mark is a no-op; re-adopting a mark with a conflicting attempt or
    /// terminal fails closed and rolls back the whole batch.
    pub fn adopt_gateway_marks(
        &self,
        attempt_id: Ulid,
        marks: &[NewAdoptedGatewayMark],
    ) -> KataResult<GatewayMarkAdoptionSummary> {
        let now_ms = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(i64::MAX);
        self.in_writer_txn(|tx| adopt_gateway_marks_in_tx(tx, attempt_id, marks, now_ms))
    }

    /// List every adopted Model Gateway mark recorded for `attempt_id`, ordered by `seq`.
    pub fn adopted_gateway_marks(
        &self,
        attempt_id: Ulid,
    ) -> KataResult<Vec<AdoptedGatewayMarkRecord>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, execution_id, attempt_id, slice_id, gateway_id, gateway_generation,
                            mark_seq, model, protocol, opened_at_ms, closed_at_ms, terminal_kind,
                            delivered, input_tokens, output_tokens, cache_read_tokens,
                            cache_creation_tokens, cost_micros, unknown_reason, adopted_at_ms
                     FROM adopted_gateway_marks
                     WHERE attempt_id = ?1
                     ORDER BY seq ASC",
                )
                .map_err(|e| KataError::Storage(format!("prepare adopted_gateway_marks: {e}")))?;
            let rows = stmt
                .query_map([attempt_id.to_bytes().as_slice()], decode_gateway_mark_row)
                .map_err(|e| KataError::Storage(format!("query adopted_gateway_marks: {e}")))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| {
                    KataError::Storage(format!("decode adopted_gateway_marks row: {e}"))
                })?);
            }
            Ok(out)
        })
    }
}

fn decode_gateway_mark_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AdoptedGatewayMarkRecord> {
    let seq: i64 = row.get(0)?;
    let exec_bytes: Vec<u8> = row.get(1)?;
    let att_bytes: Vec<u8> = row.get(2)?;
    let execution_id = Ulid::from_bytes(exec_bytes.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(1, "execution_id".into(), rusqlite::types::Type::Blob)
    })?);
    let attempt_id = Ulid::from_bytes(att_bytes.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "attempt_id".into(), rusqlite::types::Type::Blob)
    })?);
    let slice_id: String = row.get(3)?;
    let gateway_id: String = row.get(4)?;
    let gateway_generation = u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0);
    let mark_seq = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
    let model: String = row.get(7)?;
    let protocol: String = row.get(8)?;
    let opened_at_ms = u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0);
    let closed_at_ms = row
        .get::<_, Option<i64>>(10)?
        .map(|v| u64::try_from(v).unwrap_or(0));
    let terminal_kind: String = row.get(11)?;
    let delivered = row.get::<_, i64>(12)? != 0;
    let input_tokens: Option<i64> = row.get(13)?;
    let output_tokens: Option<i64> = row.get(14)?;
    let cache_read_tokens: Option<i64> = row.get(15)?;
    let cache_creation_tokens: Option<i64> = row.get(16)?;
    let cost_micros: Option<i64> = row.get(17)?;
    let unknown_reason: Option<String> = row.get(18)?;
    let adopted_at_ms = u64::try_from(row.get::<_, i64>(19)?).unwrap_or(0);

    let terminal = match terminal_kind.as_str() {
        "completed" => AdoptedMarkTerminal::Completed {
            input_tokens: u64::try_from(input_tokens.unwrap_or(0)).unwrap_or(0),
            output_tokens: u64::try_from(output_tokens.unwrap_or(0)).unwrap_or(0),
            cache_read_tokens: u64::try_from(cache_read_tokens.unwrap_or(0)).unwrap_or(0),
            cache_creation_tokens: u64::try_from(cache_creation_tokens.unwrap_or(0)).unwrap_or(0),
            cost_micros: cost_micros.map(|v| u64::try_from(v).unwrap_or(0)),
            delivered,
        },
        "rejected" => AdoptedMarkTerminal::Rejected { delivered },
        "not_forwarded" => AdoptedMarkTerminal::NotForwarded,
        "unknown" => AdoptedMarkTerminal::Unknown {
            reason: unknown_reason.unwrap_or_default(),
            delivered,
        },
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                11,
                rusqlite::types::Type::Text,
                format!("unknown terminal_kind {other:?}").into(),
            ));
        }
    };

    Ok(AdoptedGatewayMarkRecord {
        seq,
        execution_id,
        attempt_id,
        slice_id,
        gateway_id,
        gateway_generation,
        mark_seq,
        model,
        protocol,
        opened_at_ms,
        closed_at_ms,
        terminal,
        adopted_at_ms,
    })
}
