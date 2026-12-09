//! Durable Model Gateway slice lifecycle and bounded-scope escrow ledger in
//! `operational.db` (ADR 0003 §5, `SliceBudget.tla`).
//!
//! Every gateway-backed agent attempt mints one durable `gateway_slices` row
//! joined to all enclosing bounded scopes (`exec:<id>`, `stage:<id>:<stage>`,
//! `loop:<id>:<path>`) in `gateway_budget_scopes` / `gateway_slice_scopes`.
//!
//! Invariants enforced inside single SQLite writer transactions:
//! * **Bounded-scope escrow (`SliceBudget.tla::BudgetNeverExceeded`):**
//!   `tokens_spent + tokens_escrowed <= token_limit` and
//!   `cost_spent_micros + cost_escrowed_micros <= cost_limit_micros` for every
//!   bounded scope, across arbitrary concurrent sibling slices.
//! * **Freeze on unknown / unclosed / lost (`SliceBudget.tla::NoRefillWhenFrozen`):**
//!   any adopted `Unknown` mark, `unclosed` slice (past `G`), or `lost` slice
//!   (`AttemptFenced` on revoke) durably stamps `frozen_reason` on all enclosing
//!   scopes, refusing all subsequent slices and refills even across control-plane
//!   restarts.
//! * **Owed revokes (`SliceBudget.tla::NewSliceAfterOwedRevokes`):**
//!   `owed_gateway_slice_revokes()` lists every `revoking` or `unclosed` slice
//!   so `kata-control` resends `SliceRevoke` ahead of new slice grants and on
//!   periodic sweeps.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

use super::OperationalDb;
use super::gateway_mark::{
    GatewayMarkAdoptionSummary, NewAdoptedGatewayMark, adopt_gateway_marks_in_tx,
};

/// Durable status of a Model Gateway slice row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewaySliceStatus {
    /// Escrow debited locally, waiting for `POST /control/v1/slices` confirmation.
    PendingGrant,
    /// Confirmed open on the Model Gateway (`gateway_generation` recorded).
    Open,
    /// `kata-control` has initiated `SliceRevoke` pre-settlement.
    Revoking,
    /// Gateway answered `SliceClosed`; marks adopted and escrow reconciled.
    Closed,
    /// Gateway did not answer `SliceClosed` within `G`; scopes frozen, revoke still owed.
    Unclosed,
    /// Gateway answered `AttemptFenced` (data loss); scopes permanently frozen.
    Lost,
}

impl GatewaySliceStatus {
    /// Canonical SQLite CHECK spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingGrant => "pending_grant",
            Self::Open => "open",
            Self::Revoking => "revoking",
            Self::Closed => "closed",
            Self::Unclosed => "unclosed",
            Self::Lost => "lost",
        }
    }

    /// Parse SQLite column spelling.
    pub fn parse(raw: &str) -> KataResult<Self> {
        match raw {
            "pending_grant" => Ok(Self::PendingGrant),
            "open" => Ok(Self::Open),
            "revoking" => Ok(Self::Revoking),
            "closed" => Ok(Self::Closed),
            "unclosed" => Ok(Self::Unclosed),
            "lost" => Ok(Self::Lost),
            other => Err(KataError::Storage(format!(
                "unknown gateway_slices.status {other:?}"
            ))),
        }
    }
}

/// One durable row from `gateway_budget_scopes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayBudgetScopeRow {
    /// Owning execution for execution-scoped budgets (`exec:*`, `stage:*`,
    /// `loop:*`), or `None` for cross-execution principal spend-cap scopes
    /// (`principal:*`).
    pub execution_id: Option<Ulid>,
    pub scope_id: String,
    pub token_limit: Option<u64>,
    pub tokens_escrowed: u64,
    pub tokens_spent: u64,
    pub cost_limit_micros: Option<u64>,
    pub cost_escrowed_micros: u64,
    pub cost_spent_micros: u64,
    pub frozen_reason: Option<String>,
    pub frozen_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// One durable row from `gateway_slices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewaySliceRow {
    pub slice_id: String,
    pub execution_id: Ulid,
    pub attempt_id: Ulid,
    pub node_id: String,
    pub node_public_key_hex: String,
    pub node_incarnation: u64,
    pub gateway_id: String,
    pub gateway_generation: u64,
    pub protocol: String,
    pub login_mode: String,
    pub status: GatewaySliceStatus,
    pub grant_tokens: Option<u64>,
    pub grant_cost_micros: Option<u64>,
    pub spent_tokens: u64,
    pub spent_cost_micros: u64,
    pub has_unknown_usage: bool,
    pub refill_count: u64,
    pub deadline_unix_ms: i64,
    pub created_at_ms: i64,
    pub closed_at_ms: Option<i64>,
}

/// Declaration of one enclosing bounded scope attached to a gateway slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayScopeSpec {
    /// Stable scope key (`exec:<ulid>`, `stage:<ulid>:<stage>`,
    /// `loop:<ulid>:<path>`, or cross-execution `principal:<issued_for>`).
    pub scope_id: String,
    /// Optional total token ceiling across all slices in this scope.
    pub token_limit: Option<u64>,
    /// Optional total cost ceiling in micro-USD across all slices in this scope.
    pub cost_limit_micros: Option<u64>,
}

/// Input to [`OperationalDb::escrow_gateway_slice`].
#[derive(Clone, Debug)]
pub struct EscrowSliceRequest {
    pub slice_id: String,
    pub execution_id: Ulid,
    pub attempt_id: Ulid,
    pub node_id: String,
    pub node_public_key_hex: String,
    pub node_incarnation: u64,
    pub gateway_id: String,
    pub protocol: String,
    pub login_mode: String,
    pub scopes: Vec<GatewayScopeSpec>,
    /// Desired initial token chunk when any enclosing scope is token-bounded.
    pub desired_chunk_tokens: u64,
    /// Desired initial cost chunk (micro-USD) when any enclosing scope is cost-bounded.
    pub desired_chunk_cost_micros: u64,
    pub deadline_unix_ms: i64,
}

/// Decision returned by [`OperationalDb::escrow_gateway_slice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscrowSliceOutcome {
    /// Slice row inserted in `pending_grant` with initial escrowed chunk.
    Escrowed(Box<GatewaySliceRow>),
    /// An enclosing scope is durably frozen by an `Unknown` mark, `unclosed`, or `lost` slice.
    ScopeFrozen { scope_id: String, reason: String },
    /// An enclosing bounded scope has zero undebited remainder left.
    BoundExhausted {
        scope_id: String,
        siblings_hold_escrow: bool,
    },
}

/// Decision returned by [`OperationalDb::escrow_gateway_slice_refill`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefillEscrowOutcome {
    /// Escrow debited; caller must forward `POST /control/v1/slices/{id}/refill` to the gateway.
    Granted {
        added_tokens: u64,
        added_cost_micros: u64,
        /// Cumulative target `grant_tokens` for idempotent gateway refill retries.
        new_grant_tokens: Option<u64>,
        /// Cumulative target `grant_cost_micros` for idempotent gateway refill retries.
        new_grant_cost_micros: Option<u64>,
    },
    /// Undebited remainder is 0, but at least one sibling slice still holds escrowed budget.
    WaitForSibling { scope_id: String },
    /// Bounded scope is truly exhausted (remainder 0 and no sibling holds unspent escrow).
    Exhausted { scope_id: String, reason: String },
    /// Enclosing scope is frozen (`Unknown` mark, `unclosed`, or `lost` slice).
    Frozen { scope_id: String, reason: String },
    /// Slice does not exist, is no longer `open`, or belongs to another node/incarnation.
    Fenced { reason: String },
}

/// Summary returned by [`OperationalDb::complete_gateway_slice_close`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewaySliceCloseCommit {
    /// Adoption counts for the slice's marks.
    pub mark_summary: GatewayMarkAdoptionSummary,
    /// `true` if the slice had ALREADY transitioned to `unclosed` past `G`
    /// (meaning this late `SliceClosed` is evidence-only and must not alter
    /// the already-committed attempt verdict/charge).
    pub was_late_unclosed_close: bool,
    /// `true` if unspent escrowed tokens or cost were returned to at least one scope
    /// (caller should wake any sibling waiting on `WaitForSibling`).
    pub escrow_returned: bool,
}

fn now_unix_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(i64::MAX)
}

fn is_cross_execution_scope(scope_id: &str) -> bool {
    scope_id.starts_with("principal:")
}

fn decode_slice_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<KataResult<GatewaySliceRow>> {
    let slice_id: String = row.get(0)?;
    let exec_bytes: Vec<u8> = row.get(1)?;
    let att_bytes: Vec<u8> = row.get(2)?;
    let node_id: String = row.get(3)?;
    let node_public_key_hex: String = row.get(4)?;
    let node_incarnation: i64 = row.get(5)?;
    let gateway_id: String = row.get(6)?;
    let gateway_generation: i64 = row.get(7)?;
    let protocol: String = row.get(8)?;
    let login_mode: String = row.get(9)?;
    let status_raw: String = row.get(10)?;
    let grant_tokens: Option<i64> = row.get(11)?;
    let grant_cost_micros: Option<i64> = row.get(12)?;
    let spent_tokens: i64 = row.get(13)?;
    let spent_cost_micros: i64 = row.get(14)?;
    let has_unknown_usage: i64 = row.get(15)?;
    let refill_count: i64 = row.get(16)?;
    let deadline_unix_ms: i64 = row.get(17)?;
    let created_at_ms: i64 = row.get(18)?;
    let closed_at_ms: Option<i64> = row.get(19)?;

    let execution_id = match <[u8; 16]>::try_from(exec_bytes.as_slice()) {
        Ok(b) => Ulid::from_bytes(b),
        Err(_) => {
            return Ok(Err(KataError::Storage(
                "gateway_slices.execution_id is not 16 bytes".to_owned(),
            )));
        }
    };
    let attempt_id = match <[u8; 16]>::try_from(att_bytes.as_slice()) {
        Ok(b) => Ulid::from_bytes(b),
        Err(_) => {
            return Ok(Err(KataError::Storage(
                "gateway_slices.attempt_id is not 16 bytes".to_owned(),
            )));
        }
    };
    let status = match GatewaySliceStatus::parse(&status_raw) {
        Ok(s) => s,
        Err(err) => return Ok(Err(err)),
    };

    Ok(Ok(GatewaySliceRow {
        slice_id,
        execution_id,
        attempt_id,
        node_id,
        node_public_key_hex,
        node_incarnation: u64::try_from(node_incarnation).unwrap_or(0),
        gateway_id,
        gateway_generation: u64::try_from(gateway_generation).unwrap_or(0),
        protocol,
        login_mode,
        status,
        grant_tokens: grant_tokens.map(|v| u64::try_from(v).unwrap_or(0)),
        grant_cost_micros: grant_cost_micros.map(|v| u64::try_from(v).unwrap_or(0)),
        spent_tokens: u64::try_from(spent_tokens).unwrap_or(0),
        spent_cost_micros: u64::try_from(spent_cost_micros).unwrap_or(0),
        has_unknown_usage: has_unknown_usage != 0,
        refill_count: u64::try_from(refill_count).unwrap_or(0),
        deadline_unix_ms,
        created_at_ms,
        closed_at_ms,
    }))
}

const SLICE_SELECT_COLS: &str = "slice_id, execution_id, attempt_id, node_id, node_public_key_hex, \
    node_incarnation, gateway_id, gateway_generation, protocol, login_mode, status, grant_tokens, \
    grant_cost_micros, spent_tokens, spent_cost_micros, has_unknown_usage, refill_count, \
    deadline_unix_ms, created_at_ms, closed_at_ms";

type PendingSliceRow = (Option<i64>, Option<i64>, String);
type MismatchedGenSliceRow = (String, i64);
type RefillScopeRow = (
    String,
    Option<i64>,
    i64,
    i64,
    Option<i64>,
    i64,
    i64,
    Option<String>,
);

fn attempt_is_terminal_in_tx(
    tx: &rusqlite::Transaction<'_>,
    attempt_bytes: &[u8],
) -> KataResult<bool> {
    let state: Option<String> = tx
        .query_row(
            "SELECT p.state
               FROM attempts a
               JOIN attempt_projection p
                 ON p.execution_id = a.execution_id
                AND p.stage_id = a.stage_id
                AND p.attempt_ordinal = a.attempt_ordinal
              WHERE a.attempt_id = ?1",
            [attempt_bytes],
            |r| r.get(0),
        )
        .optional()
        .map_err(|err| KataError::Storage(format!("check attempt terminal state: {err}")))?;
    Ok(state
        .as_deref()
        .is_some_and(|s| super::ATTEMPT_TERMINAL_STATES.contains(&s)))
}

fn reconcile_gateway_generation_in_tx(
    tx: &rusqlite::Transaction<'_>,
    gateway_id: &str,
    observed_generation: u64,
    now: i64,
) -> KataResult<usize> {
    if observed_generation == 0 {
        return Ok(0);
    }
    let obs_i64 = i64::try_from(observed_generation).unwrap_or(i64::MAX);
    let mut stmt = tx
        .prepare(
            "SELECT slice_id, gateway_generation
               FROM gateway_slices
              WHERE gateway_id = ?1
                AND status IN ('open', 'revoking', 'unclosed')
                AND gateway_generation > 0
                AND gateway_generation <> ?2",
        )
        .map_err(|err| {
            KataError::Storage(format!("prepare reconcile_gateway_generation query: {err}"))
        })?;
    let rows: Vec<MismatchedGenSliceRow> = stmt
        .query_map(params![gateway_id, obs_i64], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|err| {
            KataError::Storage(format!("query mismatched gateway_generation slices: {err}"))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            KataError::Storage(format!(
                "decode mismatched gateway_generation slices: {err}"
            ))
        })?;
    drop(stmt);

    for (slice_id, old_gen) in &rows {
        let reason = format!(
            "gateway_generation_changed:{old_gen}->{observed_generation}:{gateway_id}:{slice_id}"
        );
        tx.execute(
            "UPDATE gateway_slices
                SET status = 'lost',
                    has_unknown_usage = 1,
                    closed_at_ms = COALESCE(closed_at_ms, ?1)
              WHERE slice_id = ?2
                AND status IN ('open', 'revoking', 'unclosed')",
            params![now, slice_id],
        )
        .map_err(|err| {
            KataError::Storage(format!(
                "mark generation-mismatched slice {slice_id} lost: {err}"
            ))
        })?;
        tx.execute(
            "UPDATE gateway_budget_scopes
                SET frozen_reason = COALESCE(frozen_reason, ?1),
                    frozen_at_ms = COALESCE(frozen_at_ms, ?2)
              WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
            params![reason, now, slice_id],
        )
        .map_err(|err| {
            KataError::Storage(format!(
                "freeze scopes for generation-mismatched slice {slice_id}: {err}"
            ))
        })?;
    }
    Ok(rows.len())
}

impl OperationalDb {
    /// Look up all durable gateway slices associated with `execution_id` in one
    /// query (avoids per-attempt N+1 queries on cockpit and compare endpoints).
    pub fn gateway_slices_for_execution(
        &self,
        execution_id: Ulid,
    ) -> KataResult<Vec<GatewaySliceRow>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE execution_id = ?1 ORDER BY rowid ASC"
                ))
                .map_err(|err| {
                    KataError::Storage(format!(
                        "prepare gateway_slices_for_execution {execution_id}: {err}"
                    ))
                })?;
            let rows = stmt
                .query_map([execution_id.to_bytes().as_slice()], decode_slice_row)
                .map_err(|err| {
                    KataError::Storage(format!(
                        "query gateway_slices_for_execution {execution_id}: {err}"
                    ))
                })?;
            let mut out = Vec::new();
            for row in rows {
                let decoded = row.map_err(|err| {
                    KataError::Storage(format!(
                        "read gateway_slices_for_execution {execution_id}: {err}"
                    ))
                })??;
                out.push(decoded);
            }
            Ok(out)
        })
    }

    /// Look up the durable gateway slice associated with `attempt_id`, if any.
    pub fn gateway_slice_for_attempt(
        &self,
        attempt_id: Ulid,
    ) -> KataResult<Option<GatewaySliceRow>> {
        self.with_read(|conn| {
            let row = conn
                .query_row(
                    &format!(
                        "SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE attempt_id = ?1"
                    ),
                    [attempt_id.to_bytes().as_slice()],
                    decode_slice_row,
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!(
                        "query gateway_slice_for_attempt {attempt_id}: {err}"
                    ))
                })?;
            row.transpose()
        })
    }

    /// Look up a durable gateway slice by `slice_id`.
    pub fn gateway_slice_by_id(&self, slice_id: &str) -> KataResult<Option<GatewaySliceRow>> {
        self.with_read(|conn| {
            let row = conn
                .query_row(
                    &format!("SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE slice_id = ?1"),
                    [slice_id],
                    decode_slice_row,
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("query gateway_slice_by_id {slice_id}: {err}"))
                })?;
            row.transpose()
        })
    }

    /// List all durable budget scopes enclosing `execution_id` (both
    /// execution-local scopes and any cross-execution `principal:*` scope
    /// attached to its slices).
    pub fn gateway_budget_scopes_for_execution(
        &self,
        execution_id: Ulid,
    ) -> KataResult<Vec<GatewayBudgetScopeRow>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT execution_id, scope_id, token_limit, tokens_escrowed, tokens_spent,
                            cost_limit_micros, cost_escrowed_micros, cost_spent_micros,
                            frozen_reason, frozen_at_ms, created_at_ms
                       FROM gateway_budget_scopes
                      WHERE execution_id = ?1
                         OR scope_id IN (
                             SELECT scope_id FROM gateway_slice_scopes WHERE execution_id = ?1
                         )
                      ORDER BY scope_id ASC",
                )
                .map_err(|err| {
                    KataError::Storage(format!("prepare gateway_budget_scopes query: {err}"))
                })?;
            let rows = stmt
                .query_map([execution_id.to_bytes().as_slice()], |row| {
                    let exec_bytes: Option<Vec<u8>> = row.get(0)?;
                    let exec = match exec_bytes {
                        Some(bytes) => Some(Ulid::from_bytes(bytes.try_into().map_err(|_| {
                            rusqlite::Error::InvalidColumnType(
                                0,
                                "execution_id".into(),
                                rusqlite::types::Type::Blob,
                            )
                        })?)),
                        None => None,
                    };
                    Ok(GatewayBudgetScopeRow {
                        execution_id: exec,
                        scope_id: row.get(1)?,
                        token_limit: row
                            .get::<_, Option<i64>>(2)?
                            .map(|v| u64::try_from(v).unwrap_or(0)),
                        tokens_escrowed: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                        tokens_spent: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                        cost_limit_micros: row
                            .get::<_, Option<i64>>(5)?
                            .map(|v| u64::try_from(v).unwrap_or(0)),
                        cost_escrowed_micros: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                        cost_spent_micros: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                        frozen_reason: row.get(8)?,
                        frozen_at_ms: row.get(9)?,
                        created_at_ms: row.get(10)?,
                    })
                })
                .map_err(|err| KataError::Storage(format!("query gateway_budget_scopes: {err}")))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|err| {
                    KataError::Storage(format!("decode gateway_budget_scopes row: {err}"))
                })?);
            }
            Ok(out)
        })
    }

    /// List all slices whose `SliceRevoke` has not yet been acknowledged by the
    /// Model Gateway (`status IN ('revoking', 'unclosed')`), ordered oldest first
    /// (`SliceBudget.tla::NewSliceAfterOwedRevokes`).
    pub fn owed_gateway_slice_revokes(&self) -> KataResult<Vec<GatewaySliceRow>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {SLICE_SELECT_COLS}
                       FROM gateway_slices
                      WHERE status IN ('revoking', 'unclosed')
                      ORDER BY created_at_ms ASC"
                ))
                .map_err(|err| {
                    KataError::Storage(format!("prepare owed_gateway_slice_revokes: {err}"))
                })?;
            let rows = stmt.query_map([], decode_slice_row).map_err(|err| {
                KataError::Storage(format!("query owed_gateway_slice_revokes: {err}"))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let inner = r.map_err(|err| {
                    KataError::Storage(format!("decode owed gateway slice row: {err}"))
                })?;
                out.push(inner?);
            }
            Ok(out)
        })
    }

    /// Whether any `open`, `revoking`, or `unclosed` slice on `gateway_id` is
    /// bound to a committed `gateway_generation > 0`.
    pub fn has_unsettled_gateway_slices_for_gateway(&self, gateway_id: &str) -> KataResult<bool> {
        self.with_read(|conn| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1
                       FROM gateway_slices
                      WHERE gateway_id = ?1
                        AND status IN ('open', 'revoking', 'unclosed')
                        AND gateway_generation > 0
                      LIMIT 1",
                    [gateway_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!(
                        "query has_unsettled_gateway_slices_for_gateway({gateway_id}): {err}"
                    ))
                })?;
            Ok(exists.is_some())
        })
    }

    /// Reconcile every unsettled slice (`open`, `revoking`, `unclosed`) on
    /// `gateway_id` whose recorded `gateway_generation > 0` differs from
    /// `observed_generation` (`SliceBudget.tla::GwLoseData`): marks each stale
    /// slice `lost` with `has_unknown_usage = 1` and permanently freezes all
    /// enclosing scopes while leaving other gateways' slices untouched.
    pub fn reconcile_gateway_generation(
        &self,
        gateway_id: &str,
        observed_generation: u64,
    ) -> KataResult<usize> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            reconcile_gateway_generation_in_tx(tx, gateway_id, observed_generation, now)
        })
    }

    /// Atomically register enclosing bounded scopes, verify none are frozen or
    /// exhausted, debit an initial escrow chunk, and insert a `pending_grant`
    /// row into `gateway_slices`.
    pub fn escrow_gateway_slice(&self, req: &EscrowSliceRequest) -> KataResult<EscrowSliceOutcome> {
        let now = now_unix_ms();
        let exec_bytes = req.execution_id.to_bytes();
        let att_bytes = req.attempt_id.to_bytes();
        let inc_i64 = i64::try_from(req.node_incarnation)
            .map_err(|_| KataError::Validation("node_incarnation exceeds i64 range".to_owned()))?;

        self.in_writer_txn(|tx| {
            if attempt_is_terminal_in_tx(tx, att_bytes.as_slice())? {
                return Err(KataError::Validation(format!(
                    "cannot escrow gateway slice {}: attempt {} is already terminal",
                    req.slice_id, req.attempt_id
                )));
            }
            // Upsert every enclosing scope declaration first. Cross-execution
            // principal scopes (`principal:*`) store `execution_id = NULL` and
            // tighten limits fail-closed on conflict so multiple executions by
            // one principal share one atomic escrow ceiling.
            for scope in &req.scopes {
                let tok_lim = scope
                    .token_limit
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
                let cost_lim = scope
                    .cost_limit_micros
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
                let scope_exec = if is_cross_execution_scope(&scope.scope_id) {
                    None
                } else {
                    Some(exec_bytes.as_slice())
                };
                tx.execute(
                    "INSERT INTO gateway_budget_scopes (
                         execution_id, scope_id, token_limit, cost_limit_micros, created_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(scope_id) DO UPDATE SET
                         token_limit = CASE
                             WHEN excluded.token_limit IS NULL THEN gateway_budget_scopes.token_limit
                             WHEN gateway_budget_scopes.token_limit IS NULL THEN excluded.token_limit
                             ELSE MIN(gateway_budget_scopes.token_limit, excluded.token_limit)
                         END,
                         cost_limit_micros = CASE
                             WHEN excluded.cost_limit_micros IS NULL THEN gateway_budget_scopes.cost_limit_micros
                             WHEN gateway_budget_scopes.cost_limit_micros IS NULL THEN excluded.cost_limit_micros
                             ELSE MIN(gateway_budget_scopes.cost_limit_micros, excluded.cost_limit_micros)
                         END",
                    params![scope_exec, &scope.scope_id, tok_lim, cost_lim, now],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "upsert gateway_budget_scopes {}: {err}",
                        scope.scope_id
                    ))
                })?;
            }

            let mut any_token_bound = false;
            let mut min_rem_tokens: u64 = u64::MAX;
            let mut any_cost_bound = false;
            let mut min_rem_cost: u64 = u64::MAX;

            for scope in &req.scopes {
                let (
                    token_limit,
                    tokens_escrowed,
                    tokens_spent,
                    cost_limit,
                    cost_escrowed,
                    cost_spent,
                    frozen_reason,
                ): (
                    Option<i64>,
                    i64,
                    i64,
                    Option<i64>,
                    i64,
                    i64,
                    Option<String>,
                ) = tx
                    .query_row(
                        "SELECT token_limit, tokens_escrowed, tokens_spent,
                                cost_limit_micros, cost_escrowed_micros, cost_spent_micros,
                                frozen_reason
                           FROM gateway_budget_scopes
                          WHERE scope_id = ?1",
                        [&scope.scope_id],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                                row.get(6)?,
                            ))
                        },
                    )
                    .map_err(|err| {
                        KataError::Storage(format!(
                            "read gateway_budget_scopes {}: {err}",
                            scope.scope_id
                        ))
                    })?;

                if let Some(reason) = frozen_reason {
                    return Ok(EscrowSliceOutcome::ScopeFrozen {
                        scope_id: scope.scope_id.clone(),
                        reason,
                    });
                }

                if let Some(lim) = token_limit {
                    any_token_bound = true;
                    let lim_u = u64::try_from(lim).unwrap_or(0);
                    let used = u64::try_from(tokens_spent)
                        .unwrap_or(0)
                        .saturating_add(u64::try_from(tokens_escrowed).unwrap_or(0));
                    let rem = lim_u.saturating_sub(used);
                    if rem == 0 {
                        return Ok(EscrowSliceOutcome::BoundExhausted {
                            scope_id: scope.scope_id.clone(),
                            siblings_hold_escrow: tokens_escrowed > 0,
                        });
                    }
                    min_rem_tokens = min_rem_tokens.min(rem);
                }

                if let Some(lim) = cost_limit {
                    any_cost_bound = true;
                    let lim_u = u64::try_from(lim).unwrap_or(0);
                    let used = u64::try_from(cost_spent)
                        .unwrap_or(0)
                        .saturating_add(u64::try_from(cost_escrowed).unwrap_or(0));
                    let rem = lim_u.saturating_sub(used);
                    if rem == 0 {
                        return Ok(EscrowSliceOutcome::BoundExhausted {
                            scope_id: scope.scope_id.clone(),
                            siblings_hold_escrow: cost_escrowed > 0,
                        });
                    }
                    min_rem_cost = min_rem_cost.min(rem);
                }
            }

            let grant_tokens = if any_token_bound {
                Some(min_rem_tokens.min(req.desired_chunk_tokens.max(1)))
            } else {
                None
            };
            let grant_cost_micros = if any_cost_bound {
                Some(min_rem_cost.min(req.desired_chunk_cost_micros.max(1)))
            } else {
                None
            };

            let grant_tokens_i64 = grant_tokens.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
            let grant_cost_i64 = grant_cost_micros.map(|v| i64::try_from(v).unwrap_or(i64::MAX));

            for scope in &req.scopes {
                let add_tok = grant_tokens_i64.unwrap_or(0);
                let add_cost = grant_cost_i64.unwrap_or(0);
                tx.execute(
                    "UPDATE gateway_budget_scopes
                        SET tokens_escrowed = tokens_escrowed + CASE WHEN token_limit IS NOT NULL THEN ?1 ELSE 0 END,
                            cost_escrowed_micros = cost_escrowed_micros + CASE WHEN cost_limit_micros IS NOT NULL THEN ?2 ELSE 0 END
                      WHERE scope_id = ?3",
                    params![add_tok, add_cost, &scope.scope_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "debit gateway scope escrow {}: {err}",
                        scope.scope_id
                    ))
                })?;
            }

            tx.execute(
                "INSERT INTO gateway_slices (
                     slice_id, execution_id, attempt_id, node_id, node_public_key_hex,
                     node_incarnation, gateway_id, gateway_generation, protocol, login_mode, status,
                     grant_tokens, grant_cost_micros, spent_tokens, spent_cost_micros,
                     has_unknown_usage, refill_count, deadline_unix_ms, created_at_ms, closed_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, 'pending_grant', ?10, ?11, 0, 0, 0, 0, ?12, ?13, NULL)",
                params![
                    &req.slice_id,
                    exec_bytes.as_slice(),
                    att_bytes.as_slice(),
                    &req.node_id,
                    &req.node_public_key_hex,
                    inc_i64,
                    &req.gateway_id,
                    &req.protocol,
                    &req.login_mode,
                    grant_tokens_i64,
                    grant_cost_i64,
                    req.deadline_unix_ms,
                    now,
                ],
            )
            .map_err(|err| {
                KataError::Storage(format!("insert gateway_slices {}: {err}", req.slice_id))
            })?;

            for scope in &req.scopes {
                tx.execute(
                    "INSERT INTO gateway_slice_scopes (slice_id, execution_id, scope_id)
                     VALUES (?1, ?2, ?3)",
                    params![&req.slice_id, exec_bytes.as_slice(), &scope.scope_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "insert gateway_slice_scopes ({}, {}): {err}",
                        req.slice_id, scope.scope_id
                    ))
                })?;
            }

            Ok(EscrowSliceOutcome::Escrowed(Box::new(GatewaySliceRow {
                slice_id: req.slice_id.clone(),
                execution_id: req.execution_id,
                attempt_id: req.attempt_id,
                node_id: req.node_id.clone(),
                node_public_key_hex: req.node_public_key_hex.clone(),
                node_incarnation: req.node_incarnation,
                gateway_id: req.gateway_id.clone(),
                gateway_generation: 0,
                protocol: req.protocol.clone(),
                login_mode: req.login_mode.clone(),
                status: GatewaySliceStatus::PendingGrant,
                grant_tokens,
                grant_cost_micros,
                spent_tokens: 0,
                spent_cost_micros: 0,
                has_unknown_usage: false,
                refill_count: 0,
                deadline_unix_ms: req.deadline_unix_ms,
                created_at_ms: now,
                closed_at_ms: None,
            })))
        })
    }

    /// Record that `POST /control/v1/slices` succeeded on `gateway_generation`,
    /// moving the slice from `pending_grant` -> `open`.
    ///
    /// Atomically reconciles any prior unsettled slices from an older
    /// `gateway_generation` (marking them `lost` and freezing their scopes)
    /// and returns `Ok(false)` if `slice_id` is no longer `pending_grant`, its
    /// attempt already committed terminal, or any enclosing scope became frozen.
    pub fn confirm_gateway_slice_open(
        &self,
        slice_id: &str,
        gateway_generation: u64,
    ) -> KataResult<bool> {
        let now = now_unix_ms();
        let gen_i64 = i64::try_from(gateway_generation).unwrap_or(i64::MAX);
        self.in_writer_txn(|tx| {
            let pending: Option<(Vec<u8>, String)> = tx
                .query_row(
                    "SELECT attempt_id, gateway_id
                       FROM gateway_slices
                      WHERE slice_id = ?1 AND status = 'pending_grant'",
                    [slice_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!(
                        "lookup pending slice {slice_id} for confirm_gateway_slice_open: {err}"
                    ))
                })?;
            let Some((att_bytes, gateway_id)) = pending else {
                return Ok(false);
            };
            reconcile_gateway_generation_in_tx(tx, &gateway_id, gateway_generation, now)?;
            if attempt_is_terminal_in_tx(tx, &att_bytes)? {
                return Ok(false);
            }
            let scope_frozen: Option<i64> = tx
                .query_row(
                    "SELECT 1
                       FROM gateway_budget_scopes s
                       JOIN gateway_slice_scopes j
                         ON j.scope_id = s.scope_id
                      WHERE j.slice_id = ?1 AND s.frozen_reason IS NOT NULL
                      LIMIT 1",
                    [slice_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!(
                        "check scope freeze on confirm_gateway_slice_open {slice_id}: {err}"
                    ))
                })?;
            if scope_frozen.is_some() {
                return Ok(false);
            }
            let updated = tx
                .execute(
                    "UPDATE gateway_slices
                        SET status = 'open', gateway_generation = ?1
                      WHERE slice_id = ?2 AND status = 'pending_grant'",
                    params![gen_i64, slice_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!("confirm_gateway_slice_open {slice_id}: {err}"))
                })?;
            Ok(updated == 1)
        })
    }

    /// Release escrowed budget and close a `pending_grant` slice whose
    /// `POST /control/v1/slices` was definitely refused before being admitted on
    /// the gateway. Returns `true` if escrow was released.
    pub fn abort_pending_gateway_slice(&self, slice_id: &str) -> KataResult<bool> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let row: Option<PendingSliceRow> = tx
                .query_row(
                    "SELECT grant_tokens, grant_cost_micros, status
                       FROM gateway_slices
                      WHERE slice_id = ?1",
                    [slice_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("query pending slice {slice_id}: {err}"))
                })?;
            let Some((grant_tokens, grant_cost, status)) = row else {
                return Ok(false);
            };
            if status != "pending_grant" {
                return Ok(false);
            }
            let release_tok = grant_tokens.unwrap_or(0);
            let release_cost = grant_cost.unwrap_or(0);
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET tokens_escrowed = MAX(0, tokens_escrowed - CASE WHEN token_limit IS NOT NULL THEN ?1 ELSE 0 END),
                        cost_escrowed_micros = MAX(0, cost_escrowed_micros - CASE WHEN cost_limit_micros IS NOT NULL THEN ?2 ELSE 0 END)
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                params![release_tok, release_cost, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("release aborted slice escrow {slice_id}: {err}"))
            })?;
            tx.execute(
                "UPDATE gateway_slices
                    SET status = 'closed', closed_at_ms = ?1
                  WHERE slice_id = ?2",
                params![now, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("close aborted pending slice {slice_id}: {err}"))
            })?;
            Ok(release_tok > 0 || release_cost > 0)
        })
    }

    /// Atomically escrow a refill chunk for an `open` slice belonging to
    /// `(node_id, node_incarnation)`.
    ///
    /// Enforces `SliceBudget.tla::NoRefillWhenFrozen` (refuses if any enclosing
    /// scope is frozen, has an `unclosed`/`lost` sibling slice, or has an
    /// adopted `Unknown` mark) and distinguishes `WaitForSibling` from terminal
    /// `Exhausted`.
    pub fn escrow_gateway_slice_refill(
        &self,
        slice_id: &str,
        node_id: &str,
        node_incarnation: u64,
        chunk_tokens: u64,
        chunk_cost_micros: u64,
    ) -> KataResult<RefillEscrowOutcome> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let slice_opt = tx
                .query_row(
                    &format!("SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE slice_id = ?1"),
                    [slice_id],
                    decode_slice_row,
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup gateway slice {slice_id} for refill: {err}"))
                })?;
            let Some(slice_res) = slice_opt else {
                return Ok(RefillEscrowOutcome::Fenced {
                    reason: format!("unknown slice {slice_id}"),
                });
            };
            let slice = slice_res?;
            if slice.node_id != node_id || slice.node_incarnation != node_incarnation {
                return Ok(RefillEscrowOutcome::Fenced {
                    reason: format!(
                        "slice {slice_id} belongs to ({}, inc={}), not ({node_id}, inc={node_incarnation})",
                        slice.node_id, slice.node_incarnation
                    ),
                });
            }
            if slice.status != GatewaySliceStatus::Open {
                return Ok(RefillEscrowOutcome::Fenced {
                    reason: format!(
                        "slice {slice_id} is {}, not open",
                        slice.status.as_str()
                    ),
                });
            }
            if slice.deadline_unix_ms <= now {
                return Ok(RefillEscrowOutcome::Fenced {
                    reason: format!("slice {slice_id} deadline elapsed"),
                });
            }

            let mut scope_stmt = tx
                .prepare(
                    "SELECT s.scope_id, s.token_limit, s.tokens_escrowed, s.tokens_spent,
                            s.cost_limit_micros, s.cost_escrowed_micros, s.cost_spent_micros,
                            s.frozen_reason
                       FROM gateway_budget_scopes s
                       JOIN gateway_slice_scopes j
                         ON j.scope_id = s.scope_id
                      WHERE j.slice_id = ?1
                      ORDER BY s.scope_id ASC",
                )
                .map_err(|err| KataError::Storage(format!("prepare refill scope query: {err}")))?;
            let scopes: Vec<RefillScopeRow> = scope_stmt
                .query_map([slice_id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })
                .map_err(|err| KataError::Storage(format!("query refill scopes: {err}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| KataError::Storage(format!("decode refill scopes: {err}")))?;
            drop(scope_stmt);

            if scopes.is_empty() {
                return Ok(RefillEscrowOutcome::Fenced {
                    reason: format!("slice {slice_id} has no enclosing bounded scopes to refill"),
                });
            }

            let mut any_token_bound = false;
            let mut min_rem_tokens: u64 = u64::MAX;
            let mut any_cost_bound = false;
            let mut min_rem_cost: u64 = u64::MAX;

            for (
                scope_id,
                token_limit,
                tokens_escrowed,
                tokens_spent,
                cost_limit,
                cost_escrowed,
                cost_spent,
                frozen_reason,
            ) in &scopes
            {
                if let Some(reason) = frozen_reason {
                    return Ok(RefillEscrowOutcome::Frozen {
                        scope_id: scope_id.clone(),
                        reason: reason.clone(),
                    });
                }
                // Check for any unclosed/lost sibling slice in this scope across all executions.
                let bad_sibling: Option<String> = tx
                    .query_row(
                        "SELECT gs.status
                           FROM gateway_slices gs
                           JOIN gateway_slice_scopes j ON j.slice_id = gs.slice_id
                          WHERE j.scope_id = ?1
                            AND gs.status IN ('unclosed', 'lost')
                          LIMIT 1",
                        [scope_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|err| {
                        KataError::Storage(format!("check bad siblings for {scope_id}: {err}"))
                    })?;
                if let Some(status) = bad_sibling {
                    return Ok(RefillEscrowOutcome::Frozen {
                        scope_id: scope_id.clone(),
                        reason: format!("sibling slice in scope {scope_id} is {status}"),
                    });
                }

                // Count whether OTHER active/revoking slices in this scope hold escrow.
                let sibling_escrowed_tokens: i64 = tx
                    .query_row(
                        "SELECT COALESCE(SUM(COALESCE(gs.grant_tokens, 0)), 0)
                           FROM gateway_slices gs
                           JOIN gateway_slice_scopes j ON j.slice_id = gs.slice_id
                          WHERE j.scope_id = ?1
                            AND gs.slice_id <> ?2
                            AND gs.status IN ('pending_grant', 'open', 'revoking')",
                        params![scope_id, slice_id],
                        |r| r.get(0),
                    )
                    .map_err(|err| {
                        KataError::Storage(format!("check sibling token escrow: {err}"))
                    })?;
                let sibling_escrowed_cost: i64 = tx
                    .query_row(
                        "SELECT COALESCE(SUM(COALESCE(gs.grant_cost_micros, 0)), 0)
                           FROM gateway_slices gs
                           JOIN gateway_slice_scopes j ON j.slice_id = gs.slice_id
                          WHERE j.scope_id = ?1
                            AND gs.slice_id <> ?2
                            AND gs.status IN ('pending_grant', 'open', 'revoking')",
                        params![scope_id, slice_id],
                        |r| r.get(0),
                    )
                    .map_err(|err| {
                        KataError::Storage(format!("check sibling cost escrow: {err}"))
                    })?;

                if let Some(lim) = token_limit {
                    any_token_bound = true;
                    let lim_u = u64::try_from(*lim).unwrap_or(0);
                    let used = u64::try_from(*tokens_spent)
                        .unwrap_or(0)
                        .saturating_add(u64::try_from(*tokens_escrowed).unwrap_or(0));
                    let rem = lim_u.saturating_sub(used);
                    if rem == 0 {
                        if sibling_escrowed_tokens > 0 {
                            return Ok(RefillEscrowOutcome::WaitForSibling {
                                scope_id: scope_id.clone(),
                            });
                        }
                        return Ok(RefillEscrowOutcome::Exhausted {
                            scope_id: scope_id.clone(),
                            reason: format!(
                                "scope {scope_id} token ceiling ({lim_u}) fully spent/escrowed"
                            ),
                        });
                    }
                    min_rem_tokens = min_rem_tokens.min(rem);
                }

                if let Some(lim) = cost_limit {
                    any_cost_bound = true;
                    let lim_u = u64::try_from(*lim).unwrap_or(0);
                    let used = u64::try_from(*cost_spent)
                        .unwrap_or(0)
                        .saturating_add(u64::try_from(*cost_escrowed).unwrap_or(0));
                    let rem = lim_u.saturating_sub(used);
                    if rem == 0 {
                        if sibling_escrowed_cost > 0 {
                            return Ok(RefillEscrowOutcome::WaitForSibling {
                                scope_id: scope_id.clone(),
                            });
                        }
                        return Ok(RefillEscrowOutcome::Exhausted {
                            scope_id: scope_id.clone(),
                            reason: format!(
                                "scope {scope_id} cost ceiling ({lim_u} micro-USD) fully spent/escrowed"
                            ),
                        });
                    }
                    min_rem_cost = min_rem_cost.min(rem);
                }
            }

            let added_tokens = if any_token_bound {
                min_rem_tokens.min(chunk_tokens.max(1))
            } else {
                0
            };
            let added_cost_micros = if any_cost_bound {
                min_rem_cost.min(chunk_cost_micros.max(1))
            } else {
                0
            };
            let add_tok_i64 = i64::try_from(added_tokens).unwrap_or(i64::MAX);
            let add_cost_i64 = i64::try_from(added_cost_micros).unwrap_or(i64::MAX);

            for (scope_id, token_limit, _, _, cost_limit, _, _, _) in &scopes {
                let dt = if token_limit.is_some() {
                    add_tok_i64
                } else {
                    0
                };
                let dc = if cost_limit.is_some() {
                    add_cost_i64
                } else {
                    0
                };
                tx.execute(
                    "UPDATE gateway_budget_scopes
                        SET tokens_escrowed = tokens_escrowed + ?1,
                            cost_escrowed_micros = cost_escrowed_micros + ?2
                      WHERE scope_id = ?3",
                    params![dt, dc, scope_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!("debit refill escrow for {scope_id}: {err}"))
                })?;
            }

            let new_grant_tokens = slice
                .grant_tokens
                .map(|g| g.saturating_add(added_tokens));
            let new_grant_cost_micros = slice
                .grant_cost_micros
                .map(|g| g.saturating_add(added_cost_micros));

            tx.execute(
                "UPDATE gateway_slices
                    SET grant_tokens = CASE WHEN grant_tokens IS NOT NULL THEN grant_tokens + ?1 ELSE grant_tokens END,
                        grant_cost_micros = CASE WHEN grant_cost_micros IS NOT NULL THEN grant_cost_micros + ?2 ELSE grant_cost_micros END,
                        refill_count = refill_count + 1
                  WHERE slice_id = ?3",
                params![add_tok_i64, add_cost_i64, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("increment gateway_slices grant for {slice_id}: {err}"))
            })?;

            Ok(RefillEscrowOutcome::Granted {
                added_tokens,
                added_cost_micros,
                new_grant_tokens,
                new_grant_cost_micros,
            })
        })
    }

    /// Reverse a locally escrowed refill chunk when the Model Gateway
    /// definitively refused the refill before committing (`InvalidRequest` or
    /// `InvalidSignature`). Returns `true` if escrow was returned to enclosing scopes.
    pub fn rollback_gateway_slice_refill(
        &self,
        slice_id: &str,
        added_tokens: u64,
        added_cost_micros: u64,
    ) -> KataResult<bool> {
        let sub_tok = i64::try_from(added_tokens).unwrap_or(i64::MAX);
        let sub_cost = i64::try_from(added_cost_micros).unwrap_or(i64::MAX);
        self.in_writer_txn(|tx| {
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM gateway_slices WHERE slice_id = ?1",
                    [slice_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup slice {slice_id} for refill rollback: {err}"))
                })?;
            let Some(status) = status else {
                return Ok(false);
            };
            if status != "open" {
                return Ok(false);
            }
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET tokens_escrowed = MAX(0, tokens_escrowed - CASE WHEN token_limit IS NOT NULL THEN ?1 ELSE 0 END),
                        cost_escrowed_micros = MAX(0, cost_escrowed_micros - CASE WHEN cost_limit_micros IS NOT NULL THEN ?2 ELSE 0 END)
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                params![sub_tok, sub_cost, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("rollback refill scope escrow {slice_id}: {err}"))
            })?;
            tx.execute(
                "UPDATE gateway_slices
                    SET grant_tokens = CASE WHEN grant_tokens IS NOT NULL THEN MAX(0, grant_tokens - ?1) ELSE grant_tokens END,
                        grant_cost_micros = CASE WHEN grant_cost_micros IS NOT NULL THEN MAX(0, grant_cost_micros - ?2) ELSE grant_cost_micros END,
                        refill_count = MAX(0, refill_count - 1)
                  WHERE slice_id = ?3",
                params![sub_tok, sub_cost, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("rollback gateway_slices grant {slice_id}: {err}"))
            })?;
            Ok(added_tokens > 0 || added_cost_micros > 0)
        })
    }

    /// Mark an attempt's slice as `revoking` (if currently `pending_grant` or
    /// `open`), returning the slice row (or `None` if this attempt has no
    /// gateway slice). Idempotent if already `revoking`, `unclosed`, `closed`,
    /// or `lost`.
    pub fn begin_gateway_slice_revoke(
        &self,
        attempt_id: Ulid,
    ) -> KataResult<Option<GatewaySliceRow>> {
        self.in_writer_txn(|tx| {
            let row_opt = tx
                .query_row(
                    &format!(
                        "SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE attempt_id = ?1"
                    ),
                    [attempt_id.to_bytes().as_slice()],
                    decode_slice_row,
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!(
                        "query gateway_slices for revoke ({attempt_id}): {err}"
                    ))
                })?;
            let Some(row_res) = row_opt else {
                return Ok(None);
            };
            let mut row = row_res?;
            if matches!(
                row.status,
                GatewaySliceStatus::PendingGrant | GatewaySliceStatus::Open
            ) {
                tx.execute(
                    "UPDATE gateway_slices
                        SET status = 'revoking'
                      WHERE slice_id = ?1",
                    [&row.slice_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "transition gateway_slices {} to revoking: {err}",
                        row.slice_id
                    ))
                })?;
                row.status = GatewaySliceStatus::Revoking;
            }
            Ok(Some(row))
        })
    }

    /// Atomically adopt all marks from a `SliceClosed` response, transition the
    /// slice to `closed`, reconcile escrowed vs spent budget across all
    /// enclosing scopes, and freeze enclosing scopes if `has_unknown_usage` is
    /// `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_gateway_slice_close(
        &self,
        attempt_id: Ulid,
        slice_id: &str,
        gateway_generation: u64,
        marks: &[NewAdoptedGatewayMark],
        total_tokens_used: u64,
        total_cost_micros_used: u64,
        has_unknown_usage: bool,
    ) -> KataResult<GatewaySliceCloseCommit> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let mark_summary = adopt_gateway_marks_in_tx(tx, attempt_id, marks, now)?;
            let slice_opt = tx
                .query_row(
                    &format!("SELECT {SLICE_SELECT_COLS} FROM gateway_slices WHERE slice_id = ?1"),
                    [slice_id],
                    decode_slice_row,
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup gateway slice {slice_id} on close: {err}"))
                })?;
            let slice = match slice_opt {
                Some(res) => res?,
                None => {
                    return Err(KataError::Validation(format!(
                        "cannot close unknown gateway slice {slice_id}"
                    )));
                }
            };
            if slice.attempt_id != attempt_id {
                return Err(KataError::Validation(format!(
                    "gateway slice {slice_id} belongs to attempt {}, not {attempt_id}",
                    slice.attempt_id
                )));
            }
            if matches!(
                slice.status,
                GatewaySliceStatus::Closed | GatewaySliceStatus::Lost
            ) {
                return Ok(GatewaySliceCloseCommit {
                    mark_summary,
                    was_late_unclosed_close: false,
                    escrow_returned: false,
                });
            }

            let was_late_unclosed_close = slice.status == GatewaySliceStatus::Unclosed;
            let effective_unknown = has_unknown_usage
                || mark_summary.any_unknown
                || (slice.has_unknown_usage && !was_late_unclosed_close);
            let release_tok = i64::try_from(slice.grant_tokens.unwrap_or(0)).unwrap_or(i64::MAX);
            let release_cost =
                i64::try_from(slice.grant_cost_micros.unwrap_or(0)).unwrap_or(i64::MAX);
            let spent_tok = i64::try_from(total_tokens_used).unwrap_or(i64::MAX);
            let spent_cost = i64::try_from(total_cost_micros_used).unwrap_or(i64::MAX);
            let gen_i64 = i64::try_from(gateway_generation).unwrap_or(i64::MAX);

            // Reconcile enclosing scopes (`SliceBudget.tla` L295): on clean close,
            // release the full escrowed grant and record spent (returning unspent
            // headroom). On unknown usage, NEVER return unspent escrow — release at
            // most `min(grant, spent)` so `spent + escrowed` never decreases.
            let release_tok_eff = if effective_unknown {
                release_tok.min(spent_tok)
            } else {
                release_tok
            };
            let release_cost_eff = if effective_unknown {
                release_cost.min(spent_cost)
            } else {
                release_cost
            };
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET tokens_escrowed = MAX(0, tokens_escrowed - CASE WHEN token_limit IS NOT NULL THEN ?1 ELSE 0 END),
                        tokens_spent = tokens_spent + CASE WHEN token_limit IS NOT NULL THEN ?2 ELSE 0 END,
                        cost_escrowed_micros = MAX(0, cost_escrowed_micros - CASE WHEN cost_limit_micros IS NOT NULL THEN ?3 ELSE 0 END),
                        cost_spent_micros = cost_spent_micros + CASE WHEN cost_limit_micros IS NOT NULL THEN ?4 ELSE 0 END
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?5)",
                params![
                    release_tok_eff,
                    spent_tok,
                    release_cost_eff,
                    spent_cost,
                    slice_id
                ],
            )
            .map_err(|err| {
                KataError::Storage(format!("reconcile gateway scope escrow for {slice_id}: {err}"))
            })?;

            if effective_unknown {
                tx.execute(
                    "UPDATE gateway_budget_scopes
                        SET frozen_reason = COALESCE(frozen_reason, ?1),
                            frozen_at_ms = COALESCE(frozen_at_ms, ?2)
                      WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                    params![
                        format!("unknown_gateway_usage:{slice_id}"),
                        now,
                        slice_id
                    ],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "freeze gateway scopes on unknown usage for {slice_id}: {err}"
                    ))
                })?;
            }

            tx.execute(
                "UPDATE gateway_slices
                    SET status = 'closed',
                        gateway_generation = CASE WHEN ?1 > 0 THEN ?1 ELSE gateway_generation END,
                        spent_tokens = ?2,
                        spent_cost_micros = ?3,
                        has_unknown_usage = ?4,
                        closed_at_ms = ?5
                  WHERE slice_id = ?6",
                params![
                    gen_i64,
                    spent_tok,
                    spent_cost,
                    i64::from(effective_unknown),
                    now,
                    slice_id
                ],
            )
            .map_err(|err| {
                KataError::Storage(format!("mark gateway_slices {slice_id} closed: {err}"))
            })?;

            // Exact `SliceBudget.tla::FrozenView` parity: if a slice that went
            // `unclosed` past `G` later delivers a clean `SliceClosed` with NO
            // unknown marks, clear `frozen_reason` on any enclosing scope that
            // has no remaining `unclosed`/`lost`/unknown-usage slice AND no
            // adopted `Unknown` gateway mark.
            if was_late_unclosed_close && !effective_unknown {
                tx.execute(
                    "UPDATE gateway_budget_scopes
                        SET frozen_reason = NULL,
                            frozen_at_ms = NULL
                      WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?1)
                        AND NOT EXISTS (
                            SELECT 1
                              FROM gateway_slices gs
                              JOIN gateway_slice_scopes j ON j.slice_id = gs.slice_id
                             WHERE j.scope_id = gateway_budget_scopes.scope_id
                               AND (gs.status IN ('unclosed', 'lost') OR gs.has_unknown_usage <> 0)
                        )
                        AND NOT EXISTS (
                            SELECT 1
                              FROM adopted_gateway_marks am
                              JOIN gateway_slices gs2 ON gs2.slice_id = am.slice_id
                              JOIN gateway_slice_scopes j2 ON j2.slice_id = gs2.slice_id
                             WHERE j2.scope_id = gateway_budget_scopes.scope_id
                               AND am.terminal_kind = 'unknown'
                        )",
                    [slice_id],
                )
                .map_err(|err| {
                    KataError::Storage(format!(
                        "unfreeze scopes on clean late close of {slice_id}: {err}"
                    ))
                })?;
            }

            let returned_tokens = slice
                .grant_tokens
                .is_some_and(|g| !effective_unknown && g > total_tokens_used);
            let returned_cost = slice
                .grant_cost_micros
                .is_some_and(|g| !effective_unknown && g > total_cost_micros_used);

            Ok(GatewaySliceCloseCommit {
                mark_summary,
                was_late_unclosed_close,
                escrow_returned: returned_tokens || returned_cost,
            })
        })
    }

    /// Mark a slice as `unclosed` when the Model Gateway fails to answer
    /// `SliceClosed` within `G`, freezing all enclosing scopes while keeping
    /// escrow locked until a late `SliceClosed` arrives.
    pub fn mark_gateway_slice_unclosed(&self, slice_id: &str, reason: &str) -> KataResult<()> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM gateway_slices WHERE slice_id = ?1",
                    [slice_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup slice {slice_id} for unclosed: {err}"))
                })?;
            if exists.is_none() {
                return Ok(());
            }
            tx.execute(
                "UPDATE gateway_slices
                    SET status = 'unclosed', has_unknown_usage = 1
                  WHERE slice_id = ?1 AND status IN ('pending_grant', 'open', 'revoking')",
                [slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("mark slice {slice_id} unclosed: {err}"))
            })?;
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET frozen_reason = COALESCE(frozen_reason, ?1),
                        frozen_at_ms = COALESCE(frozen_at_ms, ?2)
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                params![reason, now, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!(
                    "freeze scopes for unclosed slice {slice_id}: {err}"
                ))
            })?;
            Ok(())
        })
    }

    /// Mark a slice as `lost` when the Model Gateway answers `AttemptFenced`
    /// (gateway lost its journal / new generation), permanently freezing all
    /// enclosing scopes (`SliceBudget.tla::NoRefillWhenFrozen`).
    pub fn mark_gateway_slice_lost(&self, slice_id: &str, reason: &str) -> KataResult<()> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM gateway_slices WHERE slice_id = ?1",
                    [slice_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup slice {slice_id} for lost: {err}"))
                })?;
            if exists.is_none() {
                return Ok(());
            }
            tx.execute(
                "UPDATE gateway_slices
                    SET status = 'lost', has_unknown_usage = 1, closed_at_ms = COALESCE(closed_at_ms, ?1)
                  WHERE slice_id = ?2 AND status <> 'closed'",
                params![now, slice_id],
            )
            .map_err(|err| KataError::Storage(format!("mark slice {slice_id} lost: {err}")))?;
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET frozen_reason = COALESCE(frozen_reason, ?1),
                        frozen_at_ms = COALESCE(frozen_at_ms, ?2)
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                params![reason, now, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("freeze scopes for lost slice {slice_id}: {err}"))
            })?;
            Ok(())
        })
    }

    /// Freeze all enclosing scopes of `slice_id` with `reason` (e.g., when
    /// `refill_slice` returns `BoundUnprovableAfterUnknownUsage`).
    pub fn freeze_gateway_scopes_for_slice(&self, slice_id: &str, reason: &str) -> KataResult<()> {
        let now = now_unix_ms();
        self.in_writer_txn(|tx| {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM gateway_slices WHERE slice_id = ?1",
                    [slice_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("lookup slice {slice_id} to freeze scopes: {err}"))
                })?;
            if exists.is_none() {
                return Ok(());
            }
            tx.execute(
                "UPDATE gateway_slices
                    SET has_unknown_usage = 1
                  WHERE slice_id = ?1",
                [slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!(
                    "mark has_unknown_usage on slice {slice_id}: {err}"
                ))
            })?;
            tx.execute(
                "UPDATE gateway_budget_scopes
                    SET frozen_reason = COALESCE(frozen_reason, ?1),
                        frozen_at_ms = COALESCE(frozen_at_ms, ?2)
                  WHERE scope_id IN (SELECT scope_id FROM gateway_slice_scopes WHERE slice_id = ?3)",
                params![reason, now, slice_id],
            )
            .map_err(|err| {
                KataError::Storage(format!("freeze scopes for slice {slice_id}: {err}"))
            })?;
            Ok(())
        })
    }
}
