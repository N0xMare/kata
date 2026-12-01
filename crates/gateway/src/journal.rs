//! Durable SQLite gateway journal (`gateway.db`) enforcing ADR 0003 §5.
//!
//! # Key invariants
//!
//! * **Crash recovery on restart:** opening an existing `gateway.db` bumps
//!   `gateway_generation` and converts EVERY leftover `Open` mark into
//!   `Unknown { reason: "gateway_lost", delivered: true }` in one atomic
//!   transaction while preserving open slices.
//! * **Mark-before-forward:** [`GatewayJournal::admit_and_open_mark`] evaluates
//!   every slice, revocation, model, login-mode, protocol, deadline, unknown-usage,
//!   and cross-slice scope bound (M0 F2) and fsyncs the `Open` mark (`SYNCHRONOUS = FULL`)
//!   BEFORE the caller sends a single upstream byte.
//! * **Cross-slice scope enforcement (M0 F2):** bounded scopes sum known usage
//!   across EVERY slice sharing `scope_id`; a single slice's unspent grant never
//!   overrides a scope that a sibling slice already exhausted or poisoned with
//!   an `Unknown` mark.

use std::path::Path;

use kata_gateway_contract::{
    GatewayContractError, GatewayRefusalCode, LoginMode, MarkRecord, MarkTerminal, ModelProtocol,
    NodeRevocationSyncRequest, NodeRevocationSyncResponse, OAuthRefreshLockRequest,
    OAuthRefreshLockResponse, SliceClosedResponse, SliceGrantRequest, SliceGrantResponse,
    SliceRefillRequest,
};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension as _, params};

/// Durable SQLite `PRAGMA user_version` for `gateway.db`.
pub const GATEWAY_JOURNAL_SCHEMA_VERSION: i64 = 1;

/// Inputs checked by [`GatewayJournal::admit_and_open_mark`] before forwarding.
#[derive(Clone, Debug)]
pub struct OpenMarkRequest<'a> {
    /// Target slice ID.
    pub slice_id: &'a str,
    /// Attempt ID stamped by the node.
    pub attempt_id: &'a str,
    /// Authenticated Ed25519 verifying key hex of the calling node.
    pub node_public_key_hex: &'a str,
    /// Active node incarnation claimed by the calling node.
    pub node_incarnation: u64,
    /// Protocol implied by the target HTTP path (`/v1/responses`, `/v1/messages`, etc.).
    pub protocol: ModelProtocol,
    /// Optional login mode claimed by the node (must match slice if present).
    pub login_mode: Option<LoginMode>,
    /// Requested model ID extracted from the request JSON.
    pub model: &'a str,
    /// Current Unix timestamp in milliseconds.
    pub now_unix_ms: u64,
}

/// Thread-safe, fsync-durable SQLite journal for `kata-gateway`.
pub struct GatewayJournal {
    conn: Mutex<Connection>,
    gateway_generation: u64,
}

impl std::fmt::Debug for GatewayJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayJournal")
            .field("gateway_generation", &self.gateway_generation)
            .finish_non_exhaustive()
    }
}

impl GatewayJournal {
    /// Open or create a file-backed `gateway.db` (WAL + `SYNCHRONOUS = FULL`).
    ///
    /// On reopen, advances `gateway_generation` and converts any leftover `Open`
    /// marks from a previous crashed process into
    /// `Unknown { reason: "gateway_lost", delivered: true }`.
    pub fn open(path: impl AsRef<Path>, now_unix_ms: u64) -> Result<Self, GatewayContractError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                GatewayContractError::Unavailable(format!(
                    "create gateway journal dir {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(|err| {
            GatewayContractError::Unavailable(format!("open gateway db {}: {err}", path.display()))
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| GatewayContractError::Unavailable(format!("enable WAL: {err}")))?;
        Self::init_connection(conn, existed, now_unix_ms)
    }

    /// Open an in-memory `GatewayJournal` for unit tests.
    pub fn open_in_memory(now_unix_ms: u64) -> Result<Self, GatewayContractError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            GatewayContractError::Unavailable(format!("open in-memory gateway db: {err}"))
        })?;
        Self::init_connection(conn, false, now_unix_ms)
    }

    fn init_connection(
        mut conn: Connection,
        existed: bool,
        now_unix_ms: u64,
    ) -> Result<Self, GatewayContractError> {
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|err| GatewayContractError::Unavailable(format!("synchronous=FULL: {err}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| GatewayContractError::Unavailable(format!("foreign_keys=ON: {err}")))?;

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("read user_version: {err}"))
            })?;
        if existed && version != GATEWAY_JOURNAL_SCHEMA_VERSION {
            return Err(GatewayContractError::Unavailable(format!(
                "gateway.db schema version {version} != expected {GATEWAY_JOURNAL_SCHEMA_VERSION} \
                 — use a new empty data directory"
            )));
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS gateway_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                gateway_generation INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS slices (
                slice_id TEXT PRIMARY KEY,
                attempt_id TEXT NOT NULL,
                lease_epoch INTEGER NOT NULL,
                node_id TEXT NOT NULL,
                node_public_key_hex TEXT NOT NULL,
                node_incarnation INTEGER NOT NULL,
                node_generation INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                login_mode TEXT NOT NULL,
                allowed_models_json TEXT NOT NULL,
                deadline_unix_ms INTEGER NOT NULL,
                grant_tokens INTEGER,
                grant_cost_micros INTEGER,
                closed INTEGER NOT NULL DEFAULT 0,
                journaled_at_unix_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS slice_scopes (
                slice_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                max_tokens INTEGER,
                max_cost_micros INTEGER,
                PRIMARY KEY (slice_id, scope_id),
                FOREIGN KEY (slice_id) REFERENCES slices(slice_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_slice_scopes_scope_id ON slice_scopes(scope_id);
            CREATE TABLE IF NOT EXISTS marks (
                gateway_generation INTEGER NOT NULL,
                mark_seq INTEGER NOT NULL,
                slice_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                model TEXT NOT NULL,
                protocol TEXT NOT NULL,
                opened_at_unix_ms INTEGER NOT NULL,
                closed_at_unix_ms INTEGER,
                terminal_kind TEXT NOT NULL,
                terminal_json TEXT NOT NULL,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                cost_micros INTEGER NOT NULL DEFAULT 0,
                is_unknown INTEGER NOT NULL DEFAULT 0,
                delivered INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (gateway_generation, mark_seq)
            );
            CREATE INDEX IF NOT EXISTS idx_marks_slice_id ON marks(slice_id);
            CREATE TABLE IF NOT EXISTS revoked_nodes (
                node_public_key_hex TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                revoked_at_unix_ms INTEGER NOT NULL,
                mirrored_at_unix_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oauth_refresh_locks (
                provider TEXT PRIMARY KEY,
                holder_id TEXT NOT NULL,
                expires_at_unix_ms INTEGER NOT NULL
            );",
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("init gateway schema: {err}")))?;

        if version == 0 {
            conn.pragma_update(None, "user_version", GATEWAY_JOURNAL_SCHEMA_VERSION)
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("stamp user_version: {err}"))
                })?;
        }

        // Advance `gateway_generation` on every boot and convert any leftover
        // `Open` mark into `Unknown { reason: "gateway_lost", delivered: true }`.
        let tx = conn
            .transaction()
            .map_err(|err| GatewayContractError::Unavailable(format!("begin boot tx: {err}")))?;

        let prev_gen: Option<i64> = tx
            .query_row(
                "SELECT gateway_generation FROM gateway_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| GatewayContractError::Unavailable(format!("read generation: {err}")))?;
        let new_gen = prev_gen.unwrap_or(0) + 1;
        tx.execute(
            "INSERT INTO gateway_meta (id, gateway_generation) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET gateway_generation = excluded.gateway_generation",
            params![new_gen],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("update generation: {err}")))?;

        let lost_terminal = MarkTerminal::Unknown {
            reason: "gateway_lost".to_owned(),
            delivered: true,
        };
        let lost_json = serde_json::to_string(&lost_terminal)
            .map_err(|err| GatewayContractError::Unavailable(format!("encode lost mark: {err}")))?;
        tx.execute(
            "UPDATE marks
             SET terminal_kind = 'unknown',
                 terminal_json = ?1,
                 closed_at_unix_ms = ?2,
                 is_unknown = 1,
                 delivered = 1
             WHERE terminal_kind = 'open'",
            params![lost_json, i64::try_from(now_unix_ms).unwrap_or(i64::MAX)],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("settle open marks on restart: {err}"))
        })?;

        tx.commit()
            .map_err(|err| GatewayContractError::Unavailable(format!("commit boot tx: {err}")))?;

        Ok(Self {
            conn: Mutex::new(conn),
            gateway_generation: u64::try_from(new_gen).unwrap_or(1),
        })
    }

    /// Current monotonic gateway generation.
    #[must_use]
    pub const fn gateway_generation(&self) -> u64 {
        self.gateway_generation
    }

    /// Durably journal a new spend slice (`POST /control/v1/slices`).
    pub fn grant_slice(
        &self,
        req: &SliceGrantRequest,
        now_unix_ms: u64,
    ) -> Result<SliceGrantResponse, GatewayContractError> {
        if req.slice_id.trim().is_empty() || req.attempt_id.trim().is_empty() {
            return Err(refusal(
                GatewayRefusalCode::InvalidRequest,
                "slice_id and attempt_id must be non-empty",
                false,
            ));
        }
        let models_json = serde_json::to_string(&req.allowed_models).map_err(|err| {
            GatewayContractError::Unavailable(format!("encode allowed_models: {err}"))
        })?;

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin grant_slice: {err}"))
        })?;

        tx.execute(
            "INSERT INTO slices (
                slice_id, attempt_id, lease_epoch, node_id, node_public_key_hex,
                node_incarnation, node_generation, protocol, login_mode,
                allowed_models_json, deadline_unix_ms, grant_tokens,
                grant_cost_micros, closed, journaled_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14)",
            params![
                req.slice_id,
                req.attempt_id,
                i64::try_from(req.lease_epoch).unwrap_or(i64::MAX),
                req.node_id,
                req.node_public_key_hex.to_ascii_lowercase(),
                i64::try_from(req.node_incarnation).unwrap_or(i64::MAX),
                i64::try_from(req.node_generation).unwrap_or(i64::MAX),
                req.protocol.as_str(),
                req.login_mode.as_str(),
                models_json,
                i64::try_from(req.deadline_unix_ms).unwrap_or(i64::MAX),
                req.grant_tokens
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                req.grant_cost_micros
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                i64::try_from(now_unix_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("insert slice: {err}")))?;

        for scope in &req.scopes {
            tx.execute(
                "INSERT INTO slice_scopes (slice_id, scope_id, max_tokens, max_cost_micros)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    req.slice_id,
                    scope.scope_id,
                    scope
                        .max_tokens
                        .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                    scope
                        .max_cost_micros
                        .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                ],
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("insert scope: {err}")))?;
        }

        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit grant_slice: {err}"))
        })?;

        Ok(SliceGrantResponse {
            gateway_generation: self.gateway_generation,
            slice_id: req.slice_id.clone(),
            journaled_at_unix_ms: now_unix_ms,
        })
    }

    /// Add additional escrowed grant to an open slice (`POST /control/v1/slices/{id}/refill`).
    pub fn refill_slice(
        &self,
        slice_id: &str,
        req: &SliceRefillRequest,
    ) -> Result<(), GatewayContractError> {
        let conn = self.conn.lock();
        let updated = conn
            .execute(
                "UPDATE slices
                 SET grant_tokens = CASE WHEN grant_tokens IS NULL THEN NULL ELSE grant_tokens + ?1 END,
                     grant_cost_micros = CASE WHEN grant_cost_micros IS NULL THEN NULL ELSE grant_cost_micros + ?2 END
                 WHERE slice_id = ?3 AND closed = 0",
                params![
                    i64::try_from(req.add_tokens).unwrap_or(i64::MAX),
                    i64::try_from(req.add_cost_micros).unwrap_or(i64::MAX),
                    slice_id,
                ],
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("refill slice: {err}")))?;
        if updated == 0 {
            return Err(refusal(
                GatewayRefusalCode::AttemptFenced,
                format!("slice {slice_id:?} is unknown or already closed"),
                false,
            ));
        }
        Ok(())
    }

    /// Record a node revocation in the gateway mirror (`POST /control/v1/revocations`).
    pub fn record_node_revocation(
        &self,
        req: &NodeRevocationSyncRequest,
        now_unix_ms: u64,
    ) -> Result<NodeRevocationSyncResponse, GatewayContractError> {
        let key_hex = req.node_public_key_hex.to_ascii_lowercase();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO revoked_nodes (node_public_key_hex, node_id, revoked_at_unix_ms, mirrored_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_public_key_hex) DO UPDATE SET
                revoked_at_unix_ms = excluded.revoked_at_unix_ms,
                mirrored_at_unix_ms = excluded.mirrored_at_unix_ms",
            params![
                key_hex,
                req.node_id,
                i64::try_from(req.revoked_at_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(now_unix_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("record revocation: {err}")))?;

        Ok(NodeRevocationSyncResponse {
            node_id: req.node_id.clone(),
            node_public_key_hex: key_hex,
            gateway_generation: self.gateway_generation,
            mirrored_at_unix_ms: now_unix_ms,
        })
    }

    /// Whether `node_public_key_hex` is in the gateway's revocation mirror.
    pub fn is_node_revoked(&self, node_public_key_hex: &str) -> Result<bool, GatewayContractError> {
        let conn = self.conn.lock();
        let found: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_nodes WHERE node_public_key_hex = ?1)",
                params![node_public_key_hex.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("check revocation: {err}")))?;
        Ok(found != 0)
    }

    /// Enforce EVERY ADR 0003 §5 pre-forward check and atomically fsync an `Open`
    /// mark into `gateway.db` BEFORE any upstream request byte is sent.
    pub fn admit_and_open_mark(
        &self,
        req: &OpenMarkRequest<'_>,
    ) -> Result<(MarkRecord, LoginMode), GatewayContractError> {
        let key_hex = req.node_public_key_hex.to_ascii_lowercase();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin admit_and_open_mark: {err}"))
        })?;

        // Check 1: Node revocation mirror (immediate refusal).
        let revoked: i64 = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_nodes WHERE node_public_key_hex = ?1)",
                params![key_hex],
                |row| row.get(0),
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("check revoked: {err}")))?;
        if revoked != 0 {
            return Err(refusal(
                GatewayRefusalCode::NodeRevoked,
                format!("node key {key_hex} is revoked in gateway mirror"),
                false,
            ));
        }

        // Check 2: Slice exists, belongs to authenticated node at its incarnation & attempt, and is open.
        type SliceRow = (
            String,
            String,
            i64,
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
        );
        let row: Option<SliceRow> = tx
            .query_row(
                "SELECT attempt_id, node_public_key_hex, node_incarnation, protocol,
                        login_mode, allowed_models_json, deadline_unix_ms,
                        grant_tokens, grant_cost_micros, closed
                 FROM slices WHERE slice_id = ?1",
                params![req.slice_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()
            .map_err(|err| GatewayContractError::Unavailable(format!("select slice: {err}")))?;

        let Some((
            slice_attempt_id,
            slice_node_key,
            slice_incarnation,
            slice_protocol_raw,
            slice_login_raw,
            allowed_models_json,
            deadline_i64,
            grant_tokens,
            grant_cost_micros,
            closed,
        )) = row
        else {
            return Err(refusal(
                GatewayRefusalCode::AttemptFenced,
                format!("unknown slice {:?}", req.slice_id),
                false,
            ));
        };

        if closed != 0
            || slice_attempt_id != req.attempt_id
            || slice_node_key != key_hex
            || u64::try_from(slice_incarnation).unwrap_or(0) != req.node_incarnation
        {
            return Err(refusal(
                GatewayRefusalCode::AttemptFenced,
                format!(
                    "slice {:?} is closed or does not match (attempt={:?}, node={}, inc={})",
                    req.slice_id, req.attempt_id, key_hex, req.node_incarnation
                ),
                false,
            ));
        }

        // Check 3: Protocol, login mode, and model match the slice.
        let slice_protocol = ModelProtocol::parse_str(&slice_protocol_raw).ok_or_else(|| {
            GatewayContractError::Unavailable(format!("corrupt protocol {slice_protocol_raw:?}"))
        })?;
        if slice_protocol != req.protocol {
            return Err(refusal(
                GatewayRefusalCode::EndpointOutsideProtocol,
                format!(
                    "endpoint protocol {:?} does not match slice protocol {:?}",
                    req.protocol, slice_protocol
                ),
                false,
            ));
        }

        let slice_login_mode = LoginMode::parse_str(&slice_login_raw).ok_or_else(|| {
            GatewayContractError::Unavailable(format!("corrupt login_mode {slice_login_raw:?}"))
        })?;
        if let Some(requested_login) = req.login_mode
            && requested_login != slice_login_mode
        {
            return Err(refusal(
                GatewayRefusalCode::LoginModeMismatch,
                format!(
                    "requested login_mode {:?} != slice {:?}",
                    requested_login, slice_login_mode
                ),
                false,
            ));
        }

        let allowed_models: Vec<String> = serde_json::from_str(&allowed_models_json)
            .map_err(|err| GatewayContractError::Unavailable(format!("decode models: {err}")))?;
        if !allowed_models.iter().any(|m| m == req.model) {
            return Err(refusal(
                GatewayRefusalCode::ModelUndeclared,
                format!(
                    "model {:?} is not in slice {:?} allowed_models {:?}",
                    req.model, req.slice_id, allowed_models
                ),
                false,
            ));
        }

        // Check 4: Slice deadline has not passed.
        let deadline_unix_ms = u64::try_from(deadline_i64).unwrap_or(0);
        if req.now_unix_ms >= deadline_unix_ms {
            return Err(refusal(
                GatewayRefusalCode::DeadlinePassed,
                format!(
                    "slice {:?} deadline {deadline_unix_ms} passed at {}",
                    req.slice_id, req.now_unix_ms
                ),
                false,
            ));
        }

        // Check 5: Slice-level grant & unknown usage.
        let (slice_tokens_used, slice_cost_used, slice_has_unknown): (i64, i64, i64) = tx
            .query_row(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0),
                        COALESCE(SUM(cost_micros), 0),
                        COALESCE(MAX(is_unknown), 0)
                 FROM marks WHERE slice_id = ?1",
                params![req.slice_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("sum slice usage: {err}")))?;

        let slice_bounded = grant_tokens.is_some() || grant_cost_micros.is_some();
        if slice_bounded && slice_has_unknown != 0 {
            return Err(refusal(
                GatewayRefusalCode::BoundUnprovableAfterUnknownUsage,
                format!(
                    "slice {:?} has an Unknown mark; bounds are unprovable",
                    req.slice_id
                ),
                false,
            ));
        }
        if let Some(gt) = grant_tokens
            && slice_tokens_used >= gt
        {
            return Err(refusal(
                GatewayRefusalCode::BoundExhausted,
                format!(
                    "slice {:?} token grant exhausted ({slice_tokens_used} >= {gt})",
                    req.slice_id
                ),
                false,
            ));
        }
        if let Some(gc) = grant_cost_micros
            && slice_cost_used >= gc
        {
            return Err(refusal(
                GatewayRefusalCode::BoundExhausted,
                format!(
                    "slice {:?} cost grant exhausted ({slice_cost_used} >= {gc})",
                    req.slice_id
                ),
                false,
            ));
        }

        // Check 6 (ADR 0003 §5 M0 F2): Enclosing scopes summed across EVERY sibling slice.
        let mut scope_stmt = tx
            .prepare(
                "SELECT scope_id, max_tokens, max_cost_micros FROM slice_scopes WHERE slice_id = ?1",
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("prepare scopes: {err}")))?;
        let scopes: Vec<(String, Option<i64>, Option<i64>)> = scope_stmt
            .query_map(params![req.slice_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|err| GatewayContractError::Unavailable(format!("query scopes: {err}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| GatewayContractError::Unavailable(format!("collect scopes: {err}")))?;
        drop(scope_stmt);

        for (scope_id, max_tokens, max_cost_micros) in scopes {
            let (scope_tokens, scope_cost, scope_unknown): (i64, i64, i64) = tx
                .query_row(
                    "SELECT COALESCE(SUM(m.input_tokens + m.output_tokens), 0),
                            COALESCE(SUM(m.cost_micros), 0),
                            COALESCE(MAX(m.is_unknown), 0)
                     FROM marks m
                     INNER JOIN slice_scopes ss ON ss.slice_id = m.slice_id
                     WHERE ss.scope_id = ?1",
                    params![scope_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("sum scope usage: {err}"))
                })?;

            if scope_unknown != 0 {
                return Err(refusal(
                    GatewayRefusalCode::BoundUnprovableAfterUnknownUsage,
                    format!("enclosing scope {scope_id:?} contains an Unknown mark"),
                    false,
                ));
            }
            if let Some(mt) = max_tokens
                && scope_tokens >= mt
            {
                return Err(refusal(
                    GatewayRefusalCode::BoundExhausted,
                    format!(
                        "enclosing scope {scope_id:?} token bound exhausted across slices ({scope_tokens} >= {mt})"
                    ),
                    false,
                ));
            }
            if let Some(mc) = max_cost_micros
                && scope_cost >= mc
            {
                return Err(refusal(
                    GatewayRefusalCode::BoundExhausted,
                    format!(
                        "enclosing scope {scope_id:?} cost bound exhausted across slices ({scope_cost} >= {mc})"
                    ),
                    false,
                ));
            }
        }

        // All checks passed -> commit & fsync the `Open` mark BEFORE forwarding!
        let next_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(mark_seq), 0) + 1 FROM marks WHERE gateway_generation = ?1",
                params![i64::try_from(self.gateway_generation).unwrap_or(i64::MAX)],
                |r| r.get(0),
            )
            .map_err(|err| GatewayContractError::Unavailable(format!("next mark_seq: {err}")))?;

        let open_terminal = MarkTerminal::Open;
        let open_json = serde_json::to_string(&open_terminal)
            .map_err(|err| GatewayContractError::Unavailable(format!("encode Open mark: {err}")))?;
        tx.execute(
            "INSERT INTO marks (
                gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
                opened_at_unix_ms, closed_at_unix_ms, terminal_kind, terminal_json,
                input_tokens, output_tokens, cost_micros, is_unknown, delivered
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'open', ?8, 0, 0, 0, 0, 1)",
            params![
                i64::try_from(self.gateway_generation).unwrap_or(i64::MAX),
                next_seq,
                req.slice_id,
                req.attempt_id,
                req.model,
                req.protocol.as_str(),
                i64::try_from(req.now_unix_ms).unwrap_or(i64::MAX),
                open_json,
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("insert Open mark: {err}")))?;

        tx.commit()
            .map_err(|err| GatewayContractError::Unavailable(format!("commit Open mark: {err}")))?;

        Ok((
            MarkRecord {
                gateway_generation: self.gateway_generation,
                mark_seq: u64::try_from(next_seq).unwrap_or(1),
                slice_id: req.slice_id.to_owned(),
                attempt_id: req.attempt_id.to_owned(),
                model: req.model.to_owned(),
                protocol: req.protocol,
                opened_at_unix_ms: req.now_unix_ms,
                closed_at_unix_ms: None,
                terminal: open_terminal,
            },
            slice_login_mode,
        ))
    }

    /// Commit the final terminal state of an `Open` mark (`Completed`, `Rejected`,
    /// `NotForwarded`, or `Unknown`).
    pub fn close_mark(
        &self,
        gateway_generation: u64,
        mark_seq: u64,
        terminal: &MarkTerminal,
        now_unix_ms: u64,
    ) -> Result<(), GatewayContractError> {
        let (kind, input_tokens, output_tokens, cost_micros, is_unknown, delivered) = match terminal
        {
            MarkTerminal::Open => ("open", 0u64, 0u64, 0u64, 0i64, 1i64),
            MarkTerminal::Completed { usage, delivered } => (
                "completed",
                usage.input_tokens,
                usage.output_tokens,
                usage.cost_micros.unwrap_or(0),
                0,
                i64::from(*delivered),
            ),
            MarkTerminal::Rejected { .. } => ("rejected", 0, 0, 0, 0, 0),
            MarkTerminal::NotForwarded { .. } => ("not_forwarded", 0, 0, 0, 0, 0),
            MarkTerminal::Unknown { delivered, .. } => {
                ("unknown", 0, 0, 0, 1, i64::from(*delivered))
            }
        };
        let terminal_json = serde_json::to_string(terminal)
            .map_err(|err| GatewayContractError::Unavailable(format!("encode terminal: {err}")))?;

        let conn = self.conn.lock();
        conn.execute(
            "UPDATE marks
             SET terminal_kind = ?1,
                 terminal_json = ?2,
                 closed_at_unix_ms = ?3,
                 input_tokens = ?4,
                 output_tokens = ?5,
                 cost_micros = ?6,
                 is_unknown = ?7,
                 delivered = ?8
             WHERE gateway_generation = ?9 AND mark_seq = ?10",
            params![
                kind,
                terminal_json,
                i64::try_from(now_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(input_tokens).unwrap_or(i64::MAX),
                i64::try_from(output_tokens).unwrap_or(i64::MAX),
                i64::try_from(cost_micros).unwrap_or(i64::MAX),
                is_unknown,
                delivered,
                i64::try_from(gateway_generation).unwrap_or(i64::MAX),
                i64::try_from(mark_seq).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("close mark: {err}")))?;
        Ok(())
    }

    /// Close a slice, settle any still-`Open` marks as `Unknown { reason, delivered: true }`,
    /// and return `SliceClosedResponse` with all marks and unspent grant returned.
    pub fn revoke_slice(
        &self,
        slice_id: &str,
        cut_reason: &str,
        now_unix_ms: u64,
    ) -> Result<SliceClosedResponse, GatewayContractError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin revoke_slice: {err}"))
        })?;

        let grants: Option<(Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT grant_tokens, grant_cost_micros FROM slices WHERE slice_id = ?1",
                params![slice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("select slice grants: {err}"))
            })?;

        let Some((grant_tokens, grant_cost_micros)) = grants else {
            return Err(refusal(
                GatewayRefusalCode::AttemptFenced,
                format!("unknown slice {slice_id:?}"),
                false,
            ));
        };

        tx.execute(
            "UPDATE slices SET closed = 1 WHERE slice_id = ?1",
            params![slice_id],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("close slice: {err}")))?;

        let cut_terminal = MarkTerminal::Unknown {
            reason: cut_reason.to_owned(),
            delivered: true,
        };
        let cut_json = serde_json::to_string(&cut_terminal)
            .map_err(|err| GatewayContractError::Unavailable(format!("encode cut mark: {err}")))?;
        tx.execute(
            "UPDATE marks
             SET terminal_kind = 'unknown',
                 terminal_json = ?1,
                 closed_at_unix_ms = ?2,
                 is_unknown = 1,
                 delivered = 1
             WHERE slice_id = ?3 AND terminal_kind = 'open'",
            params![
                cut_json,
                i64::try_from(now_unix_ms).unwrap_or(i64::MAX),
                slice_id
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("cut open marks: {err}")))?;

        let marks = Self::query_marks_for_slice_tx(&tx, slice_id)?;
        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit revoke_slice: {err}"))
        })?;

        let mut total_tokens_used = 0u64;
        let mut total_cost_micros_used = 0u64;
        let mut has_unknown_usage = false;
        for mark in &marks {
            match &mark.terminal {
                MarkTerminal::Completed { usage, .. } => {
                    total_tokens_used = total_tokens_used.saturating_add(usage.total_tokens());
                    total_cost_micros_used =
                        total_cost_micros_used.saturating_add(usage.cost_micros.unwrap_or(0));
                }
                MarkTerminal::Unknown { .. } | MarkTerminal::Open => {
                    has_unknown_usage = true;
                }
                MarkTerminal::Rejected { .. } | MarkTerminal::NotForwarded { .. } => {}
            }
        }

        let unspent_tokens_returned = grant_tokens
            .and_then(|g| u64::try_from(g).ok())
            .map_or(0, |g| g.saturating_sub(total_tokens_used));
        let unspent_cost_micros_returned = grant_cost_micros
            .and_then(|g| u64::try_from(g).ok())
            .map_or(0, |g| g.saturating_sub(total_cost_micros_used));

        Ok(SliceClosedResponse {
            gateway_generation: self.gateway_generation,
            slice_id: slice_id.to_owned(),
            marks,
            total_tokens_used,
            total_cost_micros_used,
            unspent_tokens_returned,
            unspent_cost_micros_returned,
            has_unknown_usage,
        })
    }

    /// List all journaled marks (for async batch adoption by `kata-control`).
    pub fn list_marks(
        &self,
        slice_id: Option<&str>,
    ) -> Result<Vec<MarkRecord>, GatewayContractError> {
        let conn = self.conn.lock();
        if let Some(sid) = slice_id {
            Self::query_marks_for_slice_tx(&conn, sid)
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
                            opened_at_unix_ms, closed_at_unix_ms, terminal_json
                     FROM marks ORDER BY gateway_generation ASC, mark_seq ASC",
                )
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("prepare list_marks: {err}"))
                })?;
            let rows = stmt.query_map([], Self::row_to_mark).map_err(|err| {
                GatewayContractError::Unavailable(format!("query list_marks: {err}"))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|err| GatewayContractError::Unavailable(err.to_string()))??);
            }
            Ok(out)
        }
    }

    /// Single-refresher OAuth lease acquisition (prevents concurrent token rotation races).
    pub fn acquire_oauth_refresh_lock(
        &self,
        req: &OAuthRefreshLockRequest,
        now_unix_ms: u64,
    ) -> Result<OAuthRefreshLockResponse, GatewayContractError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin oauth lock tx: {err}"))
        })?;

        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT holder_id, expires_at_unix_ms FROM oauth_refresh_locks WHERE provider = ?1",
                params![req.provider],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("select oauth lock: {err}"))
            })?;

        let new_expiry = now_unix_ms.saturating_add(req.ttl_ms);
        if let Some((holder, exp_i64)) = existing {
            let exp = u64::try_from(exp_i64).unwrap_or(0);
            if exp > now_unix_ms && holder != req.holder_id {
                return Ok(OAuthRefreshLockResponse {
                    acquired: false,
                    current_holder_id: holder,
                    expires_at_unix_ms: exp,
                });
            }
        }

        tx.execute(
            "INSERT INTO oauth_refresh_locks (provider, holder_id, expires_at_unix_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(provider) DO UPDATE SET
                holder_id = excluded.holder_id,
                expires_at_unix_ms = excluded.expires_at_unix_ms",
            params![
                req.provider,
                req.holder_id,
                i64::try_from(new_expiry).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("upsert oauth lock: {err}")))?;
        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit oauth lock: {err}"))
        })?;

        Ok(OAuthRefreshLockResponse {
            acquired: true,
            current_holder_id: req.holder_id.clone(),
            expires_at_unix_ms: new_expiry,
        })
    }

    fn query_marks_for_slice_tx(
        conn: &Connection,
        slice_id: &str,
    ) -> Result<Vec<MarkRecord>, GatewayContractError> {
        let mut stmt = conn
            .prepare(
                "SELECT gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
                        opened_at_unix_ms, closed_at_unix_ms, terminal_json
                 FROM marks WHERE slice_id = ?1
                 ORDER BY gateway_generation ASC, mark_seq ASC",
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("prepare slice marks: {err}"))
            })?;
        let rows = stmt
            .query_map(params![slice_id], Self::row_to_mark)
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("query slice marks: {err}"))
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|err| GatewayContractError::Unavailable(err.to_string()))??);
        }
        Ok(out)
    }

    fn row_to_mark(
        row: &rusqlite::Row<'_>,
    ) -> rusqlite::Result<Result<MarkRecord, GatewayContractError>> {
        let gateway_generation: i64 = row.get(0)?;
        let mark_seq: i64 = row.get(1)?;
        let slice_id: String = row.get(2)?;
        let attempt_id: String = row.get(3)?;
        let model: String = row.get(4)?;
        let protocol_raw: String = row.get(5)?;
        let opened_at: i64 = row.get(6)?;
        let closed_at: Option<i64> = row.get(7)?;
        let terminal_json: String = row.get(8)?;

        let parsed = (|| -> Result<MarkRecord, GatewayContractError> {
            let protocol = ModelProtocol::parse_str(&protocol_raw).ok_or_else(|| {
                GatewayContractError::Unavailable(format!("corrupt mark protocol {protocol_raw:?}"))
            })?;
            let terminal: MarkTerminal = serde_json::from_str(&terminal_json).map_err(|err| {
                GatewayContractError::Unavailable(format!("decode mark terminal: {err}"))
            })?;
            Ok(MarkRecord {
                gateway_generation: u64::try_from(gateway_generation).unwrap_or(1),
                mark_seq: u64::try_from(mark_seq).unwrap_or(1),
                slice_id,
                attempt_id,
                model,
                protocol,
                opened_at_unix_ms: u64::try_from(opened_at).unwrap_or(0),
                closed_at_unix_ms: closed_at.and_then(|v| u64::try_from(v).ok()),
                terminal,
            })
        })();
        Ok(parsed)
    }
}

fn refusal(
    code: GatewayRefusalCode,
    message: impl Into<String>,
    should_retry: bool,
) -> GatewayContractError {
    GatewayContractError::Refused {
        code,
        message: message.into(),
        should_retry,
    }
}
