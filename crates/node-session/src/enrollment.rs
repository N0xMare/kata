//! Ed25519 node enrollment, admission, and immediate revocation (ADR 0003 §3).
//!
//! * **Single-use join tokens** (`create_join_token`): valid 15 minutes by
//!   default (`JOIN_TOKEN_TTL_SECS`), carrying a 256-bit random secret stored
//!   in SQLite ONLY as its `blake3` digest (never plaintext).
//! * **Admission** (`admit_node`): verifies the secret in constant time,
//!   marks the token consumed atomically, and records the node's Ed25519
//!   [`VerifyingKey`]. Replaying a consumed token or presenting an expired one
//!   is refused.
//! * **Immediate revocation** (`revoke_node`): commits `state = 'revoked'`
//!   durably first (`SYNCHRONOUS = FULL`). Every subsequent handshake or
//!   [`NodeRegistry::verify_admitted_key`] refuses with
//!   [`SessionError::NodeRevoked`] immediately. Gateway-mirror acknowledgement
//!   is tracked separately (`RevocationOutcome::CommittedPendingMirror` until
//!   [`NodeRegistry::mark_revocation_mirrored`] transitions it to
//!   `RevocationOutcome::Mirrored`, matching ADR 0003 §3 M0 F4).

use std::path::Path;

use kata_crypto::VerifyingKey;
use parking_lot::Mutex;
use rand::RngCore as _;
use rusqlite::{Connection, OptionalExtension as _, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ulid::Ulid;

/// Durable SQLite `PRAGMA user_version` for the node registry database.
pub const NODE_REGISTRY_SCHEMA_VERSION: i64 = 1;

/// Default join-token lifetime (15 minutes, ADR 0003 §3).
pub const JOIN_TOKEN_TTL_SECS: u64 = 15 * 60;

/// SQLite busy timeout (milliseconds) so CLI admin commands (`node set-slots`,
/// `node admit`, `node revoke`) wait out concurrent WAL writes from a live
/// `kata-control serve` instead of immediately failing with `SQLITE_BUSY`.
const NODE_REGISTRY_BUSY_TIMEOUT_MS: i64 = 5_000;

/// Typed errors across node enrollment, admission, revocation, and sessions.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SessionError {
    /// Join token does not exist, already consumed, expired, or secret mismatch.
    #[error("join token rejected: {0}")]
    InvalidJoinToken(String),
    /// Requested slot grant is out of range (must be >= 1).
    #[error("invalid slot count {0}: slots must be >= 1")]
    InvalidSlots(u32),
    /// Node public key is not registered in the control plane.
    #[error("unknown node key: {0}")]
    UnknownNode(String),
    /// Node was revoked; handshake and frames are refused immediately (`node_revoked`).
    #[error("node_revoked: node {node_name:?} ({node_id}) has been revoked")]
    NodeRevoked {
        /// Stable node ULID.
        node_id: String,
        /// Human-readable node name.
        node_name: String,
    },
    /// Handshake refused by control plane policy or cryptographic verification.
    #[error("session handshake refused ({code}): {reason}")]
    HandshakeRefused {
        /// Machine-readable refusal code (e.g. `node_revoked`, `lease_lapsed`, `containment_uncertified`).
        code: String,
        /// Human-readable explanation.
        reason: String,
    },
    /// Signature or peer identity check failed.
    #[error("session crypto error: {0}")]
    Crypto(String),
    /// Durable SQLite or intake-journal failure.
    #[error("session storage error: {0}")]
    Storage(String),
    /// Underlying WebSocket or network transport failure.
    #[error("session transport error: {0}")]
    Transport(String),
    /// Durable schema version does not match current binary.
    #[error(
        "schema version mismatch: found {found}, expected {expected} — use a new empty data directory"
    )]
    SchemaMismatch {
        /// On-disk `PRAGMA user_version`.
        found: i64,
        /// Current binary's expected schema version.
        expected: i64,
    },
}

/// Lifecycle state of a registered node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    /// Admitted and permitted to open sessions.
    Admitted,
    /// Revoked; refused at handshake (`node_revoked`) immediately on commit.
    Revoked,
}

impl NodeState {
    fn from_str(raw: &str) -> Result<Self, SessionError> {
        match raw {
            "admitted" => Ok(Self::Admitted),
            "revoked" => Ok(Self::Revoked),
            other => Err(SessionError::Storage(format!(
                "corrupt node state in registry: {other:?}"
            ))),
        }
    }
}

/// Single-use enrollment token issued by an admin (`kata node token create`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JoinToken {
    /// Unique token identifier.
    pub token_id: String,
    /// Operator-chosen name for the node being enrolled.
    pub node_name: String,
    /// Execution slot count granted to this node.
    pub slots: u32,
    /// Pinned Ed25519 public key of `kata-control` (hex).
    pub control_public_key_hex: String,
    /// Optional pinned Ed25519 public key of `kata-gateway` (hex).
    pub gateway_public_key_hex: Option<String>,
    /// Optional gateway endpoint URL handed to the node on join.
    pub gateway_endpoint: Option<String>,
    /// 256-bit single-use enrollment secret (hex; stored only as blake3 hash on control).
    pub secret_hex: String,
    /// Unix epoch timestamp (seconds) after which this token is refused.
    pub expires_at_unix: u64,
}

/// Durable record of an admitted (or revoked) execution node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdmittedNode {
    /// Stable node ULID minted on admission.
    pub node_id: String,
    /// Unique operator-chosen node name.
    pub node_name: String,
    /// Node's Ed25519 verifying key (64 lowercase hex chars).
    pub public_key_hex: String,
    /// Configured execution slot capacity.
    pub slots: u32,
    /// Admitted or revoked.
    pub state: NodeState,
    /// Last committed node generation.
    pub generation: u64,
    /// Last committed node incarnation.
    pub current_incarnation: u64,
    /// Unix timestamp of admission.
    pub admitted_at_unix: u64,
    /// Unix timestamp of revocation, if revoked.
    pub revoked_at_unix: Option<u64>,
    /// Unix timestamp when the gateway mirror acknowledged revocation.
    pub gateway_mirrored_at_unix: Option<u64>,
}

/// Reporting status for `kata node revoke` (ADR 0003 §3 M0 F4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevocationOutcome {
    /// Durable revocation committed on `kata-control`, not yet confirmed by the gateway mirror.
    CommittedPendingMirror,
    /// Durable revocation committed AND acknowledged by the gateway mirror.
    Mirrored,
}

/// Result of committing or mirroring a node revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevocationRecord {
    /// Revoked node's ULID.
    pub node_id: String,
    /// Revoked node's name.
    pub node_name: String,
    /// Revoked node's Ed25519 public key (hex).
    pub public_key_hex: String,
    /// Unix timestamp when revocation was durably committed.
    pub revoked_at_unix: u64,
    /// Whether the gateway mirror has already acknowledged the revocation.
    pub outcome: RevocationOutcome,
}

/// Durable SQLite registry of join tokens and admitted/revoked Ed25519 nodes.
pub struct NodeRegistry {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for NodeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRegistry").finish_non_exhaustive()
    }
}

impl NodeRegistry {
    /// Open or create a file-backed `NodeRegistry` with WAL + `SYNCHRONOUS = FULL`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SessionError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                SessionError::Storage(format!(
                    "create node registry parent {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(|err| {
            SessionError::Storage(format!("open node registry {}: {err}", path.display()))
        })?;
        conn.pragma_update(None, "busy_timeout", NODE_REGISTRY_BUSY_TIMEOUT_MS)
            .map_err(|err| SessionError::Storage(format!("set busy_timeout: {err}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| SessionError::Storage(format!("enable WAL: {err}")))?;
        Self::init_connection(conn, existed)
    }

    /// Open an in-memory `NodeRegistry` (useful for unit and integration tests).
    pub fn open_in_memory() -> Result<Self, SessionError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| SessionError::Storage(format!("open in-memory registry: {err}")))?;
        Self::init_connection(conn, false)
    }

    fn init_connection(conn: Connection, existed: bool) -> Result<Self, SessionError> {
        conn.pragma_update(None, "busy_timeout", NODE_REGISTRY_BUSY_TIMEOUT_MS)
            .map_err(|err| SessionError::Storage(format!("set busy_timeout: {err}")))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|err| SessionError::Storage(format!("set synchronous=FULL: {err}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| SessionError::Storage(format!("enable foreign_keys: {err}")))?;

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|err| SessionError::Storage(format!("read user_version: {err}")))?;

        if existed && version != NODE_REGISTRY_SCHEMA_VERSION {
            return Err(SessionError::SchemaMismatch {
                found: version,
                expected: NODE_REGISTRY_SCHEMA_VERSION,
            });
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS join_tokens (
                token_id TEXT PRIMARY KEY,
                node_name TEXT NOT NULL,
                slots INTEGER NOT NULL,
                secret_blake3 BLOB NOT NULL,
                expires_at_unix INTEGER NOT NULL,
                consumed_at_unix INTEGER
            );
            CREATE TABLE IF NOT EXISTS admitted_nodes (
                node_id TEXT PRIMARY KEY,
                node_name TEXT NOT NULL UNIQUE,
                public_key_hex TEXT NOT NULL UNIQUE,
                slots INTEGER NOT NULL,
                state TEXT NOT NULL,
                generation INTEGER NOT NULL DEFAULT 0,
                current_incarnation INTEGER NOT NULL DEFAULT 0,
                admitted_at_unix INTEGER NOT NULL,
                revoked_at_unix INTEGER,
                gateway_mirrored_at_unix INTEGER
            );",
        )
        .map_err(|err| SessionError::Storage(format!("init node registry schema: {err}")))?;

        if version == 0 {
            conn.pragma_update(None, "user_version", NODE_REGISTRY_SCHEMA_VERSION)
                .map_err(|err| SessionError::Storage(format!("stamp user_version: {err}")))?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Mint a single-use enrollment token (`kata node token create <name> --slots N`).
    ///
    /// Stores only `blake3(secret)` durably; the plaintext secret is returned
    /// once in [`JoinToken::secret_hex`].
    pub fn create_join_token(
        &self,
        node_name: &str,
        slots: u32,
        control_key: &VerifyingKey,
        gateway_key: Option<&VerifyingKey>,
        gateway_endpoint: Option<String>,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<JoinToken, SessionError> {
        if node_name.trim().is_empty() || node_name.len() > 128 {
            return Err(SessionError::InvalidJoinToken(
                "node_name must be 1..=128 non-empty characters".to_owned(),
            ));
        }
        if slots == 0 {
            return Err(SessionError::InvalidJoinToken(
                "slots must be >= 1".to_owned(),
            ));
        }
        let ttl = if ttl_secs == 0 {
            JOIN_TOKEN_TTL_SECS
        } else {
            ttl_secs
        };
        let token_id = Ulid::new().to_string();
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let secret_hash = blake3::hash(&secret);
        let expires_at_unix = now_unix.saturating_add(ttl);

        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO join_tokens (token_id, node_name, slots, secret_blake3, expires_at_unix, consumed_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![
                token_id,
                node_name,
                i64::from(slots),
                secret_hash.as_bytes().as_slice(),
                i64::try_from(expires_at_unix).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| SessionError::Storage(format!("insert join token: {err}")))?;

        Ok(JoinToken {
            token_id,
            node_name: node_name.to_owned(),
            slots,
            control_public_key_hex: hex::encode(control_key.to_bytes()),
            gateway_public_key_hex: gateway_key.map(|k| hex::encode(k.to_bytes())),
            gateway_endpoint,
            secret_hex: hex::encode(secret),
            expires_at_unix,
        })
    }

    /// Consume a single-use join token and admit the node's Ed25519 public key.
    ///
    /// Atomic transaction: verifies the token exists, is unconsumed, is unexpired,
    /// and `blake3(presented_secret)` matches the stored digest in constant time.
    pub fn admit_node(
        &self,
        token_id: &str,
        presented_secret_hex: &str,
        node_public_key: &VerifyingKey,
        now_unix: u64,
    ) -> Result<AdmittedNode, SessionError> {
        let secret_bytes = hex::decode(presented_secret_hex)
            .map_err(|_| SessionError::InvalidJoinToken("malformed secret hex".to_owned()))?;
        if secret_bytes.len() != 32 {
            return Err(SessionError::InvalidJoinToken(
                "join secret must be exactly 32 bytes".to_owned(),
            ));
        }
        let presented_hash = blake3::hash(&secret_bytes);

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin admit tx: {err}")))?;

        type JoinTokenRow = (String, i64, Vec<u8>, i64, Option<i64>);
        let row: Option<JoinTokenRow> = tx
            .query_row(
                "SELECT node_name, slots, secret_blake3, expires_at_unix, consumed_at_unix
                 FROM join_tokens WHERE token_id = ?1",
                params![token_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|err| SessionError::Storage(format!("select join token: {err}")))?;

        let Some((node_name, slots_i64, stored_hash_vec, expires_i64, consumed_at)) = row else {
            return Err(SessionError::InvalidJoinToken(format!(
                "unknown join token {token_id:?}"
            )));
        };

        if consumed_at.is_some() {
            return Err(SessionError::InvalidJoinToken(format!(
                "join token {token_id:?} was already consumed"
            )));
        }
        let expires_at = u64::try_from(expires_i64).unwrap_or(0);
        if now_unix > expires_at {
            return Err(SessionError::InvalidJoinToken(format!(
                "join token {token_id:?} expired at {expires_at}"
            )));
        }
        let stored_hash_arr: [u8; 32] = stored_hash_vec
            .try_into()
            .map_err(|_| SessionError::Storage("corrupt secret_blake3 length".to_owned()))?;
        // blake3::Hash::eq uses constant-time comparison.
        if blake3::Hash::from(stored_hash_arr) != presented_hash {
            return Err(SessionError::InvalidJoinToken(
                "join token secret mismatch".to_owned(),
            ));
        }

        let node_id = Ulid::new().to_string();
        let public_key_hex = hex::encode(node_public_key.to_bytes());
        let now_i64 = i64::try_from(now_unix).unwrap_or(i64::MAX);

        tx.execute(
            "UPDATE join_tokens SET consumed_at_unix = ?1 WHERE token_id = ?2 AND consumed_at_unix IS NULL",
            params![now_i64, token_id],
        )
        .map_err(|err| SessionError::Storage(format!("consume join token: {err}")))?;

        let slots = u32::try_from(slots_i64).unwrap_or(1).max(1);
        tx.execute(
            "INSERT INTO admitted_nodes (
                node_id, node_name, public_key_hex, slots, state,
                generation, current_incarnation, admitted_at_unix,
                revoked_at_unix, gateway_mirrored_at_unix
             ) VALUES (?1, ?2, ?3, ?4, 'admitted', 0, 0, ?5, NULL, NULL)",
            params![
                node_id,
                node_name,
                public_key_hex,
                i64::from(slots),
                now_i64
            ],
        )
        .map_err(|err| SessionError::Storage(format!("insert admitted node: {err}")))?;

        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit admit tx: {err}")))?;

        Ok(AdmittedNode {
            node_id,
            node_name,
            public_key_hex,
            slots,
            state: NodeState::Admitted,
            generation: 0,
            current_incarnation: 0,
            admitted_at_unix: now_unix,
            revoked_at_unix: None,
            gateway_mirrored_at_unix: None,
        })
    }

    /// Durably commit `state = 'revoked'` for `node_name` (`kata node revoke <name>`).
    ///
    /// Immediately after this returns, [`Self::verify_admitted_key`] refuses the
    /// node with [`SessionError::NodeRevoked`]. Reports
    /// [`RevocationOutcome::CommittedPendingMirror`] until the gateway mirror
    /// acknowledges via [`Self::mark_revocation_mirrored`].
    pub fn revoke_node(
        &self,
        node_name: &str,
        now_unix: u64,
    ) -> Result<RevocationRecord, SessionError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin revoke tx: {err}")))?;

        let existing = Self::query_node_by_name_tx(&tx, node_name)?
            .ok_or_else(|| SessionError::UnknownNode(format!("no node named {node_name:?}")))?;

        let revoked_at = if existing.state == NodeState::Revoked {
            existing.revoked_at_unix.unwrap_or(now_unix)
        } else {
            let now_i64 = i64::try_from(now_unix).unwrap_or(i64::MAX);
            tx.execute(
                "UPDATE admitted_nodes SET state = 'revoked', revoked_at_unix = ?1
                 WHERE node_id = ?2",
                params![now_i64, existing.node_id],
            )
            .map_err(|err| SessionError::Storage(format!("update revoked state: {err}")))?;
            now_unix
        };

        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit revoke tx: {err}")))?;

        let outcome = if existing.gateway_mirrored_at_unix.is_some() {
            RevocationOutcome::Mirrored
        } else {
            RevocationOutcome::CommittedPendingMirror
        };

        Ok(RevocationRecord {
            node_id: existing.node_id,
            node_name: existing.node_name,
            public_key_hex: existing.public_key_hex,
            revoked_at_unix: revoked_at,
            outcome,
        })
    }

    /// Record that the gateway mirror now holds the revocation for `node_id`.
    pub fn mark_revocation_mirrored(
        &self,
        node_id: &str,
        now_unix: u64,
    ) -> Result<RevocationRecord, SessionError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin mirror-ack tx: {err}")))?;

        let now_i64 = i64::try_from(now_unix).unwrap_or(i64::MAX);
        let updated = tx
            .execute(
                "UPDATE admitted_nodes SET gateway_mirrored_at_unix = ?1
                 WHERE node_id = ?2 AND state = 'revoked'",
                params![now_i64, node_id],
            )
            .map_err(|err| SessionError::Storage(format!("update mirror ack: {err}")))?;
        if updated == 0 {
            return Err(SessionError::UnknownNode(format!(
                "no revoked node with id {node_id:?}"
            )));
        }

        let node = Self::query_node_by_id_tx(&tx, node_id)?
            .ok_or_else(|| SessionError::UnknownNode(node_id.to_owned()))?;
        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit mirror-ack tx: {err}")))?;

        Ok(RevocationRecord {
            node_id: node.node_id,
            node_name: node.node_name,
            public_key_hex: node.public_key_hex,
            revoked_at_unix: node.revoked_at_unix.unwrap_or(now_unix),
            outcome: RevocationOutcome::Mirrored,
        })
    }

    /// Update the granted concurrent execution slot ceiling for an admitted node
    /// identified by `node_name`.
    ///
    /// Refuses `slots == 0`, unknown node names, and revoked nodes. Idempotent
    /// when `slots` already matches the committed value.
    pub fn set_node_slots(
        &self,
        node_name: &str,
        slots: u32,
    ) -> Result<AdmittedNode, SessionError> {
        if slots == 0 {
            return Err(SessionError::InvalidSlots(slots));
        }
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin set_node_slots tx: {err}")))?;
        let existing = Self::query_node_by_name_tx(&tx, node_name)?
            .ok_or_else(|| SessionError::UnknownNode(format!("no node named {node_name:?}")))?;
        let updated = Self::set_node_slots_tx(&tx, existing, slots)?;
        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit set_node_slots tx: {err}")))?;
        Ok(updated)
    }

    /// Update the granted concurrent execution slot ceiling for an admitted node
    /// identified by its Ed25519 verifying key.
    ///
    /// Refuses `slots == 0`, unknown keys, and revoked nodes. Idempotent when
    /// `slots` already matches the committed value.
    pub fn set_node_slots_by_key(
        &self,
        public_key: &VerifyingKey,
        slots: u32,
    ) -> Result<AdmittedNode, SessionError> {
        if slots == 0 {
            return Err(SessionError::InvalidSlots(slots));
        }
        let key_hex = hex::encode(public_key.to_bytes());
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin set_node_slots tx: {err}")))?;
        let existing =
            Self::query_node_by_key(&tx, &key_hex)?.ok_or(SessionError::UnknownNode(key_hex))?;
        let updated = Self::set_node_slots_tx(&tx, existing, slots)?;
        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit set_node_slots tx: {err}")))?;
        Ok(updated)
    }

    fn set_node_slots_tx(
        tx: &rusqlite::Transaction<'_>,
        mut existing: AdmittedNode,
        slots: u32,
    ) -> Result<AdmittedNode, SessionError> {
        if existing.state == NodeState::Revoked {
            return Err(SessionError::NodeRevoked {
                node_id: existing.node_id,
                node_name: existing.node_name,
            });
        }
        if existing.slots != slots {
            tx.execute(
                "UPDATE admitted_nodes SET slots = ?1 WHERE node_id = ?2",
                params![i64::from(slots), existing.node_id],
            )
            .map_err(|err| SessionError::Storage(format!("update node slots: {err}")))?;
            existing.slots = slots;
        }
        Ok(existing)
    }

    /// Look up a node by its Ed25519 verifying key and refuse if unknown or revoked.
    pub fn verify_admitted_key(
        &self,
        public_key: &VerifyingKey,
    ) -> Result<AdmittedNode, SessionError> {
        let key_hex = hex::encode(public_key.to_bytes());
        let conn = self.conn.lock();
        let node = Self::query_node_by_key(&conn, &key_hex)?
            .ok_or_else(|| SessionError::UnknownNode(key_hex.clone()))?;
        if node.state == NodeState::Revoked {
            return Err(SessionError::NodeRevoked {
                node_id: node.node_id,
                node_name: node.node_name,
            });
        }
        Ok(node)
    }

    /// Advance a node's committed `(generation, current_incarnation)` atomically
    /// during `Hello` / `Resume` handshake.
    ///
    /// Returns `(previous_generation, previous_incarnation, updated_node)`.
    pub fn commit_session_incarnation(
        &self,
        public_key: &VerifyingKey,
        new_generation: u64,
        new_incarnation: u64,
        is_resume: bool,
    ) -> Result<(u64, u64, AdmittedNode), SessionError> {
        let key_hex = hex::encode(public_key.to_bytes());
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin commit_incarnation tx: {err}")))?;

        let existing = Self::query_node_by_key(&tx, &key_hex)?
            .ok_or_else(|| SessionError::UnknownNode(key_hex.clone()))?;
        if existing.state == NodeState::Revoked {
            return Err(SessionError::NodeRevoked {
                node_id: existing.node_id,
                node_name: existing.node_name,
            });
        }

        if new_generation < existing.generation {
            return Err(SessionError::HandshakeRefused {
                code: "stale_generation".to_owned(),
                reason: format!(
                    "node presented generation {new_generation} older than committed {}",
                    existing.generation
                ),
            });
        }

        if is_resume {
            if new_generation != existing.generation
                || new_incarnation != existing.current_incarnation
            {
                return Err(SessionError::HandshakeRefused {
                    code: "lease_lapsed".to_owned(),
                    reason: format!(
                        "resume (gen={new_generation}, inc={new_incarnation}) does not match \
                         active committed session (gen={}, inc={})",
                        existing.generation, existing.current_incarnation
                    ),
                });
            }
        } else if new_generation == existing.generation
            && new_incarnation <= existing.current_incarnation
        {
            return Err(SessionError::HandshakeRefused {
                code: "stale_incarnation".to_owned(),
                reason: format!(
                    "hello incarnation {new_incarnation} must advance past committed {}",
                    existing.current_incarnation
                ),
            });
        }

        tx.execute(
            "UPDATE admitted_nodes SET generation = ?1, current_incarnation = ?2
             WHERE node_id = ?3",
            params![
                i64::try_from(new_generation).unwrap_or(i64::MAX),
                i64::try_from(new_incarnation).unwrap_or(i64::MAX),
                existing.node_id
            ],
        )
        .map_err(|err| SessionError::Storage(format!("update node incarnation: {err}")))?;

        let prev_gen = existing.generation;
        let prev_inc = existing.current_incarnation;
        let mut updated = existing;
        updated.generation = new_generation;
        updated.current_incarnation = new_incarnation;

        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit incarnation tx: {err}")))?;

        Ok((prev_gen, prev_inc, updated))
    }

    /// List all registered nodes (both admitted and revoked).
    pub fn list_nodes(&self) -> Result<Vec<AdmittedNode>, SessionError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT node_id, node_name, public_key_hex, slots, state,
                        generation, current_incarnation, admitted_at_unix,
                        revoked_at_unix, gateway_mirrored_at_unix
                 FROM admitted_nodes ORDER BY node_name ASC",
            )
            .map_err(|err| SessionError::Storage(format!("prepare list_nodes: {err}")))?;
        let rows = stmt
            .query_map([], Self::row_to_node)
            .map_err(|err| SessionError::Storage(format!("query list_nodes: {err}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| SessionError::Storage(err.to_string()))??);
        }
        Ok(out)
    }

    fn query_node_by_name_tx(
        conn: &Connection,
        node_name: &str,
    ) -> Result<Option<AdmittedNode>, SessionError> {
        let row = conn
            .query_row(
                "SELECT node_id, node_name, public_key_hex, slots, state,
                        generation, current_incarnation, admitted_at_unix,
                        revoked_at_unix, gateway_mirrored_at_unix
                 FROM admitted_nodes WHERE node_name = ?1",
                params![node_name],
                Self::row_to_node,
            )
            .optional()
            .map_err(|err| SessionError::Storage(format!("select node by name: {err}")))?;
        row.transpose()
    }

    fn query_node_by_id_tx(
        conn: &Connection,
        node_id: &str,
    ) -> Result<Option<AdmittedNode>, SessionError> {
        let row = conn
            .query_row(
                "SELECT node_id, node_name, public_key_hex, slots, state,
                        generation, current_incarnation, admitted_at_unix,
                        revoked_at_unix, gateway_mirrored_at_unix
                 FROM admitted_nodes WHERE node_id = ?1",
                params![node_id],
                Self::row_to_node,
            )
            .optional()
            .map_err(|err| SessionError::Storage(format!("select node by id: {err}")))?;
        row.transpose()
    }

    fn query_node_by_key(
        conn: &Connection,
        key_hex: &str,
    ) -> Result<Option<AdmittedNode>, SessionError> {
        let row = conn
            .query_row(
                "SELECT node_id, node_name, public_key_hex, slots, state,
                        generation, current_incarnation, admitted_at_unix,
                        revoked_at_unix, gateway_mirrored_at_unix
                 FROM admitted_nodes WHERE public_key_hex = ?1",
                params![key_hex],
                Self::row_to_node,
            )
            .optional()
            .map_err(|err| SessionError::Storage(format!("select node by key: {err}")))?;
        row.transpose()
    }

    fn row_to_node(
        row: &rusqlite::Row<'_>,
    ) -> rusqlite::Result<Result<AdmittedNode, SessionError>> {
        let node_id: String = row.get(0)?;
        let node_name: String = row.get(1)?;
        let public_key_hex: String = row.get(2)?;
        let slots: i64 = row.get(3)?;
        let state_raw: String = row.get(4)?;
        let generation: i64 = row.get(5)?;
        let current_incarnation: i64 = row.get(6)?;
        let admitted_at: i64 = row.get(7)?;
        let revoked_at: Option<i64> = row.get(8)?;
        let mirrored_at: Option<i64> = row.get(9)?;
        Ok(NodeState::from_str(&state_raw).map(|state| AdmittedNode {
            node_id,
            node_name,
            public_key_hex,
            slots: u32::try_from(slots).unwrap_or(1).max(1),
            state,
            generation: u64::try_from(generation).unwrap_or(0),
            current_incarnation: u64::try_from(current_incarnation).unwrap_or(0),
            admitted_at_unix: u64::try_from(admitted_at).unwrap_or(0),
            revoked_at_unix: revoked_at.and_then(|v| u64::try_from(v).ok()),
            gateway_mirrored_at_unix: mirrored_at.and_then(|v| u64::try_from(v).ok()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_crypto::SigningKey;

    #[test]
    fn enrollment_token_is_single_use_hashed_and_revocation_is_immediate() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nodes.db");
        let registry = NodeRegistry::open(&db_path).unwrap();

        let control_sk = SigningKey::from_seed([1u8; 32]);
        let node_sk = SigningKey::from_seed([2u8; 32]);
        let now = 1_700_000_000;

        let token = registry
            .create_join_token(
                "worker-01",
                4,
                &control_sk.verifying_key(),
                None,
                None,
                now,
                JOIN_TOKEN_TTL_SECS,
            )
            .unwrap();

        // External observer: verify raw SQLite database NEVER stores plaintext secret.
        let ro = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
        let stored_hash: Vec<u8> = ro
            .query_row(
                "SELECT secret_blake3 FROM join_tokens WHERE token_id = ?1",
                params![token.token_id],
                |r| r.get(0),
            )
            .unwrap();
        let raw_secret = hex::decode(&token.secret_hex).unwrap();
        assert_ne!(stored_hash, raw_secret);
        assert_eq!(stored_hash, blake3::hash(&raw_secret).as_bytes());

        // Wrong secret refused.
        assert!(matches!(
            registry.admit_node(
                &token.token_id,
                &"00".repeat(32),
                &node_sk.verifying_key(),
                now
            ),
            Err(SessionError::InvalidJoinToken(_))
        ));

        // Expired timestamp refused.
        assert!(matches!(
            registry.admit_node(
                &token.token_id,
                &token.secret_hex,
                &node_sk.verifying_key(),
                now + JOIN_TOKEN_TTL_SECS + 1
            ),
            Err(SessionError::InvalidJoinToken(_))
        ));

        // Valid admission succeeds.
        let admitted = registry
            .admit_node(
                &token.token_id,
                &token.secret_hex,
                &node_sk.verifying_key(),
                now + 10,
            )
            .unwrap();
        assert_eq!(admitted.node_name, "worker-01");
        assert_eq!(admitted.slots, 4);
        assert_eq!(admitted.state, NodeState::Admitted);
        assert!(
            registry
                .verify_admitted_key(&node_sk.verifying_key())
                .is_ok()
        );

        // Replaying the consumed token is refused.
        let second_node = SigningKey::from_seed([3u8; 32]);
        assert!(matches!(
            registry.admit_node(
                &token.token_id,
                &token.secret_hex,
                &second_node.verifying_key(),
                now + 11
            ),
            Err(SessionError::InvalidJoinToken(_))
        ));

        // Immediate revocation commits durably and refuses verify_admitted_key at once.
        let rev = registry.revoke_node("worker-01", now + 20).unwrap();
        assert_eq!(rev.outcome, RevocationOutcome::CommittedPendingMirror);
        assert!(matches!(
            registry.verify_admitted_key(&node_sk.verifying_key()),
            Err(SessionError::NodeRevoked { .. })
        ));

        // Gateway mirror acknowledgement transitions outcome to Mirrored.
        let mirrored = registry
            .mark_revocation_mirrored(&admitted.node_id, now + 21)
            .unwrap();
        assert_eq!(mirrored.outcome, RevocationOutcome::Mirrored);
    }

    #[test]
    fn set_node_slots_persists_validates_and_refuses_revoked_and_zero() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node_registry.db");
        let registry = NodeRegistry::open(&db_path).unwrap();

        // Confirm busy_timeout pragma is configured on file-backed open.
        {
            let conn = registry.conn.lock();
            let timeout_ms: i64 = conn
                .pragma_query_value(None, "busy_timeout", |row| row.get(0))
                .unwrap();
            assert_eq!(timeout_ms, NODE_REGISTRY_BUSY_TIMEOUT_MS);
        }

        let control_sk = SigningKey::from_seed([10u8; 32]);
        let node_sk = SigningKey::from_seed([20u8; 32]);
        let unknown_sk = SigningKey::from_seed([30u8; 32]);
        let now = 1_750_000_000u64;

        let token = registry
            .create_join_token(
                "worker-slots",
                2,
                &control_sk.verifying_key(),
                None,
                None,
                now,
                900,
            )
            .unwrap();
        let admitted = registry
            .admit_node(
                &token.token_id,
                &token.secret_hex,
                &node_sk.verifying_key(),
                now + 1,
            )
            .unwrap();
        assert_eq!(admitted.slots, 2);

        // Zero slots refused on both name and key paths.
        assert_eq!(
            registry.set_node_slots("worker-slots", 0),
            Err(SessionError::InvalidSlots(0))
        );
        assert_eq!(
            registry.set_node_slots_by_key(&node_sk.verifying_key(), 0),
            Err(SessionError::InvalidSlots(0))
        );

        // Unknown name / key refused.
        assert!(matches!(
            registry.set_node_slots("no-such-node", 4),
            Err(SessionError::UnknownNode(_))
        ));
        assert!(matches!(
            registry.set_node_slots_by_key(&unknown_sk.verifying_key(), 4),
            Err(SessionError::UnknownNode(_))
        ));

        // Update by name persists and is visible through an independent read-only handle.
        let updated = registry.set_node_slots("worker-slots", 4).unwrap();
        assert_eq!(updated.slots, 4);
        assert_eq!(updated.node_id, admitted.node_id);

        // Idempotent repeat returns same value.
        let same = registry.set_node_slots("worker-slots", 4).unwrap();
        assert_eq!(same.slots, 4);

        // Update by key persists.
        let updated_by_key = registry
            .set_node_slots_by_key(&node_sk.verifying_key(), 3)
            .unwrap();
        assert_eq!(updated_by_key.slots, 3);

        // Independent read-only SQLite observer verifies durable row.
        let ro = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let persisted: i64 = ro
            .query_row(
                "SELECT slots FROM admitted_nodes WHERE node_id = ?1",
                params![admitted.node_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(persisted, 3);

        // Revoked node refuses slot updates on both doors.
        registry.revoke_node("worker-slots", now + 2).unwrap();
        assert!(matches!(
            registry.set_node_slots("worker-slots", 5),
            Err(SessionError::NodeRevoked { .. })
        ));
        assert!(matches!(
            registry.set_node_slots_by_key(&node_sk.verifying_key(), 5),
            Err(SessionError::NodeRevoked { .. })
        ));
    }
}
