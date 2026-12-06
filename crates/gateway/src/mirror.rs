//! Durable SQLite admission and revocation mirror (`admission_mirror.db`, ADR 0003 §2).
//!
//! Stored inside `kata-gateway`'s `<identity_dir>` — separate from `gateway.db` —
//! so wiping `gateway.db` on a data-directory schema bump NEVER erases the
//! monotonic `admission_seq` or permanently revoked node keys.

use std::collections::HashSet;
use std::path::Path;

use kata_gateway_contract::{
    AdmissionMirrorSnapshot, AdmissionMirrorSyncRequest, AdmissionMirrorSyncResponse,
    GatewayContractError, MirroredAdmittedNode, MirroredRevocation, NodeRevocationSyncRequest,
    NodeRevocationSyncResponse,
};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension as _, params};

/// Durable SQLite `PRAGMA user_version` for `admission_mirror.db`.
pub const ADMISSION_MIRROR_SCHEMA_VERSION: i64 = 2;

/// Thread-safe, fsync-durable SQLite admission & revocation mirror.
pub struct AdmissionMirror {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for AdmissionMirror {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionMirror").finish_non_exhaustive()
    }
}

impl AdmissionMirror {
    /// Open or create a file-backed `admission_mirror.db` (WAL + `SYNCHRONOUS = FULL`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GatewayContractError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                GatewayContractError::Unavailable(format!(
                    "create admission mirror dir {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "open admission mirror db {}: {err}",
                path.display()
            ))
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("enable mirror WAL: {err}"))
            })?;
        Self::init_connection(conn, existed)
    }

    /// Open an in-memory `AdmissionMirror` for unit tests.
    pub fn open_in_memory() -> Result<Self, GatewayContractError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            GatewayContractError::Unavailable(format!("open in-memory admission mirror: {err}"))
        })?;
        Self::init_connection(conn, false)
    }

    fn init_connection(mut conn: Connection, existed: bool) -> Result<Self, GatewayContractError> {
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("mirror synchronous=FULL: {err}"))
            })?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("mirror foreign_keys=ON: {err}"))
            })?;

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("read mirror user_version: {err}"))
            })?;
        if existed && version != ADMISSION_MIRROR_SCHEMA_VERSION {
            return Err(GatewayContractError::Unavailable(format!(
                "admission_mirror.db schema version {version} != expected \
                 {ADMISSION_MIRROR_SCHEMA_VERSION} — recreate gateway identity directory"
            )));
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mirror_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                admission_seq INTEGER NOT NULL DEFAULT 0 CHECK (admission_seq >= 0),
                last_gateway_generation INTEGER NOT NULL DEFAULT 0 CHECK (last_gateway_generation >= 0)
            );
            CREATE TABLE IF NOT EXISTS mirrored_admitted_nodes (
                public_key_hex TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL,
                slots INTEGER NOT NULL CHECK (slots >= 1),
                admitted_at_unix_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mirrored_revocations (
                public_key_hex TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL DEFAULT '',
                revoked_at_unix_ms INTEGER NOT NULL,
                mirrored_at_unix_ms INTEGER NOT NULL
            );",
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("init admission mirror schema: {err}"))
        })?;

        if version == 0 {
            conn.pragma_update(None, "user_version", ADMISSION_MIRROR_SCHEMA_VERSION)
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("stamp mirror user_version: {err}"))
                })?;
        }

        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin mirror init tx: {err}"))
        })?;
        tx.execute(
            "INSERT OR IGNORE INTO mirror_meta (id, admission_seq, last_gateway_generation) VALUES (1, 0, 0)",
            [],
        )
        .map_err(|err| GatewayContractError::Unavailable(format!("seed mirror_meta: {err}")))?;
        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit mirror init tx: {err}"))
        })?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Whether `node_public_key_hex` is permanently revoked in the gateway mirror.
    pub fn is_node_revoked(&self, node_public_key_hex: &str) -> Result<bool, GatewayContractError> {
        let conn = self.conn.lock();
        let found: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mirrored_revocations WHERE public_key_hex = ?1)",
                params![node_public_key_hex.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("check mirror revocation: {err}"))
            })?;
        Ok(found != 0)
    }

    /// Current monotonic `admission_seq` persisted in the mirror.
    pub fn admission_seq(&self) -> Result<u64, GatewayContractError> {
        let conn = self.conn.lock();
        Self::read_admission_seq(&conn)
    }

    /// Record an existing `gateway.db` generation in `<identity_dir>/admission_mirror.db`
    /// so wiping `gateway.db` later always advances past it (`SliceBudget.tla::GwLoseData`).
    pub fn note_gateway_generation(
        &self,
        gateway_generation: u64,
    ) -> Result<(), GatewayContractError> {
        let gen_i64 = i64::try_from(gateway_generation).unwrap_or(i64::MAX);
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE mirror_meta
             SET last_gateway_generation = MAX(last_gateway_generation, ?1)
             WHERE id = 1",
            params![gen_i64],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("note gateway_generation in mirror: {err}"))
        })?;
        Ok(())
    }

    /// Allocate a brand-new `gateway_generation` for a newly created or wiped
    /// `gateway.db`.
    ///
    /// * If `<identity_dir>/admission_mirror.db` survived a `gateway.db` wipe
    ///   (`last_gateway_generation > 0`), advances monotonically to `last + 1`.
    /// * If both databases are brand new (`last_gateway_generation == 0`),
    ///   mints a fresh random positive 48-bit integer (lossless in JS `Number`
    ///   and SQLite `INTEGER`) so even wiping both directories never collides
    ///   with previously adopted `(gateway_generation, mark_seq)` rows in
    ///   `kata-control`.
    pub fn allocate_fresh_gateway_generation(&self) -> Result<u64, GatewayContractError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin allocate_gen tx: {err}"))
        })?;
        let last: i64 = tx
            .query_row(
                "SELECT last_gateway_generation FROM mirror_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("read last_gateway_generation: {err}"))
            })?;
        let next: u64 = if last > 0 {
            u64::try_from(last).unwrap_or(1).saturating_add(1)
        } else {
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(kata_crypto::generate_shared_secret().as_bytes());
            let raw = u64::from_be_bytes([
                0, 0, digest[0], digest[1], digest[2], digest[3], digest[4], digest[5],
            ]);
            (raw & 0x0000_FFFF_FFFF_FFFF).max(1)
        };
        let next_i64 = i64::try_from(next).unwrap_or(i64::MAX);
        tx.execute(
            "UPDATE mirror_meta SET last_gateway_generation = ?1 WHERE id = 1",
            params![next_i64],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("persist last_gateway_generation: {err}"))
        })?;
        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit allocate_gen tx: {err}"))
        })?;
        Ok(next)
    }

    /// Read a consistent snapshot of the full admission + revocation mirror
    /// (`GET /control/v1/admission-mirror`).
    pub fn snapshot(&self) -> Result<AdmissionMirrorSnapshot, GatewayContractError> {
        let conn = self.conn.lock();
        Self::read_snapshot(&conn)
    }

    /// Record a single node revocation push (`POST /control/v1/revocations`),
    /// advancing `admission_seq = max(current, req.admission_seq)`.
    pub fn record_node_revocation(
        &self,
        req: &NodeRevocationSyncRequest,
        gateway_generation: u64,
        now_unix_ms: u64,
    ) -> Result<NodeRevocationSyncResponse, GatewayContractError> {
        let key_hex = req.node_public_key_hex.to_ascii_lowercase();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin mirror revocation tx: {err}"))
        })?;

        let existing_name: Option<String> = tx
            .query_row(
                "SELECT node_name FROM mirrored_admitted_nodes WHERE public_key_hex = ?1",
                params![key_hex],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("read admitted node name: {err}"))
            })?;
        let node_name = existing_name.unwrap_or_default();

        tx.execute(
            "DELETE FROM mirrored_admitted_nodes WHERE public_key_hex = ?1",
            params![key_hex],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("delete revoked admitted node: {err}"))
        })?;

        tx.execute(
            "INSERT INTO mirrored_revocations (
                public_key_hex, node_id, node_name, revoked_at_unix_ms, mirrored_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(public_key_hex) DO UPDATE SET
                node_id = excluded.node_id,
                node_name = CASE
                    WHEN excluded.node_name != '' THEN excluded.node_name
                    ELSE mirrored_revocations.node_name
                END,
                revoked_at_unix_ms = excluded.revoked_at_unix_ms,
                mirrored_at_unix_ms = excluded.mirrored_at_unix_ms",
            params![
                key_hex,
                req.node_id,
                node_name,
                i64::try_from(req.revoked_at_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(now_unix_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("record mirror revocation: {err}"))
        })?;

        let current_seq = Self::read_admission_seq(&tx)?;
        let next_seq = current_seq.max(req.admission_seq);
        tx.execute(
            "UPDATE mirror_meta SET admission_seq = ?1 WHERE id = 1",
            params![i64::try_from(next_seq).unwrap_or(i64::MAX)],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("advance mirror seq on revocation: {err}"))
        })?;

        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit mirror revocation tx: {err}"))
        })?;

        Ok(NodeRevocationSyncResponse {
            node_id: req.node_id.clone(),
            node_public_key_hex: key_hex,
            gateway_generation,
            mirrored_at_unix_ms: now_unix_ms,
        })
    }

    /// Atomically synchronize the mirror against `kata-control`'s full admission state
    /// (`POST /control/v1/admission-mirror`, ADR 0003 §2).
    ///
    /// If `req.admission_seq < current_seq`, refuses the overwrite and returns
    /// [`AdmissionMirrorSyncResponse::AdmissionRolledBack`] carrying the gateway's
    /// newer mirror so `kata-control` can adopt missed revocations before admitting
    /// any node `Hello`.
    pub fn sync_mirror(
        &self,
        req: &AdmissionMirrorSyncRequest,
        gateway_generation: u64,
        now_unix_ms: u64,
    ) -> Result<AdmissionMirrorSyncResponse, GatewayContractError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|err| {
            GatewayContractError::Unavailable(format!("begin sync_mirror tx: {err}"))
        })?;

        let current_seq = Self::read_admission_seq(&tx)?;
        if req.admission_seq < current_seq {
            let mirror = Self::read_snapshot(&tx)?;
            return Ok(AdmissionMirrorSyncResponse::AdmissionRolledBack { mirror });
        }

        // Revocations are monotonic: upsert every incoming revocation without ever
        // erasing an already-revoked public key.
        for rev in &req.revoked_nodes {
            let key_hex = rev.public_key_hex.to_ascii_lowercase();
            let mirrored_at = if rev.mirrored_at_unix_ms > 0 {
                rev.mirrored_at_unix_ms
            } else {
                now_unix_ms
            };
            tx.execute(
                "INSERT INTO mirrored_revocations (
                    public_key_hex, node_id, node_name, revoked_at_unix_ms, mirrored_at_unix_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(public_key_hex) DO UPDATE SET
                    node_id = excluded.node_id,
                    node_name = CASE
                        WHEN excluded.node_name != '' THEN excluded.node_name
                        ELSE mirrored_revocations.node_name
                    END,
                    revoked_at_unix_ms = excluded.revoked_at_unix_ms,
                    mirrored_at_unix_ms = excluded.mirrored_at_unix_ms",
                params![
                    key_hex,
                    rev.node_id,
                    rev.node_name,
                    i64::try_from(rev.revoked_at_unix_ms).unwrap_or(i64::MAX),
                    i64::try_from(mirrored_at).unwrap_or(i64::MAX),
                ],
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("upsert mirrored revocation: {err}"))
            })?;
        }

        let revoked_keys: HashSet<String> = {
            let mut stmt = tx
                .prepare("SELECT public_key_hex FROM mirrored_revocations")
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("prepare revoked keys: {err}"))
                })?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|err| {
                    GatewayContractError::Unavailable(format!("query revoked keys: {err}"))
                })?;
            rows.collect::<Result<HashSet<_>, _>>().map_err(|err| {
                GatewayContractError::Unavailable(format!("collect revoked keys: {err}"))
            })?
        };

        tx.execute("DELETE FROM mirrored_admitted_nodes", [])
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("clear mirrored_admitted_nodes: {err}"))
            })?;
        for node in &req.admitted_nodes {
            let key_hex = node.public_key_hex.to_ascii_lowercase();
            if revoked_keys.contains(&key_hex) {
                continue;
            }
            tx.execute(
                "INSERT INTO mirrored_admitted_nodes (
                    public_key_hex, node_id, node_name, slots, admitted_at_unix_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    key_hex,
                    node.node_id,
                    node.node_name,
                    i64::from(node.slots.max(1)),
                    i64::try_from(node.admitted_at_unix_ms).unwrap_or(i64::MAX),
                ],
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("insert mirrored admitted node: {err}"))
            })?;
        }

        tx.execute(
            "UPDATE mirror_meta SET admission_seq = ?1 WHERE id = 1",
            params![i64::try_from(req.admission_seq).unwrap_or(i64::MAX)],
        )
        .map_err(|err| {
            GatewayContractError::Unavailable(format!("update mirror_meta seq: {err}"))
        })?;

        tx.commit().map_err(|err| {
            GatewayContractError::Unavailable(format!("commit sync_mirror tx: {err}"))
        })?;

        Ok(AdmissionMirrorSyncResponse::Accepted {
            admission_seq: req.admission_seq,
            gateway_generation,
            synced_at_unix_ms: now_unix_ms,
        })
    }

    fn read_admission_seq(conn: &Connection) -> Result<u64, GatewayContractError> {
        let seq: i64 = conn
            .query_row(
                "SELECT admission_seq FROM mirror_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("read mirror admission_seq: {err}"))
            })?;
        Ok(u64::try_from(seq).unwrap_or(0))
    }

    fn read_snapshot(conn: &Connection) -> Result<AdmissionMirrorSnapshot, GatewayContractError> {
        let admission_seq = Self::read_admission_seq(conn)?;

        let mut admitted_stmt = conn
            .prepare(
                "SELECT node_id, node_name, public_key_hex, slots, admitted_at_unix_ms
                 FROM mirrored_admitted_nodes
                 ORDER BY node_id ASC, public_key_hex ASC",
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("prepare mirrored admitted: {err}"))
            })?;
        let admitted_nodes = admitted_stmt
            .query_map([], |r| {
                let slots_i64: i64 = r.get(3)?;
                let admitted_at: i64 = r.get(4)?;
                Ok(MirroredAdmittedNode {
                    node_id: r.get(0)?,
                    node_name: r.get(1)?,
                    public_key_hex: r.get(2)?,
                    slots: u32::try_from(slots_i64).unwrap_or(1).max(1),
                    admitted_at_unix_ms: u64::try_from(admitted_at).unwrap_or(0),
                })
            })
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("query mirrored admitted: {err}"))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("collect mirrored admitted: {err}"))
            })?;

        let mut revoked_stmt = conn
            .prepare(
                "SELECT node_id, node_name, public_key_hex, revoked_at_unix_ms, mirrored_at_unix_ms
                 FROM mirrored_revocations
                 ORDER BY node_id ASC, public_key_hex ASC",
            )
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("prepare mirrored revocations: {err}"))
            })?;
        let revoked_nodes = revoked_stmt
            .query_map([], |r| {
                let revoked_at: i64 = r.get(3)?;
                let mirrored_at: i64 = r.get(4)?;
                Ok(MirroredRevocation {
                    node_id: r.get(0)?,
                    node_name: r.get(1)?,
                    public_key_hex: r.get(2)?,
                    revoked_at_unix_ms: u64::try_from(revoked_at).unwrap_or(0),
                    mirrored_at_unix_ms: u64::try_from(mirrored_at).unwrap_or(0),
                })
            })
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("query mirrored revocations: {err}"))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("collect mirrored revocations: {err}"))
            })?;

        Ok(AdmissionMirrorSnapshot {
            admission_seq,
            admitted_nodes,
            revoked_nodes,
        })
    }
}
