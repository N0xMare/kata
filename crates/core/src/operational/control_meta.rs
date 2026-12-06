//! Durable control-plane incarnation/generation metadata and lapsed node
//! incarnation fence in `operational.db` (ADR 0003 §4, `LeaseOrder.tla`,
//! `Restore.tla`).
//!
//! * `control_plane_meta` (singleton row `id = 1`) tracks `(control_generation,
//!   control_incarnation, restored_at_ms)`. Every normal `kata-control` boot
//!   atomically advances `control_incarnation += 1` inside the same
//!   `control_generation`, allowing live nodes to `Resume` within their lease
//!   window. `kata-control restore` mints a strictly different random
//!   `control_generation`, resets `control_incarnation = 1`, and stamps
//!   `restored_at_ms` so every prior node `Resume` is refused with `LeaseLapsed`
//!   and the restored control plane observes the restore dispatch hold `W`.
//! * `node_lapsed_incarnations` records every `(node_id, node_generation,
//!   node_incarnation)` whose lease expired or whose prior attempts were settled
//!   on `Hello`, closing the `LeaseOrder.tla::NoCapsuleAfterSettlement` window
//!   against late `Resume`s from already-settled incarnations.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

use super::OperationalDb;

/// Durable control-plane identity counters from `control_plane_meta`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPlaneMeta {
    /// Random positive generation identifier; changes ONLY on `kata-control restore`.
    pub control_generation: u64,
    /// Strictly increasing boot incarnation counter within `control_generation`.
    pub control_incarnation: u64,
    /// Non-null when this data directory was produced by `kata-control restore`
    /// and has not yet completed its post-restore dispatch hold `W`.
    pub restored_at_ms: Option<i64>,
}

fn fresh_random_generation(avoid: Option<u64>) -> u64 {
    loop {
        // ULID carries 80 bits of CSPRNG randomness in its low bits; mask to
        // positive non-zero signed 63-bit integer so SQLite INTEGER round-trips
        // cleanly without sign conversion issues.
        let bytes = Ulid::new().to_bytes();
        let low = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let masked = low & 0x7FFF_FFFF_FFFF_FFFF;
        let candidate = masked.max(1);
        if avoid != Some(candidate) {
            return candidate;
        }
    }
}

impl OperationalDb {
    /// Read `control_plane_meta` strictly read-only (`immutable=1`) without
    /// creating `-wal` / `-shm` sidecars or mutating `path` (used by
    /// `DataDirLock::acquire` preflight to recognize a clean offline-restored
    /// `data_dir`).
    pub fn read_control_plane_meta_readonly(
        path: &std::path::Path,
    ) -> KataResult<Option<ControlPlaneMeta>> {
        let raw = path.to_str().ok_or_else(|| {
            KataError::Storage(format!("non-UTF-8 operational.db path {}", path.display()))
        })?;
        let encoded = raw
            .replace('%', "%25")
            .replace('?', "%3F")
            .replace('#', "%23");
        let uri = format!("file:{encoded}?immutable=1");
        let conn = rusqlite::Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_URI
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| {
            KataError::Storage(format!(
                "open {} read-only for control_plane_meta: {err}",
                path.display()
            ))
        })?;
        conn.query_row(
            "SELECT control_generation, control_incarnation, restored_at_ms
               FROM control_plane_meta
              WHERE id = 1",
            [],
            |row| {
                let generation: i64 = row.get(0)?;
                let incarnation: i64 = row.get(1)?;
                let restored_at_ms: Option<i64> = row.get(2)?;
                Ok(ControlPlaneMeta {
                    control_generation: u64::try_from(generation).unwrap_or(1),
                    control_incarnation: u64::try_from(incarnation).unwrap_or(0),
                    restored_at_ms,
                })
            },
        )
        .optional()
        .map_err(|err| KataError::Storage(format!("read control_plane_meta: {err}")))
    }

    /// Read the current `control_plane_meta` row, or `None` if no control plane
    /// has booted against this database yet.
    pub fn control_plane_meta(&self) -> KataResult<Option<ControlPlaneMeta>> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT control_generation, control_incarnation, restored_at_ms
                   FROM control_plane_meta
                  WHERE id = 1",
                [],
                |row| {
                    let generation: i64 = row.get(0)?;
                    let incarnation: i64 = row.get(1)?;
                    let restored_at_ms: Option<i64> = row.get(2)?;
                    Ok(ControlPlaneMeta {
                        control_generation: u64::try_from(generation).unwrap_or(1),
                        control_incarnation: u64::try_from(incarnation).unwrap_or(0),
                        restored_at_ms,
                    })
                },
            )
            .optional()
            .map_err(|err| KataError::Storage(format!("read control_plane_meta: {err}")))
        })
    }

    /// Atomically advance `control_incarnation` on `kata-control serve` boot.
    ///
    /// On a fresh database with no row yet, seeds a random positive
    /// `control_generation` with `control_incarnation = 1`. On subsequent boots,
    /// preserves `control_generation` and increments `control_incarnation += 1`.
    pub fn advance_control_incarnation_on_boot(&self) -> KataResult<ControlPlaneMeta> {
        self.in_writer_txn(|tx| {
            let existing: Option<(i64, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT control_generation, control_incarnation, restored_at_ms
                       FROM control_plane_meta
                      WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("query control_plane_meta on boot: {err}"))
                })?;

            if let Some((generation, incarnation, restored_at_ms)) = existing {
                let next_inc = incarnation.saturating_add(1).max(1);
                tx.execute(
                    "UPDATE control_plane_meta
                        SET control_incarnation = ?1
                      WHERE id = 1",
                    params![next_inc],
                )
                .map_err(|err| KataError::Storage(format!("advance control_incarnation: {err}")))?;
                Ok(ControlPlaneMeta {
                    control_generation: u64::try_from(generation).unwrap_or(1),
                    control_incarnation: u64::try_from(next_inc).unwrap_or(1),
                    restored_at_ms,
                })
            } else {
                let generation = fresh_random_generation(None);
                let gen_i64 = i64::try_from(generation).unwrap_or(1);
                tx.execute(
                    "INSERT INTO control_plane_meta (
                         id, control_generation, control_incarnation, restored_at_ms
                     ) VALUES (1, ?1, 1, NULL)",
                    params![gen_i64],
                )
                .map_err(|err| {
                    KataError::Storage(format!("seed control_plane_meta on boot: {err}"))
                })?;
                Ok(ControlPlaneMeta {
                    control_generation: generation,
                    control_incarnation: 1,
                    restored_at_ms: None,
                })
            }
        })
    }

    /// Mint a brand-new `control_generation` on `kata-control restore`, reset
    /// `control_incarnation = 1`, and stamp `restored_at_ms` so the next boot
    /// refuses every pre-restore `Resume` and enforces the restore dispatch hold `W`
    /// (ADR 0003 §2/§4, M0 F5).
    pub fn mint_restored_control_generation(&self, now_ms: i64) -> KataResult<ControlPlaneMeta> {
        self.in_writer_txn(|tx| {
            let prev_gen: Option<i64> = tx
                .query_row(
                    "SELECT control_generation FROM control_plane_meta WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| {
                    KataError::Storage(format!("read prior control_generation on restore: {err}"))
                })?;
            let avoid = prev_gen.and_then(|v| u64::try_from(v).ok());
            let new_gen = fresh_random_generation(avoid);
            let new_gen_i64 = i64::try_from(new_gen).unwrap_or(1);
            tx.execute(
                "INSERT INTO control_plane_meta (
                     id, control_generation, control_incarnation, restored_at_ms
                 ) VALUES (1, ?1, 1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                     control_generation = excluded.control_generation,
                     control_incarnation = 1,
                     restored_at_ms = excluded.restored_at_ms",
                params![new_gen_i64, now_ms],
            )
            .map_err(|err| {
                KataError::Storage(format!("mint restored control_generation: {err}"))
            })?;
            Ok(ControlPlaneMeta {
                control_generation: new_gen,
                control_incarnation: 1,
                restored_at_ms: Some(now_ms),
            })
        })
    }

    /// Clear `restored_at_ms` once the post-restore dispatch hold `W` has
    /// elapsed cleanly.
    pub fn clear_restored_hold_marker(&self) -> KataResult<()> {
        self.in_writer_txn(|tx| {
            tx.execute(
                "UPDATE control_plane_meta SET restored_at_ms = NULL WHERE id = 1",
                [],
            )
            .map_err(|err| {
                KataError::Storage(format!("clear control_plane_meta restored_at_ms: {err}"))
            })?;
            Ok(())
        })
    }

    /// Durably mark `(node_id, node_generation, node_incarnation)` as lapsed
    /// once its silent lease window expires or a fresh `Hello` settles its prior
    /// attempts. Any later `Resume` naming this triple is refused with `LeaseLapsed`.
    pub fn mark_node_incarnation_lapsed(
        &self,
        node_id: &str,
        node_generation: u64,
        node_incarnation: u64,
        lapsed_at_ms: i64,
    ) -> KataResult<()> {
        if node_id.trim().is_empty() || node_generation == 0 || node_incarnation == 0 {
            return Err(KataError::Validation(
                "node_lapsed_incarnations requires non-empty node_id and >= 1 generation/incarnation"
                    .to_owned(),
            ));
        }
        let gen_i64 = i64::try_from(node_generation)
            .map_err(|_| KataError::Validation("node_generation exceeds i64 range".to_owned()))?;
        let inc_i64 = i64::try_from(node_incarnation)
            .map_err(|_| KataError::Validation("node_incarnation exceeds i64 range".to_owned()))?;
        self.in_writer_txn(|tx| {
            tx.execute(
                "INSERT INTO node_lapsed_incarnations (
                     node_id, node_generation, node_incarnation, lapsed_at_ms
                 ) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(node_id, node_generation, node_incarnation) DO NOTHING",
                params![node_id, gen_i64, inc_i64, lapsed_at_ms],
            )
            .map_err(|err| {
                KataError::Storage(format!(
                    "mark node incarnation lapsed ({node_id}, {node_generation}, {node_incarnation}): {err}"
                ))
            })?;
            Ok(())
        })
    }

    /// Check whether `(node_id, node_generation, node_incarnation)` has already
    /// been durably lapsed/settled.
    pub fn is_node_incarnation_lapsed(
        &self,
        node_id: &str,
        node_generation: u64,
        node_incarnation: u64,
    ) -> KataResult<bool> {
        let Ok(gen_i64) = i64::try_from(node_generation) else {
            return Ok(false);
        };
        let Ok(inc_i64) = i64::try_from(node_incarnation) else {
            return Ok(false);
        };
        self.with_read(|conn| {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM node_lapsed_incarnations
                          WHERE node_id = ?1 AND node_generation = ?2 AND node_incarnation = ?3
                     )",
                    params![node_id, gen_i64, inc_i64],
                    |row| row.get(0),
                )
                .map_err(|err| {
                    KataError::Storage(format!("check node_lapsed_incarnations: {err}"))
                })?;
            Ok(exists)
        })
    }
}
