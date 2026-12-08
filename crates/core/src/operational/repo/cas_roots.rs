//! CAS root liveness: the `cas_roots` upsert/release helpers and the verifier read.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::operational::OperationalDb;

impl OperationalDb {
    // -- CAS root liveness -------------------------------------------------

    /// EVERY `cas_roots` row, released or not, each carrying its own
    /// [`released`](StoredCasRoot::released) flag — the dangling-root verifier's
    /// ([`verify_authoritative_roots_resolve`](crate::operational::cas_liveness::verify_authoritative_roots_resolve))
    /// input, which states its own polarity over the flag.
    ///
    /// # Failure
    ///
    /// Propagates any read error rather than returning a partial set: a verifier
    /// that checked a partial set would report a clean boot it did not prove.
    pub fn stored_cas_roots(&self) -> KataResult<Vec<StoredCasRoot>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare("SELECT purpose, object_digest, released_at_ms FROM cas_roots")
                .map_err(|error| KataError::Storage(format!("prepare cas roots: {error}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(|error| KataError::Storage(format!("query cas roots: {error}")))?;
            let mut live = Vec::new();
            for row in rows {
                let row =
                    row.map_err(|error| KataError::Storage(format!("read cas root: {error}")))?;
                let (purpose, object_digest, released_at_ms) = row;
                let object = object_digest.as_slice().try_into().map_err(|_| {
                    KataError::Storage(format!(
                        "operational.db cas_roots.object_digest must be 32 bytes, got {}",
                        object_digest.len()
                    ))
                })?;
                live.push(StoredCasRoot {
                    purpose,
                    object,
                    released: released_at_ms.is_some(),
                });
            }
            Ok(live)
        })
    }
}

/// A stored CAS root row, as the dangling-root verifier sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCasRoot {
    /// The root's purpose label.
    pub purpose: String,
    /// The 32-byte CAS object digest the root names.
    pub object: [u8; 32],
    /// Whether the root's owner released it. A released root asserts no liveness, so
    /// the dangling-root verifier passes over it.
    pub released: bool,
}

/// A stored `cas_roots` row as the converge-or-refuse comparison reads it:
/// `(owner_kind, owner_execution_id, purpose, object_digest)`.
type CasRootIdentityRow = (String, Option<Vec<u8>>, String, Vec<u8>);

/// Establish a CAS root, returning its derived id.
///
/// # Invariant
///
/// Converge-or-refuse: a stored row whose owner, purpose, or object differs from the presented spec is a typed refusal, because the root id
/// is DERIVED from exactly those fields — divergence under an equal id is a hash
/// collision or a corrupt row, never a legitimate update.
///
/// A RELEASED root that is presented again is RE-ACQUIRED (`released_at_ms` back
/// to NULL) rather than left released: a released root asserts no liveness, so a
/// live reference over one would escape the dangling-root verifier. Re-declaring a
/// released Nix environment's manifest is the path that reaches this.
pub(in crate::operational) fn upsert_cas_root(
    tx: &Transaction<'_>,
    root: &crate::operational::CasRootSpec,
    now: i64,
) -> KataResult<[u8; 32]> {
    let root_id = root.root_id();
    let object_digest = root.object().as_slice();
    let owner_execution_id = root.owner().execution_id().map(|id| id.to_bytes());
    let existing: Option<CasRootIdentityRow> = tx
        .query_row(
            "SELECT owner_kind, owner_execution_id, purpose, object_digest
               FROM cas_roots WHERE root_id = ?1",
            params![root_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read cas root: {error}")))?;
    if let Some((owner_kind, stored_owner, purpose, digest)) = existing {
        if owner_kind != root.owner().as_str()
            || stored_owner.as_deref() != owner_execution_id.as_ref().map(|bytes| &bytes[..])
            || purpose != root.purpose()
            || digest.as_slice() != object_digest
        {
            return Err(KataError::Validation(
                "operational.db refuses to re-record a CAS root with a different owner, purpose, \
                 or object: a root id is DERIVED from exactly those fields"
                    .to_string(),
            ));
        }
        tx.execute(
            "UPDATE cas_roots SET released_at_ms = NULL
              WHERE root_id = ?1 AND released_at_ms IS NOT NULL",
            params![root_id.as_slice()],
        )
        .map_err(|error| KataError::Storage(format!("re-acquire cas root: {error}")))?;
        return Ok(root_id);
    }
    tx.execute(
        "INSERT INTO cas_roots
             (root_id, owner_kind, owner_execution_id, purpose, object_digest,
              created_at_ms, released_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        params![
            root_id.as_slice(),
            root.owner().as_str(),
            owner_execution_id.as_ref().map(|bytes| &bytes[..]),
            root.purpose(),
            object_digest,
            now,
        ],
    )
    .map_err(|error| KataError::Storage(format!("insert cas root: {error}")))?;
    Ok(root_id)
}

/// RELEASE one CAS root BY ID — today only a released Nix environment's manifest
/// root.
///
/// # Invariant
///
/// The row STAYS; release only stamps `released_at_ms`, and an already-released root
/// is NOT re-stamped, so the stamp records the first release. Nothing deletes the row
/// or reclaims the object.
///
/// Returns whether this call was the one that released the root. A `false` means
/// either already released or no such row; the caller that knows which row it asked
/// for is the one able to tell those apart, and neither is an error here.
pub(in crate::operational) fn release_cas_root(
    tx: &Transaction<'_>,
    root_id: &[u8; 32],
    released_at_ms: i64,
) -> KataResult<bool> {
    let released = tx
        .execute(
            "UPDATE cas_roots SET released_at_ms = ?2
              WHERE root_id = ?1 AND released_at_ms IS NULL",
            params![root_id.as_slice(), released_at_ms],
        )
        .map_err(|error| KataError::Storage(format!("release cas root by id: {error}")))?;
    Ok(released == 1)
}
