//! Backend-neutral Content Plane protocol contract (ADR 0005 Layer 2).
//!
//! This crate defines the pure contract shared by every Content Plane
//! implementation — both Topology A (all-Linux native [`CasStore`] over
//! authenticated HTTP/h2) and Topology B (100%-Rust Cloudflare R2 via AWS S3
//! SigV4 presigned transfers) — without linking any storage backend, HTTP
//! server, or HTTP client.
//!
//! # Core invariants
//!
//! * **Standard SHA-256 addressing:** every object is addressed by
//!   [`CasAddress`] (`<64-hex>.sha256`), where the 32-byte digest is raw
//!   `SHA-256(bytes)`, matching R2's storage-layer `x-amz-content-sha256` and
//!   `sha256sum` byte-for-byte.
//! * **Bytes-before-reference:** a [`ContentReceipt`] is minted only after a
//!   backend proves the exact bytes are durably stored (fsync'd `CasStore`
//!   write or verified `HEAD` on R2).
//! * **Per-attempt bounds:** [`AttemptContentBudget`] is enforced before a
//!   byte lands or a presigned PUT URL is minted.
//! * **Attempt-scoped read authorization:** [`AttemptReadSet`] restricts reads
//!   to objects explicitly authorized for a live attempt.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use async_trait::async_trait;
use kata_types::cache::{CasAddress, cas_address_for_canonical_bytes};
use parking_lot::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Wire version of the kata Content Plane protocol.
pub const CONTENT_PROTOCOL_VERSION: u32 = 1;

/// Required integrity header on Topology A (native HTTP/h2) PUT requests.
pub const HEADER_CONTENT_SHA256: &str = "x-kata-content-sha256";

/// Required integrity header on Topology B (Cloudflare R2 S3-compatible) PUT requests.
pub const HEADER_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";

/// Canonical object key layout shared across R2 buckets and HTTP routes:
/// `cas/<first-two-hex>/<64-hex>.sha256`.
#[must_use]
pub fn cas_object_key(address: &CasAddress) -> String {
    let rendered = address.to_string();
    let shard = &rendered[0..2];
    format!("cas/{shard}/{rendered}")
}

/// Serde adapter encoding [`CasAddress`] as its canonical `<64-hex>.sha256` string.
pub mod serde_cas_address {
    use super::{CasAddress, FromStr};
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        address: &CasAddress,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&address.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<CasAddress, D::Error> {
        let raw = <String as serde::Deserialize>::deserialize(deserializer)?;
        CasAddress::from_str(&raw).map_err(de::Error::custom)
    }
}

/// Metadata returned by a Content Plane `HEAD` probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContentObjectMeta {
    /// Self-describing SHA-256 content address (`<64-hex>.sha256`).
    #[serde(with = "serde_cas_address")]
    #[schemars(with = "String")]
    pub address: CasAddress,
    /// Exact canonical byte length of the stored object.
    pub size_bytes: u64,
}

/// Proof that an object's bytes are durably stored in a Content Plane backend.
///
/// Backends must mint this receipt ONLY after bytes are verified durable
/// (bytes-before-reference), never optimistically before upload or HEAD proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContentReceipt {
    #[serde(with = "serde_cas_address")]
    #[schemars(with = "String")]
    address: CasAddress,
    size_bytes: u64,
    backend: String,
}

impl ContentReceipt {
    /// Mint a receipt after a backend has verified the object's bytes are durable.
    #[must_use]
    pub fn mint_verified(address: CasAddress, size_bytes: u64, backend: impl Into<String>) -> Self {
        Self {
            address,
            size_bytes,
            backend: backend.into(),
        }
    }

    /// The object's verified content address.
    #[must_use]
    pub const fn address(&self) -> CasAddress {
        self.address
    }

    /// The object's verified byte length.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Identifier of the Content Plane backend that attested durability.
    #[must_use]
    pub fn backend(&self) -> &str {
        &self.backend
    }
}

/// Per-attempt byte and object-count ceiling enforced before any byte lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttemptContentBudget {
    /// Maximum total bytes this attempt may upload.
    pub max_bytes: u64,
    /// Maximum distinct objects this attempt may upload.
    pub max_objects: u64,
}

/// Snapshot of a live attempt's consumed content upload budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttemptBudgetUsage {
    /// Bytes reserved/uploaded so far.
    pub bytes_used: u64,
    /// Distinct objects reserved/uploaded so far.
    pub objects_used: u64,
}

/// Explicit set of content addresses a live attempt is authorized to read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttemptReadSet {
    allowed: HashSet<CasAddress>,
}

impl AttemptReadSet {
    /// Build a read-set from an iterator of authorized addresses.
    #[must_use]
    pub fn new(addresses: impl IntoIterator<Item = CasAddress>) -> Self {
        Self {
            allowed: addresses.into_iter().collect(),
        }
    }

    /// Add an address to the authorized read-set (e.g., an object uploaded by
    /// the same attempt).
    pub fn insert(&mut self, address: CasAddress) {
        self.allowed.insert(address);
    }

    /// Whether `address` is authorized for reading.
    #[must_use]
    pub fn contains(&self, address: &CasAddress) -> bool {
        self.allowed.contains(address)
    }

    /// Refuse with [`ContentError::NotAuthorized`] when `address` is not in the read-set.
    pub fn require_authorized(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<(), ContentError> {
        if self.allowed.contains(&address) {
            Ok(())
        } else {
            Err(ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            })
        }
    }

    /// Number of authorized addresses.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    /// Whether the read-set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
}

/// HTTP method for a short-lived authorized transfer grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum TransferMethod {
    /// Upload an exact-size, exact-SHA-256 object.
    Put,
    /// Download an authorized object.
    Get,
}

/// Short-lived, exact-object transfer grant issued by a Content Plane control endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PresignedTransfer {
    /// Content Plane protocol version (`CONTENT_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// HTTP verb (`PUT` or `GET`).
    pub method: TransferMethod,
    /// Target URL (authenticated native endpoint or SigV4-presigned R2 URL).
    pub url: String,
    /// Exact headers the client must send (e.g., `content-length`,
    /// `x-amz-content-sha256` / `x-kata-content-sha256`, `authorization`).
    pub required_headers: BTreeMap<String, String>,
    /// Expected content address bound into this transfer.
    #[serde(with = "serde_cas_address")]
    #[schemars(with = "String")]
    pub expected_address: CasAddress,
    /// Expected canonical byte length bound into this transfer (0 when unknown
    /// for a GET grant whose backend defers length check until download).
    pub expected_size_bytes: u64,
    /// Unix epoch timestamp (seconds) after which this grant expires.
    pub expires_at_unix: u64,
}

/// Typed failures returned across every Content Plane implementation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ContentError {
    /// Payload bytes did not hash to their expected SHA-256 [`CasAddress`].
    #[error("content digest mismatch: expected {expected}, actual {actual}")]
    DigestMismatch {
        /// Address claimed by the caller or metadata.
        expected: CasAddress,
        /// Address computed over the actual bytes.
        actual: CasAddress,
    },
    /// Payload length did not match the declared or stored length.
    #[error("content size mismatch: expected {expected} bytes, actual {actual} bytes")]
    SizeMismatch {
        /// Declared or expected byte count.
        expected: u64,
        /// Observed byte count.
        actual: u64,
    },
    /// Per-attempt byte or object-count ceiling would be exceeded.
    #[error("attempt {attempt_id:?} content budget exceeded: {reason}")]
    BudgetExceeded {
        /// Live attempt identifier.
        attempt_id: String,
        /// Human-readable refusal reason naming the violated bound.
        reason: String,
    },
    /// Attempt is not registered or is not authorized for the requested object.
    #[error("attempt {attempt_id:?} is not authorized to access content object {address}")]
    NotAuthorized {
        /// Attempt identifier presented by the caller.
        attempt_id: String,
        /// Content address that was refused.
        address: CasAddress,
    },
    /// Content object does not exist in the backend.
    #[error("content object not found: {address}")]
    NotFound {
        /// Missing content address.
        address: CasAddress,
    },
    /// Storage backend or network transport failed.
    #[error("content backend unavailable: {0}")]
    BackendUnavailable(String),
    /// Malformed or inconsistent caller request.
    #[error("invalid content request: {0}")]
    InvalidRequest(String),
}

/// Verify that `bytes` matches `expected_address` (standard raw SHA-256) and,
/// if provided, `expected_size_bytes`.
pub fn verify_object_bytes(
    expected_address: CasAddress,
    expected_size_bytes: Option<u64>,
    bytes: &[u8],
) -> Result<(), ContentError> {
    let actual_size = bytes.len() as u64;
    if let Some(expected_size) = expected_size_bytes
        && actual_size != expected_size
    {
        return Err(ContentError::SizeMismatch {
            expected: expected_size,
            actual: actual_size,
        });
    }
    let actual_address = cas_address_for_canonical_bytes(bytes);
    if actual_address != expected_address {
        return Err(ContentError::DigestMismatch {
            expected: expected_address,
            actual: actual_address,
        });
    }
    Ok(())
}

#[derive(Debug)]
struct AttemptPolicyState {
    budget: AttemptContentBudget,
    read_set: AttemptReadSet,
    /// Distinct objects already reserved/uploaded by this attempt, mapped to
    /// their declared size so idempotent retries neither double-charge quota
    /// nor permit silently swapping lengths.
    reserved_puts: HashMap<CasAddress, u64>,
    usage: AttemptBudgetUsage,
}

/// Shared, thread-safe registry enforcing per-attempt budgets and read-sets
/// identically across both Topology A (Linux native) and Topology B (R2).
#[derive(Debug, Default)]
pub struct AttemptPolicyRegistry {
    attempts: Mutex<HashMap<String, AttemptPolicyState>>,
}

impl AttemptPolicyRegistry {
    /// Create an empty registry with no live attempts.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the policy for a live attempt.
    pub fn register_attempt(
        &self,
        attempt_id: impl Into<String>,
        budget: AttemptContentBudget,
        read_set: AttemptReadSet,
    ) {
        let mut guard = self.attempts.lock();
        guard.insert(
            attempt_id.into(),
            AttemptPolicyState {
                budget,
                read_set,
                reserved_puts: HashMap::new(),
                usage: AttemptBudgetUsage::default(),
            },
        );
    }

    /// Revoke an attempt's content access once the attempt finishes or is fenced.
    pub fn revoke_attempt(&self, attempt_id: &str) {
        let mut guard = self.attempts.lock();
        guard.remove(attempt_id);
    }

    /// Inspect current budget usage for a registered attempt.
    #[must_use]
    pub fn usage(&self, attempt_id: &str) -> Option<AttemptBudgetUsage> {
        self.attempts.lock().get(attempt_id).map(|s| s.usage)
    }

    /// Reserve budget for uploading `(address, size_bytes)` on behalf of `attempt_id`.
    ///
    /// Refuses with [`ContentError::NotAuthorized`] if `attempt_id` is not live,
    /// or [`ContentError::BudgetExceeded`] before a single byte lands past the
    /// byte or object-count ceiling. An identical repeat `(address, size_bytes)`
    /// for the same attempt is idempotent and does not double-charge.
    pub fn reserve_put(
        &self,
        attempt_id: &str,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<(), ContentError> {
        let mut guard = self.attempts.lock();
        let Some(state) = guard.get_mut(attempt_id) else {
            return Err(ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            });
        };

        if let Some(&existing_size) = state.reserved_puts.get(&address) {
            if existing_size != size_bytes {
                return Err(ContentError::SizeMismatch {
                    expected: existing_size,
                    actual: size_bytes,
                });
            }
            return Ok(());
        }

        let next_objects = state.usage.objects_used.saturating_add(1);
        if next_objects > state.budget.max_objects {
            return Err(ContentError::BudgetExceeded {
                attempt_id: attempt_id.to_owned(),
                reason: format!(
                    "object count {next_objects} exceeds max_objects {}",
                    state.budget.max_objects
                ),
            });
        }

        let Some(next_bytes) = state.usage.bytes_used.checked_add(size_bytes) else {
            return Err(ContentError::BudgetExceeded {
                attempt_id: attempt_id.to_owned(),
                reason: format!(
                    "byte count overflow adding {size_bytes} to {} (max_bytes {})",
                    state.usage.bytes_used, state.budget.max_bytes
                ),
            });
        };
        if next_bytes > state.budget.max_bytes {
            return Err(ContentError::BudgetExceeded {
                attempt_id: attempt_id.to_owned(),
                reason: format!(
                    "byte total {next_bytes} exceeds max_bytes {}",
                    state.budget.max_bytes
                ),
            });
        }

        state.reserved_puts.insert(address, size_bytes);
        state.usage.bytes_used = next_bytes;
        state.usage.objects_used = next_objects;
        Ok(())
    }

    /// Release a previously reserved PUT when the upload fails before committing,
    /// keeping the attempt's quota accurate.
    pub fn release_put(&self, attempt_id: &str, address: CasAddress) {
        let mut guard = self.attempts.lock();
        if let Some(state) = guard.get_mut(attempt_id)
            && let Some(size_bytes) = state.reserved_puts.remove(&address)
        {
            state.usage.bytes_used = state.usage.bytes_used.saturating_sub(size_bytes);
            state.usage.objects_used = state.usage.objects_used.saturating_sub(1);
        }
    }

    /// Grant read access to an object that the attempt itself just uploaded.
    pub fn allow_read(&self, attempt_id: &str, address: CasAddress) {
        let mut guard = self.attempts.lock();
        if let Some(state) = guard.get_mut(attempt_id) {
            state.read_set.insert(address);
        }
    }

    /// Verify that `attempt_id` is live and authorized to read `address`.
    pub fn check_read(&self, attempt_id: &str, address: CasAddress) -> Result<(), ContentError> {
        let guard = self.attempts.lock();
        let Some(state) = guard.get(attempt_id) else {
            return Err(ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            });
        };
        state.read_set.require_authorized(attempt_id, address)
    }
}

/// Portable Content Plane boundary shared by Topology A (Linux native CAS over
/// HTTP/h2) and Topology B (Cloudflare R2 via SigV4 presigned transfers).
#[async_trait]
pub trait ContentPlane: Send + Sync {
    /// Stable backend identifier recorded in [`ContentReceipt::backend`].
    fn backend_name(&self) -> &'static str;

    /// Authorize an exact-address, exact-size upload for `attempt_id`, enforcing
    /// its [`AttemptContentBudget`] before minting the transfer grant.
    async fn authorize_put(
        &self,
        attempt_id: &str,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<PresignedTransfer, ContentError>;

    /// Authorize a download of `address` for `attempt_id`, enforcing its
    /// [`AttemptReadSet`] before minting the transfer grant.
    async fn authorize_get(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<PresignedTransfer, ContentError>;

    /// Upload `bytes` under `attempt_id`, enforcing budget, SHA-256 digest, and
    /// bytes-before-reference before returning a [`ContentReceipt`].
    async fn put_bytes(
        &self,
        attempt_id: &str,
        expected_address: CasAddress,
        bytes: Vec<u8>,
    ) -> Result<ContentReceipt, ContentError>;

    /// Download `address` under `attempt_id`, enforcing read-set authorization
    /// and re-verifying standard SHA-256 over the returned bytes.
    async fn get_bytes(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<Vec<u8>, ContentError>;

    /// Probe whether `address` exists and return its recorded length.
    async fn head(&self, address: CasAddress) -> Result<Option<ContentObjectMeta>, ContentError>;

    /// Verify that `address` is durably present with `expected_size_bytes` and
    /// mint a [`ContentReceipt`] (bytes-before-reference).
    async fn verify_and_receipt(
        &self,
        address: CasAddress,
        expected_size_bytes: u64,
    ) -> Result<ContentReceipt, ContentError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_object_key_uses_two_hex_shard_and_sha256_suffix() {
        let addr = cas_address_for_canonical_bytes(b"hello kata content plane");
        let key = cas_object_key(&addr);
        let rendered = addr.to_string();
        assert!(rendered.ends_with(".sha256"), "{rendered}");
        assert_eq!(key, format!("cas/{}/{rendered}", &rendered[0..2]));
    }

    #[test]
    fn receipt_and_transfer_round_trip_json_and_emit_schema() {
        let addr = cas_address_for_canonical_bytes(b"receipt-bytes");
        let receipt = ContentReceipt::mint_verified(addr, 13, "local-cas");
        let encoded = serde_json::to_string(&receipt).unwrap();
        let decoded: ContentReceipt = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, receipt);
        assert!(encoded.contains(&addr.to_string()));

        let schema = schemars::schema_for!(PresignedTransfer);
        let schema_json = serde_json::to_string(&schema).unwrap();
        assert!(schema_json.contains("expected_address"));
        assert!(schema_json.contains("required_headers"));
    }

    #[test]
    fn policy_registry_enforces_byte_and_object_caps_and_read_set() {
        let registry = AttemptPolicyRegistry::new();
        let input = cas_address_for_canonical_bytes(b"authorized-input");
        let forbidden = cas_address_for_canonical_bytes(b"other-attempt-secret");
        let out1 = cas_address_for_canonical_bytes(b"123456");
        let out2 = cas_address_for_canonical_bytes(b"12345");
        let out3 = cas_address_for_canonical_bytes(b"x");

        registry.register_attempt(
            "att-1",
            AttemptContentBudget {
                max_bytes: 10,
                max_objects: 2,
            },
            AttemptReadSet::new([input]),
        );

        assert!(registry.check_read("att-1", input).is_ok());
        assert_eq!(
            registry.check_read("att-1", forbidden),
            Err(ContentError::NotAuthorized {
                attempt_id: "att-1".to_owned(),
                address: forbidden,
            })
        );

        // First put fits (6/10 bytes, 1/2 objects).
        assert!(registry.reserve_put("att-1", out1, 6).is_ok());
        // Idempotent retry of the same address + size does not double-charge.
        assert!(registry.reserve_put("att-1", out1, 6).is_ok());
        assert_eq!(
            registry.usage("att-1"),
            Some(AttemptBudgetUsage {
                bytes_used: 6,
                objects_used: 1,
            })
        );

        // Second put exceeds max_bytes (6 + 5 = 11 > 10) -> refused before landing.
        assert!(matches!(
            registry.reserve_put("att-1", out2, 5),
            Err(ContentError::BudgetExceeded { .. })
        ));
        assert_eq!(
            registry.usage("att-1"),
            Some(AttemptBudgetUsage {
                bytes_used: 6,
                objects_used: 1,
            })
        );

        // Smaller second put fits (6 + 1 = 7 <= 10, 2/2 objects).
        assert!(registry.reserve_put("att-1", out3, 1).is_ok());
        // Third distinct object exceeds max_objects (3 > 2).
        assert!(matches!(
            registry.reserve_put("att-1", forbidden, 1),
            Err(ContentError::BudgetExceeded { .. })
        ));

        // Revocation denies all further reads and puts.
        registry.revoke_attempt("att-1");
        assert!(matches!(
            registry.check_read("att-1", input),
            Err(ContentError::NotAuthorized { .. })
        ));
    }

    #[test]
    fn verify_object_bytes_catches_size_and_digest_corruption() {
        let payload = b"canonical-content";
        let addr = cas_address_for_canonical_bytes(payload);
        assert!(verify_object_bytes(addr, Some(payload.len() as u64), payload).is_ok());
        assert!(matches!(
            verify_object_bytes(addr, Some(payload.len() as u64 + 1), payload),
            Err(ContentError::SizeMismatch { .. })
        ));
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xff;
        assert!(matches!(
            verify_object_bytes(addr, Some(tampered.len() as u64), &tampered),
            Err(ContentError::DigestMismatch { .. })
        ));
    }
}
