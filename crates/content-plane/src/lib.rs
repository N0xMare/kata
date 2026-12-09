//! Portable Content Plane backends and node-side NVMe cache (ADR 0005 Layer 2).
//!
//! Two first-class backends implement the exact same
//! [`kata_content_contract::ContentPlane`] contract with standard raw
//! `SHA-256` content addressing (`<64-hex>.sha256`):
//!
//! 1. **Topology A (All-Linux native):** [`local::LocalCasContentPlane`] wraps
//!    [`kata_core::store::CasStore`] directly and serves an authenticated
//!    HTTP Content Protocol (`local::local_content_router` +
//!    `local::HttpLocalContentPlane`).
//! 2. **Topology B (100%-Rust Cloudflare R2):** [`r2::R2ContentPlane`] speaks
//!    Cloudflare R2's S3-compatible API using pure-Rust AWS SigV4 presigned
//!    transfers ([`r2_sigv4`]) — zero Workers, zero TypeScript, zero
//!    third-party S3 SDK.
//!
//! Every execution node (in either topology) may front its backend with
//! [`node_cache::NodeContentCache`], a bounded local NVMe disk cache that
//! re-verifies SHA-256 on read and write and pins all live-attempt objects
//! against LRU eviction.

#![forbid(unsafe_code)]

pub mod backup_ship;
pub mod build_cache;
pub mod firecracker_r2;
pub mod local;
pub mod node_cache;
pub mod r2;
pub mod r2_sigv4;

pub use kata_content_contract::{
    AttemptBudgetUsage, AttemptContentBudget, AttemptPolicyRegistry, AttemptReadSet,
    CONTENT_PROTOCOL_VERSION, ContentError, ContentObjectMeta, ContentPlane, ContentReceipt,
    HEADER_AMZ_CONTENT_SHA256, HEADER_CONTENT_SHA256, PresignedTransfer, TransferMethod,
    cas_object_key, verify_object_bytes,
};

/// Install the workspace's `rustls` ring crypto provider (idempotent).
pub(crate) fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Current Unix epoch seconds (saturating at 0 if system clock predates epoch).
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
