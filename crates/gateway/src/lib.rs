//! All-Linux Rust Model Gateway implementation (ADR 0003 §5, ADR 0005 Layer 4).
//!
//! * [`journal::GatewayJournal`] — fsync-durable SQLite journal (`gateway.db`)
//!   for spend slices, cross-slice bounded scopes (M0 F2), `OPEN`/`CLOSED`/`UNKNOWN`
//!   marks, node revocation mirror, and single-refresher OAuth locks.
//! * [`server`] — `axum` HTTP server exposing control endpoints (`/control/v1/*`)
//!   and credential-injecting model proxy endpoints (`/v1/responses`,
//!   `/v1/messages`, `/v1/chat/completions`), supporting direct upstream
//!   providers OR Cloudflare AI Gateway base URLs.
//! * [`client`] — pure-Rust Ed25519-signing node proxy client and control-plane
//!   slice/revocation client compatible with BOTH Linux `bin/kata-gateway` and
//!   `cloudflare/gateway/`.

#![forbid(unsafe_code)]

pub mod client;
pub mod control_tunnel;
pub mod journal;
pub mod mirror;
pub mod oauth;
pub mod server;
pub mod sse;
pub mod ws;

pub use client::{GatewayControlClient, GatewayNodeClient, NodeProxyResponse};
pub use control_tunnel::{
    DEFAULT_GATEWAY_TUNNEL_REQUEST_TIMEOUT, GATEWAY_TUNNEL_DOMAIN, GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
    GATEWAY_TUNNEL_MAX_BODY_BYTES, GATEWAY_TUNNEL_MAX_FRAME_BYTES, GATEWAY_TUNNEL_MAX_INFLIGHT,
    GATEWAY_TUNNEL_PATH, GATEWAY_TUNNEL_PROTOCOL_VERSION, GATEWAY_TUNNEL_ROLE,
    GatewayControlTunnelClient, GatewayControlTunnelClientConfig, GatewayControlTunnelRegistry,
    GatewayControlTunnelRegistryConfig, GatewayTunnelFrame, GatewayTunnelHelloPayload,
    GatewayTunnelWelcomePayload, TunneledHttpResponse, VerifiedGatewayTunnelHello,
    load_or_create_gateway_key, parse_gateway_tunnel_key_binding, resolve_tunnel_cf_access,
    validate_canonical_gateway_id, validate_control_method, validate_control_path_and_query,
};
pub use journal::{
    AdmittedMark, GATEWAY_JOURNAL_SCHEMA_VERSION, GatewayJournal, OpenMarkRequest,
    WsAuthorizedSlice,
};
pub use kata_gateway_contract::{
    ALLOWED_CLIENT_FORWARD_HEADERS, AdmissionMirrorSnapshot, AdmissionMirrorSyncRequest,
    AdmissionMirrorSyncResponse, CfAccessAuth, DEFAULT_GATEWAY_SETTLEMENT_GRACE_MS,
    EMPTY_BODY_SHA256_HEX, GATEWAY_NODE_AUTH_DOMAIN, GATEWAY_PROTOCOL_VERSION,
    GATEWAY_WS_BEARER_PREFIX, GatewayContractError, GatewayErrorBody, GatewayRefusalCode,
    HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET, HEADER_MODEL, HEADER_SHOULD_RETRY,
    HEADER_SLICE_LOW_WATER, HEADER_UPSTREAM_ACTION, LoginMode, MAX_AUTH_SKEW_MS, MarkRecord,
    MarkTerminal, MarkUsage, MirroredAdmittedNode, MirroredRevocation, ModelPricingRate,
    ModelProtocol, NodeRevocationSyncRequest, NodeRevocationSyncResponse, OAuthCredentialStatus,
    OAuthCredentialUpsertRequest, OAuthRefreshLockRequest, OAuthRefreshLockResponse, ScopeBound,
    SliceClosedResponse, SliceEffectVerdict, SliceGrantRequest, SliceGrantResponse,
    SliceRefillRequest, SliceRevokeRequest, WsAuthEnvelope, evaluate_slice_effect_verdict,
    export_gateway_schemas, node_request_signing_bytes,
};
pub use mirror::{ADMISSION_MIRROR_SCHEMA_VERSION, AdmissionMirror};
pub use oauth::{
    DEFAULT_ANTIGRAVITY_BASE_URL, DEFAULT_CHATGPT_BACKEND_BASE_URL, DEFAULT_GOOGLE_GEMINI_BASE_URL,
    DeviceCodePrompt, GatewayLoginFile, GatewayLoginFileState, GatewayLoginStatusEntry,
    GatewayOAuthStore, OAuthIssuerConfig, OAuthProvider, ResolvedOAuthToken, ensure_owner_only_dir,
    import_login_dir, import_login_file, inspect_login_dir, login_chatgpt_device_code,
    login_claude_manual, logout_provider, merge_claude_oauth_beta_header, read_api_key_file,
    store_api_key, verify_owner_only_dir, verify_owner_only_file,
};
pub use server::{
    GatewayServerConfig, GatewayServerState, UpstreamProvider, gateway_control_router,
    gateway_data_router, gateway_router,
};
pub use sse::{SseStreamObserver, apply_model_rate, extract_usage_from_json, sse_cut_sentinel};

/// Install the workspace's `rustls` ring crypto provider (idempotent).
pub(crate) fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Current Unix epoch time in milliseconds.
#[must_use]
pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
