//! Ed25519-authenticated RPC boundary for [`kata_effects_contract::ExecutionWorkspaceProvider`]
//! and [`kata_effects_contract::Forge`] (ADR 0003 §1, §7 & X1, ADR 0005 Layer 5).
//!
//! `kata-control` speaks this protocol via [`RemoteEffectsClient`] over a local
//! Unix domain socket (or loopback/TLS TCP) without linking `kata-vcs`, `jj-lib`,
//! `gix`, or holding host git/forge credentials. `bin/kata-effects` serves
//! [`EffectsRpcServer`] under its own dedicated host UID (`User=kata-effects`).

#![forbid(unsafe_code)]

pub mod client;
pub mod protocol;
pub mod server;
pub mod ws_tunnel;

pub use client::{
    DEFAULT_EFFECTS_IO_TIMEOUT, DEFAULT_EFFECTS_IO_TIMEOUT_SECS, EffectsEndpoint,
    RemoteEffectsClient,
};
pub use protocol::{
    DEFAULT_EFFECTS_REPO, DEFAULT_MAX_AUTH_SKEW_MS, EFFECTS_RPC_PROTOCOL_VERSION, MAX_FRAME_BYTES,
    SignedRequestEnvelope, SignedResponseEnvelope, build_response_signing_preimage,
    build_signing_preimage,
};
pub use server::{EffectsRepoTarget, EffectsRpcServer, EffectsRpcServerConfig};
pub use ws_tunnel::{
    EFFECTS_TUNNEL_DOMAIN, EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS, EFFECTS_TUNNEL_MAX_FRAME_BYTES,
    EFFECTS_TUNNEL_MAX_INFLIGHT, EFFECTS_TUNNEL_PATH, EFFECTS_TUNNEL_PROTOCOL_VERSION,
    EFFECTS_TUNNEL_ROLE, EffectsTunnelAcceptor, EffectsTunnelAcceptorConfig, EffectsTunnelClient,
    EffectsTunnelClientConfig, EffectsTunnelFrame, EffectsTunnelHandle, TunnelCfAccess,
    TunnelHelloPayload, TunnelWelcomePayload, load_or_create_ed25519_key,
};
