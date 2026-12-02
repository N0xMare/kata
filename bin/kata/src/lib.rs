//! Thin, macOS/Linux-portable `kata` toolchain & remote-control client library.
//!
//! Links ZERO runtime, database, VCS, worker, agent, or Linux-only crates —
//! strictly authoring, bundle packing/verification, context management, full
//! operator/observability/factory/memory/steer/report commands over HTTP/SSE,
//! scoped API token minting, skill/evidence tooling, and thin OPERATE-only MCP.

#![forbid(unsafe_code)]

pub mod cli;
