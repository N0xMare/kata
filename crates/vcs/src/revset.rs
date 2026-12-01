//! Typed results of a bounded revset query over jj repository history.
//!
//! The pure types live in [`kata_effects_contract`] so the control plane can
//! render `{{ workspace.query(...) }}` without linking `kata-vcs`.

pub use kata_effects_contract::{
    DEFAULT_REVSET_LIMIT, RevsetCommit, RevsetDiagnostic, RevsetQueryResult,
};
