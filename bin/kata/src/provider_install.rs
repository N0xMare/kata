//! `kata sandbox install-external-provider` — re-exported from
//! [`kata_worker::provider_install`] so `kata` and `kata-worker` share one
//! single source of truth.

pub use kata_worker::provider_install::{
    ProviderInstallReport, render_provider_install, run_install_external_provider,
};
