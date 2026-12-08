//! Worker-side bridge between a [`Capsule`]'s declared [`BuildCachePolicy`]
//! permit and a scoped [`BuildCacheProxy`] listener (ADR 0005 Layer 6B / ADR 0007).
//!
//! # Security invariant
//!
//! A capsule whose [`Capsule::build_cache`] is `None` MUST receive ZERO proxy
//! listeners and ZERO build-cache environment variables (`KATA_BUILD_CACHE_URL`,
//! `SCCACHE_WEBDAV_ENDPOINT`, `SCCACHE_WEBDAV_RW_MODE`). When a capsule DOES
//! declare `Some(policy)`, the worker spawns one dedicated [`BuildCacheProxy`]
//! pinned strictly to `policy` (scope, `ReadOnly`/`ReadWrite` mode,
//! `max_object_bytes`, and per-attempt `max_write_bytes`) and shuts it down
//! when the attempt ends.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use kata_build_cache_proxy::{BuildCacheMetricsSnapshot, BuildCacheProxy};
use kata_content_plane::build_cache::BuildCacheStore;
use kata_types::error::{KataError, KataResult};
use kata_types::execution_contract::{BuildCacheMode, Capsule};

use crate::egress_handoff;

/// Environment variable naming the capsule's scoped build-cache proxy root URL
/// (e.g. `http://127.0.0.1:<port>`).
pub const KATA_BUILD_CACHE_URL_ENV: &str = "KATA_BUILD_CACHE_URL";

/// Environment variable consumed directly by `sccache` WebDAV storage backend
/// (e.g. `http://127.0.0.1:<port>/webdav`).
pub const SCCACHE_WEBDAV_ENDPOINT_ENV: &str = "SCCACHE_WEBDAV_ENDPOINT";

/// Environment variable instructing `sccache` whether WebDAV writes are
/// permitted (`READ_ONLY` or `READ_WRITE`). The proxy still enforces the
/// stage's [`BuildCacheMode`] server-side regardless of client configuration.
pub const SCCACHE_WEBDAV_RW_MODE_ENV: &str = "SCCACHE_WEBDAV_RW_MODE";

/// Default guest-namespace loopback port used when handing a build-cache
/// listener fd into a rootless OCI container alongside `EGRESS_GUEST_PORT` (19200).
pub const BUILD_CACHE_GUEST_PORT: u16 = 19_201;

/// Subdirectory beneath an attempt root for the build-cache handoff socket
/// (beside `work/` and `out/`, never mounted into the guest).
pub const ATTEMPT_BUILD_CACHE_DIRECTORY: &str = "build-cache";

/// Host-side Unix handoff socket filename inside [`ATTEMPT_BUILD_CACHE_DIRECTORY`].
pub const BUILD_CACHE_HANDOFF_SOCKET_FILE: &str = "handoff.sock";

/// Guest-side build-cache endpoint plumbing rendered into an OCI bundle or
/// worker-spawned stage environment ONLY when a capsule grants `build_cache`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildCachePlumbing {
    endpoint_url: String,
    webdav_endpoint: String,
    mode: BuildCacheMode,
    handoff_socket: Option<PathBuf>,
    guest_port: Option<u16>,
}

impl BuildCachePlumbing {
    /// Loopback TCP plumbing pointing at `http://127.0.0.1:<port>`.
    pub fn loopback(port: u16, mode: BuildCacheMode) -> KataResult<Self> {
        if port == 0 {
            return Err(KataError::Validation(
                "build-cache plumbing refused: loopback port 0 is unconnectable".to_owned(),
            ));
        }
        let endpoint_url = format!("http://127.0.0.1:{port}");
        let webdav_endpoint = format!("{endpoint_url}/webdav");
        Ok(Self {
            endpoint_url,
            webdav_endpoint,
            mode,
            handoff_socket: None,
            guest_port: Some(port),
        })
    }

    /// Guest-namespace loopback plumbing backed by an `SCM_RIGHTS` listener
    /// handoff over `handoff_socket` (matching [`crate::egress_proxy::EgressPlumbing`]).
    pub fn loopback_handoff(
        handoff_socket: PathBuf,
        guest_port: u16,
        mode: BuildCacheMode,
    ) -> KataResult<Self> {
        validate_absolute_clean_path(&handoff_socket, "build-cache handoff socket")?;
        let mut plumbing = Self::loopback(guest_port, mode)?;
        plumbing.handoff_socket = Some(handoff_socket);
        Ok(plumbing)
    }

    /// Unix domain socket plumbing pointing at `unix://<socket_path>`.
    pub fn unix(socket_path: PathBuf, mode: BuildCacheMode) -> KataResult<Self> {
        validate_absolute_clean_path(&socket_path, "build-cache unix socket")?;
        let display = socket_path.to_str().ok_or_else(|| {
            KataError::Validation(format!(
                "build-cache unix socket `{}` is not valid UTF-8",
                socket_path.display()
            ))
        })?;
        let endpoint_url = format!("unix://{display}");
        let webdav_endpoint = format!("{endpoint_url}/webdav");
        Ok(Self {
            endpoint_url,
            webdav_endpoint,
            mode,
            handoff_socket: None,
            guest_port: None,
        })
    }

    /// Base proxy URL exported as [`KATA_BUILD_CACHE_URL_ENV`].
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// WebDAV endpoint URL exported as [`SCCACHE_WEBDAV_ENDPOINT_ENV`].
    #[must_use]
    pub fn webdav_endpoint(&self) -> &str {
        &self.webdav_endpoint
    }

    /// Stage access mode (`ReadOnly` or `ReadWrite`).
    #[must_use]
    pub const fn mode(&self) -> BuildCacheMode {
        self.mode
    }

    /// Host-side `SCM_RIGHTS` handoff socket path, when using OCI listener handoff.
    #[must_use]
    pub fn handoff_socket(&self) -> Option<&Path> {
        self.handoff_socket.as_deref()
    }

    /// Loopback port inside the guest namespace, if loopback-bound.
    #[must_use]
    pub const fn guest_port(&self) -> Option<u16> {
        self.guest_port
    }

    /// Ordered `(KEY, VALUE)` environment pairs rendered for the guest process.
    #[must_use]
    pub fn guest_env_pairs(&self) -> Vec<(&'static str, String)> {
        let rw_mode = match self.mode {
            BuildCacheMode::ReadOnly => "READ_ONLY",
            BuildCacheMode::ReadWrite => "READ_WRITE",
        };
        vec![
            (KATA_BUILD_CACHE_URL_ENV, self.endpoint_url.clone()),
            (SCCACHE_WEBDAV_ENDPOINT_ENV, self.webdav_endpoint.clone()),
            (SCCACHE_WEBDAV_RW_MODE_ENV, rw_mode.to_owned()),
        ]
    }

    /// `KEY=VALUE` entries ready for OCI `process.env`.
    #[must_use]
    pub fn guest_env(&self) -> Vec<String> {
        self.guest_env_pairs()
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect()
    }
}

fn validate_absolute_clean_path(path: &Path, label: &str) -> KataResult<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(KataError::Validation(format!(
            "{label} `{}` must be an absolute, `..`-free path",
            path.display()
        )));
    }
    Ok(())
}

struct ActiveBuildCache {
    proxy: BuildCacheProxy,
    plumbing: BuildCachePlumbing,
}

/// Per-attempt worker bridge owning the scoped [`BuildCacheProxy`] lifecycle.
///
/// Inactive (zero listener, zero env vars) whenever [`Capsule::build_cache`] is
/// `None`.
pub struct BuildCacheBridge {
    active: Option<ActiveBuildCache>,
}

impl std::fmt::Debug for BuildCacheBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildCacheBridge")
            .field("active", &self.active.is_some())
            .field("plumbing", &self.plumbing())
            .field("metrics", &self.metrics())
            .finish()
    }
}

impl BuildCacheBridge {
    /// Inert bridge for a capsule with no build-cache permit.
    #[must_use]
    pub const fn disabled() -> Self {
        Self { active: None }
    }

    /// Prepare a scoped loopback build-cache bridge for `capsule`.
    ///
    /// * When `capsule.build_cache()` is `None`: returns [`Self::disabled`] —
    ///   spawns ZERO listeners and exposes ZERO environment variables.
    /// * When `capsule.build_cache()` is `Some(policy)`: requires `store` to be
    ///   `Some`, failing closed with `build_cache_store_unconfigured` if absent,
    ///   then binds an ephemeral `127.0.0.1:0` [`BuildCacheProxy`] enforcing
    ///   `policy`.
    pub async fn for_capsule(
        capsule: &Capsule,
        store: Option<Arc<dyn BuildCacheStore>>,
    ) -> KataResult<Self> {
        let Some(policy) = capsule.build_cache() else {
            return Ok(Self::disabled());
        };
        let store = store.ok_or_else(|| {
            KataError::Validation(format!(
                "build_cache_store_unconfigured: capsule declares build_cache scope `{}` ({}) \
                 but this worker has no BuildCacheStore configured",
                policy.scope(),
                policy.mode().as_tag(),
            ))
        })?;
        let proxy = BuildCacheProxy::bind_loopback(store, policy.clone())
            .await
            .map_err(|err| {
                KataError::Validation(format!("build_cache_proxy_bind_failed: {err}"))
            })?;
        let addr = proxy.local_addr().ok_or_else(|| {
            KataError::Validation(
                "build_cache_proxy_bind_failed: loopback proxy missing bound address".to_owned(),
            )
        })?;
        let plumbing = BuildCachePlumbing::loopback(addr.port(), policy.mode())?;
        Ok(Self {
            active: Some(ActiveBuildCache { proxy, plumbing }),
        })
    }

    /// Adopt a guest-namespace loopback listener handed over via `SCM_RIGHTS`
    /// ([`crate::egress_handoff::Handoff`]) and serve `capsule`'s scoped
    /// [`BuildCacheProxy`] on it.
    ///
    /// Refuses fail-closed if `capsule.build_cache()` is `None`: an unpermitted
    /// capsule must never adopt a build-cache listener.
    pub fn for_capsule_on_handoff(
        capsule: &Capsule,
        handoff: egress_handoff::Handoff,
        store: Arc<dyn BuildCacheStore>,
    ) -> KataResult<Self> {
        Self::for_capsule_on_handoff_inner(capsule, handoff, None, store)
    }

    /// Variant of [`Self::for_capsule_on_handoff`] that records the host-side
    /// `handoff_socket` path on [`BuildCachePlumbing::handoff_socket`], used by
    /// [`crate::oci_driver::OciStageDriver`] after `kata-oci-hook hand-listener`
    /// completes the `SCM_RIGHTS` exchange.
    pub fn for_capsule_on_handoff_with_socket(
        capsule: &Capsule,
        handoff: egress_handoff::Handoff,
        handoff_socket: PathBuf,
        store: Arc<dyn BuildCacheStore>,
    ) -> KataResult<Self> {
        Self::for_capsule_on_handoff_inner(capsule, handoff, Some(handoff_socket), store)
    }

    fn for_capsule_on_handoff_inner(
        capsule: &Capsule,
        handoff: egress_handoff::Handoff,
        handoff_socket: Option<PathBuf>,
        store: Arc<dyn BuildCacheStore>,
    ) -> KataResult<Self> {
        let Some(policy) = capsule.build_cache() else {
            return Err(KataError::Validation(
                "build_cache_unpermitted: received a build-cache listener handoff for a capsule \
                 that declares build_cache = None"
                    .to_owned(),
            ));
        };
        let listener = egress_handoff::into_tokio_listener(handoff)?;
        let proxy = BuildCacheProxy::accept_on(listener, store, policy.clone()).map_err(|err| {
            KataError::Validation(format!("build_cache_proxy_accept_failed: {err}"))
        })?;
        let addr = proxy.local_addr().ok_or_else(|| {
            KataError::Validation(
                "build_cache_proxy_accept_failed: inherited listener missing bound address"
                    .to_owned(),
            )
        })?;
        let plumbing = match handoff_socket {
            Some(socket) => {
                BuildCachePlumbing::loopback_handoff(socket, addr.port(), policy.mode())?
            }
            None => BuildCachePlumbing::loopback(addr.port(), policy.mode())?,
        };
        Ok(Self {
            active: Some(ActiveBuildCache { proxy, plumbing }),
        })
    }

    /// Prepare a scoped Unix domain socket build-cache bridge for `capsule`.
    ///
    /// Returns [`Self::disabled`] (creating NO socket file) when
    /// `capsule.build_cache()` is `None`.
    pub fn for_capsule_unix(
        capsule: &Capsule,
        socket_path: impl AsRef<Path>,
        store: Option<Arc<dyn BuildCacheStore>>,
    ) -> KataResult<Self> {
        let Some(policy) = capsule.build_cache() else {
            return Ok(Self::disabled());
        };
        let store = store.ok_or_else(|| {
            KataError::Validation(format!(
                "build_cache_store_unconfigured: capsule declares build_cache scope `{}` ({}) \
                 but this worker has no BuildCacheStore configured",
                policy.scope(),
                policy.mode().as_tag(),
            ))
        })?;
        let path = socket_path.as_ref().to_path_buf();
        let plumbing = BuildCachePlumbing::unix(path.clone(), policy.mode())?;
        let proxy = BuildCacheProxy::bind_unix(&path, store, policy.clone()).map_err(|err| {
            KataError::Validation(format!("build_cache_proxy_unix_bind_failed: {err}"))
        })?;
        Ok(Self {
            active: Some(ActiveBuildCache { proxy, plumbing }),
        })
    }

    /// Whether a scoped proxy listener is active for this attempt.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Guest plumbing metadata, or `None` when disabled.
    #[must_use]
    pub fn plumbing(&self) -> Option<&BuildCachePlumbing> {
        self.active.as_ref().map(|a| &a.plumbing)
    }

    /// Base proxy URL (`KATA_BUILD_CACHE_URL`), or `None` when disabled.
    #[must_use]
    pub fn endpoint_url(&self) -> Option<&str> {
        self.plumbing().map(BuildCachePlumbing::endpoint_url)
    }

    /// WebDAV endpoint (`SCCACHE_WEBDAV_ENDPOINT`), or `None` when disabled.
    #[must_use]
    pub fn webdav_endpoint(&self) -> Option<&str> {
        self.plumbing().map(BuildCachePlumbing::webdav_endpoint)
    }

    /// `KEY=VALUE` entries for the guest environment; EMPTY when disabled.
    #[must_use]
    pub fn guest_env(&self) -> Vec<String> {
        self.plumbing()
            .map_or_else(Vec::new, BuildCachePlumbing::guest_env)
    }

    /// `(KEY, VALUE)` entries for the guest environment; EMPTY when disabled.
    #[must_use]
    pub fn guest_env_pairs(&self) -> Vec<(&'static str, String)> {
        self.plumbing()
            .map_or_else(Vec::new, BuildCachePlumbing::guest_env_pairs)
    }

    /// Point-in-time proxy metrics snapshot, or `None` when disabled.
    #[must_use]
    pub fn metrics(&self) -> Option<BuildCacheMetricsSnapshot> {
        self.active.as_ref().map(|a| a.proxy.metrics())
    }

    /// Gracefully shut down the active proxy and return its final metrics
    /// snapshot (`None` when disabled).
    pub async fn shutdown(self) -> Option<BuildCacheMetricsSnapshot> {
        match self.active {
            Some(active) => Some(active.proxy.shutdown().await),
            None => None,
        }
    }
}
