//! Lifecycle management for [`BuildCacheProxy`] over loopback TCP, an inherited
//! guest-namespace TCP listener (`SCM_RIGHTS`), or a Unix domain socket.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kata_content_plane::build_cache::BuildCacheStore;
use kata_types::execution_contract::BuildCachePolicy;
use thiserror::Error;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::metrics::{BuildCacheMetrics, BuildCacheMetricsSnapshot, WriteBudget};
use crate::router::{ProxyState, build_router};

/// Maximum grace period awaited during [`BuildCacheProxy::shutdown`] before
/// aborting any lingering client connection task.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Errors constructing or binding a [`BuildCacheProxy`].
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Failed to bind or inspect the proxy's listener socket.
    #[error("failed to bind build-cache proxy listener: {0}")]
    Bind(#[from] std::io::Error),
}

#[derive(Debug)]
enum ProxyEndpoint {
    Loopback(SocketAddr),
    Unix(PathBuf),
}

/// A running, per-attempt scoped HTTP/1.1 build-cache proxy.
///
/// Serves `/cas/{sha256}`, `/ac/{sha256}`, `/webdav/{rel_path}`, and `/kv/{key}`
/// strictly scoped to `policy.scope()` and bounded by `policy.mode()`,
/// `policy.max_object_bytes()`, and `policy.max_write_bytes()`.
pub struct BuildCacheProxy {
    endpoint: ProxyEndpoint,
    policy: BuildCachePolicy,
    metrics: Arc<BuildCacheMetrics>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for BuildCacheProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildCacheProxy")
            .field("endpoint", &self.endpoint)
            .field("policy", &self.policy)
            .field("metrics", &self.metrics.snapshot())
            .finish_non_exhaustive()
    }
}

impl BuildCacheProxy {
    /// Bind an ephemeral `127.0.0.1:0` loopback TCP listener and start serving.
    pub async fn bind_loopback(
        store: Arc<dyn BuildCacheStore>,
        policy: BuildCachePolicy,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        Self::accept_on(listener, store, policy)
    }

    /// Serve the scoped build-cache proxy on an already-bound `tokio::net::TcpListener`
    /// (for example, an inherited guest-namespace loopback descriptor received via
    /// `SCM_RIGHTS` from `kata-oci-hook hand-listener`).
    pub fn accept_on(
        listener: TcpListener,
        store: Arc<dyn BuildCacheStore>,
        policy: BuildCachePolicy,
    ) -> Result<Self, ProxyError> {
        let addr = listener.local_addr()?;
        let (state, metrics) = build_state(store, policy.clone());
        let app = build_router(state);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::warn!(error = %err, "build-cache proxy TCP server exited with error");
            }
        });

        Ok(Self {
            endpoint: ProxyEndpoint::Loopback(addr),
            policy,
            metrics,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Bind a Unix domain socket at `path` and start serving HTTP/1.1 over it.
    pub fn bind_unix(
        path: impl AsRef<Path>,
        store: Arc<dyn BuildCacheStore>,
        policy: BuildCachePolicy,
    ) -> Result<Self, ProxyError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        // Resolve through an `O_PATH` parent fd (`/proc/self/fd/<fd>/<name>`) so
        // binding never fails Linux's 108-byte `sun_path` limit under deep data dirs.
        let listener = bind_unix_long_path(&path)?;
        let (state, metrics) = build_state(store, policy.clone());
        let app = build_router(state);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::warn!(error = %err, "build-cache proxy Unix server exited with error");
            }
        });

        Ok(Self {
            endpoint: ProxyEndpoint::Unix(path),
            policy,
            metrics,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Bound TCP address if listening on loopback.
    #[must_use]
    pub const fn local_addr(&self) -> Option<SocketAddr> {
        match &self.endpoint {
            ProxyEndpoint::Loopback(addr) => Some(*addr),
            ProxyEndpoint::Unix(_) => None,
        }
    }

    /// Bound Unix socket path if listening on a Unix domain socket.
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        match &self.endpoint {
            ProxyEndpoint::Loopback(_) => None,
            ProxyEndpoint::Unix(path) => Some(path.as_path()),
        }
    }

    /// Base HTTP URL (`http://127.0.0.1:<port>`) when bound on loopback TCP.
    #[must_use]
    pub fn base_url(&self) -> Option<String> {
        self.local_addr().map(|addr| format!("http://{addr}"))
    }

    /// WebDAV / `sccache` endpoint URL (`http://127.0.0.1:<port>/webdav`).
    #[must_use]
    pub fn webdav_endpoint(&self) -> Option<String> {
        self.base_url().map(|base| format!("{base}/webdav"))
    }

    /// Bazel/REAPI CAS endpoint URL (`http://127.0.0.1:<port>/cas`).
    #[must_use]
    pub fn cas_endpoint(&self) -> Option<String> {
        self.base_url().map(|base| format!("{base}/cas"))
    }

    /// Bazel Action Cache endpoint URL (`http://127.0.0.1:<port>/ac`).
    #[must_use]
    pub fn ac_endpoint(&self) -> Option<String> {
        self.base_url().map(|base| format!("{base}/ac"))
    }

    /// Generic KV endpoint URL (`http://127.0.0.1:<port>/kv`).
    #[must_use]
    pub fn kv_endpoint(&self) -> Option<String> {
        self.base_url().map(|base| format!("{base}/kv"))
    }

    /// The permit policy enforced by this proxy.
    #[must_use]
    pub const fn policy(&self) -> &BuildCachePolicy {
        &self.policy
    }

    /// Point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> BuildCacheMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Gracefully shut down the proxy server and return its final metrics snapshot.
    pub async fn shutdown(mut self) -> BuildCacheMetricsSnapshot {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let mut task = task;
            if tokio::time::timeout(SHUTDOWN_GRACE, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        if let ProxyEndpoint::Unix(path) = &self.endpoint {
            let _ = std::fs::remove_file(path);
        }
        self.metrics.snapshot()
    }
}

impl Drop for BuildCacheProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let ProxyEndpoint::Unix(path) = &self.endpoint {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn bind_unix_long_path(path: &Path) -> Result<UnixListener, std::io::Error> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return UnixListener::bind(path);
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let fd = rustix::fs::open(
        parent_dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let short = Path::new(&format!("/proc/self/fd/{}", fd.as_raw_fd())).join(name);
    UnixListener::bind(short)
}

fn build_state(
    store: Arc<dyn BuildCacheStore>,
    policy: BuildCachePolicy,
) -> (ProxyState, Arc<BuildCacheMetrics>) {
    let metrics = Arc::new(BuildCacheMetrics::new());
    let write_budget = Arc::new(WriteBudget::new(policy.max_write_bytes()));
    let state = ProxyState {
        store,
        policy,
        metrics: Arc::clone(&metrics),
        write_budget,
    };
    (state, metrics)
}
