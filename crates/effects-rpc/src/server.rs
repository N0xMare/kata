//! Ed25519-authenticated server for `kata-effects-rpc` serving
//! [`ExecutionWorkspaceProvider`] and [`Forge`] over Unix domain sockets or TCP.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use kata_effects_contract::{ExecutionWorkspaceProvider, Forge};
use kata_types::error::KataError;
use kata_types::target::TARGET_FORGE_UNAVAILABLE;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{mpsc, watch};

use crate::protocol::{
    CallbackRequest, CallbackResponse, ClientFrame, DEFAULT_EFFECTS_REPO, DEFAULT_MAX_AUTH_SKEW_MS,
    EFFECTS_RPC_PROTOCOL_VERSION, EffectsRpcRequest, EffectsRpcResponse, ServerFrame,
    SignedRequestEnvelope, WireKataError, WireRpcError, WireTargetRefusal, read_frame_async,
    unix_now_ms, write_frame_async,
};

/// Server configuration for [`EffectsRpcServer`].
#[derive(Clone, Debug)]
pub struct EffectsRpcServerConfig {
    /// Hex-encoded 32-byte Ed25519 verifying keys authorized to issue RPCs.
    /// Empty refuses every request (fail closed).
    pub allowed_control_pubkeys_hex: BTreeSet<String>,
    /// Maximum allowed clock skew between client timestamp and server wall clock.
    pub max_auth_skew_ms: u64,
    /// Optional idle exit window for socket-activated `Accept=no` daemons
    /// (ADR 0003 §7). When `Some(d)` and no connection arrives for `d` while
    /// zero RPCs are in flight, the serve loop returns `Ok(())`.
    pub idle_timeout: Option<Duration>,
}

impl EffectsRpcServerConfig {
    /// Build a fail-closed config authorizing a single `kata-control` Ed25519
    /// public key (hex-encoded, case-insensitive).
    #[must_use]
    pub fn single_control_pubkey(pubkey_hex: impl Into<String>) -> Self {
        let mut allowed = BTreeSet::new();
        allowed.insert(pubkey_hex.into().to_ascii_lowercase());
        Self {
            allowed_control_pubkeys_hex: allowed,
            max_auth_skew_ms: DEFAULT_MAX_AUTH_SKEW_MS,
            idle_timeout: None,
        }
    }
}

/// One mounted repository target served by [`EffectsRpcServer`].
#[derive(Clone)]
pub struct EffectsRepoTarget {
    pub provider: Arc<dyn ExecutionWorkspaceProvider>,
    pub forge: Option<Arc<dyn Forge>>,
}

/// Async bridge delivering closure-bearing RPC callbacks over either a raw
/// socket stream or a multiplexed outbound WSS tunnel stream.
pub(crate) trait CallbackBridge {
    async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError>;
}

struct StreamCallbackBridge<'a, S> {
    stream: &'a mut S,
}

impl<S> CallbackBridge for StreamCallbackBridge<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError> {
        write_frame_async(&mut *self.stream, &ServerFrame::Callback(req)).await?;
        let ClientFrame::CallbackReply(reply) = read_frame_async(&mut *self.stream).await?;
        Ok(reply)
    }
}

/// RPC server wrapping one or more named [`EffectsRepoTarget`] repositories.
pub struct EffectsRpcServer {
    repos: BTreeMap<String, EffectsRepoTarget>,
    default_repo: Option<String>,
    config: EffectsRpcServerConfig,
}

impl EffectsRpcServer {
    /// Create a single-repository RPC server registered under `"default"`.
    /// Normalizes allowed public keys to lowercase hex.
    #[must_use]
    pub fn new(
        provider: Arc<dyn ExecutionWorkspaceProvider>,
        forge: Option<Arc<dyn Forge>>,
        config: EffectsRpcServerConfig,
    ) -> Self {
        let mut repos = BTreeMap::new();
        repos.insert(
            DEFAULT_EFFECTS_REPO.to_owned(),
            EffectsRepoTarget { provider, forge },
        );
        Self::multi_repo(repos, Some(DEFAULT_EFFECTS_REPO.to_owned()), config)
            .expect("single-repo EffectsRpcServer registration is always valid")
    }

    /// Create a multi-repository RPC server routing signed requests by their
    /// authenticated `repo` name (falling back to `default_repo` when `None`).
    ///
    /// # Errors
    ///
    /// Refuses an empty repository map, blank repository names, or a
    /// `default_repo` that does not name a registered repository.
    pub fn multi_repo(
        repos: BTreeMap<String, EffectsRepoTarget>,
        default_repo: Option<String>,
        mut config: EffectsRpcServerConfig,
    ) -> Result<Self, KataError> {
        if repos.is_empty() {
            return Err(KataError::Config(
                "effects rpc server requires at least one mounted repository".to_owned(),
            ));
        }
        for name in repos.keys() {
            if name.trim().is_empty() || name.contains('\n') {
                return Err(KataError::Config(format!(
                    "invalid effects repository name {name:?}"
                )));
            }
        }
        let resolved_default = match default_repo {
            Some(name) => {
                if !repos.contains_key(&name) {
                    return Err(KataError::Config(format!(
                        "default effects repository {name:?} is not in configured repos: {:?}",
                        repos.keys().collect::<Vec<_>>()
                    )));
                }
                Some(name)
            }
            None if repos.len() == 1 => repos.keys().next().cloned(),
            None => None,
        };
        config.allowed_control_pubkeys_hex = config
            .allowed_control_pubkeys_hex
            .into_iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        Ok(Self {
            repos,
            default_repo: resolved_default,
            config,
        })
    }

    fn resolve_target_repo(
        &self,
        requested: Option<&str>,
    ) -> Result<&EffectsRepoTarget, KataError> {
        if let Some(name) = requested {
            self.repos.get(name).ok_or_else(|| {
                KataError::Validation(format!(
                    "unknown effects repository {name:?}; configured repositories: {:?}",
                    self.repos.keys().collect::<Vec<_>>()
                ))
            })
        } else {
            let default_name = self.default_repo.as_deref().ok_or_else(|| {
                KataError::Validation(format!(
                    "multi-repo kata-effects requires an explicit target repository name \
                     (no default configured); configured repositories: {:?}",
                    self.repos.keys().collect::<Vec<_>>()
                ))
            })?;
            self.repos.get(default_name).ok_or_else(|| {
                KataError::Internal(format!(
                    "configured default effects repository {default_name:?} missing"
                ))
            })
        }
    }

    /// Serve connections from a bound [`UnixListener`] until `shutdown` fires or
    /// `idle_timeout` elapses with zero active requests.
    pub async fn serve_unix_listener(
        self: Arc<Self>,
        listener: UnixListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let inflight = Arc::new(AtomicUsize::new(0));
        loop {
            let idle = self.config.idle_timeout;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _addr) = accept_res?;
                    let server = Arc::clone(&self);
                    let inflight_guard = Arc::clone(&inflight);
                    inflight_guard.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if let Err(err) = server.handle_stream(stream).await {
                            tracing::debug!(error = %err, "effects rpc unix connection ended");
                        }
                        inflight_guard.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                () = async {
                    match idle {
                        Some(dur) => tokio::time::sleep(dur).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if inflight.load(Ordering::SeqCst) == 0 {
                        tracing::info!("kata-effects idle timeout reached; exiting cleanly");
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Serve connections from a bound [`TcpListener`] until `shutdown` fires or
    /// `idle_timeout` elapses with zero active requests.
    pub async fn serve_tcp_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let inflight = Arc::new(AtomicUsize::new(0));
        loop {
            let idle = self.config.idle_timeout;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _addr) = accept_res?;
                    let server = Arc::clone(&self);
                    let inflight_guard = Arc::clone(&inflight);
                    inflight_guard.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if let Err(err) = server.handle_stream(stream).await {
                            tracing::debug!(error = %err, "effects rpc tcp connection ended");
                        }
                        inflight_guard.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                () = async {
                    match idle {
                        Some(dur) => tokio::time::sleep(dur).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if inflight.load(Ordering::SeqCst) == 0 {
                        tracing::info!("kata-effects idle timeout reached; exiting cleanly");
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify and execute one signed RPC envelope, invoking `callbacks` for
    /// any closure-bearing trait callback (`PutMember`, `LoadMember`, etc.) and
    /// returning the final [`ServerFrame`] (`FinalOk` or `FinalErr`).
    ///
    /// Shared by both Unix/TCP socket listeners (`handle_stream`) and the
    /// outbound WSS reverse tunnel client (`ws_tunnel::EffectsTunnelClient`).
    pub(crate) async fn execute_signed_envelope<B: CallbackBridge>(
        &self,
        envelope: SignedRequestEnvelope,
        callbacks: &mut B,
    ) -> Result<(ServerFrame, Option<&'static str>, Option<String>), KataError> {
        let now_ms = unix_now_ms();
        let (repo_name, request) =
            match envelope.verify_and_decode(now_ms, self.config.max_auth_skew_ms) {
                Ok((pubkey_hex, repo_name, req)) => {
                    if !self
                        .config
                        .allowed_control_pubkeys_hex
                        .contains(&pubkey_hex)
                    {
                        let err = KataError::Authentication(format!(
                            "control pubkey {pubkey_hex} is not authorized for kata-effects"
                        ));
                        return Ok((
                            ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                            None,
                            None,
                        ));
                    }
                    (repo_name, req)
                }
                Err(err) => {
                    return Ok((
                        ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                        None,
                        None,
                    ));
                }
            };

        if matches!(request, EffectsRpcRequest::ListRepos) {
            let repos = self.repos.keys().cloned().collect();
            return Ok((
                ServerFrame::FinalOk(Box::new(EffectsRpcResponse::Repos { repos })),
                Some("list_repos"),
                repo_name,
            ));
        }

        let target = match self.resolve_target_repo(repo_name.as_deref()) {
            Ok(target) => target,
            Err(err) => {
                return Ok((
                    ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                    Some(request.method_name()),
                    repo_name,
                ));
            }
        };

        let (cb_req_tx, mut cb_req_rx) =
            mpsc::unbounded_channel::<(CallbackRequest, std_mpsc::SyncSender<CallbackResponse>)>();
        let provider = Arc::clone(&target.provider);
        let forge = target.forge.clone();

        let method = request.method_name();
        let mut exec_handle = tokio::task::spawn_blocking(move || {
            dispatch_blocking(provider.as_ref(), forge.as_deref(), request, &cb_req_tx)
        });

        let final_result = loop {
            tokio::select! {
                res = &mut exec_handle => {
                    break res.map_err(|err| KataError::Internal(format!("effects rpc worker join: {err}")))?;
                }
                maybe_cb = cb_req_rx.recv() => {
                    let Some((cb_req, reply_tx)) = maybe_cb else {
                        // Channel closed — wait for exec_handle to finish.
                        break exec_handle.await.map_err(|err| KataError::Internal(format!("effects rpc worker join: {err}")))?;
                    };
                    let cb_reply = callbacks.exchange(cb_req).await?;
                    let _ = reply_tx.send(cb_reply);
                }
            }
        };

        let final_frame = match final_result {
            Ok(resp) => ServerFrame::FinalOk(Box::new(resp)),
            Err(err) => ServerFrame::FinalErr(err),
        };
        Ok((final_frame, Some(method), repo_name))
    }

    async fn handle_stream<S>(&self, mut stream: S) -> Result<(), KataError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let envelope: SignedRequestEnvelope = read_frame_async(&mut stream).await?;
        let started = std::time::Instant::now();
        let mut bridge = StreamCallbackBridge {
            stream: &mut stream,
        };
        let (final_frame, method, repo_name) =
            self.execute_signed_envelope(envelope, &mut bridge).await?;

        // The effect has run; a client that timed out (or vanished) never
        // learns its outcome, and must reconcile it (ADR 0002).
        if let Err(err) = write_frame_async(&mut stream, &final_frame).await {
            let outcome = match final_frame {
                ServerFrame::FinalOk(_) => "ok",
                ServerFrame::FinalErr(_) => "err",
                ServerFrame::Callback(_) => "callback",
            };
            if matches!(err, KataError::Io(_)) {
                tracing::warn!(
                    method = method.unwrap_or("auth"),
                    repo = ?repo_name,
                    outcome,
                    elapsed_ms = started.elapsed().as_millis(),
                    error = %err,
                    "kata-effects rpc finished after client disconnected"
                );
            } else {
                tracing::warn!(
                    method = method.unwrap_or("auth"),
                    repo = ?repo_name,
                    outcome,
                    elapsed_ms = started.elapsed().as_millis(),
                    error = %err,
                    "kata-effects rpc finished but response frame could not be written"
                );
            }
            return Err(err);
        }
        Ok(())
    }
}

type CallbackTx = mpsc::UnboundedSender<(CallbackRequest, std_mpsc::SyncSender<CallbackResponse>)>;

fn invoke_callback(
    cb_tx: &CallbackTx,
    req: CallbackRequest,
) -> Result<CallbackResponse, KataError> {
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    cb_tx
        .send((req, reply_tx))
        .map_err(|_| KataError::Network("effects rpc callback channel closed".to_owned()))?;
    reply_rx
        .recv()
        .map_err(|_| KataError::Network("effects rpc callback reply dropped".to_owned()))
}

fn map_kata_err(err: &KataError) -> WireRpcError {
    WireRpcError::Kata(WireKataError::from(err))
}

#[allow(clippy::too_many_lines)]
fn dispatch_blocking(
    provider: &dyn ExecutionWorkspaceProvider,
    forge: Option<&dyn Forge>,
    request: EffectsRpcRequest,
    cb_tx: &CallbackTx,
) -> Result<EffectsRpcResponse, WireRpcError> {
    match request {
        EffectsRpcRequest::Ping => Ok(EffectsRpcResponse::Pong {
            protocol_version: EFFECTS_RPC_PROTOCOL_VERSION,
        }),
        EffectsRpcRequest::ListRepos => Err(WireRpcError::Kata(WireKataError::from(
            &KataError::Internal("ListRepos handled before target dispatch".to_owned()),
        ))),
        EffectsRpcRequest::Backend => Ok(EffectsRpcResponse::Backend {
            backend: provider.backend(),
        }),
        EffectsRpcRequest::PromotionSnapshotsDirty => Ok(EffectsRpcResponse::Bool {
            value: provider.promotion_snapshots_dirty(),
        }),
        EffectsRpcRequest::ResolveTarget {
            execution_id,
            spec,
            use_server_forge,
        } => {
            let target = provider
                .resolve_target(
                    execution_id,
                    &spec,
                    if use_server_forge { forge } else { None },
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ExecutionTarget { target })
        }
        EffectsRpcRequest::ReleaseTargetPins { execution_id } => {
            provider
                .release_target_pins(execution_id)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::SweepTargetPins => {
            let sweep = provider
                .sweep_target_pins(&|execution_id| match invoke_callback(
                    cb_tx,
                    CallbackRequest::ClassifyTargetPin { execution_id },
                ) {
                    Ok(CallbackResponse::TargetPin { claim }) => claim,
                    _ => kata_effects_contract::TargetPinClaim::Owned(None),
                })
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::TargetPinSweep { sweep })
        }
        EffectsRpcRequest::CreateWorkspace { key, target } => {
            let handle = provider
                .create_workspace(&key, &target)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceHandle { handle })
        }
        EffectsRpcRequest::RefuseUnsupportedRepositoryFeatures { handle } => {
            provider
                .refuse_unsupported_repository_features(&handle)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::CommittedBaseTree { handle, bounds } => {
            let mut put_member =
                |bytes: &[u8]| -> Result<kata_types::primitives::ObjectId, KataError> {
                    match invoke_callback(
                        cb_tx,
                        CallbackRequest::PutMember {
                            bytes_b64: BASE64.encode(bytes),
                        },
                    )? {
                        CallbackResponse::PutMemberOk { object_id } => Ok(object_id),
                        CallbackResponse::Err { error } => Err(KataError::from(error)),
                        other => Err(KataError::Protocol(format!(
                            "unexpected callback reply for PutMember: {other:?}"
                        ))),
                    }
                };
            let tree = provider
                .committed_base_tree(&handle, bounds, &mut put_member)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedBaseTree { tree })
        }
        EffectsRpcRequest::CommittedBaseGitHistory {
            handle,
            target,
            history_depth,
            history_bytes_ceiling,
        } => {
            let mut put_member =
                |bytes: &[u8]| -> Result<kata_types::primitives::ObjectId, KataError> {
                    match invoke_callback(
                        cb_tx,
                        CallbackRequest::PutMember {
                            bytes_b64: BASE64.encode(bytes),
                        },
                    )? {
                        CallbackResponse::PutMemberOk { object_id } => Ok(object_id),
                        CallbackResponse::Err { error } => Err(KataError::from(error)),
                        other => Err(KataError::Protocol(format!(
                            "unexpected callback reply for PutMember: {other:?}"
                        ))),
                    }
                };
            let view = provider
                .committed_base_git_history(
                    &handle,
                    &target,
                    history_depth,
                    history_bytes_ceiling,
                    &mut put_member,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedBaseGitView { view })
        }
        EffectsRpcRequest::LookupWorkspace { key } => {
            let handle = provider
                .lookup_workspace(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalWorkspaceHandle { handle })
        }
        EffectsRpcRequest::WorkspaceStatus { key } => {
            let status = provider
                .workspace_status(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalWorkspaceStatus { status })
        }
        EffectsRpcRequest::RemoveWorkspace { key } => {
            provider
                .remove_workspace(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ReapTerminalWorkspaces { policy } => {
            let count = provider
                .reap_terminal_workspaces(policy, &|execution_id| match invoke_callback(
                    cb_tx,
                    CallbackRequest::ClassifyLiveness { execution_id },
                ) {
                    Ok(CallbackResponse::Liveness { liveness }) => liveness,
                    _ => kata_effects_contract::ExecutionLiveness::Live,
                })
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Usize { value: count })
        }
        EffectsRpcRequest::PromoteWorkspace {
            key,
            pin,
            landing_branch,
        } => {
            let promoted = provider
                .promote_workspace(&key, &pin, landing_branch.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PromotedWorkspace { promoted })
        }
        EffectsRpcRequest::ParkWorkspace { key, label } => {
            let parked = provider
                .park_workspace(&key, label.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::ParkedRefName { key, label } => {
            let value = provider.parked_ref_name(&key, label.as_deref());
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::LookupParkedWorkspace { key, ref_name } => {
            let parked = provider
                .lookup_parked_workspace(&key, &ref_name)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalParkedWorkspace { parked })
        }
        EffectsRpcRequest::LookupPromotedWorkspace {
            key,
            base_ref,
            candidate_commit_sha,
        } => {
            let promoted = provider
                .lookup_promoted_workspace(&key, &base_ref, &candidate_commit_sha)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalPromotedWorkspace { promoted })
        }
        EffectsRpcRequest::ApplyWorkDelta {
            handle,
            expected_wc_commit,
            delta,
            effect_tag,
        } => {
            let members = |object_id: kata_types::primitives::ObjectId,
                           size_bytes: u64|
             -> Result<Vec<u8>, KataError> {
                match invoke_callback(
                    cb_tx,
                    CallbackRequest::LoadMember {
                        object_id,
                        size_bytes,
                    },
                )? {
                    CallbackResponse::LoadMemberOk { bytes_b64 } => BASE64
                        .decode(bytes_b64)
                        .map_err(|err| KataError::Protocol(format!("decode member b64: {err}"))),
                    CallbackResponse::Err { error } => Err(KataError::from(error)),
                    other => Err(KataError::Protocol(format!(
                        "unexpected callback reply for LoadMember: {other:?}"
                    ))),
                }
            };
            let applied = provider
                .apply_work_delta(&handle, &expected_wc_commit, &delta, &members, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::AppliedCandidate { applied })
        }
        EffectsRpcRequest::ClassifyWorkApply {
            handle,
            recorded_head_commit,
            effect_tag,
            delta,
            since_ms,
        } => {
            let state = provider
                .classify_work_apply(
                    &handle,
                    &recorded_head_commit,
                    &effect_tag,
                    &delta,
                    since_ms,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkApplyState { state })
        }
        EffectsRpcRequest::RepairStaleCheckout { handle } => {
            provider
                .repair_stale_checkout(&handle)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::CommitWorkspaceEffect {
            key,
            expected_wc_commit,
            effect_tag,
        } => {
            let committed = provider
                .commit_workspace_effect(&key, &expected_wc_commit, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedEffect { committed })
        }
        EffectsRpcRequest::ParkWorkspaceEffect {
            key,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        } => {
            let parked = provider
                .park_workspace_effect(&key, &expected_wc_commit, &delivered_commit, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::PromoteWorkspaceEffect {
            key,
            pin,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
            landing_branch,
        } => {
            let promoted = provider
                .promote_workspace_effect(
                    &key,
                    &pin,
                    &expected_wc_commit,
                    &delivered_commit,
                    &effect_tag,
                    landing_branch.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PromotedWorkspace { promoted })
        }
        EffectsRpcRequest::WorkspaceEffectDeliveredCommit {
            op,
            candidate_commit,
            committed_commit,
        } => {
            let value = provider
                .workspace_effect_delivered_commit(op, &candidate_commit, &committed_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::RequireCleanRecordedCandidate {
            key,
            expected_wc_commit,
        } => {
            let status = provider
                .require_clean_recorded_candidate(&key, &expected_wc_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceStatus { status })
        }
        EffectsRpcRequest::ClassifyWorkspaceEffect {
            key,
            handle,
            op,
            recorded_candidate,
            delivered_commit,
            landing_branch,
        } => {
            let class = provider
                .classify_workspace_effect(
                    &key,
                    handle.as_ref(),
                    op,
                    &recorded_candidate,
                    &delivered_commit,
                    landing_branch.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceEffectClass { class })
        }
        EffectsRpcRequest::EnsureWorkspaceRef {
            key,
            ref_name,
            commit_sha,
            effect_tag,
        } => {
            provider
                .ensure_workspace_ref(&key, &ref_name, &commit_sha, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::TeardownWorkspaceEffect { key, effect_tag } => {
            provider
                .teardown_workspace_effect(&key, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::WriteWorkspaceEffectForgeRef {
            key,
            branch,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        } => {
            provider
                .write_workspace_effect_forge_ref(
                    &key,
                    &branch,
                    &expected_wc_commit,
                    &delivered_commit,
                    &effect_tag,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::PushWorkspaceEffectRefExpecting {
            remote,
            branch,
            commit,
            expected_remote,
        } => {
            provider
                .push_workspace_effect_ref_expecting(
                    &remote,
                    &branch,
                    &commit,
                    expected_remote.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ParkWorkspaceRecorded {
            key,
            label,
            expected_wc_commit,
        } => {
            let parked = provider
                .park_workspace_recorded(&key, label.as_deref(), &expected_wc_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::RecordedWorkspaceStatus { key } => {
            let status = provider
                .recorded_workspace_status(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalRecordedWorkspaceStatus { status })
        }
        EffectsRpcRequest::RecordedCommitDiff {
            base_commit,
            head_commit,
        } => {
            let changes = provider
                .recorded_commit_diff(&base_commit, &head_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RecordedPathChanges { changes })
        }
        EffectsRpcRequest::RecordedCommitTextDiff {
            base_commit,
            head_commit,
            max_bytes,
            path,
        } => {
            let diff = provider
                .recorded_commit_text_diff(&base_commit, &head_commit, max_bytes, path.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RecordedTextDiff { diff })
        }
        EffectsRpcRequest::WorkspaceEffectCandidateCommit { key } => {
            let value = provider
                .workspace_effect_candidate_commit(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::CommitTreeId { commit_sha } => {
            let value = provider
                .commit_tree_id(&commit_sha)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::WorkspaceEffectCandidateTree { key } => {
            let value = provider
                .workspace_effect_candidate_tree(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::ForgeExportRemote { branch } => {
            let value = provider
                .forge_export_remote(&branch)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::ForgeExportRepository { remote } => {
            let value = provider
                .forge_export_repository(&remote)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::ForgeRemoteHead {
            remote,
            branch,
            timeout_ms,
        } => {
            let value = provider
                .forge_remote_head(&remote, &branch, Duration::from_millis(timeout_ms))
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::QueryRevset {
            worktree,
            revset,
            limit,
        } => {
            let result = provider
                .query_revset(&worktree, &revset, limit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RevsetQueryResult { result })
        }
        EffectsRpcRequest::ForgeCreatePullRequest { spec } => {
            let forge = require_forge_kata(forge)?;
            let receipt = forge
                .create_pull_request(&spec)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PullRequestReceipt { receipt })
        }
        EffectsRpcRequest::ForgeConfirmRepository { repository } => {
            let forge = require_forge_kata(forge)?;
            forge
                .confirm_repository(&repository)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ForgeFindOpenPr {
            repository,
            head,
            base,
        } => {
            let forge = require_forge_kata(forge)?;
            let receipt = forge
                .find_open_pr(&repository, &head, &base)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalPullRequestReceipt { receipt })
        }
        EffectsRpcRequest::ForgeFindMarkedPullRequest {
            repository,
            head,
            marker,
        } => {
            let forge = require_forge_kata(forge)?;
            let marked = forge
                .find_marked_pull_request(&repository, &head, &marker)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::MarkedPullRequest { marked })
        }
        EffectsRpcRequest::ForgeResolvePullRequest { number, bound_ms } => {
            let forge = require_forge_target(forge)?;
            let pr = forge
                .resolve_pull_request(number, Duration::from_millis(bound_ms))
                .map_err(|r| WireRpcError::TargetRefusal(WireTargetRefusal::from(&r)))?;
            Ok(EffectsRpcResponse::ForgePullRequest { pr })
        }
        EffectsRpcRequest::ForgeRepositoryUrl { bound_ms } => {
            let forge = require_forge_target(forge)?;
            let value = forge
                .repository_url(Duration::from_millis(bound_ms))
                .map_err(|r| WireRpcError::TargetRefusal(WireTargetRefusal::from(&r)))?;
            Ok(EffectsRpcResponse::String { value })
        }
    }
}

fn require_forge_kata(forge: Option<&dyn Forge>) -> Result<&dyn Forge, WireRpcError> {
    forge.ok_or_else(|| {
        map_kata_err(&KataError::Validation(
            "kata-effects has no forge configured".to_owned(),
        ))
    })
}

fn require_forge_target(forge: Option<&dyn Forge>) -> Result<&dyn Forge, WireRpcError> {
    forge.ok_or_else(|| {
        WireRpcError::TargetRefusal(WireTargetRefusal {
            code: TARGET_FORGE_UNAVAILABLE.to_owned(),
            message: format!("{TARGET_FORGE_UNAVAILABLE}: kata-effects has no forge configured"),
        })
    })
}
