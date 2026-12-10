//! Pure-Rust Model Gateway clients for credential-free nodes and `kata-control`.
//!
//! Both [`GatewayNodeClient`] and [`GatewayControlClient`] speak the exact
//! backend-neutral wire contract (`kata-gateway-contract`), so they work
//! identically against:
//! * Topology A: All-Linux `bin/kata-gateway` (Rust + SQLite)
//! * Topology B: `cloudflare/gateway/` (TypeScript Worker + `GatewayDO`)

use std::sync::Arc;
use std::time::Duration;

use kata_crypto::SigningKey;
use kata_gateway_contract::{
    AdmissionMirrorSnapshot, AdmissionMirrorSyncRequest, AdmissionMirrorSyncResponse, CfAccessAuth,
    GatewayContractError, GatewayErrorBody, HEADER_ATTEMPT_ID, HEADER_CF_ACCESS_CLIENT_ID,
    HEADER_CF_ACCESS_CLIENT_SECRET, HEADER_LOGIN_MODE, HEADER_NODE_INCARNATION, HEADER_NODE_PUBKEY,
    HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP, HEADER_SHOULD_RETRY, HEADER_SLICE_ID,
    HEADER_SLICE_LOW_WATER, LoginMode, MarkRecord, ModelProtocol, NodeRevocationSyncRequest,
    NodeRevocationSyncResponse, OAuthCredentialStatus, OAuthCredentialUpsertRequest,
    OAuthRefreshLockRequest, OAuthRefreshLockResponse, SliceClosedResponse, SliceGrantRequest,
    SliceGrantResponse, SliceRefillRequest, SliceRevokeRequest, node_request_signing_bytes,
};
use reqwest::header;
use sha2::{Digest as _, Sha256};

use crate::control_tunnel::{
    DEFAULT_GATEWAY_TUNNEL_REQUEST_TIMEOUT, GatewayControlTunnelRegistry,
    validate_canonical_gateway_id,
};
use crate::{ensure_rustls_provider, unix_now_ms};

/// Response returned to a credential-free node from a gateway model call.
#[derive(Clone, Debug)]
pub struct NodeProxyResponse {
    /// Upstream HTTP status code.
    pub status_code: u16,
    /// Value of `x-should-retry` header (`Some(false)` on every `Unknown` outcome and HTTP 200 head, M0 F3).
    pub should_retry: Option<bool>,
    /// Whether the gateway stamped `x-kata-slice-low-water: true` (proactive refill hint).
    pub low_water: bool,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Ed25519-signing gateway client used by credential-free `kata-node` hosts.
pub struct GatewayNodeClient {
    base_url: String,
    node_signing_key: SigningKey,
    cf_access: Option<CfAccessAuth>,
    client: reqwest::Client,
}

impl std::fmt::Debug for GatewayNodeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayNodeClient")
            .field("base_url", &self.base_url)
            .field(
                "node_pubkey",
                &hex::encode(self.node_signing_key.verifying_key().to_bytes()),
            )
            .field("has_cf_access", &self.cf_access.is_some())
            .finish_non_exhaustive()
    }
}

impl GatewayNodeClient {
    /// Create a credential-free node proxy client targeting `base_url`.
    pub fn new(
        base_url: impl Into<String>,
        node_signing_key: SigningKey,
    ) -> Result<Self, GatewayContractError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_keepalive(std::time::Duration::from_secs(30))
            .tcp_keepalive_interval(std::time::Duration::from_secs(15))
            .tcp_keepalive_retries(4)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .build()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("gateway node client init: {err}"))
            })?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            node_signing_key,
            cf_access: None,
            client,
        })
    }

    /// Attach optional Cloudflare Access Service Token headers to every outbound request.
    #[must_use]
    pub fn with_cf_access(mut self, auth: CfAccessAuth) -> Self {
        self.cf_access = Some(auth);
        self
    }

    /// Conditionally attach Cloudflare Access Service Token headers.
    #[must_use]
    pub fn with_optional_cf_access(mut self, auth: Option<CfAccessAuth>) -> Self {
        self.cf_access = auth;
        self
    }

    /// Sign and send a model request for `(slice_id, attempt_id, node_incarnation)`
    /// with ZERO provider credentials on the node.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_model_request(
        &self,
        protocol: ModelProtocol,
        slice_id: &str,
        attempt_id: &str,
        node_incarnation: u64,
        login_mode: Option<LoginMode>,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<NodeProxyResponse, GatewayContractError> {
        let canonical_path = protocol.canonical_path();
        let now_ms = unix_now_ms();
        let body_sha = hex::encode(Sha256::digest(&body));
        let preimage = node_request_signing_bytes(
            "POST",
            canonical_path,
            slice_id,
            attempt_id,
            node_incarnation,
            now_ms,
            &body_sha,
        );
        let sig = self.node_signing_key.sign(&preimage);
        let pubkey_hex = hex::encode(self.node_signing_key.verifying_key().to_bytes());
        let sig_hex = hex::encode(sig.to_bytes());

        let url = format!("{}{canonical_path}", self.base_url);
        let mut req = self
            .client
            .post(&url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(HEADER_NODE_PUBKEY, pubkey_hex)
            .header(HEADER_NODE_SIG, sig_hex)
            .header(HEADER_NODE_TIMESTAMP, now_ms.to_string())
            .header(HEADER_SLICE_ID, slice_id)
            .header(HEADER_ATTEMPT_ID, attempt_id)
            .header(HEADER_NODE_INCARNATION, node_incarnation.to_string());
        if let Some(mode) = login_mode {
            req = req.header(HEADER_LOGIN_MODE, mode.as_str());
        }
        if let Some(cf) = &self.cf_access {
            req = req
                .header(HEADER_CF_ACCESS_CLIENT_ID, &cf.client_id)
                .header(HEADER_CF_ACCESS_CLIENT_SECRET, &cf.client_secret);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }

        let resp = req.body(body).send().await.map_err(|err| {
            GatewayContractError::Unavailable(format!("gateway proxy POST: {err}"))
        })?;

        let status = resp.status();
        let should_retry = resp
            .headers()
            .get(HEADER_SHOULD_RETRY)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| match s {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            });
        let low_water = resp
            .headers()
            .get(HEADER_SLICE_LOW_WATER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        let resp_bytes = resp.bytes().await.map_err(|err| {
            GatewayContractError::Unavailable(format!("read gateway body: {err}"))
        })?;

        // Decode structured gateway refusals cleanly into typed errors.
        if !status.is_success()
            && let Ok(err_body) = serde_json::from_slice::<GatewayErrorBody>(&resp_bytes)
        {
            return Err(GatewayContractError::Refused {
                code: err_body.code,
                message: err_body.message,
                should_retry: err_body.should_retry,
            });
        }

        Ok(NodeProxyResponse {
            status_code: status.as_u16(),
            should_retry,
            low_water,
            body: resp_bytes.to_vec(),
        })
    }
}

enum ControlTransport {
    Http {
        base_url: String,
        cf_access: Option<CfAccessAuth>,
        client: reqwest::Client,
    },
    Tunnel {
        gateway_id: String,
        registry: Arc<GatewayControlTunnelRegistry>,
        timeout: Duration,
    },
}

/// Control-plane client managing slices, revocations, marks, and OAuth locks on
/// either Linux `bin/kata-gateway` (direct HTTP or outbound WSS tunnel) or
/// `cloudflare/gateway/`.
pub struct GatewayControlClient {
    transport: ControlTransport,
    bearer_token: String,
}

impl std::fmt::Debug for GatewayControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.transport {
            ControlTransport::Http {
                base_url,
                cf_access,
                ..
            } => f
                .debug_struct("GatewayControlClient")
                .field("transport", &"http")
                .field("base_url", base_url)
                .field("bearer_token", &"<redacted>")
                .field("has_cf_access", &cf_access.is_some())
                .finish_non_exhaustive(),
            ControlTransport::Tunnel {
                gateway_id,
                timeout,
                ..
            } => f
                .debug_struct("GatewayControlClient")
                .field("transport", &"tunnel")
                .field("gateway_id", gateway_id)
                .field("bearer_token", &"<redacted>")
                .field("timeout_ms", &timeout.as_millis())
                .finish_non_exhaustive(),
        }
    }
}

impl GatewayControlClient {
    /// Construct a direct HTTP/HTTPS control-plane client targeting `base_url`.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, GatewayContractError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("gateway control client init: {err}"))
            })?;
        Ok(Self {
            transport: ControlTransport::Http {
                base_url: base_url.into().trim_end_matches('/').to_owned(),
                cf_access: None,
                client,
            },
            bearer_token: bearer_token.into(),
        })
    }

    /// Construct a control-plane client speaking `/control/v1/*` over an
    /// outbound Ed25519 WSS reverse tunnel registered under `gateway_id`
    /// (`tunnel://<gateway_id>`, ADR 0009).
    pub fn via_tunnel(
        gateway_id: impl Into<String>,
        bearer_token: impl Into<String>,
        registry: Arc<GatewayControlTunnelRegistry>,
    ) -> Result<Self, GatewayContractError> {
        let canonical = validate_canonical_gateway_id(&gateway_id.into()).map_err(|msg| {
            GatewayContractError::Refused {
                code: kata_gateway_contract::GatewayRefusalCode::InvalidRequest,
                message: msg,
                should_retry: false,
            }
        })?;
        Ok(Self {
            transport: ControlTransport::Tunnel {
                gateway_id: canonical,
                registry,
                timeout: DEFAULT_GATEWAY_TUNNEL_REQUEST_TIMEOUT,
            },
            bearer_token: bearer_token.into(),
        })
    }

    /// Attach Cloudflare Access Service Token headers to every outbound HTTP control request.
    #[must_use]
    pub fn with_cf_access(mut self, auth: CfAccessAuth) -> Self {
        if let ControlTransport::Http { cf_access, .. } = &mut self.transport {
            *cf_access = Some(auth);
        }
        self
    }

    /// Conditionally attach Cloudflare Access Service Token headers (HTTP transport).
    #[must_use]
    pub fn with_optional_cf_access(mut self, auth: Option<CfAccessAuth>) -> Self {
        if let ControlTransport::Http { cf_access, .. } = &mut self.transport {
            *cf_access = auth;
        }
        self
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }

    async fn send_control(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        include_auth: bool,
    ) -> Result<(u16, Vec<u8>), GatewayContractError> {
        match &self.transport {
            ControlTransport::Http {
                base_url,
                cf_access,
                client,
            } => {
                let url = format!("{base_url}{path_and_query}");
                let mut req = match method {
                    "GET" => client.get(&url),
                    "POST" => client.post(&url),
                    "DELETE" => client.request(reqwest::Method::DELETE, &url),
                    other => {
                        return Err(GatewayContractError::Unavailable(format!(
                            "unsupported control HTTP method {other:?}"
                        )));
                    }
                };
                if include_auth {
                    req = req.header(header::AUTHORIZATION, self.auth_header());
                }
                if let Some(cf) = cf_access {
                    req = req
                        .header(HEADER_CF_ACCESS_CLIENT_ID, &cf.client_id)
                        .header(HEADER_CF_ACCESS_CLIENT_SECRET, &cf.client_secret);
                }
                if let Some(bytes) = body {
                    req = req
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(bytes);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
                let status = resp.status().as_u16();
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
                Ok((status, bytes.to_vec()))
            }
            ControlTransport::Tunnel {
                gateway_id,
                registry,
                timeout,
            } => {
                let mut headers = Vec::new();
                if include_auth {
                    headers.push(("authorization".to_owned(), self.auth_header()));
                }
                let raw_body = match body {
                    Some(bytes) => {
                        headers.push(("content-type".to_owned(), "application/json".to_owned()));
                        bytes
                    }
                    None => Vec::new(),
                };
                let resp = registry
                    .request(
                        gateway_id,
                        method,
                        path_and_query,
                        headers,
                        raw_body,
                        *timeout,
                    )
                    .await?;
                Ok((resp.status, resp.body))
            }
        }
    }

    /// Probe the Model Gateway liveness endpoint (`GET /healthz` over HTTP, or
    /// `GET /control/v1/healthz` over an outbound WSS tunnel).
    pub async fn healthz(&self) -> Result<(), GatewayContractError> {
        self.healthz_generation().await.map(|_| ())
    }

    /// Probe liveness and return the gateway's reported `gateway_generation`
    /// when included in the JSON payload.
    pub async fn healthz_generation(&self) -> Result<Option<u64>, GatewayContractError> {
        let (path, include_auth) = match &self.transport {
            ControlTransport::Http { .. } => ("/healthz", false),
            ControlTransport::Tunnel { .. } => ("/control/v1/healthz", true),
        };
        let (status, bytes) = self.send_control("GET", path, None, include_auth).await?;
        if !(200..300).contains(&status) {
            return Err(GatewayContractError::Unavailable(format!(
                "gateway healthz returned HTTP {status}"
            )));
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "gateway healthz returned non-JSON payload: {err}"
            ))
        })?;
        if payload.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            return Err(GatewayContractError::Unavailable(
                "gateway healthz JSON payload missing ok=true".to_owned(),
            ));
        }
        let gateway_gen = payload
            .get("gateway_generation")
            .and_then(serde_json::Value::as_u64);
        Ok(gateway_gen)
    }

    /// Grant a new spend slice (`POST /control/v1/slices`).
    pub async fn grant_slice(
        &self,
        req: &SliceGrantRequest,
    ) -> Result<SliceGrantResponse, GatewayContractError> {
        self.post_json("/control/v1/slices", req).await
    }

    /// Refill an open slice (`POST /control/v1/slices/{id}/refill`).
    pub async fn refill_slice(
        &self,
        slice_id: &str,
        req: &SliceRefillRequest,
    ) -> Result<(), GatewayContractError> {
        let path = format!("/control/v1/slices/{slice_id}/refill");
        let body = serde_json::to_vec(req)
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        let (status, bytes) = self.send_control("POST", &path, Some(body), true).await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(decode_control_error_bytes(status, &bytes))
    }

    /// Revoke a slice and collect `SliceClosed` with every mark (`POST /control/v1/slices/{id}/revoke`).
    pub async fn revoke_slice(
        &self,
        slice_id: &str,
        reason: impl Into<String>,
    ) -> Result<SliceClosedResponse, GatewayContractError> {
        self.post_json(
            &format!("/control/v1/slices/{slice_id}/revoke"),
            &SliceRevokeRequest {
                reason: reason.into(),
            },
        )
        .await
    }

    /// Mirror a node revocation to the gateway (`POST /control/v1/revocations`).
    pub async fn sync_node_revocation(
        &self,
        req: &NodeRevocationSyncRequest,
    ) -> Result<NodeRevocationSyncResponse, GatewayContractError> {
        self.post_json("/control/v1/revocations", req).await
    }

    /// Fetch the gateway's full admission + revocation mirror (`GET /control/v1/admission-mirror`).
    pub async fn get_admission_mirror(
        &self,
    ) -> Result<AdmissionMirrorSnapshot, GatewayContractError> {
        self.get_json("/control/v1/admission-mirror", "admission mirror")
            .await
    }

    /// Push `kata-control`'s full admission state to the gateway mirror
    /// (`POST /control/v1/admission-mirror`).
    pub async fn sync_admission_mirror(
        &self,
        req: &AdmissionMirrorSyncRequest,
    ) -> Result<AdmissionMirrorSyncResponse, GatewayContractError> {
        self.post_json("/control/v1/admission-mirror", req).await
    }

    /// List marks for async batch adoption (`GET /control/v1/marks`).
    pub async fn list_marks(
        &self,
        slice_id: Option<&str>,
    ) -> Result<Vec<MarkRecord>, GatewayContractError> {
        let path = match slice_id {
            Some(sid) => format!("/control/v1/marks?slice_id={sid}"),
            None => "/control/v1/marks".to_owned(),
        };
        self.get_json(&path, "marks").await
    }

    /// Acquire the single-refresher OAuth lease (`POST /control/v1/oauth/lock`).
    pub async fn acquire_oauth_lock(
        &self,
        req: &OAuthRefreshLockRequest,
    ) -> Result<OAuthRefreshLockResponse, GatewayContractError> {
        self.post_json("/control/v1/oauth/lock", req).await
    }

    /// Upsert a gateway-hosted OAuth credential (`POST /control/v1/oauth/credentials`).
    pub async fn upsert_oauth_credential(
        &self,
        req: &OAuthCredentialUpsertRequest,
    ) -> Result<OAuthCredentialStatus, GatewayContractError> {
        self.post_json("/control/v1/oauth/credentials", req).await
    }

    /// List safe metadata-only status for gateway-hosted OAuth credentials
    /// (`GET /control/v1/oauth/credentials`).
    pub async fn list_oauth_credentials(
        &self,
    ) -> Result<Vec<OAuthCredentialStatus>, GatewayContractError> {
        self.get_json("/control/v1/oauth/credentials", "oauth statuses")
            .await
    }

    async fn get_json<Resp: serde::de::DeserializeOwned>(
        &self,
        path_and_query: &str,
        label: &str,
    ) -> Result<Resp, GatewayContractError> {
        let (status, bytes) = self.send_control("GET", path_and_query, None, true).await?;
        if !(200..300).contains(&status) {
            return Err(decode_control_error_bytes(status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|err| GatewayContractError::Unavailable(format!("decode {label}: {err}")))
    }

    async fn post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &Req,
    ) -> Result<Resp, GatewayContractError> {
        let body = serde_json::to_vec(payload)
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        let (status, bytes) = self.send_control("POST", path, Some(body), true).await?;
        if !(200..300).contains(&status) {
            return Err(decode_control_error_bytes(status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|err| GatewayContractError::Unavailable(format!("decode response: {err}")))
    }
}

fn decode_control_error_bytes(status: u16, bytes: &[u8]) -> GatewayContractError {
    if let Ok(body) = serde_json::from_slice::<GatewayErrorBody>(bytes) {
        GatewayContractError::Refused {
            code: body.code,
            message: body.message,
            should_retry: body.should_retry,
        }
    } else {
        GatewayContractError::Unavailable(format!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(bytes)
        ))
    }
}
