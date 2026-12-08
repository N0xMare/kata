//! Pure-Rust Model Gateway clients for credential-free nodes and `kata-control`.
//!
//! Both [`GatewayNodeClient`] and [`GatewayControlClient`] speak the exact
//! backend-neutral wire contract (`kata-gateway-contract`), so they work
//! identically against:
//! * Topology A: All-Linux `bin/kata-gateway` (Rust + SQLite)
//! * Topology B: `cloudflare/gateway/` (TypeScript Worker + `GatewayDO`)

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

/// Control-plane client managing slices, revocations, marks, and OAuth locks on
/// either Linux `bin/kata-gateway` or `cloudflare/gateway/`.
pub struct GatewayControlClient {
    base_url: String,
    bearer_token: String,
    cf_access: Option<CfAccessAuth>,
    client: reqwest::Client,
}

impl std::fmt::Debug for GatewayControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayControlClient")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"<redacted>")
            .field("has_cf_access", &self.cf_access.is_some())
            .finish_non_exhaustive()
    }
}

impl GatewayControlClient {
    /// Construct a control-plane client targeting `base_url`.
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
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            bearer_token: bearer_token.into(),
            cf_access: None,
            client,
        })
    }

    /// Attach Cloudflare Access Service Token headers to every outbound control request.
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

    fn apply_cf_access(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(cf) = &self.cf_access {
            req.header(HEADER_CF_ACCESS_CLIENT_ID, &cf.client_id)
                .header(HEADER_CF_ACCESS_CLIENT_SECRET, &cf.client_secret)
        } else {
            req
        }
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }

    /// Probe the Model Gateway liveness endpoint (`GET /healthz`).
    /// Works identically against Linux `bin/kata-gateway` and `cloudflare/gateway/`.
    pub async fn healthz(&self) -> Result<(), GatewayContractError> {
        self.healthz_generation().await.map(|_| ())
    }

    /// Probe `GET /healthz` and return the gateway's reported `gateway_generation`
    /// when included in the JSON payload.
    pub async fn healthz_generation(&self) -> Result<Option<u64>, GatewayContractError> {
        let url = format!("{}/healthz", self.base_url);
        let resp = self
            .apply_cf_access(self.client.get(&url))
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(format!("gateway healthz: {err}")))?;
        if !resp.status().is_success() {
            return Err(GatewayContractError::Unavailable(format!(
                "gateway healthz returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let bytes = resp.bytes().await.map_err(|err| {
            GatewayContractError::Unavailable(format!("read gateway healthz body: {err}"))
        })?;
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
        let url = format!("{}/control/v1/slices/{slice_id}/refill", self.base_url);
        let body = serde_json::to_vec(req)
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        let resp = self
            .apply_cf_access(
                self.client
                    .post(&url)
                    .header(header::AUTHORIZATION, self.auth_header())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body),
            )
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        if resp.status().is_success() {
            return Ok(());
        }
        Err(decode_control_error(resp).await)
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
        let url = format!("{}/control/v1/admission-mirror", self.base_url);
        let resp = self
            .apply_cf_access(
                self.client
                    .get(&url)
                    .header(header::AUTHORIZATION, self.auth_header()),
            )
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(decode_control_error(resp).await);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GatewayContractError::Unavailable(format!("decode admission mirror: {err}"))
        })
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
        let url = match slice_id {
            Some(sid) => format!("{}/control/v1/marks?slice_id={sid}", self.base_url),
            None => format!("{}/control/v1/marks", self.base_url),
        };
        let resp = self
            .apply_cf_access(
                self.client
                    .get(&url)
                    .header(header::AUTHORIZATION, self.auth_header()),
            )
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(decode_control_error(resp).await);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|err| GatewayContractError::Unavailable(format!("decode marks: {err}")))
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
        let url = format!("{}/control/v1/oauth/credentials", self.base_url);
        let resp = self
            .apply_cf_access(
                self.client
                    .get(&url)
                    .header(header::AUTHORIZATION, self.auth_header()),
            )
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(decode_control_error(resp).await);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GatewayContractError::Unavailable(format!("decode oauth statuses: {err}"))
        })
    }

    async fn post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &Req,
    ) -> Result<Resp, GatewayContractError> {
        let url = format!("{}{path}", self.base_url);
        let body = serde_json::to_vec(payload)
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        let resp = self
            .apply_cf_access(
                self.client
                    .post(&url)
                    .header(header::AUTHORIZATION, self.auth_header())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body),
            )
            .send()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(decode_control_error(resp).await);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|err| GatewayContractError::Unavailable(format!("decode response: {err}")))
    }
}

async fn decode_control_error(resp: reqwest::Response) -> GatewayContractError {
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap_or_default();
    if let Ok(body) = serde_json::from_slice::<GatewayErrorBody>(&bytes) {
        GatewayContractError::Refused {
            code: body.code,
            message: body.message,
            should_retry: body.should_retry,
        }
    } else {
        GatewayContractError::Unavailable(format!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        ))
    }
}
