//! Wire types for the admin-scoped durable API audit log (`GET /api/v1/audit`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One durable audit row returned by `GET /api/v1/audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    /// Monotonically increasing audit sequence number.
    pub seq: i64,
    /// Unix epoch timestamp in milliseconds when the event was recorded.
    pub at_ms: i64,
    /// Verified principal label (or `"anonymous"` / `"invalid-token"` / `"local"`).
    pub principal: String,
    /// Scope tier associated with the request (`viewer`, `submitter`, `operator`, `admin`, or `none`).
    pub scope: String,
    /// HTTP method (`GET`, `POST`, `PUT`, `DELETE`, ...).
    pub method: String,
    /// Matched Axum route template (never raw query strings or secrets).
    pub route_template: String,
    /// Optional target execution or resource identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    /// HTTP response status code.
    pub status_code: u16,
    /// High-level authorization/mutation decision (`allow` or `deny`).
    pub decision: String,
    /// Bounded diagnostic detail (`<= 512` UTF-8 bytes; never bearer tokens or bodies).
    pub detail: String,
}

/// Filter parameters for [`crate::KataClient::list_audit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQuery {
    pub principal: Option<String>,
    pub method: Option<String>,
    pub since_ms: Option<i64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}
