//! GitHub webhook authentication and the typed event parser.
//!
//! # What authenticates a delivery
//!
//! A GitHub delivery carries no bearer token: the ONE thing that proves it came
//! from the configured hook is `X-Hub-Signature-256: sha256=<hex>`, the
//! HMAC-SHA256 of the EXACT raw request bytes under the hook's shared secret.
//! [`verify_signature`] recomputes that MAC over the bytes the server received
//! (never a re-serialisation of the parsed JSON) and compares it in constant
//! time. Nothing in the payload is parsed, and no header but the signature is
//! read, before the MAC verifies.
//!
//! The refused set is exactly: a missing header, a header that is not
//! `sha256=` followed by 64 hex digits, and a well-formed MAC that differs from
//! the recomputed one. The legacy SHA-1 `X-Hub-Signature` header is never read.

use std::fmt;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The signature header GitHub sets on every delivery of a hook with a secret.
pub const SIGNATURE_HEADER: &str = "x-hub-signature-256";
/// The header naming the event type (`pull_request`, `ping`, ...).
pub const EVENT_HEADER: &str = "x-github-event";
/// The header carrying the delivery's GUID — the dedupe identity.
pub const DELIVERY_HEADER: &str = "x-github-delivery";
/// The largest request body the ingress reads; a larger one is refused `413`
/// before any byte of it is MACed or parsed. GitHub caps payloads at 25 MB, but
/// every event this ingress admits from is far below 1 MiB.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// The longest delivery id accepted (GitHub sends a 36-char GUID).
const MAX_DELIVERY_ID_LEN: usize = 128;

/// A non-empty webhook shared secret. Its `Debug` never prints the bytes.
#[derive(Clone)]
pub struct WebhookSecret(Vec<u8>);

impl WebhookSecret {
    /// Wrap `bytes` as a secret, refusing an empty one: an empty HMAC key would
    /// make every delivery "verify" under a key anyone can compute.
    ///
    /// # Errors
    ///
    /// Returns a message naming the refusal when `bytes` is empty.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, String> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err("webhook secret must not be empty".to_owned());
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret(<redacted>)")
    }
}

/// HMAC-SHA256 (RFC 2104) over `data` keyed by `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block_key.map(|byte| byte ^ 0x36));
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block_key.map(|byte| byte ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

/// `sha256=<hex>` — the header value GitHub would send for `body` under `secret`.
#[must_use]
pub fn signature_header_value(secret: &[u8], body: &[u8]) -> String {
    format!("sha256={}", hex::encode(hmac_sha256(secret, body)))
}

/// Why a delivery's signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureRefusal {
    /// No `X-Hub-Signature-256` header.
    Missing,
    /// The header is not `sha256=` followed by exactly 64 hex digits.
    Malformed,
    /// A well-formed MAC that is not the MAC of these bytes under the secret.
    Mismatch,
}

impl SignatureRefusal {
    /// The stable reason string the ingress returns.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "missing X-Hub-Signature-256 header",
            Self::Malformed => "malformed X-Hub-Signature-256 header (expected sha256=<64 hex>)",
            Self::Mismatch => "X-Hub-Signature-256 does not match the request body",
        }
    }
}

/// Verify `header` as the HMAC-SHA256 of `body` under `secret`, in constant
/// time over the 32 MAC bytes.
///
/// # Errors
///
/// Returns the [`SignatureRefusal`] naming which of the three refused shapes
/// the header has.
pub fn verify_signature(
    secret: &WebhookSecret,
    header: Option<&str>,
    body: &[u8],
) -> Result<(), SignatureRefusal> {
    let header = header.ok_or(SignatureRefusal::Missing)?;
    let hex_mac = header
        .strip_prefix("sha256=")
        .ok_or(SignatureRefusal::Malformed)?;
    let mut presented = [0u8; 32];
    if hex_mac.len() != 64 || hex::decode_to_slice(hex_mac, &mut presented).is_err() {
        return Err(SignatureRefusal::Malformed);
    }
    let expected = hmac_sha256(&secret.0, body);
    if constant_time_eq(&presented, &expected) {
        Ok(())
    } else {
        Err(SignatureRefusal::Mismatch)
    }
}

/// Compare two MACs without a data-dependent early exit.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Validate an `X-GitHub-Delivery` value: 1..=128 ASCII letters, digits and
/// `-`. Anything else (empty, oversized, spaces, separators) is refused, so the
/// value is safe as a ledger key and in a log line.
///
/// # Errors
///
/// Returns a message naming the refusal.
pub fn validate_delivery_id(raw: &str) -> Result<&str, String> {
    if raw.is_empty() {
        return Err("X-GitHub-Delivery must not be empty".to_owned());
    }
    if raw.len() > MAX_DELIVERY_ID_LEN {
        return Err(format!(
            "X-GitHub-Delivery longer than {MAX_DELIVERY_ID_LEN} bytes"
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("X-GitHub-Delivery may contain only ASCII letters, digits and '-'".to_owned());
    }
    Ok(raw)
}

/// The GitHub event types the ingress parses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GitHubEventKind {
    PullRequest,
    IssueComment,
    Issues,
    CheckRun,
    CheckSuite,
    Ping,
}

impl GitHubEventKind {
    /// Resolve an `X-GitHub-Event` value; `None` for an event type the ingress
    /// does not trigger from.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "pull_request" => Self::PullRequest,
            "issue_comment" => Self::IssueComment,
            "issues" => Self::Issues,
            "check_run" => Self::CheckRun,
            "check_suite" => Self::CheckSuite,
            "ping" => Self::Ping,
            _ => return None,
        })
    }

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PullRequest => "pull_request",
            Self::IssueComment => "issue_comment",
            Self::Issues => "issues",
            Self::CheckRun => "check_run",
            Self::CheckSuite => "check_suite",
            Self::Ping => "ping",
        }
    }

    /// The actions of this event a trigger may fire on. An event whose action is
    /// outside this set never admits, whatever a rule says.
    #[must_use]
    pub const fn trigger_actions(self) -> &'static [&'static str] {
        match self {
            Self::PullRequest => &["opened", "synchronize", "reopened", "labeled"],
            Self::IssueComment => &["created"],
            Self::Issues => &["opened", "labeled"],
            Self::CheckRun | Self::CheckSuite => &["requested", "rerequested", "completed"],
            Self::Ping => &[],
        }
    }

    /// Whether events of this kind carry a commit (`head_sha`) a Check Run can
    /// be attached to.
    #[must_use]
    pub const fn carries_head_sha(self) -> bool {
        matches!(self, Self::PullRequest | Self::CheckRun | Self::CheckSuite)
    }

    /// Whether events of this kind always carry an issue / pull request number
    /// a comment can be posted on.
    #[must_use]
    pub const fn carries_number(self) -> bool {
        matches!(self, Self::PullRequest | Self::IssueComment | Self::Issues)
    }
}

/// One parsed GitHub delivery: the fields triggers match on and map into
/// workflow params.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubEvent {
    pub kind: GitHubEventKind,
    pub action: Option<String>,
    /// `owner/name` (`repository.full_name`). `None` only for an org-level ping.
    pub repo: Option<String>,
    pub sender: Option<String>,
    /// The pull request or issue number, when the event names one.
    pub number: Option<u64>,
    /// Whether `number` names a pull request (not a plain issue).
    pub is_pull_request: bool,
    pub head_sha: Option<String>,
    pub head_ref: Option<String>,
    pub base_ref: Option<String>,
    pub labels: Vec<String>,
    /// The acting author's association with the repository (`OWNER`,
    /// `MEMBER`, `COLLABORATOR`, `CONTRIBUTOR`, `NONE`, ...): the comment's for
    /// `issue_comment`, the pull request's / issue's otherwise.
    pub author_association: Option<String>,
    pub comment_body: Option<String>,
    pub check_name: Option<String>,
    pub zen: Option<String>,
}

fn at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |node, key| node.get(key))
}

fn str_at(value: &Value, path: &[&str]) -> Option<String> {
    at(value, path)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn labels_at(value: &Value, path: &[&str]) -> Vec<String> {
    at(value, path)
        .and_then(Value::as_array)
        .map(|labels| {
            labels
                .iter()
                .filter_map(|label| label.get("name").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Parse a verified delivery body as an event of `kind`.
///
/// # Errors
///
/// Returns a message when the body is not JSON, or lacks a field every event
/// of `kind` carries (`repository.full_name`; the pull request / issue for
/// those kinds; `head_sha` for check events).
pub fn parse_event(kind: GitHubEventKind, body: &[u8]) -> Result<GitHubEvent, String> {
    let payload: Value =
        serde_json::from_slice(body).map_err(|e| format!("payload is not JSON: {e}"))?;
    if !payload.is_object() {
        return Err("payload is not a JSON object".to_owned());
    }
    let mut event = GitHubEvent {
        kind,
        action: str_at(&payload, &["action"]),
        repo: str_at(&payload, &["repository", "full_name"]),
        sender: str_at(&payload, &["sender", "login"]),
        number: None,
        is_pull_request: false,
        head_sha: None,
        head_ref: None,
        base_ref: None,
        labels: Vec::new(),
        author_association: None,
        comment_body: None,
        check_name: None,
        zen: None,
    };
    if kind == GitHubEventKind::Ping {
        event.zen = str_at(&payload, &["zen"]);
        return Ok(event);
    }
    if event.repo.is_none() {
        return Err(format!(
            "{} payload lacks repository.full_name",
            kind.as_str()
        ));
    }
    let required_number = |path: &[&str]| {
        at(&payload, path)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{} payload lacks {}", kind.as_str(), path.join(".")))
    };
    match kind {
        GitHubEventKind::PullRequest => {
            event.number = Some(required_number(&["pull_request", "number"])?);
            event.is_pull_request = true;
            event.head_sha = str_at(&payload, &["pull_request", "head", "sha"]);
            event.head_ref = str_at(&payload, &["pull_request", "head", "ref"]);
            event.base_ref = str_at(&payload, &["pull_request", "base", "ref"]);
            event.labels = labels_at(&payload, &["pull_request", "labels"]);
            event.author_association = str_at(&payload, &["pull_request", "author_association"]);
            if event.head_sha.is_none() {
                return Err("pull_request payload lacks pull_request.head.sha".to_owned());
            }
        }
        GitHubEventKind::IssueComment => {
            event.number = Some(required_number(&["issue", "number"])?);
            event.is_pull_request =
                at(&payload, &["issue", "pull_request"]).is_some_and(|pr| !pr.is_null());
            event.labels = labels_at(&payload, &["issue", "labels"]);
            event.author_association = str_at(&payload, &["comment", "author_association"]);
            event.comment_body = str_at(&payload, &["comment", "body"]);
        }
        GitHubEventKind::Issues => {
            event.number = Some(required_number(&["issue", "number"])?);
            event.labels = labels_at(&payload, &["issue", "labels"]);
            event.author_association = str_at(&payload, &["issue", "author_association"]);
        }
        GitHubEventKind::CheckRun | GitHubEventKind::CheckSuite => {
            let object = if kind == GitHubEventKind::CheckRun {
                "check_run"
            } else {
                "check_suite"
            };
            event.head_sha = str_at(&payload, &[object, "head_sha"]);
            if event.head_sha.is_none() {
                return Err(format!("{object} payload lacks {object}.head_sha"));
            }
            if kind == GitHubEventKind::CheckRun {
                event.check_name = str_at(&payload, &["check_run", "name"]);
            } else {
                event.head_ref = str_at(&payload, &["check_suite", "head_branch"]);
            }
            let first_pr = at(&payload, &[object, "pull_requests"])
                .and_then(Value::as_array)
                .and_then(|prs| prs.first());
            if let Some(pr) = first_pr {
                event.number = pr.get("number").and_then(Value::as_u64);
                event.is_pull_request = event.number.is_some();
                event.head_ref = str_at(pr, &["head", "ref"]).or(event.head_ref);
                event.base_ref = str_at(pr, &["base", "ref"]);
            }
        }
        GitHubEventKind::Ping => unreachable!("ping returned above"),
    }
    Ok(event)
}

/// The event fields a trigger's `event_params` may map into workflow params.
pub const GITHUB_EVENT_FIELDS: &[&str] = &[
    "event",
    "action",
    "delivery_id",
    "repo",
    "sender",
    "number",
    "pr_number",
    "issue_number",
    "head_sha",
    "head_ref",
    "base_ref",
    "labels",
    "author_association",
    "comment_body",
    "command_args",
    "check_name",
];

impl GitHubEvent {
    /// The event as a `{field: value}` context (keys from
    /// [`GITHUB_EVENT_FIELDS`]); a field the event does not carry is absent.
    #[must_use]
    pub fn context(&self, delivery_id: &str) -> Map<String, Value> {
        let mut context = Map::new();
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                context.insert(key.to_owned(), value);
            }
        };
        put("event", Some(json!(self.kind.as_str())));
        put("action", self.action.clone().map(Value::from));
        put("delivery_id", Some(json!(delivery_id)));
        put("repo", self.repo.clone().map(Value::from));
        put("sender", self.sender.clone().map(Value::from));
        put("number", self.number.map(Value::from));
        if self.is_pull_request {
            put("pr_number", self.number.map(Value::from));
        } else {
            put("issue_number", self.number.map(Value::from));
        }
        put("head_sha", self.head_sha.clone().map(Value::from));
        put("head_ref", self.head_ref.clone().map(Value::from));
        put("base_ref", self.base_ref.clone().map(Value::from));
        put("labels", Some(json!(self.labels)));
        put(
            "author_association",
            self.author_association.clone().map(Value::from),
        );
        put("comment_body", self.comment_body.clone().map(Value::from));
        put("check_name", self.check_name.clone().map(Value::from));
        context
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vectors() {
        // RFC 4231 test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 test case 6: a key longer than the block is hashed first.
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Exact 64-byte block-size key MUST NOT be pre-hashed (RFC 2104 boundary: `> 64`, not `>= 64`).
        assert_eq!(
            hex::encode(hmac_sha256(&[0x42; 64], b"exact-block-key")),
            "0f1b685e5fbaed3503b63d406ebf968748ed9d67dfb665d152e96adaa6fc09fc"
        );
    }

    #[test]
    fn github_documented_signature_example_verifies() {
        // The example in GitHub's "Validating webhook deliveries" doc.
        let secret = WebhookSecret::new("It's a Secret to Everybody").unwrap();
        let header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert_eq!(
            verify_signature(&secret, Some(header), b"Hello, World!"),
            Ok(())
        );
    }

    #[test]
    fn signature_refuses_exactly_missing_malformed_and_mismatched() {
        let secret = WebhookSecret::new("s3cret").unwrap();
        let body = br#"{"zen":"x"}"#;
        let good = signature_header_value(b"s3cret", body);
        assert_eq!(verify_signature(&secret, Some(&good), body), Ok(()));
        assert_eq!(
            verify_signature(&secret, None, body),
            Err(SignatureRefusal::Missing)
        );
        for malformed in [
            "",
            "sha1=abcd",
            "sha256=",
            "sha256=zz",
            &good[..good.len() - 1],
            &format!("{good}0"),
            &good.replace("sha256=", "SHA256="),
        ] {
            assert_eq!(
                verify_signature(&secret, Some(malformed), body),
                Err(SignatureRefusal::Malformed),
                "{malformed:?}"
            );
        }
        // One flipped body byte, and the right body under another key.
        assert_eq!(
            verify_signature(&secret, Some(&good), br#"{"zen":"y"}"#),
            Err(SignatureRefusal::Mismatch)
        );
        let other = signature_header_value(b"other", body);
        assert_eq!(
            verify_signature(&secret, Some(&other), body),
            Err(SignatureRefusal::Mismatch)
        );
        // Uppercase hex is still the same MAC.
        let upper = format!("sha256={}", good["sha256=".len()..].to_uppercase());
        assert_eq!(verify_signature(&secret, Some(&upper), body), Ok(()));
        // Two bytes flipped with the identical XOR mask must NOT cancel out in constant_time_eq.
        let mut mac = hmac_sha256(b"s3cret", body);
        mac[0] ^= 0x55;
        mac[1] ^= 0x55;
        let cancelled = format!("sha256={}", hex::encode(mac));
        assert_eq!(
            verify_signature(&secret, Some(&cancelled), body),
            Err(SignatureRefusal::Mismatch)
        );
        // Stable non-empty refusal reason strings for every variant.
        assert!(SignatureRefusal::Missing.reason().contains("missing"));
        assert!(SignatureRefusal::Malformed.reason().contains("malformed"));
        assert!(
            SignatureRefusal::Mismatch
                .reason()
                .contains("does not match")
        );
    }

    #[test]
    fn empty_secret_is_refused_and_debug_redacts() {
        assert!(WebhookSecret::new(Vec::new()).is_err());
        let secret = WebhookSecret::new("hunter2").unwrap();
        assert_eq!(format!("{secret:?}"), "WebhookSecret(<redacted>)");
    }

    #[test]
    fn delivery_id_validation() {
        assert!(validate_delivery_id("72d3162e-cc78-11e3-81ab-4c9367dc0958").is_ok());
        assert_eq!(
            validate_delivery_id(&"x".repeat(MAX_DELIVERY_ID_LEN)),
            Ok("x".repeat(MAX_DELIVERY_ID_LEN).as_str())
        );
        for bad in ["", "a b", "a/b", "a\nb", &"x".repeat(129)] {
            assert!(validate_delivery_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pull_request_payload_maps_its_fields() {
        let body = json!({
            "action": "opened",
            "number": 7,
            "pull_request": {
                "number": 7,
                "head": {"sha": "a".repeat(40), "ref": "feature"},
                "base": {"ref": "main"},
                "labels": [{"name": "kata"}, {"name": "bug"}],
                "author_association": "MEMBER"
            },
            "repository": {"full_name": "acme/widgets"},
            "sender": {"login": "octocat"}
        });
        let event = parse_event(GitHubEventKind::PullRequest, body.to_string().as_bytes()).unwrap();
        assert_eq!(event.number, Some(7));
        assert!(event.is_pull_request);
        assert_eq!(event.labels, ["kata", "bug"]);
        let context = event.context("d-1");
        assert_eq!(context["pr_number"], json!(7));
        assert_eq!(context["repo"], json!("acme/widgets"));
        assert_eq!(context["base_ref"], json!("main"));
        assert!(!context.contains_key("issue_number"));
    }

    #[test]
    fn check_suite_and_issue_comment_payloads_parse() {
        let suite = json!({
            "action": "requested",
            "check_suite": {
                "head_sha": "b".repeat(40),
                "head_branch": "topic",
                "pull_requests": [{"number": 3, "head": {"ref": "topic"}, "base": {"ref": "main"}}]
            },
            "repository": {"full_name": "acme/widgets"}
        });
        let event = parse_event(GitHubEventKind::CheckSuite, suite.to_string().as_bytes()).unwrap();
        assert_eq!(event.number, Some(3));
        assert_eq!(event.base_ref.as_deref(), Some("main"));

        let comment = json!({
            "action": "created",
            "issue": {"number": 9, "pull_request": {"url": "x"}},
            "comment": {"body": "/kata run fast", "author_association": "OWNER"},
            "repository": {"full_name": "acme/widgets"}
        });
        let event = parse_event(
            GitHubEventKind::IssueComment,
            comment.to_string().as_bytes(),
        )
        .unwrap();
        assert!(event.is_pull_request);
        assert_eq!(event.comment_body.as_deref(), Some("/kata run fast"));
        let mut on_issue = comment.clone();
        on_issue["issue"]["pull_request"] = Value::Null;
        let event = parse_event(
            GitHubEventKind::IssueComment,
            on_issue.to_string().as_bytes(),
        )
        .unwrap();
        assert!(
            !event.is_pull_request,
            "a null pull_request is a plain issue"
        );
        assert_eq!(event.author_association.as_deref(), Some("OWNER"));
    }

    #[test]
    fn payloads_missing_required_fields_are_refused() {
        assert!(parse_event(GitHubEventKind::PullRequest, b"not json").is_err());
        assert!(parse_event(GitHubEventKind::PullRequest, b"[]").is_err());
        let no_repo = json!({"pull_request": {"number": 1, "head": {"sha": "a"}}});
        assert!(parse_event(GitHubEventKind::PullRequest, no_repo.to_string().as_bytes()).is_err());
        let no_sha = json!({"check_run": {}, "repository": {"full_name": "a/b"}});
        assert!(parse_event(GitHubEventKind::CheckRun, no_sha.to_string().as_bytes()).is_err());
        // An org-level ping has no repository and still parses.
        assert!(parse_event(GitHubEventKind::Ping, br#"{"zen":"z"}"#).is_ok());
    }
}
