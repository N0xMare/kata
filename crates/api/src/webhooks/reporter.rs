//! GitHub run reports: a marked PR comment and a Check Run per execution.
//!
//! Both are effects on a forge the main performs, so each follows ADR 0002
//! decision 4's observer rule: before writing, the reporter OBSERVES whether
//! the effect already exists and updates it in place, so a replay, a second
//! sweep, or a crash after the write and before its record never yields a
//! second one.
//!
//! * **Comment.** Its identity is the marker
//!   `<!-- kata-run-v1 execution=<id> workflow=<name> stage=<stage> -->` on the
//!   body's first line; the observer lists the issue's comments and matches
//!   `kata-run-v1 execution=<id> ` (the execution id alone — workflow and stage
//!   text may change between reports). Found: `PATCH` it (skipped when the body
//!   is already identical). Absent: `POST` one. The listing is bounded
//!   ([`MAX_COMMENT_PAGES`] pages of 100) and a listing at its bound proves no
//!   absence, so the reporter refuses to create rather than risk a duplicate.
//! * **Check Run.** Its identity is `external_id = "kata:<execution_id>"`; the
//!   observer lists the head commit's check runs of the reporter's check name
//!   and matches it. Found: `PATCH /check-runs/{id}`; absent: `POST`.
//!
//! The stated residual: GitHub's listing is eventually consistent, so a `POST`
//! that succeeded an instant before a second report's listing could be missed
//! by it. Reconciliation is serialised process-wide (`WebhookService`'s report
//! lock, with the report row read inside it), which keeps that window to a
//! crash-and-restart inside GitHub's indexing delay.

use std::time::Duration;

use kata_types::execution::ExecutionStatus;
use serde_json::{Value, json};

use super::trigger::valid_repo;

/// Pages of 100 comments the comment observer reads before refusing to create.
pub const MAX_COMMENT_PAGES: u32 = 10;
const PER_PAGE: usize = 100;

/// A Check Run conclusion the reporter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conclusion {
    Success,
    Failure,
    Cancelled,
    /// The execution is paused and needs an operator.
    ActionRequired,
}

impl Conclusion {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::ActionRequired => "action_required",
        }
    }
}

/// The run state a report shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportStatus {
    Queued,
    InProgress,
    Completed(Conclusion),
}

impl ReportStatus {
    /// The report for an execution in `status`.
    #[must_use]
    pub const fn from_execution(status: &ExecutionStatus) -> Self {
        match status {
            ExecutionStatus::Pending => Self::Queued,
            ExecutionStatus::Running => Self::InProgress,
            ExecutionStatus::Paused => Self::Completed(Conclusion::ActionRequired),
            ExecutionStatus::Completed => Self::Completed(Conclusion::Success),
            ExecutionStatus::Failed => Self::Completed(Conclusion::Failure),
            ExecutionStatus::Cancelled => Self::Completed(Conclusion::Cancelled),
        }
    }

    /// Stable tag recorded as a report's last-reported state.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Completed(conclusion) => match conclusion {
                Conclusion::Success => "completed:success",
                Conclusion::Failure => "completed:failure",
                Conclusion::Cancelled => "completed:cancelled",
                Conclusion::ActionRequired => "completed:action_required",
            },
        }
    }

    const fn check_status(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Completed(_) => "completed",
        }
    }
}

/// One report of one execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    pub execution_id: String,
    pub workflow: String,
    pub stage: String,
    pub status: ReportStatus,
    /// One human paragraph (the failure, or the trigger that admitted it).
    pub summary: String,
}

/// The marker line identifying `execution_id`'s comment.
#[must_use]
pub fn comment_marker(execution_id: &str, workflow: &str, stage: &str) -> String {
    format!("<!-- kata-run-v1 execution={execution_id} workflow={workflow} stage={stage} -->")
}

/// What the observer matches: the execution id alone.
fn marker_key(execution_id: &str) -> String {
    format!("<!-- kata-run-v1 execution={execution_id} ")
}

/// The full comment body for `report`.
#[must_use]
pub fn comment_body(report: &RunReport) -> String {
    let state = match report.status {
        ReportStatus::Queued => "queued".to_owned(),
        ReportStatus::InProgress => "in progress".to_owned(),
        ReportStatus::Completed(conclusion) => format!("completed: {}", conclusion.as_str()),
    };
    format!(
        "{}\n**kata** run `{}` of workflow `{}` is **{state}**.\n\n{}\n",
        comment_marker(&report.execution_id, &report.workflow, &report.stage),
        report.execution_id,
        report.workflow,
        report.summary
    )
}

/// The `external_id` of `execution_id`'s Check Run.
#[must_use]
pub fn check_run_external_id(execution_id: &str) -> String {
    format!("kata:{execution_id}")
}

/// The Check Run create/update payload for `report`. `head_sha` is set only
/// on create (`Some`); GitHub refuses it on update.
#[must_use]
pub fn check_run_payload(report: &RunReport, check_name: &str, head_sha: Option<&str>) -> Value {
    let mut payload = json!({
        "name": check_name,
        "external_id": check_run_external_id(&report.execution_id),
        "status": report.status.check_status(),
        "output": {
            "title": format!("kata: {} ({})", report.workflow, report.status.tag()),
            "summary": report.summary,
        },
    });
    if let ReportStatus::Completed(conclusion) = report.status {
        payload["conclusion"] = json!(conclusion.as_str());
    }
    if let Some(sha) = head_sha {
        payload["head_sha"] = json!(sha);
    }
    payload
}

/// What an upsert did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpsertOutcome {
    Created(u64),
    Updated(u64),
    /// The observed effect already showed this report.
    Unchanged(u64),
}

/// A report that could not be made current. The report stays open and the
/// next sweep observes and retries.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("github report refused locally: {0}")]
    Invalid(String),
    #[error("github request failed: {0}")]
    Transport(String),
    #[error("github answered {status} to {what}: {body}")]
    Status {
        what: String,
        status: u16,
        body: String,
    },
    #[error(
        "the comment listing reached its bound ({MAX_COMMENT_PAGES} pages) without the marker; \
         a bounded listing proves no absence, so no comment was created"
    )]
    ListingAtBound,
}

/// Where and as whom the reporter writes.
#[derive(Clone)]
pub struct GitHubReporterConfig {
    /// `https://api.github.com`, or a GitHub Enterprise `.../api/v3` base.
    pub api_base: String,
    /// A token with `issues:write`/`pull_requests:write` and `checks:write`.
    /// Checks write requires a GitHub App installation token.
    pub token: String,
    /// The Check Run name (`[A-Za-z0-9 ._-]`, 1..=100 chars).
    pub check_name: String,
}

impl std::fmt::Debug for GitHubReporterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubReporterConfig")
            .field("api_base", &self.api_base)
            .field("token", &"<redacted>")
            .field("check_name", &self.check_name)
            .finish()
    }
}

/// The GitHub REST client the reporter writes through.
#[derive(Clone, Debug)]
pub struct GitHubReporter {
    client: reqwest::Client,
    config: GitHubReporterConfig,
}

fn valid_check_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
}

fn valid_sha(sha: &str) -> bool {
    matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

impl GitHubReporter {
    /// Build a reporter.
    ///
    /// # Errors
    ///
    /// Refuses an empty token, an `api_base` that is not `http(s)://`, a check
    /// name outside `[A-Za-z0-9 ._-]{1,100}`, and a host with no TLS trust store.
    pub fn new(config: GitHubReporterConfig) -> Result<Self, ReportError> {
        if config.token.trim().is_empty() {
            return Err(ReportError::Invalid("github token is empty".to_owned()));
        }
        let base = reqwest::Url::parse(&config.api_base).map_err(|e| {
            ReportError::Invalid(format!("github api base {:?}: {e}", config.api_base))
        })?;
        if !matches!(base.scheme(), "https" | "http")
            || !base.has_host()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ReportError::Invalid(format!(
                "github api base {:?} must be an http(s) URL with a host and no userinfo, \
                 query or fragment",
                config.api_base
            )));
        }
        if !valid_check_name(&config.check_name) {
            return Err(ReportError::Invalid(format!(
                "check name {:?} must match [A-Za-z0-9 ._-]{{1,100}}",
                config.check_name
            )));
        }
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // `Err` only when another thread installed one first; that provider
            // is the process default either way.
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        // No redirects: the token is sent to the configured base and nowhere a
        // response points it.
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("kata/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ReportError::Transport(format!("build http client: {e}")))?;
        let mut config = config;
        config.api_base = config.api_base.trim_end_matches('/').to_owned();
        Ok(Self { client, config })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.config.api_base)
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ReportError> {
        let what = format!("{method} {path}");
        let mut request = self
            .client
            .request(method, self.url(path))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Bearer {}", self.config.token));
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let response = request
            .send()
            .await
            .map_err(|e| ReportError::Transport(format!("{what}: {e}")))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| ReportError::Transport(format!("{what}: read body: {e}")))?;
        if !status.is_success() {
            let mut body = String::from_utf8_lossy(&bytes).into_owned();
            super::truncate_on_char_boundary(&mut body, 512);
            return Err(ReportError::Status {
                what,
                status: status.as_u16(),
                body,
            });
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| ReportError::Transport(format!("{what}: response is not JSON: {e}")))
    }

    fn check_repo(repo: &str) -> Result<(), ReportError> {
        if valid_repo(repo) {
            Ok(())
        } else {
            Err(ReportError::Invalid(format!("{repo:?} is not owner/name")))
        }
    }

    /// Create or update `report`'s marked comment on issue / PR `number`.
    ///
    /// # Errors
    ///
    /// See [`ReportError`]; nothing is created when the observer cannot prove
    /// the comment absent.
    pub async fn upsert_comment(
        &self,
        repo: &str,
        number: u64,
        report: &RunReport,
    ) -> Result<UpsertOutcome, ReportError> {
        Self::check_repo(repo)?;
        let key = marker_key(&report.execution_id);
        let body = comment_body(report);
        for page in 1..=MAX_COMMENT_PAGES {
            let listing = self
                .send(
                    reqwest::Method::GET,
                    &format!(
                        "/repos/{repo}/issues/{number}/comments?per_page={PER_PAGE}&page={page}"
                    ),
                    None,
                )
                .await?;
            let comments = listing.as_array().ok_or_else(|| {
                ReportError::Transport("comment listing is not a JSON array".to_owned())
            })?;
            let found = comments.iter().find(|comment| {
                comment
                    .get("body")
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.contains(&key))
            });
            if let Some(comment) = found {
                let id = comment.get("id").and_then(Value::as_u64).ok_or_else(|| {
                    ReportError::Transport("marked comment has no numeric id".to_owned())
                })?;
                if comment.get("body").and_then(Value::as_str) == Some(body.as_str()) {
                    return Ok(UpsertOutcome::Unchanged(id));
                }
                self.send(
                    reqwest::Method::PATCH,
                    &format!("/repos/{repo}/issues/comments/{id}"),
                    Some(&json!({ "body": body })),
                )
                .await?;
                return Ok(UpsertOutcome::Updated(id));
            }
            if comments.len() < PER_PAGE {
                let created = self
                    .send(
                        reqwest::Method::POST,
                        &format!("/repos/{repo}/issues/{number}/comments"),
                        Some(&json!({ "body": body })),
                    )
                    .await?;
                let id = created.get("id").and_then(Value::as_u64).unwrap_or(0);
                return Ok(UpsertOutcome::Created(id));
            }
        }
        Err(ReportError::ListingAtBound)
    }

    /// Create or update `report`'s Check Run on commit `head_sha`.
    ///
    /// # Errors
    ///
    /// See [`ReportError`].
    pub async fn upsert_check_run(
        &self,
        repo: &str,
        head_sha: &str,
        report: &RunReport,
    ) -> Result<UpsertOutcome, ReportError> {
        Self::check_repo(repo)?;
        if !valid_sha(head_sha) {
            return Err(ReportError::Invalid(format!(
                "{head_sha:?} is not a commit sha"
            )));
        }
        let external_id = check_run_external_id(&report.execution_id);
        let name = self.config.check_name.replace(' ', "%20");
        let listing = self
            .send(
                reqwest::Method::GET,
                &format!(
                    "/repos/{repo}/commits/{head_sha}/check-runs?check_name={name}&filter=all&per_page={PER_PAGE}"
                ),
                None,
            )
            .await?;
        let runs = listing
            .get("check_runs")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ReportError::Transport("check-run listing has no check_runs".to_owned())
            })?;
        let found = runs.iter().find(|run| {
            run.get("external_id").and_then(Value::as_str) == Some(external_id.as_str())
        });
        if let Some(run) = found {
            let id = run
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(|| ReportError::Transport("check run has no numeric id".to_owned()))?;
            let payload = check_run_payload(report, &self.config.check_name, None);
            let same = run.get("status") == payload.get("status")
                && run.get("conclusion").filter(|c| !c.is_null()) == payload.get("conclusion")
                && run.pointer("/output/summary") == payload.pointer("/output/summary");
            if same {
                return Ok(UpsertOutcome::Unchanged(id));
            }
            self.send(
                reqwest::Method::PATCH,
                &format!("/repos/{repo}/check-runs/{id}"),
                Some(&payload),
            )
            .await?;
            return Ok(UpsertOutcome::Updated(id));
        }
        // A listing that may have more pages proves no absence: one that says
        // so, or one that does not say and came back full.
        let at_bound = match listing.get("total_count").and_then(Value::as_u64) {
            Some(total) => total > runs.len() as u64,
            None => runs.len() >= PER_PAGE,
        };
        if at_bound {
            return Err(ReportError::ListingAtBound);
        }
        let created = self
            .send(
                reqwest::Method::POST,
                &format!("/repos/{repo}/check-runs"),
                Some(&check_run_payload(
                    report,
                    &self.config.check_name,
                    Some(head_sha),
                )),
            )
            .await?;
        let id = created.get("id").and_then(Value::as_u64).unwrap_or(0);
        Ok(UpsertOutcome::Created(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(status: ReportStatus) -> RunReport {
        RunReport {
            execution_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            workflow: "review".to_owned(),
            stage: "run".to_owned(),
            status,
            summary: "triggered by pull_request".to_owned(),
        }
    }

    #[test]
    fn marker_is_the_first_line_and_deterministic() {
        let body = comment_body(&report(ReportStatus::Queued));
        assert!(body.starts_with(
            "<!-- kata-run-v1 execution=01ARZ3NDEKTSV4RRFFQ69G5FAV workflow=review stage=run -->\n"
        ));
        assert_eq!(body, comment_body(&report(ReportStatus::Queued)));
        assert!(body.contains(&marker_key("01ARZ3NDEKTSV4RRFFQ69G5FAV")));
        // Another execution's marker never matches (no id-prefix collision).
        assert!(!body.contains(&marker_key("01ARZ3NDEKTSV4RRFFQ69G5FA")));
    }

    #[test]
    fn check_run_payload_sets_conclusion_only_when_completed() {
        let queued =
            check_run_payload(&report(ReportStatus::Queued), "kata", Some(&"a".repeat(40)));
        assert_eq!(queued["status"], "queued");
        assert_eq!(queued["external_id"], "kata:01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert!(queued.get("conclusion").is_none());
        let done = check_run_payload(
            &report(ReportStatus::Completed(Conclusion::Failure)),
            "kata",
            None,
        );
        assert_eq!(done["status"], "completed");
        assert_eq!(done["conclusion"], "failure");
        assert!(done.get("head_sha").is_none());
    }

    #[test]
    fn execution_status_maps_to_check_states() {
        assert_eq!(
            ReportStatus::from_execution(&ExecutionStatus::Paused),
            ReportStatus::Completed(Conclusion::ActionRequired)
        );
        assert_eq!(
            ReportStatus::from_execution(&ExecutionStatus::Pending),
            ReportStatus::Queued
        );
    }

    #[test]
    fn reporter_refuses_unsafe_configuration() {
        let config = |token: &str, base: &str, name: &str| GitHubReporterConfig {
            api_base: base.to_owned(),
            token: token.to_owned(),
            check_name: name.to_owned(),
        };
        assert!(GitHubReporter::new(config("", "https://api.github.com", "kata")).is_err());
        assert!(GitHubReporter::new(config("t", "file:///etc", "kata")).is_err());
        assert!(GitHubReporter::new(config("t", "https://api.github.com", "a&b")).is_err());
        for base in [
            "https://user:pw@api.github.com",
            "https://api.github.com/?x=1",
            "https://api.github.com/#f",
            "not a url",
        ] {
            assert!(
                GitHubReporter::new(config("t", base, "kata")).is_err(),
                "{base}"
            );
        }
        assert!(GitHubReporter::new(config("t", "https://ghe.example/api/v3/", "kata")).is_ok());
        let debug = format!("{:?}", config("ghs_secret", "https://x", "kata"));
        assert!(!debug.contains("ghs_secret"));
    }
}
