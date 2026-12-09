//! The ingress pipeline: verify → parse → match → claim → admit → record → report.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::cron::{due_slot, slot_key, slot_label};
use super::github::{
    DELIVERY_HEADER, EVENT_HEADER, GitHubEvent, GitHubEventKind, SIGNATURE_HEADER, parse_event,
    validate_delivery_id, verify_signature,
};
use super::reporter::{ReportStatus, RunReport};
use super::store::{DeliveryRow, DeliveryStatus, ReportRow};
use super::trigger::{TriggerSource, ValidatedTrigger};
use super::{WebhookError, WebhookService};
use crate::rest::err_json;
use crate::state::AppState;

/// The marker's `stage=` for a whole-run report.
const REPORT_STAGE: &str = "run";
/// The longest failure text a report summary carries.
const SUMMARY_ERROR_BYTES: usize = 1000;
/// The largest admission response body read back.
const ADMISSION_RESPONSE_LIMIT: usize = 64 * 1024;

/// What the checked admission seam answered.
#[derive(Debug)]
enum Admission {
    Admitted(String),
    /// `503`: refused before anything was admitted; retry may succeed.
    Retryable(String),
    /// `4xx`: the bundle / params / target were refused.
    Refused(String),
    /// `5xx` other than `503`: the main cannot say what happened.
    Failed(String),
}

/// Admit `rule` with `params` through `POST /api/v1/executions`'s own handler.
async fn admit(state: &AppState, rule: &ValidatedTrigger, params: Map<String, Value>) -> Admission {
    let body = json!({
        "source_bundle": rule.rule.source_bundle,
        "params": params,
        "target": rule.rule.target,
    });
    let response = crate::rest::workflows::create_execution(State(state.clone()), None, Json(body))
        .await
        .into_response();
    let status = response.status();
    let decoded = match axum::body::to_bytes(response.into_body(), ADMISSION_RESPONSE_LIMIT).await {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        Err(error) => json!({ "error": format!("unreadable admission response: {error}") }),
    };
    let message = || {
        decoded
            .get("error")
            .and_then(Value::as_str)
            .map_or_else(|| format!("admission answered {status}"), ToOwned::to_owned)
    };
    if status == StatusCode::ACCEPTED {
        return match decoded.get("id").and_then(Value::as_str) {
            Some(id) => Admission::Admitted(id.to_owned()),
            None => Admission::Failed("admission answered 202 without an id".to_owned()),
        };
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        Admission::Retryable(message())
    } else if status.is_client_error() {
        Admission::Refused(message())
    } else {
        Admission::Failed(message())
    }
}

/// The per-trigger outcome a webhook response or a cron sweep reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdmissionView {
    pub trigger_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<&DeliveryRow> for AdmissionView {
    fn from(row: &DeliveryRow) -> Self {
        let status = serde_json::to_value(row.status)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        Self {
            trigger_id: row.trigger_id.clone(),
            status,
            execution_id: row.execution_id.clone(),
            detail: row.detail.clone(),
        }
    }
}

/// Run one claimed admission to its recorded outcome. Returns whether the
/// claim was released (a retriable refusal) and the admitted id.
async fn admit_claimed(
    state: &AppState,
    service: &WebhookService,
    delivery_id: &str,
    rule: &ValidatedTrigger,
    params: Result<Map<String, Value>, String>,
) -> Result<(bool, Option<String>), WebhookError> {
    let store = service.store();
    let trigger_id = rule.rule.id.as_str();
    let params = match params {
        Ok(params) => params,
        Err(detail) => {
            store.record_outcome(
                delivery_id,
                trigger_id,
                DeliveryStatus::Refused,
                None,
                Some(&detail),
            )?;
            return Ok((false, None));
        }
    };
    match admit(state, rule, params).await {
        Admission::Admitted(execution_id) => {
            store.record_outcome(
                delivery_id,
                trigger_id,
                DeliveryStatus::Admitted,
                Some(&execution_id),
                None,
            )?;
            info!(delivery_id, trigger_id, %execution_id, "trigger admitted a workflow");
            Ok((false, Some(execution_id)))
        }
        Admission::Retryable(detail) => {
            warn!(delivery_id, trigger_id, %detail, "trigger admission refused retriably; claim released");
            store.release(delivery_id, trigger_id)?;
            Ok((true, None))
        }
        Admission::Refused(detail) => {
            warn!(delivery_id, trigger_id, %detail, "trigger admission refused");
            store.record_outcome(
                delivery_id,
                trigger_id,
                DeliveryStatus::Refused,
                None,
                Some(&detail),
            )?;
            Ok((false, None))
        }
        Admission::Failed(detail) => {
            warn!(delivery_id, trigger_id, %detail, "trigger admission failed");
            store.record_outcome(
                delivery_id,
                trigger_id,
                DeliveryStatus::Failed,
                None,
                Some(&detail),
            )?;
            Ok((false, None))
        }
    }
}

fn storage_error(error: &WebhookError) -> Response {
    warn!(%error, "webhook store failed");
    err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// `POST /api/v1/webhooks/github`.
pub(crate) async fn handle_github(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Response {
    // 1. Fail closed: no subsystem, or no secret, admits nothing.
    let Some(service) = state.webhooks.clone() else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook ingress is not configured on this main",
        );
    };
    let Some(secret) = service.secret() else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook ingress has no GitHub secret configured; every delivery is refused",
        );
    };
    // 2. Authenticate the exact bytes before reading anything else.
    if let Err(refusal) = verify_signature(secret, header(headers, SIGNATURE_HEADER), body) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "reason": refusal.reason() })),
        )
            .into_response();
    }
    // 3. Identity and type.
    let delivery_id = match header(headers, DELIVERY_HEADER).map(validate_delivery_id) {
        Some(Ok(id)) => id.to_owned(),
        Some(Err(reason)) => return err_json(StatusCode::BAD_REQUEST, reason),
        None => return err_json(StatusCode::BAD_REQUEST, "missing X-GitHub-Delivery header"),
    };
    let Some(event_name) = header(headers, EVENT_HEADER) else {
        return err_json(StatusCode::BAD_REQUEST, "missing X-GitHub-Event header");
    };
    let Some(kind) = GitHubEventKind::parse(event_name) else {
        return Json(json!({
            "ok": true,
            "delivery_id": delivery_id,
            "ignored": format!("event {event_name:?} is not a trigger source"),
        }))
        .into_response();
    };
    let event = match parse_event(kind, body) {
        Ok(event) => event,
        Err(reason) => return err_json(StatusCode::BAD_REQUEST, reason),
    };
    if kind == GitHubEventKind::Ping {
        return Json(json!({ "ok": true, "zen": event.zen })).into_response();
    }
    // 4. Match, claim, admit.
    let rules = match service.triggers() {
        Ok(rules) => rules,
        Err(error) => return storage_error(&error),
    };
    let matched: Vec<(ValidatedTrigger, Map<String, Value>)> = rules
        .into_iter()
        .filter_map(|rule| rule.matches(&event, &delivery_id).map(|ctx| (rule, ctx)))
        .collect();
    let payload_sha256 = hex::encode(Sha256::digest(body));
    let ids: Vec<String> = matched
        .iter()
        .map(|(rule, _)| rule.rule.id.clone())
        .collect();
    let claim = match service
        .store()
        .claim(&delivery_id, kind.as_str(), &payload_sha256, &ids)
    {
        Ok(claim) => claim,
        Err(WebhookError::Conflict(reason)) => return err_json(StatusCode::CONFLICT, reason),
        Err(error) => return storage_error(&error),
    };
    let mut retryable = false;
    for (rule, context) in &matched {
        if !claim.claimed.contains(&rule.rule.id) {
            continue;
        }
        let params = rule.params(context).map_err(|missing| missing.to_string());
        match admit_claimed(state, &service, &delivery_id, rule, params).await {
            Ok((released, admitted)) => {
                retryable |= released;
                if let Some(execution_id) = admitted {
                    track_and_report(state, &service, &delivery_id, rule, &event, &execution_id)
                        .await;
                }
            }
            Err(error) => return storage_error(&error),
        }
    }
    // 5. Answer from the ledger, not from what this call believes it did.
    let rows = match service.store().deliveries(&delivery_id) {
        Ok(rows) => rows,
        Err(error) => return storage_error(&error),
    };
    let admissions: Vec<AdmissionView> = rows
        .iter()
        .filter(|row| ids.contains(&row.trigger_id))
        .map(AdmissionView::from)
        .collect();
    let execution_id = admissions.iter().find_map(|a| a.execution_id.clone());
    let deduplicated = claim.claimed.is_empty() && !claim.existing.is_empty();
    let status = if retryable {
        StatusCode::SERVICE_UNAVAILABLE
    } else if deduplicated {
        StatusCode::OK
    } else if admissions.iter().any(|a| a.status == "admitted") {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "delivery_id": delivery_id,
            "event": kind.as_str(),
            "action": event.action,
            "deduplicated": deduplicated,
            "matched": ids.len(),
            "execution_id": execution_id,
            "admissions": admissions,
            "retry": retryable,
        })),
    )
        .into_response()
}

/// Start keeping reports for an admitted execution, and make the first one.
async fn track_and_report(
    state: &AppState,
    service: &WebhookService,
    delivery_id: &str,
    rule: &ValidatedTrigger,
    event: &GitHubEvent,
    execution_id: &str,
) {
    let spec = rule.rule.report;
    if service.reporter().is_none() || !(spec.comment || spec.check_run) {
        return;
    }
    let Some(repo) = event.repo.clone() else {
        return;
    };
    let row = ReportRow {
        execution_id: execution_id.to_owned(),
        delivery_id: delivery_id.to_owned(),
        trigger_id: rule.rule.id.clone(),
        repo,
        number: event.number.filter(|_| spec.comment),
        head_sha: event.head_sha.clone().filter(|_| spec.check_run),
        comment: spec.comment && event.number.is_some(),
        check_run: spec.check_run && event.head_sha.is_some(),
        last_reported: None,
    };
    if let Err(error) = service.store().track_report(&row) {
        warn!(%error, execution_id, "could not record the report to keep");
        return;
    }
    if let Err(error) = reconcile_report(state, service, &row.execution_id).await {
        warn!(%error, execution_id, "first report failed; the sweeper retries");
    }
}

/// Make `execution_id`'s reports show the execution's current status. Returns
/// whether anything was written.
///
/// Holds the service's report lock throughout, and reads the report row INSIDE
/// it: two reconcilers can then never both observe "absent" and both create.
async fn reconcile_report(
    state: &AppState,
    service: &WebhookService,
    execution_id: &str,
) -> Result<bool, String> {
    let Some(reporter) = service.reporter() else {
        return Ok(false);
    };
    let _serial = service.report_lock().lock().await;
    let Some(row) = service
        .store()
        .open_report(execution_id)
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    let row = &row;
    let Some(executor) = state.workflow_executor.as_ref() else {
        return Err("no workflow executor on this node".to_owned());
    };
    let record = executor
        .try_get_execution(&row.execution_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("execution {} not found", row.execution_id))?;
    let status = ReportStatus::from_execution(&record.status);
    if row.last_reported.as_deref() == Some(status.tag()) {
        return Ok(false);
    }
    let summary = report_summary(row, record.error.as_deref(), record.status.is_terminal());
    let report = RunReport {
        execution_id: row.execution_id.clone(),
        workflow: record.workflow_name.clone(),
        stage: REPORT_STAGE.to_owned(),
        status,
        summary,
    };
    if row.comment
        && let Some(number) = row.number
    {
        reporter
            .upsert_comment(&row.repo, number, &report)
            .await
            .map_err(|e| e.to_string())?;
    }
    if row.check_run
        && let Some(sha) = &row.head_sha
    {
        reporter
            .upsert_check_run(&row.repo, sha, &report)
            .await
            .map_err(|e| e.to_string())?;
    }
    service
        .store()
        .mark_reported(&row.execution_id, status.tag(), record.status.is_terminal())
        .map_err(|e| e.to_string())?;
    Ok(true)
}

/// One cron slot a sweep claimed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CronFire {
    pub trigger_id: String,
    /// The ledger key (`cron:<trigger>:<YYYY-MM-DDTHH:MMZ>`).
    pub slot: String,
    pub admission: AdmissionView,
}

/// What one sweep did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SweepReport {
    /// Cron slots this sweep claimed (a slot already claimed is absent).
    pub fired: Vec<CronFire>,
    /// Executions whose reports this sweep updated.
    pub reports_updated: usize,
    /// Failures this sweep logged and will retry.
    pub errors: Vec<String>,
}

/// Fire every cron slot due at `now_ms` and bring every open report current.
///
/// Safe to call any number of times, concurrently included: a slot's claim is
/// taken once, and a report is observed before it is written.
pub async fn sweep(state: &AppState, now_ms: u64) -> SweepReport {
    let mut report = SweepReport::default();
    let Some(service) = state.webhooks.clone() else {
        return report;
    };
    match service.triggers() {
        Ok(rules) => {
            for rule in &rules {
                if let Err(error) = fire_cron(state, &service, rule, now_ms, &mut report).await {
                    report.errors.push(error.to_string());
                }
            }
        }
        Err(error) => report.errors.push(error.to_string()),
    }
    match service.store().open_reports() {
        Ok(rows) => {
            for row in &rows {
                match reconcile_report(state, &service, &row.execution_id).await {
                    Ok(true) => report.reports_updated += 1,
                    Ok(false) => {}
                    Err(error) => report
                        .errors
                        .push(format!("report {}: {error}", row.execution_id)),
                }
            }
        }
        Err(error) => report.errors.push(error.to_string()),
    }
    report
}

async fn fire_cron(
    state: &AppState,
    service: &WebhookService,
    rule: &ValidatedTrigger,
    now_ms: u64,
    report: &mut SweepReport,
) -> Result<(), WebhookError> {
    let TriggerSource::Cron(schedule) = &rule.source else {
        return Ok(());
    };
    let Some(minute_ms) = due_slot(schedule, now_ms) else {
        return Ok(());
    };
    let key = slot_key(&rule.rule.id, minute_ms);
    let digest = hex::encode(Sha256::digest(key.as_bytes()));
    let claim =
        service
            .store()
            .claim(&key, "cron", &digest, std::slice::from_ref(&rule.rule.id))?;
    if claim.claimed.is_empty() {
        return Ok(());
    }
    let mut context = Map::new();
    context.insert("event".to_owned(), json!("cron"));
    context.insert("trigger_id".to_owned(), json!(rule.rule.id));
    context.insert("slot".to_owned(), json!(slot_label(minute_ms)));
    context.insert("scheduled_at_ms".to_owned(), json!(minute_ms));
    let params = rule.params(&context).map_err(|missing| missing.to_string());
    admit_claimed(state, service, &key, rule, params).await?;
    let row = service
        .store()
        .deliveries(&key)?
        .into_iter()
        .find(|row| row.trigger_id == rule.rule.id);
    let admission = row.as_ref().map_or_else(
        || AdmissionView {
            trigger_id: rule.rule.id.clone(),
            status: "released".to_owned(),
            execution_id: None,
            detail: Some("admission refused retriably; the slot may be claimed again".to_owned()),
        },
        AdmissionView::from,
    );
    report.fired.push(CronFire {
        trigger_id: rule.rule.id.clone(),
        slot: key,
        admission,
    });
    Ok(())
}

/// Run [`sweep`] every `period` until the task is aborted.
#[must_use]
pub fn spawn_sweeper(state: AppState, period: Duration) -> tokio::task::JoinHandle<()> {
    let state = Arc::new(state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
            let report = sweep(&state, now_ms).await;
            for error in &report.errors {
                warn!(%error, "trigger sweep");
            }
        }
    })
}

/// The human paragraph of a report: the error of a terminal failure (bounded
/// to [`SUMMARY_ERROR_BYTES`]), else the trigger and delivery that admitted it.
fn report_summary(row: &ReportRow, error: Option<&str>, terminal: bool) -> String {
    match (error, terminal) {
        (Some(error), true) => {
            let mut error = error.to_owned();
            super::truncate_on_char_boundary(&mut error, SUMMARY_ERROR_BYTES);
            format!("Admitted by trigger `{}`. Error: {error}", row.trigger_id)
        }
        _ => format!(
            "Admitted by trigger `{}` from delivery `{}`.",
            row.trigger_id, row.delivery_id
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> ReportRow {
        ReportRow {
            execution_id: "E".to_owned(),
            delivery_id: "d".to_owned(),
            trigger_id: "t".to_owned(),
            repo: "a/b".to_owned(),
            number: Some(1),
            head_sha: None,
            comment: true,
            check_run: false,
            last_reported: None,
        }
    }

    /// A failure message whose byte `SUMMARY_ERROR_BYTES` falls inside a
    /// multi-byte character is cut at the character before it, never split
    /// (a split would panic the sweeper on every pass).
    #[test]
    fn a_multibyte_error_is_truncated_on_a_char_boundary() {
        // 999 ASCII bytes, then a 3-byte `—` spanning bytes 999..1002.
        let error = format!("{}—tail", "x".repeat(SUMMARY_ERROR_BYTES - 1));
        let summary = report_summary(&row(), Some(&error), true);
        assert!(
            summary.ends_with(&"x".repeat(SUMMARY_ERROR_BYTES - 1)),
            "{summary}"
        );
        let emoji = "🦀".repeat(SUMMARY_ERROR_BYTES);
        let summary = report_summary(&row(), Some(&emoji), true);
        assert!(summary.len() < SUMMARY_ERROR_BYTES + 64);
    }
}
