//! Trigger rules: what admits a workflow, and with which params.
//!
//! A [`TriggerRule`] pins a canonical [`SourceBundle`] (its content digest is
//! its identity) and names exactly one source: a GitHub event filter or a
//! 5-field UTC cron expression. A match produces the invocation `params`: the
//! rule's constant `params` plus each `event_params` entry, which maps a
//! workflow param name to a field of the event context
//! ([`GITHUB_EVENT_FIELDS`] / [`CRON_EVENT_FIELDS`]). The params are resolved
//! against the workflow's declared `workflow(params=..)` by the SAME checked
//! admission every `POST /api/v1/executions` takes — a rule never bypasses it.

use std::collections::BTreeMap;

use kata_control_core::cron::CronSchedule;
use kata_types::bundle::SourceBundle;
use kata_types::target::TargetSpec;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::github::{GITHUB_EVENT_FIELDS, GitHubEvent, GitHubEventKind};

/// The fields a cron trigger's `event_params` may map.
pub const CRON_EVENT_FIELDS: &[&str] = &["event", "trigger_id", "slot", "scheduled_at_ms"];

/// The `author_association` values GitHub reports.
const AUTHOR_ASSOCIATIONS: &[&str] = &[
    "OWNER",
    "MEMBER",
    "COLLABORATOR",
    "CONTRIBUTOR",
    "FIRST_TIME_CONTRIBUTOR",
    "FIRST_TIMER",
    "MANNEQUIN",
    "NONE",
];

/// A registered trigger, as authored at `POST /api/v1/triggers` and stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerRule {
    /// `[a-z0-9][a-z0-9_-]{0,63}` — stable identity, part of every dedupe key.
    pub id: String,
    /// A GitHub event source. Exactly one of `github` / `cron`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GitHubMatch>,
    /// A 5-field UTC cron source (`min hour dom month dow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron: Option<String>,
    /// The pinned workflow source.
    pub source_bundle: SourceBundle,
    /// Constant invocation params.
    #[serde(default)]
    pub params: Map<String, Value>,
    /// `{workflow_param: event_field}` — params taken from the event.
    #[serde(default)]
    pub event_params: BTreeMap<String, String>,
    /// Optional execution target (the same grammar `POST /executions` takes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Which GitHub reports an admitted execution keeps current.
    #[serde(default)]
    pub report: ReportSpec,
}

/// The GitHub event filter of a trigger. Every set filter must pass.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubMatch {
    /// `pull_request`, `issue_comment`, `issues`, `check_run` or `check_suite`.
    pub event: String,
    /// Admit only these actions (each within the event's trigger actions).
    /// Absent: every trigger action of the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
    /// Admit only from these `owner/name` repositories (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repos: Option<Vec<String>>,
    /// Admit only when the pull request / issue carries one of these labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// `issue_comment` only: the comment's first line must start with this
    /// command word (e.g. `/kata run`); the rest of the line is `command_args`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Admit only when the actor's `author_association` is one of these.
    /// REQUIRED for `issue_comment`: anyone who can comment could otherwise
    /// start a run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_associations: Option<Vec<String>>,
}

/// The GitHub reports kept for an admitted execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSpec {
    /// A marked PR / issue comment, updated in place.
    #[serde(default)]
    pub comment: bool,
    /// A Check Run on the event's head commit.
    #[serde(default)]
    pub check_run: bool,
}

/// A rule's source, once validated.
#[derive(Clone, Debug)]
pub enum TriggerSource {
    GitHub(GitHubEventKind),
    Cron(CronSchedule),
}

/// A rule that passed [`TriggerRule::validate`].
#[derive(Clone, Debug)]
pub struct ValidatedTrigger {
    pub rule: TriggerRule,
    pub source: TriggerSource,
}

fn valid_trigger_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// `owner/name` with GitHub's allowed characters.
pub(crate) fn valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    let part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    part(owner) && part(name)
}

impl TriggerRule {
    /// Validate the rule, refusing every shape that could not admit soundly.
    ///
    /// # Errors
    ///
    /// Returns a message naming the first refused field.
    pub fn validate(&self) -> Result<ValidatedTrigger, String> {
        if !valid_trigger_id(&self.id) {
            return Err(format!(
                "trigger id {:?} must match [a-z0-9][a-z0-9_-]{{0,63}}",
                self.id
            ));
        }
        let source = match (&self.github, &self.cron) {
            (Some(github), None) => TriggerSource::GitHub(self.validate_github(github)?),
            (None, Some(expr)) => {
                let schedule = CronSchedule::parse(expr).map_err(|e| e.to_string())?;
                schedule.next_after(0).map_err(|e| e.to_string())?;
                if self.report != ReportSpec::default() {
                    return Err("a cron trigger has no pull request to report to".to_owned());
                }
                TriggerSource::Cron(schedule)
            }
            _ => return Err("a trigger names exactly one of `github` or `cron`".to_owned()),
        };
        self.source_bundle
            .verify()
            .map_err(|e| format!("source_bundle: {e}"))?;
        let fields = match source {
            TriggerSource::GitHub(_) => GITHUB_EVENT_FIELDS,
            TriggerSource::Cron(_) => CRON_EVENT_FIELDS,
        };
        for (param, field) in &self.event_params {
            if param.is_empty() {
                return Err("event_params names an empty param".to_owned());
            }
            if self.params.contains_key(param) {
                return Err(format!(
                    "param {param:?} is set by both `params` and `event_params`"
                ));
            }
            if !fields.contains(&field.as_str()) {
                return Err(format!(
                    "event_params.{param}: {field:?} is not an event field (one of {})",
                    fields.join(", ")
                ));
            }
        }
        if let Some(target) = &self.target {
            TargetSpec::parse(target).map_err(|e| format!("target: {e}"))?;
        }
        Ok(ValidatedTrigger {
            rule: self.clone(),
            source,
        })
    }

    fn validate_github(&self, github: &GitHubMatch) -> Result<GitHubEventKind, String> {
        let kind = GitHubEventKind::parse(&github.event)
            .filter(|kind| *kind != GitHubEventKind::Ping)
            .ok_or_else(|| {
                format!(
                    "github.event {:?} is not a trigger event (pull_request, issue_comment, \
                     issues, check_run, check_suite)",
                    github.event
                )
            })?;
        if let Some(actions) = &github.actions {
            if actions.is_empty() {
                return Err("github.actions is empty; omit it to admit every action".to_owned());
            }
            for action in actions {
                if !kind.trigger_actions().contains(&action.as_str()) {
                    return Err(format!(
                        "github.actions: {action:?} is not a trigger action of {} ({})",
                        kind.as_str(),
                        kind.trigger_actions().join(", ")
                    ));
                }
            }
        }
        if let Some(repos) = &github.repos {
            if repos.is_empty() {
                return Err("github.repos is empty; omit it to admit every repo".to_owned());
            }
            if let Some(bad) = repos.iter().find(|repo| !valid_repo(repo)) {
                return Err(format!("github.repos: {bad:?} is not owner/name"));
            }
        }
        if github.labels.as_ref().is_some_and(Vec::is_empty) {
            return Err("github.labels is empty; omit it to admit without a label".to_owned());
        }
        if let Some(command) = &github.command {
            if kind != GitHubEventKind::IssueComment {
                return Err("github.command applies only to issue_comment".to_owned());
            }
            if command.trim().is_empty() || command.trim() != command || command.contains('\n') {
                return Err("github.command must be a non-empty single trimmed line".to_owned());
            }
        }
        match &github.author_associations {
            Some(associations) => {
                if associations.is_empty() {
                    return Err("github.author_associations is empty".to_owned());
                }
                if let Some(bad) = associations
                    .iter()
                    .find(|a| !AUTHOR_ASSOCIATIONS.contains(&a.as_str()))
                {
                    return Err(format!(
                        "github.author_associations: {bad:?} is not one of {}",
                        AUTHOR_ASSOCIATIONS.join(", ")
                    ));
                }
            }
            None if kind == GitHubEventKind::IssueComment => {
                return Err(
                    "an issue_comment trigger must name github.author_associations: anyone \
                     who can comment could otherwise start a run"
                        .to_owned(),
                );
            }
            None => {}
        }
        if self.report.check_run && !kind.carries_head_sha() {
            return Err(format!(
                "report.check_run needs a head commit; {} events carry none",
                kind.as_str()
            ));
        }
        if self.report.comment && !kind.carries_number() {
            return Err(format!(
                "report.comment needs a pull request or issue; {} events do not always carry one",
                kind.as_str()
            ));
        }
        Ok(kind)
    }
}

/// Why a rule that matched an event could not build its params.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingEventField {
    pub param: String,
    pub field: String,
}

impl std::fmt::Display for MissingEventField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "event_params.{}: the event carries no {:?}",
            self.param, self.field
        )
    }
}

impl ValidatedTrigger {
    /// Whether this rule fires for `event`; `Some(context)` (the event context
    /// plus `command_args` when the rule has a command) when it does.
    #[must_use]
    pub fn matches(&self, event: &GitHubEvent, delivery_id: &str) -> Option<Map<String, Value>> {
        let TriggerSource::GitHub(kind) = self.source else {
            return None;
        };
        let github = self.rule.github.as_ref()?;
        if event.kind != kind {
            return None;
        }
        let action = event.action.as_deref()?;
        if !kind.trigger_actions().contains(&action) {
            return None;
        }
        if github
            .actions
            .as_ref()
            .is_some_and(|actions| !actions.iter().any(|a| a == action))
        {
            return None;
        }
        if let Some(repos) = &github.repos {
            let repo = event.repo.as_deref()?;
            if !repos.iter().any(|r| r.eq_ignore_ascii_case(repo)) {
                return None;
            }
        }
        if github
            .labels
            .as_ref()
            .is_some_and(|labels| !labels.iter().any(|l| event.labels.contains(l)))
        {
            return None;
        }
        if let Some(associations) = &github.author_associations {
            let association = event.author_association.as_deref()?;
            if !associations.iter().any(|a| a == association) {
                return None;
            }
        }
        let mut context = event.context(delivery_id);
        if let Some(command) = &github.command {
            let first_line = event.comment_body.as_deref()?.trim_start().lines().next()?;
            let rest = first_line.strip_prefix(command.as_str())?;
            if !(rest.is_empty() || rest.starts_with(char::is_whitespace)) {
                return None;
            }
            context.insert("command_args".to_owned(), Value::from(rest.trim()));
        }
        Some(context)
    }

    /// The invocation params for an admission under `context`.
    ///
    /// # Errors
    ///
    /// Returns the first `event_params` entry whose field `context` lacks.
    pub fn params(
        &self,
        context: &Map<String, Value>,
    ) -> Result<Map<String, Value>, MissingEventField> {
        let mut params = self.rule.params.clone();
        for (param, field) in &self.rule.event_params {
            let value = context.get(field).ok_or_else(|| MissingEventField {
                param: param.clone(),
                field: field.clone(),
            })?;
            params.insert(param.clone(), value.clone());
        }
        Ok(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bundle() -> SourceBundle {
        let mut files = BTreeMap::new();
        files.insert(
            "w.star".to_owned(),
            "s = stage(id = \"s\", prompt = \"x\")\nworkflow(\"w\", root = s)\n".to_owned(),
        );
        SourceBundle::new("w.star".to_owned(), files, BTreeMap::new(), None).unwrap()
    }

    fn rule(github: GitHubMatch) -> TriggerRule {
        TriggerRule {
            id: "pr-review".to_owned(),
            github: Some(github),
            cron: None,
            source_bundle: bundle(),
            params: Map::new(),
            event_params: BTreeMap::new(),
            target: None,
            report: ReportSpec::default(),
        }
    }

    fn pr_event(action: &str, labels: &[&str], repo: &str) -> GitHubEvent {
        GitHubEvent {
            kind: GitHubEventKind::PullRequest,
            action: Some(action.to_owned()),
            repo: Some(repo.to_owned()),
            sender: Some("octocat".to_owned()),
            number: Some(4),
            is_pull_request: true,
            head_sha: Some("c".repeat(40)),
            head_ref: Some("topic".to_owned()),
            base_ref: Some("main".to_owned()),
            labels: labels.iter().map(|l| (*l).to_owned()).collect(),
            author_association: Some("CONTRIBUTOR".to_owned()),
            comment_body: None,
            check_name: None,
            zen: None,
        }
    }

    #[test]
    fn filters_gate_matching() {
        let validated = rule(GitHubMatch {
            event: "pull_request".to_owned(),
            actions: Some(vec!["opened".to_owned(), "labeled".to_owned()]),
            repos: Some(vec!["Acme/Widgets".to_owned()]),
            labels: Some(vec!["kata".to_owned()]),
            ..GitHubMatch::default()
        })
        .validate()
        .unwrap();
        assert!(
            validated
                .matches(&pr_event("opened", &["kata"], "acme/widgets"), "d")
                .is_some()
        );
        assert!(
            validated
                .matches(&pr_event("synchronize", &["kata"], "acme/widgets"), "d")
                .is_none()
        );
        assert!(
            validated
                .matches(&pr_event("opened", &["bug"], "acme/widgets"), "d")
                .is_none()
        );
        assert!(
            validated
                .matches(&pr_event("opened", &["kata"], "acme/other"), "d")
                .is_none()
        );
        // `closed` is never a trigger action, even for a rule with no action filter.
        let open = rule(GitHubMatch {
            event: "pull_request".to_owned(),
            ..GitHubMatch::default()
        })
        .validate()
        .unwrap();
        assert!(open.matches(&pr_event("closed", &[], "a/b"), "d").is_none());
    }

    #[test]
    fn comment_command_requires_word_boundary_and_association() {
        let validated = rule(GitHubMatch {
            event: "issue_comment".to_owned(),
            command: Some("/kata run".to_owned()),
            author_associations: Some(vec!["OWNER".to_owned(), "MEMBER".to_owned()]),
            ..GitHubMatch::default()
        })
        .validate()
        .unwrap();
        let mut event = pr_event("created", &[], "a/b");
        event.kind = GitHubEventKind::IssueComment;
        event.author_association = Some("MEMBER".to_owned());
        event.comment_body = Some("  /kata run fast now\nmore".to_owned());
        let context = validated.matches(&event, "d").unwrap();
        assert_eq!(context["command_args"], json!("fast now"));
        event.comment_body = Some("/kata runner".to_owned());
        assert!(validated.matches(&event, "d").is_none());
        event.comment_body = Some("/kata run".to_owned());
        event.author_association = Some("NONE".to_owned());
        assert!(validated.matches(&event, "d").is_none());
    }

    #[test]
    fn validation_refuses_unsound_rules() {
        let mut no_assoc = rule(GitHubMatch {
            event: "issue_comment".to_owned(),
            ..GitHubMatch::default()
        });
        assert!(
            no_assoc
                .validate()
                .unwrap_err()
                .contains("author_associations")
        );
        no_assoc.github.as_mut().unwrap().author_associations = Some(vec!["owner".to_owned()]);
        assert!(no_assoc.validate().is_err());

        let mut bad = rule(GitHubMatch {
            event: "pull_request".to_owned(),
            actions: Some(vec!["closed".to_owned()]),
            ..GitHubMatch::default()
        });
        assert!(bad.validate().is_err());
        bad.github.as_mut().unwrap().actions = None;
        bad.id = "Bad Id".to_owned();
        assert!(bad.validate().is_err());
        bad.id = "ok".to_owned();
        bad.event_params
            .insert("pr".to_owned(), "nonsense".to_owned());
        assert!(bad.validate().is_err());
        bad.event_params.clear();
        bad.cron = Some("* * * * *".to_owned());
        assert!(bad.validate().unwrap_err().contains("exactly one"));
        bad.github = None;
        assert!(bad.validate().is_ok());
        bad.cron = Some("61 * * * *".to_owned());
        assert!(bad.validate().is_err());

        let mut issues_check = rule(GitHubMatch {
            event: "issues".to_owned(),
            ..GitHubMatch::default()
        });
        issues_check.report.check_run = true;
        assert!(issues_check.validate().is_err());

        let mut tampered = rule(GitHubMatch {
            event: "pull_request".to_owned(),
            ..GitHubMatch::default()
        });
        tampered
            .source_bundle
            .files
            .insert("w.star".to_owned(), "tampered".to_owned());
        assert!(tampered.validate().unwrap_err().contains("source_bundle"));
    }

    #[test]
    fn event_params_map_context_fields_and_name_a_missing_one() {
        let mut r = rule(GitHubMatch {
            event: "pull_request".to_owned(),
            ..GitHubMatch::default()
        });
        r.params.insert("mode".to_owned(), json!("fast"));
        r.event_params
            .insert("pr".to_owned(), "pr_number".to_owned());
        r.event_params
            .insert("issue".to_owned(), "issue_number".to_owned());
        let validated = r.validate().unwrap();
        let context = validated
            .matches(&pr_event("opened", &[], "a/b"), "d")
            .unwrap();
        let missing = validated.params(&context).unwrap_err();
        assert_eq!(missing.field, "issue_number");
        let mut r = validated.rule.clone();
        r.event_params.remove("issue");
        let params = r.validate().unwrap().params(&context).unwrap();
        assert_eq!(params["pr"], json!(4));
        assert_eq!(params["mode"], json!("fast"));
    }
}
