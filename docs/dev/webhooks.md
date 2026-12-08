# Signed webhook and cron trigger ingress

kata can admit a workflow on an outside event: a signed GitHub delivery
(`pull_request`, `issue_comment`, `issues`, `check_run`, `check_suite`) or a
5-field UTC cron slot. This document is the operator and security contract.
The code is `crates/api/src/webhooks/`, `crates/api/src/rest/webhooks.rs`, and
the `kata-control serve` boot wiring in `bin/kata-control/src/main.rs`; the
end-to-end cells are `crates/api/tests/webhook_triggers.rs` and the spawned-daemon
suite `bin/kata-control/tests/webhook_serve_e2e.rs`.

## What admits, and through which door

A trigger admits through the SAME checked `SourceBundle` admission that
`POST /api/v1/executions` uses. The ingress calls that route's handler
(`rest::workflows::create_execution`), so every trigger admission runs the
confined `kata-eval-child` compile, param resolution against the workflow's
declared `workflow(params=..)`, target resolution and admission-capacity checks.
The ingress has no compile site and no submit path of its own
(`checked_submit_surface.rs` holds the closed compile-site allowlist).

A trigger pins its workflow as a canonical `SourceBundle`, and the bundle's
`digest` is its identity. kata never resolves a pack name when a trigger fires.

## Wiring

### `kata-control serve` CLI & NixOS

Webhooks and the periodic cron/report sweeper are wired directly into
`kata-control serve` (disabled by default until `--webhook-secret-file` is set):

| CLI flag | Env var | Meaning |
| --- | --- | --- |
| `--webhook-secret-file <path>` | `KATA_WEBHOOK_SECRET_FILE` | Required to enable webhooks. Owner-only (`0600` or `0400`, non-symlink) regular file holding the non-empty GitHub HMAC-SHA256 shared secret. |
| `--webhook-state-dir <path>` | `KATA_WEBHOOK_STATE_DIR` | Optional dedicated owner-only (`0700`) directory holding `webhooks.db`. Defaults to `<data_dir>/webhooks`. Refused fail-closed if equal to `<data_dir>` root or `<identity_dir>` so `refuse_undeclared_databases` stays clean. |
| `--github-token-file <path>` | `KATA_GITHUB_TOKEN_FILE` | Optional owner-only (`0600` or `0400`, non-symlink) file holding a GitHub token for ADR 0002 marked PR comment and Check Run reporting. Requires `--webhook-secret-file`. |
| `--github-api-base <url>` | `KATA_GITHUB_API_BASE` | GitHub REST API base URL (default `https://api.github.com`). Overriding requires `--github-token-file`. |
| `--webhook-sweep-interval-secs <N>` | `KATA_WEBHOOK_SWEEP_INTERVAL_SECS` | Sweeper period in seconds (default `30`; `0` refused). Cleanly stopped on `SIGTERM`/`SIGINT`. |

Partial or invalid flags fail closed at boot before listeners open (for example:
`--github-token-file` or `--webhook-state-dir` without `--webhook-secret-file`,
loose permissions `> 0600`, symlinks, empty secrets, `--webhook-state-dir == data_dir`,
or `--webhook-sweep-interval-secs 0`). On NixOS, configure declaratively via
`services.kata.control.webhooks.{enable,secretFile,stateDir,githubTokenFile,githubApiBase,sweepIntervalSecs}`
in `nix/modules/kata-control.nix` (disabled by default).

### Library seam

`kata_api::webhooks::WebhookService::open(WebhookConfig { .. })` builds the
subsystem, and `AppState::with_webhooks` attaches it:

| Field | Meaning |
| --- | --- |
| `state_dir` | A dedicated directory for `webhooks.db`, created `0700` when absent. An existing one must be a real directory (not a symlink), owned by the main's uid, with no group or other access. Do not use the data directory's top level: boot refuses databases there that its durable-asset map does not declare. Use a subdirectory such as `<data_dir>/webhooks`. |
| `github_secret` | The GitHub hook's shared secret (`WebhookSecret::new`, which refuses an empty one). If it is `None`, GitHub ingress is refused. |
| `reporter` | `GitHubReporterConfig { api_base, token, check_name }`. If it is `None`, no reports are made. |

`kata_api::webhooks::spawn_sweeper(state, period)` runs `sweep` on a timer: it
fires due cron slots and keeps reports current. Run it with a period well under
a minute (10–15 s), because a minute that no sweep observes is skipped.

kata inherits the host's secret and token. It never invents either, and with
neither configured the subsystem refuses instead of guessing.

## Routes

| Route | Authentication | Answers |
| --- | --- | --- |
| `POST /api/v1/webhooks/github` | HMAC-SHA256 `X-Hub-Signature-256`, not a bearer token | see below |
| `GET /api/v1/triggers` | bearer, `Operate` | the registered triggers. Bundle file bodies are omitted; each entry gives the digest, entry and file list, and `next_fire_at` for a cron trigger |
| `POST /api/v1/triggers` | bearer, `Admin` | `201` registered, `200` the identical rule was already registered, `409` a different rule holds the id, `400` the rule is refused |
| `DELETE /api/v1/triggers/{id}` | bearer, `Admin` | `204` removed, `404` unknown |

Registering a trigger needs `Admin`: once registered, a trigger admits workflows
on an outside party's say-so, with no further token. The ingress route sits
outside the bearer middleware on every bind, because a GitHub hook cannot hold a
kata token. The delivery's signature is its only authentication.

## The ingress, step by step

1. **Fail closed.** With no webhook subsystem, or no secret, every request gets
   `503`.
2. **Size.** A body over 1 MiB gets `413` before any of it is read.
3. **Signature.** `X-Hub-Signature-256` must be `sha256=` followed by 64 hex
   digits, and it must equal HMAC-SHA256(secret, *exact raw body bytes*). The
   comparison runs in constant time over the 32 MAC bytes. A missing header,
   a malformed header or a different MAC gets `401`. The legacy SHA-1
   `X-Hub-Signature` is never read. No other header is read and no payload byte
   is parsed before this check passes.
4. **Identity.** `X-GitHub-Delivery` is required: 1–128 ASCII letters, digits
   and `-` (otherwise `400`). `X-GitHub-Event` is required (otherwise `400`). An
   event type that is not a trigger source gets `200 {"ignored": ..}`.
5. **Parse.** The payload must carry the fields of its event type
   (`repository.full_name`; the pull request or issue number; `head_sha` for a
   PR or check event); otherwise `400`. A `ping` gets
   `200 {"ok": true, "zen": ..}` and admits nothing.
6. **Match.** Every registered GitHub rule is evaluated (see below).
7. **Claim.** For each matching rule, one row `(delivery_id, trigger_id)` is
   inserted into `webhook_deliveries` with status `admitting`. All of a
   delivery's claims are taken in one immediate transaction, before admission.
8. **Admit and record.** Each claim admits through the checked door and
   records `admitted` with the execution id, `refused` with the reason, or
   `failed`.
9. **Answer from the ledger.** The response is built from the rows read back,
   not from what this call believes it did:

```json
{"delivery_id": "…", "event": "pull_request", "action": "opened",
 "deduplicated": false, "matched": 1, "execution_id": "01…",
 "admissions": [{"trigger_id": "pr", "status": "admitted", "execution_id": "01…"}],
 "retry": false}
```

Status codes: `202` when at least one new admission was made. `200` when the
delivery was deduplicated, matched nothing, or was only refused. `409` when the
delivery id was already recorded over a different payload digest. `503` when an
admission was refused as retriable (see below).

## Deduplication: at most once per `(delivery, trigger)`

A redelivered or replayed delivery carries the same `X-GitHub-Delivery`. It
finds its claims and answers `200 {"deduplicated": true, "execution_id": ..}`
without admitting anything. This holds when the copies arrive concurrently and
when they arrive after a restart, because the claim is a primary-key insert in
`webhooks.db`.

| Recorded state | What a redelivery does |
| --- | --- |
| `admitted` | answers the recorded execution id |
| `refused` | answers the refusal. A permanent refusal (bad params, bad bundle, a `4xx` from admission) is never retried automatically |
| `failed` | answers the failure. Admission returned a `5xx` other than `503`, so the main cannot say whether anything was admitted, and nothing is redone (ADR 0002's posture for an unproven effect) |
| `admitting` | a crash came between the claim and its outcome. The admission may or may not have committed. The redelivery answers `deduplicated` with `status: "admitting"` and admits nothing: at most once, never twice |
| *(claim released)* | admission answered `503` (admission closed, no capacity, no eval child). That refusal proves nothing was admitted, so the claim is deleted, the ingress answers `503`, and a GitHub redelivery may claim again |

The same delivery id with a different payload digest gets `409`. It is never
deduplicated as if it were the recorded delivery.

Removing a trigger keeps its ledger rows. If the same id is registered again
later, it can never re-admit a delivery or slot that id already claimed.

## Trigger rules

```json
{
  "id": "pr-review",
  "github": {
    "event": "pull_request",
    "actions": ["opened", "synchronize"],
    "repos": ["acme/widgets"],
    "labels": ["kata"],
    "author_associations": ["OWNER", "MEMBER", "COLLABORATOR"]
  },
  "source_bundle": { "...": "a canonical SourceBundle" },
  "params": {"mode": "quick"},
  "event_params": {"repo": "repo", "pr": "pr_number", "sha": "head_sha"},
  "target": "trunk",
  "report": {"comment": true, "check_run": true}
}
```

- `id`: `[a-z0-9][a-z0-9_-]{0,63}`.
- Exactly one of `github` or `cron`.
- Each event type has a fixed set of trigger actions, and an action outside the
  set never admits:

  | Event | Trigger actions |
  | --- | --- |
  | `pull_request` | `opened`, `synchronize`, `reopened`, `labeled` |
  | `issue_comment` | `created` |
  | `issues` | `opened`, `labeled` |
  | `check_run`, `check_suite` | `requested`, `rerequested`, `completed` |

- Every filter that is set must pass. `repos` compares case-insensitively.
  `labels` passes when any one of its labels is on the pull request or issue.
- `command` applies to `issue_comment` only. The comment's first line must start
  with the command followed by whitespace or the end of the line. The rest of
  the line becomes the `command_args` event field.
- `event_params` maps a workflow param name to an event field:
  - GitHub: `event`, `action`, `delivery_id`, `repo`, `sender`, `number`,
    `pr_number`, `issue_number`, `head_sha`, `head_ref`, `base_ref`, `labels`,
    `author_association`, `comment_body`, `command_args`, `check_name`.
  - Cron: `event`, `trigger_id`, `slot` (`YYYY-MM-DDTHH:MMZ`), `scheduled_at_ms`.

  A field the event does not carry is recorded `refused` for that admission. The
  workflow's own param contract types and constrains every value at admission.
- `report.check_run` needs an event type that carries a head commit
  (`pull_request`, `check_run`, `check_suite`). `report.comment` needs one that
  carries a number (`pull_request`, `issue_comment`, `issues`). A cron trigger
  cannot report.

## Security posture

- **Comment-triggered runs need an explicit author allowlist.** An
  `issue_comment` rule without `author_associations` is refused at
  registration, because anyone who can comment on a public repository could
  otherwise start a run.
- **Fork pull requests.** A `pull_request` delivery from a fork is signed by
  your hook like any other. Use `repos`, `labels` (a label only maintainers can
  apply) or `author_associations` to keep untrusted PRs from admitting.
- **Untrusted text in params.** `comment_body`, `command_args`, `head_ref` and
  label names are attacker-controlled strings. Map them only into params whose
  `field(..)` contract constrains them (`pattern`, `enum`, `max_length`). The
  workflow's stages run in kata's containment either way.
- **No secrets in the ledger or logs.** `webhooks.db` stores delivery ids,
  payload SHA-256 digests, trigger ids, execution ids and refusal text. It never
  stores the payload, the secret or the token. `WebhookSecret` and
  `GitHubReporterConfig` print `<redacted>` from `Debug`.

## Cron triggers

The expression is a standard 5-field UTC cron (`min hour dom month dow`; `*`,
`N`, `A-B`, `*/S`, `A-B/S`, comma lists; `7` also means Sunday; when both day
fields are restricted, a minute matches if either does). The evaluator is the
engine's own `kata_program::schedule::CronSchedule`.

A sweep at instant `t` fires the minute containing `t` if that minute matches.
The slot's ledger key is `cron:<trigger_id>:<YYYY-MM-DDTHH:MMZ>`, claimed in the
same `webhook_deliveries` table. Two sweeps in one minute, a concurrent pair, or
a sweep after a control restart all find the claim, so a slot admits at most
once. A matching minute that no sweep observes, for example because the main was
down, is skipped and never caught up (`MissedPolicy::Skip`'s posture).

For a pack's own `schedule(cron=..)`, which binds a library pack at install and
catches up once on boot, use the engine schedules (`kata_workflow::schedule`).
Cron triggers are for bundles registered over the API.

## Reports: marked PR comment and Check Run (ADR 0002 decision 4)

When a GitHub trigger has `report` set and a reporter is configured, kata does
the following for each admitted execution:

- **Marked comment** on the PR or issue. The first line is
  `<!-- kata-run-v1 execution=<id> workflow=<name> stage=run -->`.
- **Check Run** on the event's head commit, with
  `external_id = "kata:<execution_id>"`. The status is `queued` (pending),
  `in_progress` (running) or `completed`. The conclusion is `success`,
  `failure`, `cancelled`, or `action_required` while the execution is paused.

The first report is made at admission. After that, every sweep reads the
execution's status from the executor and updates both reports when the status
has changed since the last report. Reporting stops once a terminal status has
been reported.

Both are forge effects, so each follows decision 4's observer rule: **observe,
then write**.

- **Comment.** The reporter lists the issue's comments, 100 per page for up to
  10 pages, and matches `kata-run-v1 execution=<id> ` (the execution id alone).
  - Found: it `PATCH`es that comment, and writes nothing when the body is
    already identical.
  - Not found: it `POST`s a new comment.
  - A listing that reaches its bound without the marker proves no absence, so
    the reporter refuses to create a comment and records an error instead.
- **Check Run.** The reporter lists the commit's check runs of its check name
  and matches the `external_id`.
  - Found: it `PATCH`es `/check-runs/{id}`. `head_sha` is never sent on update.
  - Not found: it `POST`s a new check run.

A crash after a write and before its record is answered by the next sweep's
observer, which finds the effect and leaves it alone or updates it in place. It
never creates a second one. The stated residual: GitHub's listings are
eventually consistent. If a crash and restart both fall inside GitHub's
indexing delay, a just-created comment could be missed by the next listing.

Report reconciliation is serialised within the main: one lock covers the
admission-time report and every sweep. The report row is read inside that lock,
so two reconcilers can never both observe "absent" and both create. The reporter
follows no redirects, which keeps the token from being sent anywhere a response
points. `api_base` must be an `http(s)` URL with no userinfo, query or fragment.
Error bodies and failure text are cut at a character boundary.

The token needs `issues: write` / `pull_requests: write` for comments and
`checks: write` for Check Runs. GitHub grants `checks: write` only to GitHub App
installation tokens. A report that fails, including a refusal from GitHub, stays
open, and the next sweep observes it and retries.

## `webhooks.db`

This is a dedicated SQLite file, opened `SQLITE_OPEN_NOFOLLOW` in WAL mode with
`synchronous = FULL`. It is created `0600` (SQLite gives `-wal` and `-shm` the
same mode). An existing file must be a regular file owned by the main's uid with
no group or other access. Its header `user_version` is read by plain
`O_NOFOLLOW` I/O before SQLite opens it, so a refused file is left byte-for-byte
as found, with no sidecar created. It is never `operational.db`, and no operational schema
version depends on it. Its tables are `webhook_deliveries` (the ledger),
`webhook_triggers` and `webhook_reports`. `PRAGMA user_version` is 1, stamped in
the transaction that first writes the file. kata refuses a file at any other
version, including a non-empty file at version 0.
The recourse for either refusal is to point the webhook state path at a new,
empty directory.
