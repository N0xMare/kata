//! `kata skill install` — wire kata into a host coding agent.
//!
//! One command registers kata as an MCP server for a host agent AND installs a
//! kata skill that teaches that agent the full OPERATE-only MCP loop
//! (`cluster_status`, `author`, `check`, `run`, `observe`, `stage_output`,
//! `wait`, `candidate_diff`, `pause`, `resume`, `cancel`, `list`).
//!
//! For `--host claude-code` (project-local `.mcp.json` +
//! `.claude/skills/kata/SKILL.md`) and `--host agents`
//! (`.agents/skills/kata/SKILL.md`), installation is fully automated and
//! idempotent — re-running updates in place and never clobbers unrelated
//! content:
//!
//! * `<dir>/.mcp.json` — an ADDITIVE merge of an `mcpServers.kata` entry that
//!   launches `kata mcp` as a client of the control plane. Any other servers already registered in the file are
//!   preserved; only the `kata` entry is (re)written.
//! * `<dir>/.claude/skills/kata/SKILL.md` (or `.agents/skills/kata/SKILL.md`) —
//!   the kata authoring-loop skill.
//!
//! For `--host codex` there is no project-local MCP registration or skill file
//! format (Codex reads a GLOBAL `~/.codex/config.toml`), so `install` prints the
//! manual registration steps rather than mutating a user-global file — a
//! documented narrowing.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::types::SkillHost;

/// MCP server key kata registers itself under in the host's `.mcp.json`.
const KATA_SERVER_NAME: &str = "kata";

/// Dispatch `kata skill install`.
pub(crate) fn run_skill_install_cmd(
    host: SkillHost,
    dir: PathBuf,
    connect: Option<String>,
) -> Result<()> {
    match host {
        SkillHost::ClaudeCode => install_project_skill(
            &dir,
            "claude-code",
            &[".claude", "skills", "kata", "SKILL.md"],
            connect.as_deref(),
        ),
        SkillHost::Agents => install_project_skill(
            &dir,
            "agents",
            &[".agents", "skills", "kata", "SKILL.md"],
            connect.as_deref(),
        ),
        SkillHost::Codex => {
            print_codex_narrowing(&dir, connect.as_deref());
            Ok(())
        }
    }
}

/// Install the kata MCP registration + skill into a host agent project rooted
/// at `dir`. Idempotent: the MCP entry is merged additively and the skill file
/// is written in place.
fn install_project_skill(
    dir: &Path,
    host_label: &str,
    skill_rel_path: &[&str],
    connect: Option<&str>,
) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("kata skill install: creating project dir {}", dir.display()))?;

    let mcp_path = dir.join(".mcp.json");
    let entry = kata_server_entry(dir, connect)?;
    let merged = merge_mcp_registration(read_existing_mcp(&mcp_path)?, entry)?;
    write_json_pretty(&mcp_path, &merged)?;

    let mut skill_path = dir.to_path_buf();
    for segment in skill_rel_path {
        skill_path.push(segment);
    }
    if let Some(parent) = skill_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "kata skill install: creating skill dir {}",
                parent.display()
            )
        })?;
    }
    std::fs::write(&skill_path, SKILL_MD).with_context(|| {
        format!(
            "kata skill install: writing skill file {}",
            skill_path.display()
        )
    })?;

    println!("kata skill install ({host_label}):");
    println!("  MCP server  → {}", mcp_path.display());
    println!("  kata skill  → {}", skill_path.display());
    println!(
        "\nRestart or reload your agent's MCP servers so it launches `kata mcp` \
         and picks up the kata skill."
    );
    Ok(())
}

/// The `mcpServers.kata` value written into `.mcp.json`. Launches `kata mcp`
/// from the ABSOLUTE path of the running binary so the registration survives a
/// `$PATH` that does not contain kata. When `connect` is provided, passes
/// `["mcp", "--connect", url]` to attach to a remote `kata-control` (e.g. over
/// Tailscale); otherwise attaches to the one local installed main.
fn kata_server_entry(_dir: &Path, connect: Option<&str>) -> Result<Value> {
    let exe = std::env::current_exe()
        .context("kata skill install: resolving the running kata binary path")?;
    let mut args = vec!["mcp".to_string()];
    if let Some(url) = connect {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            anyhow::bail!("kata skill install: --connect URL must not be empty");
        }
        args.push("--connect".to_string());
        args.push(trimmed.to_string());
    }
    Ok(json!({
        "command": exe.to_string_lossy(),
        "args": args,
    }))
}

/// Read the existing `.mcp.json` as a JSON value, or `None` when absent. A
/// present-but-unparseable file is a hard error rather than a silent clobber —
/// the whole point of the additive merge is to never destroy operator content.
fn read_existing_mcp(path: &Path) -> Result<Option<Value>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(None);
            }
            let value = serde_json::from_str(&text).with_context(|| {
                format!(
                    "kata skill install: {} exists but is not valid JSON; refusing to \
                     clobber it — fix or remove it and re-run",
                    path.display()
                )
            })?;
            Ok(Some(value))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("kata skill install: reading {}", path.display())),
    }
}

/// Additively merge the `kata` server entry into an existing `.mcp.json` value
/// (or a fresh document when `existing` is `None`). EVERY other `mcpServers`
/// entry and every unrelated top-level key is preserved; only `mcpServers.kata`
/// is (re)written, which is what makes re-running idempotent.
fn merge_mcp_registration(existing: Option<Value>, kata_entry: Value) -> Result<Value> {
    let mut root = match existing {
        None => json!({}),
        Some(value) => value,
    };
    let object = root.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!(
            "kata skill install: existing .mcp.json is not a JSON object; refusing to clobber it"
        )
    })?;

    let servers = object
        .entry("mcpServers".to_string())
        .or_insert_with(|| json!({}));
    let servers = servers.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!(
            "kata skill install: existing .mcp.json `mcpServers` is not a JSON object; \
             refusing to clobber it"
        )
    })?;
    servers.insert(KATA_SERVER_NAME.to_string(), kata_entry);
    Ok(root)
}

/// Write `value` as pretty JSON with a trailing newline.
fn write_json_pretty(path: &Path, value: &Value) -> Result<()> {
    let mut text =
        serde_json::to_string_pretty(value).context("kata skill install: serializing .mcp.json")?;
    text.push('\n');
    std::fs::write(path, text)
        .with_context(|| format!("kata skill install: writing {}", path.display()))
}

/// Print the manual steps for wiring kata into Codex — the documented narrowing.
/// Codex reads a GLOBAL `~/.codex/config.toml` (there is no project-local MCP
/// file or skill format to write additively), so `install` does not mutate it.
fn print_codex_narrowing(dir: &Path, connect: Option<&str>) {
    let exe = std::env::current_exe()
        .map_or_else(|_| "kata".to_string(), |p| p.to_string_lossy().into_owned());
    let args_toml = match connect.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => format!(r#"["mcp", "--connect", "{url}"]"#),
        None => r#"["mcp"]"#.to_string(),
    };
    println!(
        "kata skill install --host codex is a documented NARROWING.\n\
         \n\
         Codex registers MCP servers in a GLOBAL user file (~/.codex/config.toml)\n\
         and has no project-local skill-file format, so kata does not mutate it\n\
         automatically. Register kata manually by adding this table to\n\
         ~/.codex/config.toml:\n\
         \n\
         [mcp_servers.kata]\n\
         command = \"{exe}\"\n\
         args = {args_toml}\n\
         \n\
         Then paste the kata authoring-loop guidance into your Codex prompt/\n\
         AGENTS.md. To get the fully-automated path (an `.mcp.json` + SKILL.md in\n\
         {dir}), run `kata skill install --host claude-code` or `--host agents`.",
        dir = dir.display()
    );
}

/// The kata authoring-loop skill installed for Claude Code and universal
/// `.agents/skills/` hosts. Teaches the host agent to drive kata's lifecycle
/// through the REAL MCP tools exposed by `kata mcp`, names the canonical stdlib
/// packs, and enforces the OPERATE-only ceiling.
const SKILL_MD: &str = r#"---
name: kata
description: >-
  Author, check, run, observe, and control kata workflows through the kata MCP
  server. Use when the user wants to run a durable, isolated multi-agent or CI
  workflow with kata (caching, sandboxing, replay, and human-gated promotion).
---

# kata authoring & operations loop

kata is a durable agent-orchestration engine registered as an MCP server
(`kata mcp` locally, or `kata mcp --connect <url>` for a remote control plane).
Drive the entire lifecycle through MCP tools — no shell needed for the core loop.

Workflows are written in **Starlark** (`.star`). TOML is only the node config
(`kata.toml`); there is no TOML or Markdown workflow format.

## Canonical workflows (`workflows/std/`)

Prefer running a shipped, repo-agnostic pack before authoring custom Starlark:

| Pack | Purpose | Key `params` |
| --- | --- | --- |
| `ci-gate` | Offline shell check/test gate (no model) | `cmd` |
| `sweep` | Parallel 3-lane build/test/lint fan-out + join (no model) | `build_cmd`, `test_cmd`, `lint_cmd` |
| `implement` | Agent implement ⇄ offline verify loop + human-gated commit | `task`, `verify_cmd` |
| `review-fix` | Author ⇄ reviewer structured review-fix loop | `scope`, `focus` |
| `debug-fix` | Reproduce failing regression test → fix ⇄ verify loop | `bug`, `test_cmd` |

## The loop: cluster_status → author → check → run → wait/observe → control

Use these kata MCP tools (`kata mcp` dispatches up to 64 JSON-RPC requests
concurrently over stdio, so a parked `wait` or `run(wait: true)` never blocks
concurrent `observe`, `cluster_status`, `stage_output`, `candidate_diff`,
`pause`, or `cancel`; replies return by request `id` as each completes):

1. **`cluster_status`** — compact snapshot of live workers (`slots_total`,
   `slots_available`, per-worker `slots` and `active_assignments`),
   active/paused runs, and pending human gates. Call once before submitting to
   verify workers are online (use `kata workflows list` locally to enumerate
   workflow packs).
2. **`author`** — scaffold a project-local kata config and workflow library
   (equivalent to `kata init`). Run once per project.
3. **`check`** — compile and verify a workflow into the checked execution IR
   WITHOUT running it. Pass `{ "workflow": "<name-or-path>" }`, or
   `{ "all": true }` to check every effective workflow. Returns structured
   `diagnostics` (severity, code, stage, line, message, hint) so you can fix
   errors in one turn.
4. **`run`** — submit a workflow for execution on `kata-control`. Pass a
   library `{ "workflow": "<name>", "params": { ... } }`, a `.star` path, or an
   inline `{ "workflow_starlark": "<source>" }` body. Set `wait: true` (bounded
   by `wait_timeout_secs`, default 30, max 50; on timeout returns `ok: true`
   with `terminal: false` and `wait_timed_out: true` preserving `execution_id`)
   to avoid extra poll rounds on fast runs.
5. **`observe`** — read an execution's state (`{ "execution_id": "<id>", "compact": true }`).
   Always includes `data.stages` (even under `compact: true`),
   `data.state_cursor` (pass into `wait.known_states`), `data.live_progress`,
   `data.changed_files` / `data.parked_ref`, `data.paused`,
   `data.pending_approvals`, `data.failure_reason`, and `data.completed_stages`.
   Read until `data.terminal == true` (or block on `wait`).
6. **`stage_output`** — fetch tail-bounded output (`tail_bytes`, default 8192,
   max 65536) for one stage (omit `stage` to inspect the failed or last-active
   stage).
7. **`pause`** / **`resume`** / **`cancel`** — full operational lifecycle control:
   `pause` halts cleanly at the next stage boundary (durable across restarts),
   `resume` unparks it immediately, and `cancel` latches terminal stop and asks
   live workers to terminate.
8. **`list`** — enumerate recent executions (id, status, workflow, started) when
   you need to find a run you did not just submit.
9. **`wait`** — block on up to 32 runs at once instead of polling `observe`:
   `{ "execution_ids": ["<id>", ...], "wake_on": "terminal" }` returns when any
   settles (`"stage_change"`, the default, also wakes on a stage move; pass the
   last `state_cursor` per id in `known_states`). Bounded by `timeout_secs`
   (default 60, max 600); `data.timed_out` / `data.woken_ids` say why it woke.
10. **`candidate_diff`** — read what an isolated run changed:
    `{ "execution_id": "<id>", "path": "src/lib.rs" }` returns `changed_files` and a
    unified `diff` of the candidate against its base, optionally narrowed to one
    file or directory and bounded by `max_bytes` (default 32768, max 262144); a
    cut diff sets `truncated`.

## CLI equivalents (shell / human operators)

- `kata run wait <id>... [--wake-on terminal|stage-change] [--timeout-secs N]`
- `kata run candidate-diff <id> [--path <path>] [--max-bytes N]`
- `kata pause <id>` / `kata resume <id>` / `kata cancel <id>` (or `kata run pause|resume|cancel`)
- `kata logs <id> [stage] --tail-bytes N`, `kata workers`, `kata status`

## Discovering the DSL (token-efficient)

- Read **`kata://dsl/summary`** first (~1.5k-token Markdown cheat-sheet of every
  builtin signature and enum domain).
- Read **`kata://dsl/symbol/<name>`** (e.g. `kata://dsl/symbol/stage`) when you
  need full parameter types and defaults for one builtin.
- Only read `kata://dsl/catalog` (~91 KB full JSON) if you need raw schema export.
- Curated starting points live under `workflows/examples/` in the kata
  distribution; copy-adapt one rather than writing from scratch.

## Scope ceiling (important)

The kata MCP surface is **OPERATE-only** and advertises only the tools it can
actually run, so `tools/list` is the complete list of what you can drive. The
human-gate mutations are not exposed here at all; a workflow that parks on a
human gate is resolved by the operator from the kata CLI/API/web UI with an
approve-scoped token.

## Tips

- Always `check` before `run`; connection failures never create a scratch main.
- `observe` returns a typed `OpEnvelope`; branch on `data.status`, not prose.
- On a tool error, `tools/call` returns `isError: true` with `content[0].text`
  holding an `OpEnvelope` (`{ "ok": false, "error": { "code", "message", "retryable" } }`)
  — retry only when `error.retryable == true`. Protocol errors (malformed JSON,
  unknown method/tool) return a JSON-RPC `error` object instead.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_into_empty_creates_mcp_servers_kata() {
        let merged =
            merge_mcp_registration(None, json!({ "command": "kata", "args": ["mcp"] })).unwrap();
        assert_eq!(merged["mcpServers"]["kata"]["command"], "kata");
        assert_eq!(merged["mcpServers"]["kata"]["args"][0], "mcp");
    }

    #[test]
    fn merge_preserves_existing_servers_and_top_level_keys() {
        let existing = json!({
            "mcpServers": {
                "other": { "command": "other-server", "args": ["serve"] }
            },
            "unrelatedTopLevel": { "keep": true }
        });
        let merged = merge_mcp_registration(
            Some(existing),
            json!({ "command": "kata", "args": ["mcp"] }),
        )
        .unwrap();
        // The pre-existing server is untouched.
        assert_eq!(merged["mcpServers"]["other"]["command"], "other-server");
        // The unrelated top-level key survives.
        assert_eq!(merged["unrelatedTopLevel"]["keep"], true);
        // And kata was added.
        assert_eq!(merged["mcpServers"]["kata"]["command"], "kata");
    }

    #[test]
    fn merge_is_idempotent_and_overwrites_only_kata() {
        let first =
            merge_mcp_registration(None, json!({ "command": "old", "args": ["mcp"] })).unwrap();
        let second = merge_mcp_registration(
            Some(first),
            json!({ "command": "new", "args": ["mcp", "--config", "x"] }),
        )
        .unwrap();
        // Re-running replaced the kata entry in place; still exactly one kata.
        assert_eq!(second["mcpServers"]["kata"]["command"], "new");
        assert_eq!(second["mcpServers"]["kata"]["args"][2], "x");
        assert_eq!(
            second["mcpServers"].as_object().unwrap().len(),
            1,
            "no duplicate kata entries"
        );
    }

    #[test]
    fn merge_refuses_non_object_root() {
        let err = merge_mcp_registration(Some(json!([1, 2, 3])), json!({})).unwrap_err();
        assert!(err.to_string().contains("not a JSON object"));
    }

    #[test]
    fn merge_refuses_non_object_mcp_servers() {
        let err =
            merge_mcp_registration(Some(json!({ "mcpServers": "nope" })), json!({})).unwrap_err();
        assert!(
            err.to_string()
                .contains("`mcpServers` is not a JSON object")
        );
    }

    /// The prose must teach every advertised tool and name no
    /// unadvertised one.
    ///
    /// The two halves are NOT the same kind of claim, and the derived-surface
    /// rule makes the difference load-bearing. "Name no
    /// unadvertised one" is the INVARIANT — the skill is sugar and may not
    /// advertise what its principal does not have; it is also enforced against
    /// a live install and `tools/list` in `bin/kata/tests/skill_install_tests.rs`.
    /// "Teach every advertised tool" is a STANDARD this one document holds itself to: the derivation
    /// check deliberately permits a sugar surface to expose less than its
    /// principal, so nothing cross-face refuses an untaught tool. It is kept
    /// here because an advertised tool the skill silently forgot is a real
    /// defect and this is the only reader that sees it — and it is safe to keep
    /// as an equality precisely because it is NOT symmetric in blame: when it
    /// fires, the guilty party is always SKILL.md.
    ///
    /// Deriving the expectation from the predicate is CORRECT here, and it is
    /// the opposite of the choice made in
    /// `tools_list_advertises_only_the_operate_callable_tools`, which pins the
    /// predicate against literal names. That test holds the predicate; this one
    /// only holds the prose to it. It also does not read `tools_list`, so it is
    /// not redundant with the list guards: it is the one that catches SKILL.md
    /// drift — the `discharge_stop` omission this replaces — and
    /// it stays green when the list filter is reverted, by design.
    #[test]
    fn skill_md_teaches_exactly_the_tools_the_mcp_surface_advertises() {
        for op in kata_op_contract::Operation::ALL {
            let taught = SKILL_MD.contains(&format!("`{}`", op.as_str()));
            assert_eq!(
                taught,
                crate::cli::mcp::surface_permits(*op),
                "SKILL.md must teach every advertised tool and name no unadvertised one: {op}"
            );
        }
    }

    #[test]
    fn skill_md_names_the_real_tools_and_is_starlark_only() {
        for tool in ["author", "check", "run", "observe", "list"] {
            assert!(
                SKILL_MD.contains(&format!("`{tool}`")),
                "SKILL.md teaches the `{tool}` MCP tool"
            );
        }
        // Starlark-only reality: no TOML/Markdown workflow format claim.
        assert!(SKILL_MD.contains("Starlark"));
        assert!(
            !SKILL_MD.contains("TOML or Markdown workflow")
                || SKILL_MD.contains("no TOML or Markdown workflow format"),
            "SKILL.md must not advertise a TOML/Markdown workflow format"
        );
    }

    #[test]
    fn skill_md_names_only_real_mcp_resources_and_templates() {
        let mut uris = Vec::new();
        let mut rest = SKILL_MD;
        while let Some(start) = rest.find("`kata://") {
            let after = &rest[start + 1..];
            let end = after
                .find('`')
                .expect("backticked kata:// URI in SKILL_MD must close");
            uris.push(&after[..end]);
            rest = &after[end + 1..];
        }
        assert!(
            !uris.is_empty(),
            "SKILL_MD must teach at least one kata:// MCP resource"
        );
        for uri in uris {
            let matches_static = uri == crate::cli::mcp::DSL_SUMMARY_RESOURCE_URI
                || uri == crate::cli::mcp::DSL_CATALOG_RESOURCE_URI;
            let matches_symbol_template = uri
                .starts_with(crate::cli::mcp::DSL_SYMBOL_RESOURCE_PREFIX)
                && uri.len() > crate::cli::mcp::DSL_SYMBOL_RESOURCE_PREFIX.len();
            assert!(
                matches_static || matches_symbol_template,
                "SKILL_MD names a kata:// resource URI not served by MCP: {uri}"
            );
        }
    }

    #[test]
    fn skill_md_canonical_packs_exist_in_embedded_stdlib() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let [std_root, _, _] =
            kata_program::embedded_stdlib::materialize_embedded_stdlib_into(tmp.path())
                .expect("materialize embedded stdlib");

        let mut rows: Vec<(&str, Vec<&str>)> = Vec::new();
        for line in SKILL_MD.lines() {
            let trimmed = line.trim();
            if let Some(after) = trimmed.strip_prefix("| `")
                && let Some(end) = after.find('`')
            {
                let pack = &after[..end];
                let cols: Vec<&str> = trimmed.split('|').collect();
                assert!(
                    cols.len() >= 4,
                    "SKILL_MD canonical pack row `{pack}` must have Pack/Purpose/Key params columns"
                );
                let mut key_params = Vec::new();
                let mut rest = cols[3];
                while let Some(s) = rest.find('`') {
                    let tail = &rest[s + 1..];
                    let e = tail
                        .find('`')
                        .expect("backticked param name in SKILL_MD must close");
                    key_params.push(&tail[..e]);
                    rest = &tail[e + 1..];
                }
                rows.push((pack, key_params));
            }
        }
        assert!(
            rows.len() >= 5,
            "SKILL_MD canonical packs table must list the 5 canonical packs: {rows:?}"
        );
        for (pack, key_params) in rows {
            let pack_path = std_root.join(format!("{pack}.star"));
            assert!(
                pack_path.is_file(),
                "SKILL_MD advertises canonical pack `{pack}` missing from embedded stdlib ({})",
                pack_path.display()
            );
            let artifact =
                kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts(
                    &pack_path,
                    std::slice::from_ref(&std_root),
                    None,
                )
                .unwrap_or_else(|err| panic!("compile embedded pack `{pack}`: {err}"));
            let declared = &artifact.execution_program.params;
            for param in &key_params {
                assert!(
                    declared.iter().any(|p| p.name == *param),
                    "SKILL_MD lists param `{param}` for canonical pack `{pack}`, but `{pack}.star` declares {:?}",
                    declared.iter().map(|p| p.name.as_str()).collect::<Vec<_>>()
                );
            }
            for param in declared.iter().filter(|p| p.required) {
                assert!(
                    key_params.contains(&param.name.as_str()),
                    "canonical pack `{pack}.star` has required param `{}` missing from SKILL_MD table ({key_params:?})",
                    param.name
                );
            }
        }
    }

    #[test]
    fn kata_server_entry_appends_connect_flag_when_set_and_refuses_empty() {
        let dir = Path::new(".");
        let local = kata_server_entry(dir, None).unwrap();
        assert_eq!(local["args"], json!(["mcp"]));

        let remote = kata_server_entry(dir, Some("https://kata.tailnet.ts.net")).unwrap();
        assert_eq!(
            remote["args"],
            json!(["mcp", "--connect", "https://kata.tailnet.ts.net"])
        );

        let err = kata_server_entry(dir, Some("   ")).unwrap_err();
        assert!(err.to_string().contains("--connect URL must not be empty"));
    }
}
