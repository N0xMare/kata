//! Acceptance: `kata skill install --host claude-code` registers `kata` as
//! an MCP server and installs `SKILL.md`, merges pre-existing `.mcp.json`,
//! is idempotent, and `kata mcp --no-engine` serves OPERATE-only JSON-RPC 2.0.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn isolated_kata_command(program: impl AsRef<std::ffi::OsStr>, root: &Path) -> Command {
    let home = root.join("home");
    let xdg_config = root.join("xdg-config");
    let xdg_data = root.join("xdg-data");
    let xdg_state = root.join("xdg-state");
    let xdg_runtime = root.join("xdg-runtime");
    for dir in [&home, &xdg_config, &xdg_data, &xdg_state, &xdg_runtime] {
        std::fs::create_dir_all(dir).expect("create isolated process directory");
    }

    let mut command = Command::new(program);
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_DATA_HOME", xdg_data)
        .env("XDG_STATE_HOME", xdg_state)
        .env("XDG_RUNTIME_DIR", xdg_runtime);
    command
}

fn run_install(dir: &Path) {
    let output = isolated_kata_command(env!("CARGO_BIN_EXE_kata"), dir)
        .args(["skill", "install", "--host", "claude-code", "--dir"])
        .arg(dir)
        .output()
        .expect("run `kata skill install`");
    assert!(
        output.status.success(),
        "`kata skill install` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_mcp_json(dir: &Path) -> Value {
    let text = std::fs::read_to_string(dir.join(".mcp.json")).expect("read .mcp.json");
    serde_json::from_str(&text).expect(".mcp.json is valid JSON")
}

#[test]
fn install_writes_valid_registration_and_skill_file() {
    let dir = tempfile::tempdir().unwrap();
    run_install(dir.path());

    let mcp = read_mcp_json(dir.path());
    let kata = &mcp["mcpServers"]["kata"];
    assert!(
        kata["command"]
            .as_str()
            .is_some_and(|c| c.ends_with("kata")),
        "kata command names the kata binary: {kata}"
    );
    assert_eq!(kata["args"][0], "mcp");

    let skill = std::fs::read_to_string(dir.path().join(".claude/skills/kata/SKILL.md"))
        .expect("SKILL.md exists");
    for tool in ["author", "check", "run", "observe", "list"] {
        assert!(
            skill.contains(&format!("`{tool}`")),
            "SKILL.md teaches the `{tool}` tool"
        );
    }
    assert!(skill.contains("Starlark"), "SKILL.md is Starlark-only");
}

#[test]
fn install_merges_a_preexisting_mcp_json_without_clobbering() {
    let dir = tempfile::tempdir().unwrap();
    let seed = json!({
        "mcpServers": {
            "other": { "command": "other-server", "args": ["serve"] }
        },
        "unrelatedTopLevel": { "keep": true }
    });
    std::fs::write(
        dir.path().join(".mcp.json"),
        serde_json::to_vec_pretty(&seed).unwrap(),
    )
    .expect("seed .mcp.json");

    run_install(dir.path());

    let mcp = read_mcp_json(dir.path());
    assert_eq!(mcp["mcpServers"]["other"]["command"], "other-server");
    assert_eq!(mcp["unrelatedTopLevel"]["keep"], true);
    assert_eq!(mcp["mcpServers"]["kata"]["args"][0], "mcp");
}

#[test]
fn install_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    run_install(dir.path());
    let first = read_mcp_json(dir.path());
    run_install(dir.path());
    let second = read_mcp_json(dir.path());
    assert_eq!(first, second);
    assert_eq!(
        second["mcpServers"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| *k == "kata")
            .count(),
        1
    );
}

/// The reply carrying JSON-RPC `id`: `kata mcp` answers concurrently, so replies
/// arrive in completion order, not request order.
fn reply_by_id(replies: &[Value], id: u64) -> &Value {
    let mut matching = replies.iter().filter(|r| r["id"].as_u64() == Some(id));
    let reply = matching
        .next()
        .unwrap_or_else(|| panic!("no reply with id {id}: {replies:?}"));
    assert!(
        matching.next().is_none(),
        "two replies with id {id}: {replies:?}"
    );
    reply
}

#[test]
fn mcp_no_engine_serves_operate_only_tools_over_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = isolated_kata_command(env!("CARGO_BIN_EXE_kata"), dir.path())
        .args(["mcp", "--no-engine"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata mcp --no-engine");
    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
        )
        .unwrap();
    }
    let out = child.wait_with_output().expect("wait for kata mcp");
    assert!(
        out.status.success(),
        "kata mcp --no-engine failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let replies: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(replies.len(), 2, "expected 2 JSON-RPC replies: {stdout}");
    assert_eq!(
        reply_by_id(&replies, 1)["result"]["serverInfo"]["name"],
        "kata"
    );
    let tools: Vec<&str> = reply_by_id(&replies, 2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "author",
        "check",
        "run",
        "observe",
        "list",
        "wait",
        "pause",
        "resume",
        "cancel",
        "stage_output",
        "candidate_diff",
        "cluster_status",
    ] {
        assert!(
            tools.contains(&expected),
            "missing tool {expected}: {tools:?}"
        );
    }
    for forbidden in [
        "approve",
        "reject",
        "promote",
        "discharge_stop",
        "forge_reconcile",
    ] {
        assert!(
            !tools.contains(&forbidden),
            "OPERATE-only MCP must not expose {forbidden}: {tools:?}"
        );
    }
}

#[test]
fn install_agents_host_and_connect_flag_work_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let run = || {
        let output = isolated_kata_command(env!("CARGO_BIN_EXE_kata"), dir.path())
            .args([
                "skill",
                "install",
                "--host",
                "agents",
                "--dir",
                dir.path().to_str().unwrap(),
                "--connect",
                "https://kata.tailnet.ts.net",
            ])
            .output()
            .expect("run `kata skill install --host agents --connect`");
        assert!(
            output.status.success(),
            "`kata skill install --host agents` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    run();
    let first = read_mcp_json(dir.path());
    assert_eq!(
        first["mcpServers"]["kata"]["args"],
        json!(["mcp", "--connect", "https://kata.tailnet.ts.net"])
    );
    let skill = std::fs::read_to_string(dir.path().join(".agents/skills/kata/SKILL.md"))
        .expect(".agents/skills/kata/SKILL.md exists");
    for pack in ["ci-gate", "sweep", "implement", "review-fix", "debug-fix"] {
        assert!(
            skill.contains(&format!("`{pack}`")),
            "SKILL.md teaches canonical pack `{pack}`"
        );
    }

    // Re-running is idempotent.
    run();
    assert_eq!(first, read_mcp_json(dir.path()));
}

#[test]
fn installed_skill_resources_match_live_mcp_resources_list_and_templates() {
    let dir = tempfile::tempdir().unwrap();
    run_install(dir.path());
    let skill = std::fs::read_to_string(dir.path().join(".claude/skills/kata/SKILL.md"))
        .expect("read installed SKILL.md");

    let mut child = isolated_kata_command(env!("CARGO_BIN_EXE_kata"), dir.path())
        .args(["mcp", "--no-engine"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata mcp --no-engine");
    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":3,"method":"resources/templates/list","params":{}})
        )
        .unwrap();
    }
    let out = child.wait_with_output().expect("wait for kata mcp");
    assert!(
        out.status.success(),
        "kata mcp --no-engine failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let replies: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(replies.len(), 3, "expected 3 JSON-RPC replies: {stdout}");

    let static_uris: Vec<&str> = reply_by_id(&replies, 2)["result"]["resources"]
        .as_array()
        .expect("resources array")
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    let template_prefixes: Vec<&str> = reply_by_id(&replies, 3)["result"]["resourceTemplates"]
        .as_array()
        .expect("resourceTemplates array")
        .iter()
        .filter_map(|t| t["uriTemplate"].as_str())
        .map(|tmpl| tmpl.split('{').next().unwrap_or(tmpl))
        .collect();

    let mut skill_uris = Vec::new();
    let mut rest = skill.as_str();
    while let Some(start) = rest.find("`kata://") {
        let after = &rest[start + 1..];
        let end = after.find('`').expect("closing backtick on kata:// URI");
        skill_uris.push(&after[..end]);
        rest = &after[end + 1..];
    }
    assert!(
        !skill_uris.is_empty(),
        "installed SKILL.md must name kata:// MCP resources"
    );
    for uri in skill_uris {
        let served_static = static_uris.contains(&uri);
        let served_template = template_prefixes
            .iter()
            .any(|prefix| uri.starts_with(prefix) && uri.len() > prefix.len());
        assert!(
            served_static || served_template,
            "installed SKILL.md names `{uri}` which is served by neither MCP resources/list ({static_uris:?}) nor resources/templates/list ({template_prefixes:?})"
        );
    }

    // Verify installed SKILL.md accurately teaches concurrent stdio, CLI equivalents,
    // and the actual `isError: true` + `OpEnvelope` tool error shape (never `exit_code` / JSON-RPC error.data).
    for needle in [
        "concurrently over stdio",
        "kata run wait",
        "kata run candidate-diff",
        "slots_total",
        "isError: true",
        "OpEnvelope",
    ] {
        assert!(
            skill.contains(needle),
            "installed SKILL.md missing operator guidance `{needle}`"
        );
    }
    assert!(
        !skill.contains("exit_code"),
        "installed SKILL.md must not claim non-existent `exit_code` on MCP OpError"
    );
}
