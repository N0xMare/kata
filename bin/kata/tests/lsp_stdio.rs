//! `kata lsp` end to end: the real binary spawned with piped stdio, driven
//! through a full LSP session in `Content-Length`-framed JSON-RPC 2.0.
//!
//! Expected positions are computed from the document text with std's UTF-16
//! encoder; expected docs and vocabularies are read from the committed DSL
//! catalog golden (`crates/program/tests/goldens/dsl_catalog.json`); the
//! process's exit status is read from the OS.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(60);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn golden() -> Value {
    let raw = std::fs::read_to_string(repo().join("crates/program/tests/goldens/dsl_catalog.json"))
        .expect("read the catalog golden");
    serde_json::from_str(&raw).expect("parse the catalog golden")
}

fn golden_builtin(name: &str) -> Value {
    golden()["builtins"]
        .as_array()
        .expect("builtins")
        .iter()
        .find(|b| b["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("golden has no builtin {name}"))
}

fn file_uri(path: &Path) -> String {
    format!("file://{}", path.display())
}

/// The LSP position of the first `needle` in `text`.
fn pos_of(text: &str, needle: &str) -> Value {
    let at = text
        .find(needle)
        .unwrap_or_else(|| panic!("{needle:?} not in text"));
    let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    json!({
        "line": text[..at].matches('\n').count(),
        "character": text[line_start..at].encode_utf16().count(),
    })
}

fn range_of(text: &str, needle: &str) -> Value {
    let start = pos_of(text, needle);
    let end = json!({
        "line": start["line"],
        "character": start["character"].as_u64().unwrap() + needle.encode_utf16().count() as u64,
    });
    json!({ "start": start, "end": end })
}

fn end_of(text: &str) -> Value {
    let line_start = text.rfind('\n').map_or(0, |i| i + 1);
    json!({
        "line": text.matches('\n').count(),
        "character": text[line_start..].encode_utf16().count(),
    })
}

struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    messages: Receiver<Value>,
    next_id: i64,
}

impl Session {
    fn spawn() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kata"))
            .args(["lsp", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn kata lsp");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        let (tx, messages) = channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut length = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    // Every stdout line must be a protocol header.
                    let (name, value) = line.split_once(": ").expect("stdout carries only frames");
                    assert_eq!(name, "Content-Length", "unexpected header {line:?}");
                    length = Some(value.parse::<usize>().expect("length"));
                }
                let mut body = vec![0; length.expect("Content-Length")];
                reader.read_exact(&mut body).expect("body");
                let message: Value = serde_json::from_slice(&body).expect("JSON body");
                assert_eq!(message["jsonrpc"], "2.0");
                if tx.send(message).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            stdin,
            messages,
            next_id: 1,
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(bytes).expect("write");
        stdin.flush().expect("flush");
    }

    fn send(&mut self, message: &Value) {
        let body = serde_json::to_vec(message).unwrap();
        let mut frame = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        frame.extend(body);
        self.send_raw(&frame);
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn next(&self) -> Value {
        match self.messages.recv_timeout(TIMEOUT) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => panic!("no message within {TIMEOUT:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("kata lsp closed stdout"),
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let message = self.next();
            if message["id"] == id {
                return message;
            }
        }
    }

    fn diagnostics_for(&self, uri: &str) -> Value {
        loop {
            let message = self.next();
            if message["method"] == "textDocument/publishDiagnostics"
                && message["params"]["uri"] == uri
            {
                return message["params"].clone();
            }
        }
    }

    fn initialize(&mut self) -> Value {
        let response = self.request(
            "initialize",
            json!({ "processId": null, "rootUri": null, "capabilities": {} }),
        );
        self.notify("initialized", json!({}));
        response
    }

    fn open(&mut self, path: &Path, text: &str) -> Value {
        let uri = file_uri(path);
        self.notify(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": uri, "languageId": "starlark", "version": 1, "text": text } }),
        );
        self.diagnostics_for(&uri)
    }

    /// Close stdin and wait for the process to end.
    fn wait(mut self) -> ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            assert!(Instant::now() < deadline, "kata lsp did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn labels(response: &Value) -> Vec<String> {
    response["result"]["items"]
        .as_array()
        .expect("completion items")
        .iter()
        .map(|i| i["label"].as_str().expect("label").to_owned())
        .collect()
}

fn severities(params: &Value, severity: u64) -> Vec<Value> {
    params["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|d| d["severity"] == severity)
        .cloned()
        .collect()
}

#[test]
fn a_full_session_diagnoses_hovers_completes_and_exits_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pack.star");
    let uri = file_uri(&path);
    let mut session = Session::spawn();

    let init = session.initialize();
    let caps = &init["result"]["capabilities"];
    assert_eq!(caps["textDocumentSync"]["change"], 1, "{init}");
    assert_eq!(caps["hoverProvider"], true);
    assert!(caps["completionProvider"].is_object());

    // A syntax error, located at the token the parser stopped on.
    let broken = "s = stage(id = \"draft\", agent = \"default\", prompt = \"write\"\nworkflow(\"w\", root = [s])\n";
    let published = session.open(&path, broken);
    assert_eq!(published["version"], 1);
    let diagnostics = published["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 1, "{published}");
    assert_eq!(diagnostics[0]["severity"], 1);
    assert_eq!(diagnostics[0]["source"], "kata");
    assert_eq!(diagnostics[0]["code"], "syntax_error");
    assert_eq!(diagnostics[0]["range"], range_of(broken, "workflow"));

    // Fixed, but with an agent stage no bound covers: the error clears and
    // the budget lint appears at the stage call.
    let valid = "c = contract(\"Draft\", {\"summary\": field(\"string\")})\ns = stage(id = \"draft\", agent = \"default\", prompt = \"write\", produces = c)\nworkflow(\"w\", root = [s])\n";
    session.notify(
        "textDocument/didChange",
        json!({
            "textDocument": { "uri": uri, "version": 2 },
            "contentChanges": [{ "text": valid }],
        }),
    );
    let published = session.diagnostics_for(&uri);
    assert_eq!(published["version"], 2);
    assert!(severities(&published, 1).is_empty(), "{published}");
    let warnings = severities(&published, 2);
    let unbounded: Vec<&Value> = warnings
        .iter()
        .filter(|d| d["code"] == "agent_stage_unbounded")
        .collect();
    assert_eq!(unbounded.len(), 1, "{published}");
    assert_eq!(unbounded[0]["range"], range_of(valid, "stage"));
    assert!(
        unbounded[0]["message"]
            .as_str()
            .unwrap()
            .contains("token_bound")
    );

    // Hover: the catalog's documentation of `contract` and `workflow`.
    for name in ["contract", "workflow"] {
        let hover = session.request(
            "textDocument/hover",
            json!({ "textDocument": { "uri": uri }, "position": pos_of(valid, name) }),
        );
        let value = hover["result"]["contents"]["value"]
            .as_str()
            .expect("hover markdown");
        assert_eq!(hover["result"]["contents"]["kind"], "markdown");
        assert_eq!(hover["result"]["range"], range_of(valid, name));
        let golden = golden_builtin(name);
        assert!(
            value.contains(golden["summary"].as_str().unwrap()),
            "{name}: {value}"
        );
        for param in golden["params"].as_array().unwrap() {
            let param = param["name"].as_str().unwrap();
            assert!(
                value.contains(&format!("{param}`")),
                "{name} lacks {param}: {value}"
            );
        }
    }

    // Completion inside `stage(`: the golden signature's named keywords.
    let typing = format!("{valid}t = stage(");
    session.notify(
        "textDocument/didChange",
        json!({
            "textDocument": { "uri": uri, "version": 3 },
            "contentChanges": [{ "text": typing }],
        }),
    );
    session.diagnostics_for(&uri);
    let completion = session.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": uri }, "position": end_of(&typing) }),
    );
    let offered = labels(&completion);
    for param in golden_builtin("stage")["params"].as_array().unwrap() {
        if matches!(
            param["kind"].as_str(),
            Some("named_only" | "positional_or_named")
        ) {
            let name = param["name"].as_str().unwrap();
            assert!(
                offered.iter().any(|l| l == name),
                "stage( lacks {name}: {offered:?}"
            );
        }
    }

    // Completion inside `field("`: the primitive type spellings.
    let typing = format!("{valid}d = contract(\"D\", {{\"n\": field(\"");
    session.notify(
        "textDocument/didChange",
        json!({
            "textDocument": { "uri": uri, "version": 4 },
            "contentChanges": [{ "text": typing }],
        }),
    );
    session.diagnostics_for(&uri);
    let completion = session.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": uri }, "position": end_of(&typing) }),
    );
    assert_eq!(
        labels(&completion),
        ["string", "number", "integer", "bool", "null"]
    );

    // Close clears the document's diagnostics.
    session.notify(
        "textDocument/didClose",
        json!({ "textDocument": { "uri": uri } }),
    );
    let cleared = session.diagnostics_for(&uri);
    assert_eq!(cleared["diagnostics"], json!([]));

    let shutdown = session.request("shutdown", Value::Null);
    assert_eq!(shutdown["result"], Value::Null, "{shutdown}");
    assert!(shutdown.get("error").is_none());
    session.notify("exit", Value::Null);
    let status = session.wait();
    assert_eq!(status.code(), Some(0), "{status:?}");
}

#[test]
fn the_shipped_implement_pack_has_no_error_diagnostic() {
    let path = repo().join("workflows/std/implement.star");
    let text = std::fs::read_to_string(&path).expect("read implement.star");
    let mut session = Session::spawn();
    session.initialize();
    let published = session.open(&path, &text);
    assert!(published["diagnostics"].is_array(), "{published}");
    assert!(severities(&published, 1).is_empty(), "{published}");
    session.request("shutdown", Value::Null);
    session.notify("exit", Value::Null);
    assert_eq!(session.wait().code(), Some(0));
}

#[test]
fn requests_before_initialize_are_refused_and_exit_without_shutdown_fails() {
    let mut session = Session::spawn();
    let early = session.request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": "file:///x.star" }, "position": { "line": 0, "character": 0 } }),
    );
    assert_eq!(early["error"]["code"], -32002, "{early}");
    session.initialize();
    session.notify("exit", Value::Null);
    assert_eq!(session.wait().code(), Some(1));
}

#[test]
fn an_oversized_or_malformed_message_is_refused_and_the_session_continues() {
    let mut session = Session::spawn();
    session.initialize();

    // A Content-Length past the cap is streamed to a sink, not allocated.
    let huge = 64 * 1024 * 1024;
    session.send_raw(format!("Content-Length: {huge}\r\n\r\n").as_bytes());
    let chunk = vec![b' '; 1024 * 1024];
    for _ in 0..huge / chunk.len() {
        session.send_raw(&chunk);
    }
    let refused = session.next();
    assert_eq!(refused["error"]["code"], -32600, "{refused}");

    session.send_raw(b"Content-Length: 5\r\n\r\n{nope");
    let refused = session.next();
    assert_eq!(refused["error"]["code"], -32700, "{refused}");

    let unknown = session.request("workspace/symbol", json!({ "query": "" }));
    assert_eq!(unknown["error"]["code"], -32601, "{unknown}");

    let shutdown = session.request("shutdown", Value::Null);
    assert_eq!(shutdown["result"], Value::Null);
    session.notify("exit", Value::Null);
    assert_eq!(session.wait().code(), Some(0));
}

#[test]
fn input_without_a_content_length_header_ends_the_server_with_failure() {
    let mut session = Session::spawn();
    session.send_raw(b"Content-Type: application/json\r\n\r\n{}");
    let status = session.wait();
    assert_eq!(status.code(), Some(1));
}
