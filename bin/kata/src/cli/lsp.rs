//! `kata lsp`: a Language Server Protocol server for kata workflow packs over
//! stdio — JSON-RPC 2.0 framed by `Content-Length` headers.
//!
//! The analysis is `kata_program::lsp`; this module is only the transport and
//! the document store. Stdout carries protocol frames and nothing else; every
//! log line goes to stderr.
//!
//! Text sync is FULL: every `didChange` carries the whole buffer, which is
//! recompiled and its diagnostics republished.

use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use kata_program::library::WorkflowLibrary;
use kata_program::lsp::{Analyzer, Position};
use serde_json::{Value, json};

/// The largest message body the server reads. A larger `Content-Length` is
/// discarded unread into memory (streamed to a sink), so a hostile or broken
/// header cannot make the server allocate it.
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// The longest header line accepted.
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_NOT_INITIALIZED: i64 = -32002;

/// Serve the protocol on stdin/stdout until `exit` or end of input. The
/// process exit status the protocol prescribes: success after `shutdown`
/// then `exit`, failure otherwise.
pub fn serve_stdio() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let analyzer = Analyzer::new(WorkflowLibrary::default_roots().roots().to_vec());
    let mut server = Server::new(analyzer, stdout.lock());
    let clean = server.run(&mut stdin.lock())?;
    if clean {
        Ok(())
    } else {
        bail!("kata lsp: input ended or `exit` arrived before `shutdown`")
    }
}

/// One frame read off the input.
enum Frame {
    Body(Vec<u8>),
    /// A body over [`MAX_MESSAGE_BYTES`], discarded.
    Oversized(usize),
    Eof,
}

/// Read one `Content-Length`-framed message.
fn read_frame(input: &mut impl BufRead) -> Result<Frame> {
    let mut length: Option<usize> = None;
    let mut saw_header = false;
    loop {
        let mut line = Vec::new();
        let read = input
            .by_ref()
            .take(MAX_HEADER_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .context("reading an LSP header line")?;
        if read == 0 {
            if saw_header {
                bail!("input ended inside an LSP header block");
            }
            return Ok(Frame::Eof);
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            bail!("LSP header line exceeds {MAX_HEADER_LINE_BYTES} bytes");
        }
        let line = String::from_utf8(line).context("LSP header is not UTF-8")?;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            if !saw_header {
                // Tolerate a stray blank line between frames.
                continue;
            }
            break;
        }
        saw_header = true;
        let Some((name, value)) = line.split_once(':') else {
            bail!("malformed LSP header line {line:?}");
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            length = Some(
                value
                    .parse()
                    .with_context(|| format!("invalid Content-Length {value:?}"))?,
            );
        }
    }
    let Some(length) = length else {
        bail!("LSP header block has no Content-Length");
    };
    if length > MAX_MESSAGE_BYTES {
        let discarded = io::copy(&mut input.by_ref().take(length as u64), &mut io::sink())
            .context("discarding an oversized LSP message")?;
        if discarded < length as u64 {
            bail!("input ended inside an oversized LSP message");
        }
        return Ok(Frame::Oversized(length));
    }
    let mut body = vec![0; length];
    input
        .read_exact(&mut body)
        .context("input ended inside an LSP message body")?;
    Ok(Frame::Body(body))
}

/// Write one framed message.
fn write_frame(out: &mut impl Write, message: &Value) -> Result<()> {
    let body = serde_json::to_vec(message).context("serializing an LSP message")?;
    write!(out, "Content-Length: {}\r\n\r\n", body.len())?;
    out.write_all(&body)?;
    out.flush().context("flushing stdout")?;
    Ok(())
}

struct Document {
    text: String,
    version: Option<i64>,
}

#[derive(PartialEq, Eq)]
enum State {
    Uninitialized,
    Running,
    ShutDown,
}

struct Server<W: Write> {
    analyzer: Analyzer,
    out: W,
    state: State,
    documents: HashMap<String, Document>,
}

impl<W: Write> Server<W> {
    fn new(analyzer: Analyzer, out: W) -> Self {
        Self {
            analyzer,
            out,
            state: State::Uninitialized,
            documents: HashMap::new(),
        }
    }

    /// Serve until `exit` or end of input; `true` when `exit` followed
    /// `shutdown`.
    fn run(&mut self, input: &mut impl BufRead) -> Result<bool> {
        loop {
            let body = match read_frame(input)? {
                Frame::Eof => return Ok(false),
                Frame::Oversized(length) => {
                    eprintln!(
                        "kata lsp: discarded a {length}-byte message (limit {MAX_MESSAGE_BYTES})"
                    );
                    self.respond_error(
                        &Value::Null,
                        INVALID_REQUEST,
                        &format!("message of {length} bytes exceeds {MAX_MESSAGE_BYTES}"),
                    )?;
                    continue;
                }
                Frame::Body(body) => body,
            };
            let message: Value = match serde_json::from_slice(&body) {
                Ok(message) => message,
                Err(err) => {
                    self.respond_error(&Value::Null, PARSE_ERROR, &format!("invalid JSON: {err}"))?;
                    continue;
                }
            };
            let Some(method) = message.get("method").and_then(Value::as_str) else {
                // A response to a server request; the server sends none.
                continue;
            };
            if method == "exit" {
                return Ok(self.state == State::ShutDown);
            }
            let params = message.get("params").cloned().unwrap_or(Value::Null);
            match message.get("id") {
                Some(id) => self.request(id, method, &params)?,
                None => self.notification(method, &params)?,
            }
        }
    }

    fn request(&mut self, id: &Value, method: &str, params: &Value) -> Result<()> {
        match (&self.state, method) {
            (State::Uninitialized, "initialize") => {
                self.state = State::Running;
                return self.respond(id, initialize_result());
            }
            (State::Uninitialized, _) => {
                return self.respond_error(id, SERVER_NOT_INITIALIZED, "server not initialized");
            }
            (State::ShutDown, _) => {
                return self.respond_error(id, INVALID_REQUEST, "server is shut down");
            }
            (State::Running, _) => {}
        }
        match method {
            "initialize" => self.respond_error(id, INVALID_REQUEST, "already initialized"),
            "shutdown" => {
                self.state = State::ShutDown;
                self.respond(id, Value::Null)
            }
            "textDocument/hover" => match self.locate(params) {
                Some((path, text, position)) => {
                    let hover = self.analyzer.hover(path.as_deref(), text, position);
                    let result = serde_json::to_value(hover)?;
                    self.respond(id, result)
                }
                None => self.respond_error(id, INVALID_PARAMS, "unknown document or position"),
            },
            "textDocument/completion" => match self.locate(params) {
                Some((path, text, position)) => {
                    let items = self.analyzer.completion(path.as_deref(), text, position);
                    let result = json!({ "isIncomplete": false, "items": items });
                    self.respond(id, result)
                }
                None => self.respond_error(id, INVALID_PARAMS, "unknown document or position"),
            },
            _ => self.respond_error(
                id,
                METHOD_NOT_FOUND,
                &format!("unsupported method {method}"),
            ),
        }
    }

    fn notification(&mut self, method: &str, params: &Value) -> Result<()> {
        if self.state != State::Running {
            return Ok(());
        }
        let uri = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = params
            .pointer("/textDocument/version")
            .and_then(Value::as_i64);
        match (method, uri) {
            ("textDocument/didOpen", Some(uri)) => {
                let Some(text) = params.pointer("/textDocument/text").and_then(Value::as_str)
                else {
                    return Ok(());
                };
                self.store(uri, text.to_owned(), version)
            }
            ("textDocument/didChange", Some(uri)) => {
                // Full sync: the last change carries the whole buffer.
                let Some(text) = params
                    .get("contentChanges")
                    .and_then(Value::as_array)
                    .and_then(|changes| changes.last())
                    .and_then(|change| change.get("text"))
                    .and_then(Value::as_str)
                else {
                    return Ok(());
                };
                self.store(uri, text.to_owned(), version)
            }
            ("textDocument/didSave", Some(uri)) => {
                if let Some(text) = params.get("text").and_then(Value::as_str) {
                    let version = self.documents.get(&uri).and_then(|d| d.version);
                    return self.store(uri, text.to_owned(), version);
                }
                if self.documents.contains_key(&uri) {
                    self.publish(&uri)?;
                }
                Ok(())
            }
            ("textDocument/didClose", Some(uri)) => {
                self.documents.remove(&uri);
                self.notify(
                    "textDocument/publishDiagnostics",
                    json!({ "uri": uri, "diagnostics": [] }),
                )
            }
            _ => Ok(()),
        }
    }

    fn store(&mut self, uri: String, text: String, version: Option<i64>) -> Result<()> {
        self.documents
            .insert(uri.clone(), Document { text, version });
        self.publish(&uri)
    }

    fn publish(&mut self, uri: &str) -> Result<()> {
        let Some(document) = self.documents.get(uri) else {
            return Ok(());
        };
        let path = path_of_uri(uri);
        let diagnostics = self.analyzer.diagnostics(path.as_deref(), &document.text);
        let mut params = json!({ "uri": uri, "diagnostics": diagnostics });
        if let Some(version) = document.version {
            params["version"] = json!(version);
        }
        self.notify("textDocument/publishDiagnostics", params)
    }

    /// The document and position a hover/completion request names.
    fn locate(&self, params: &Value) -> Option<(Option<PathBuf>, &str, Position)> {
        let uri = params.pointer("/textDocument/uri")?.as_str()?;
        let position: Position = serde_json::from_value(params.get("position")?.clone()).ok()?;
        let document = self.documents.get(uri)?;
        Some((path_of_uri(uri), document.text.as_str(), position))
    }

    fn respond(&mut self, id: &Value, result: Value) -> Result<()> {
        write_frame(
            &mut self.out,
            &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        )
    }

    fn respond_error(&mut self, id: &Value, code: i64, message: &str) -> Result<()> {
        write_frame(
            &mut self.out,
            &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
        )
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        write_frame(
            &mut self.out,
            &json!({ "jsonrpc": "2.0", "method": method, "params": params }),
        )
    }
}

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "positionEncoding": "utf-16",
            "textDocumentSync": {
                "openClose": true,
                "change": 1,
                "save": { "includeText": true },
            },
            "hoverProvider": true,
            "completionProvider": {
                "triggerCharacters": ["(", ",", "\"", "="],
                "resolveProvider": false,
            },
        },
        "serverInfo": { "name": "kata-lsp", "version": env!("CARGO_PKG_VERSION") },
    })
}

/// The local path of a `file://` URI (percent-decoded), `None` for any other
/// scheme or a URI that does not decode to UTF-8.
fn path_of_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // `file:///abs` (empty authority) or `file://localhost/abs`.
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path.starts_with('/') {
        return None;
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = path
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            decoded.push(byte);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(decoded).ok().map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(body: &str) -> Vec<u8> {
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn read_frame_reads_bodies_and_discards_an_oversized_one_without_buffering_it() {
        let mut input = framed("{\"a\":1}");
        input.extend(format!("Content-Length: {}\r\n\r\n", MAX_MESSAGE_BYTES + 1).as_bytes());
        input.extend(std::iter::repeat_n(b'x', MAX_MESSAGE_BYTES + 1));
        input.extend(framed("{}"));
        let mut reader = io::Cursor::new(input);
        assert!(matches!(read_frame(&mut reader).unwrap(), Frame::Body(b) if b == b"{\"a\":1}"));
        assert!(matches!(
            read_frame(&mut reader).unwrap(),
            Frame::Oversized(n) if n == MAX_MESSAGE_BYTES + 1
        ));
        assert!(matches!(read_frame(&mut reader).unwrap(), Frame::Body(b) if b == b"{}"));
        assert!(matches!(read_frame(&mut reader).unwrap(), Frame::Eof));
    }

    #[test]
    fn read_frame_refuses_a_header_block_without_content_length_and_a_short_body() {
        let mut reader = io::Cursor::new(b"Content-Type: x\r\n\r\n{}".to_vec());
        assert!(read_frame(&mut reader).is_err());
        let mut reader = io::Cursor::new(b"Content-Length: 10\r\n\r\n{}".to_vec());
        assert!(read_frame(&mut reader).is_err());
        let mut reader = io::Cursor::new(b"Content-Length: nope\r\n\r\n".to_vec());
        assert!(read_frame(&mut reader).is_err());
    }

    #[test]
    fn path_of_uri_decodes_file_uris_only() {
        assert_eq!(
            path_of_uri("file:///tmp/a%20b/x.star"),
            Some(PathBuf::from("/tmp/a b/x.star"))
        );
        assert_eq!(
            path_of_uri("file://localhost/x.star"),
            Some(PathBuf::from("/x.star"))
        );
        assert_eq!(path_of_uri("untitled:Untitled-1"), None);
    }
}
