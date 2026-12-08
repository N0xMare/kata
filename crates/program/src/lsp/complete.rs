//! Hover and completion: where the cursor is (which call, which keyword, which
//! slot, inside a string or not), and what kata's authorities offer there.

use std::fmt::Write as _;

use super::symbols::{Helper, Helpers, STDLIB_MODULE, SymbolIndex, builtin_signature};
use super::text::{LineIndex, is_ident_char};
use super::{CompletionItem, CompletionItemKind, Hover, MarkupContent, Position, Range, TextEdit};
use crate::dsl::catalog::DslParamKind;

/// One open bracket at the cursor.
#[derive(Debug, Default)]
struct Frame {
    open: u8,
    /// For `(`: the name called.
    callee: Option<String>,
    /// The keyword of the argument being written (`name = ..`).
    kwarg: Option<String>,
    /// How many positional arguments precede the one being written.
    positional: usize,
    /// The keywords already given.
    used: Vec<String>,
}

/// The token before the cursor.
#[derive(Debug, PartialEq, Eq)]
enum Last {
    Start,
    Ident(String),
    Assign,
    Comma,
    Open,
    Other,
}

/// What a lexical scan up to the cursor found.
#[derive(Debug)]
struct Scan {
    frames: Vec<Frame>,
    last: Last,
    in_string: bool,
    in_comment: bool,
}

/// Scan `src` (the document up to the cursor): brackets with their callees and
/// keywords, strings and comments.
fn scan(src: &str) -> Scan {
    let bytes = src.as_bytes();
    let mut frames: Vec<Frame> = Vec::new();
    let mut last = Last::Start;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'#' => match src[i..].find('\n') {
                Some(end) => i += end,
                None => {
                    return Scan {
                        frames,
                        last,
                        in_string: false,
                        in_comment: true,
                    };
                }
            },
            b'"' | b'\'' => {
                let triple = bytes[i..].starts_with(&[c, c, c]);
                let mut j = i + if triple { 3 } else { 1 };
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if triple {
                        if bytes[j..].starts_with(&[c, c, c]) {
                            j += 3;
                            closed = true;
                            break;
                        }
                    } else if bytes[j] == c {
                        j += 1;
                        closed = true;
                        break;
                    } else if bytes[j] == b'\n' {
                        break;
                    }
                    j += 1;
                }
                if !closed && j >= bytes.len() {
                    return Scan {
                        frames,
                        last,
                        in_string: true,
                        in_comment: false,
                    };
                }
                last = Last::Other;
                i = j;
                continue;
            }
            b'(' => {
                let callee = match &last {
                    Last::Ident(name) => Some(name.clone()),
                    _ => None,
                };
                frames.push(Frame {
                    open: c,
                    callee,
                    ..Frame::default()
                });
                last = Last::Open;
            }
            b'[' | b'{' => {
                frames.push(Frame {
                    open: c,
                    ..Frame::default()
                });
                last = Last::Open;
            }
            b')' | b']' | b'}' => {
                frames.pop();
                last = Last::Other;
            }
            b',' => {
                if let Some(frame) = frames.last_mut()
                    && frame.kwarg.take().is_none()
                {
                    frame.positional += 1;
                }
                last = Last::Comma;
            }
            b'=' => {
                let compound = i > 0 && b"!<>=+-*/%&|^".contains(&bytes[i - 1]);
                if bytes.get(i + 1) == Some(&b'=') {
                    i += 2;
                    last = Last::Other;
                    continue;
                }
                match (&last, frames.last_mut()) {
                    (Last::Ident(name), Some(frame)) if !compound && frame.open == b'(' => {
                        frame.kwarg = Some(name.clone());
                        frame.used.push(name.clone());
                        last = Last::Assign;
                    }
                    _ => last = Last::Other,
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let end = src[i..]
                    .find(|ch: char| !is_ident_char(ch))
                    .map_or(src.len(), |e| i + e);
                last = Last::Ident(src[i..end].to_owned());
                i = end;
                continue;
            }
            c if c.is_ascii_whitespace() => {}
            _ => last = Last::Other,
        }
        i += 1;
    }
    Scan {
        frames,
        last,
        in_string: false,
        in_comment: false,
    }
}

/// The call whose argument slot the cursor is in — passing through list
/// literals, so `kinds = ["a", |` is still `kinds` — and the keyword that slot
/// is: the written keyword, else the name of the positional parameter.
fn value_slot(
    symbols: &SymbolIndex,
    helpers: &Helpers,
    frames: &[Frame],
) -> Option<(String, String)> {
    let frame = frames.iter().rev().find(|f| f.open != b'[')?;
    if frame.open != b'(' {
        return None;
    }
    let callee = frame.callee.clone()?;
    if let Some(kwarg) = &frame.kwarg {
        return Some((callee, kwarg.clone()));
    }
    let positional = if let Some(builtin) = symbols.builtin(&callee) {
        builtin
            .params
            .iter()
            .filter(|p| {
                matches!(
                    p.kind,
                    DslParamKind::PositionalOnly | DslParamKind::PositionalOrNamed
                )
            })
            .nth(frame.positional)
            .map(|p| p.name.clone())
    } else {
        helpers
            .get(&callee)?
            .def
            .params
            .iter()
            .filter(|p| p.sigil.is_empty())
            .nth(frame.positional)
            .map(|p| p.name.clone())
    };
    Some((callee, positional?))
}

/// The closed values of `callee`'s keyword `kwarg`: the builtin's catalog
/// values, or a helper's own, plus the catalog domain of the stage keyword of
/// that name a helper forwards it to.
fn slot_values(symbols: &SymbolIndex, helpers: &Helpers, callee: &str, kwarg: &str) -> Vec<String> {
    if symbols.builtin(callee).is_some() {
        return symbols.values(callee, kwarg);
    }
    let Some(helper) = helpers.get(callee) else {
        return Vec::new();
    };
    let Some(param) = helper.param(kwarg) else {
        return Vec::new();
    };
    let mut values = param.values.clone();
    for value in symbols.values("stage", kwarg) {
        if !values.contains(&value) {
            values.push(value);
        }
    }
    values
}

pub(super) fn completion(
    symbols: &SymbolIndex,
    helpers: &Helpers,
    text: &str,
    position: Position,
) -> Vec<CompletionItem> {
    let index = LineIndex::new(text);
    let offset = index.offset(position);
    let word_start = text[..offset].trim_end_matches(is_ident_char).len();
    let scan = scan(&text[..word_start]);
    if scan.in_comment {
        return Vec::new();
    }
    if scan.in_string {
        return value_slot(symbols, helpers, &scan.frames)
            .map(|(callee, kwarg)| {
                value_items(&slot_values(symbols, helpers, &callee, &kwarg), false)
            })
            .unwrap_or_default();
    }
    let mut items = Vec::new();
    if let Some(frame) = scan.frames.last()
        && frame.open == b'('
        && let Some(callee) = &frame.callee
    {
        match (&scan.last, &frame.kwarg) {
            (Last::Assign, Some(kwarg)) => {
                items.extend(value_items(
                    &slot_values(symbols, helpers, callee, kwarg),
                    true,
                ));
            }
            (Last::Open | Last::Comma, _) => {
                items.extend(kwarg_items(symbols, helpers, frame, callee));
            }
            _ => {}
        }
    }
    items.extend(expression_items(symbols, helpers, &index));
    items
}

fn value_items(values: &[String], quoted: bool) -> Vec<CompletionItem> {
    values
        .iter()
        .enumerate()
        .map(|(rank, value)| CompletionItem {
            label: value.clone(),
            kind: CompletionItemKind::EnumMember,
            detail: None,
            documentation: None,
            insert_text: if quoted {
                format!("\"{value}\"")
            } else {
                value.clone()
            },
            sort_text: format!("0_{rank:03}"),
            additional_text_edits: Vec::new(),
        })
        .collect()
}

fn kwarg_items(
    symbols: &SymbolIndex,
    helpers: &Helpers,
    frame: &Frame,
    callee: &str,
) -> Vec<CompletionItem> {
    let item = |name: &str, detail: String, doc: Option<String>| CompletionItem {
        label: name.to_owned(),
        kind: CompletionItemKind::Property,
        detail: Some(detail),
        documentation: doc.map(MarkupContent::markdown),
        insert_text: format!("{name} = "),
        sort_text: format!("0_{name}"),
        additional_text_edits: Vec::new(),
    };
    let unused = |name: &str| !frame.used.iter().any(|u| u == name);
    if let Some(builtin) = symbols.builtin(callee) {
        return builtin
            .params
            .iter()
            .filter(|p| {
                matches!(
                    p.kind,
                    DslParamKind::PositionalOrNamed | DslParamKind::NamedOnly
                )
            })
            .filter(|p| unused(&p.name))
            .map(|p| {
                let detail = match &p.default {
                    Some(default) => format!("{}: {} = {default}", p.name, p.r#type),
                    None => format!("{}: {}", p.name, p.r#type),
                };
                item(&p.name, detail, Some(symbols.param_markdown(builtin, p)))
            })
            .collect();
    }
    let Some(helper) = helpers.get(callee) else {
        return Vec::new();
    };
    helper
        .def
        .params
        .iter()
        .filter(|p| p.sigil.is_empty() && unused(&p.name))
        .map(|p| {
            let detail = match &p.default {
                Some(default) => format!("{} = {default}", p.name),
                None => p.name.clone(),
            };
            item(&p.name, detail, None)
        })
        .collect()
}

/// Every builtin, then every helper; an unloaded standard-library helper
/// carries the `load(..)` it needs.
fn expression_items(
    symbols: &SymbolIndex,
    helpers: &Helpers,
    index: &LineIndex<'_>,
) -> Vec<CompletionItem> {
    let mut items: Vec<CompletionItem> = symbols
        .builtins()
        .iter()
        .map(|b| CompletionItem {
            label: b.name.clone(),
            kind: CompletionItemKind::Function,
            detail: Some(builtin_signature(b)),
            documentation: Some(MarkupContent::markdown(symbols.builtin_markdown(b))),
            insert_text: b.name.clone(),
            sort_text: format!("1_{}", b.name),
            additional_text_edits: Vec::new(),
        })
        .collect();
    let load_at = load_insertion_point(index);
    for (name, helper) in &helpers.by_name {
        items.push(helper_item(name, helper, load_at));
    }
    items
}

fn helper_item(name: &str, helper: &Helper, load_at: Position) -> CompletionItem {
    let additional_text_edits = if helper.loaded {
        Vec::new()
    } else {
        vec![TextEdit {
            range: Range {
                start: load_at,
                end: load_at,
            },
            new_text: format!("load(\"{STDLIB_MODULE}\", \"{name}\")\n"),
        }]
    };
    CompletionItem {
        label: name.to_owned(),
        kind: CompletionItemKind::Function,
        detail: Some(format!("{} — {}", helper.signature(), helper.module)),
        documentation: Some(MarkupContent::markdown(helper.markdown())),
        insert_text: name.to_owned(),
        sort_text: format!("{}_{name}", if helper.loaded { 1 } else { 2 }),
        additional_text_edits,
    }
}

/// Where a new `load(..)` goes: before the first line that is neither blank
/// nor a comment.
fn load_insertion_point(index: &LineIndex<'_>) -> Position {
    let line = (0..index.line_count())
        .find(|&l| {
            let t = index.line(l).trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .unwrap_or(0);
    Position {
        line: u32::try_from(line).unwrap_or(0),
        character: 0,
    }
}

pub(super) fn hover(
    symbols: &SymbolIndex,
    helpers: &Helpers,
    text: &str,
    position: Position,
) -> Option<Hover> {
    let index = LineIndex::new(text);
    let offset = index.offset(position);
    let start = text[..offset].trim_end_matches(is_ident_char).len();
    let end = text[offset..]
        .find(|c: char| !is_ident_char(c))
        .map_or(text.len(), |e| offset + e);
    let word = &text[start..end];
    if word.is_empty()
        || word.starts_with(|c: char| c.is_ascii_digit())
        || text[..start].ends_with('.')
    {
        return None;
    }
    let scan = scan(&text[..start]);
    if scan.in_string || scan.in_comment {
        return None;
    }
    let range = Range {
        start: index.position_of_offset(start),
        end: index.position_of_offset(end),
    };
    let after = text[end..].trim_start_matches([' ', '\t']);
    let is_kwarg = after.starts_with('=') && !after.starts_with("==");
    let markdown = if is_kwarg {
        let frame = scan.frames.last().filter(|f| f.open == b'(')?;
        let callee = frame.callee.as_deref()?;
        if let Some(builtin) = symbols.builtin(callee) {
            let param = builtin.params.iter().find(|p| p.name == word)?;
            symbols.param_markdown(builtin, param)
        } else {
            let helper = helpers.get(callee)?;
            let param = helper.param(word)?;
            let mut md = format!("```python\n{callee}({}", param.name);
            if let Some(default) = &param.default {
                let _ = write!(md, " = {default}");
            }
            md.push_str(")\n```\n");
            if !param.values.is_empty() {
                let values: Vec<String> =
                    param.values.iter().map(|v| format!("`\"{v}\"`")).collect();
                let _ = write!(md, "\nOne of {}\n", values.join(" | "));
            }
            let _ = write!(
                md,
                "
*Parameter of `{callee}` from `{}`*",
                helper.module
            );
            md
        }
    } else if let Some(builtin) = symbols.builtin(word) {
        symbols.builtin_markdown(builtin)
    } else {
        helpers.get(word)?.markdown()
    };
    Some(Hover {
        contents: MarkupContent::markdown(markdown),
        range,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_tracks_callee_keyword_and_strings() {
        let s = scan("x = stage(id = \"a\", capture = \"str");
        assert!(s.in_string);
        let frame = s.frames.last().expect("frame");
        assert_eq!(frame.callee.as_deref(), Some("stage"));
        assert_eq!(frame.kwarg.as_deref(), Some("capture"));
        assert_eq!(frame.used, ["id", "capture"]);

        let s = scan("c = contract(\"n\", {\"f\": field(");
        assert!(!s.in_string);
        assert_eq!(s.last, Last::Open);
        assert_eq!(
            s.frames.last().and_then(|f| f.callee.as_deref()),
            Some("field")
        );

        let s = scan("x = 1 # stage(");
        assert!(s.in_comment);

        let s = scan("loop(body = a, bounds = [time_bound(1)], gate = b, ");
        let frame = s.frames.last().expect("frame");
        assert_eq!(frame.callee.as_deref(), Some("loop"));
        assert_eq!(frame.kwarg, None);
        assert_eq!(s.last, Last::Comma);

        let s = scan("if a == b and c <= d:\n    stage(");
        assert_eq!(s.frames.last().map(|f| f.used.len()), Some(0));
    }
}
