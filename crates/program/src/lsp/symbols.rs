//! The documented symbols of a pack: kata's builtins from the DSL catalog, and
//! the helpers a pack `load(..)`s (or may load from the standard library) from
//! the `def`s of the modules that define them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use super::text::is_ident_char;
use crate::dsl::catalog::{
    DslBuiltin, DslCatalog, DslEnumDomain, DslParam, DslParamKind, dsl_catalog,
};
use crate::dsl::schema::Primitive;

/// The standard-library helper module every library root set carries.
pub(super) const STDLIB_MODULE: &str = "kata/std.star";

/// A loaded module larger than this is not read for documentation.
const MAX_MODULE_BYTES: u64 = 1 << 20;

/// Every primitive type spelling `field(..)` / `list_of(..)` accept, read off
/// the DSL's own parse: the exhaustive match below fails to compile when a
/// primitive is added, and the unit test pins each spelling to
/// `Primitive::parse`.
pub(super) fn primitive_spellings() -> Vec<&'static str> {
    const ALL: [Primitive; 5] = [
        Primitive::String,
        Primitive::Number,
        Primitive::Integer,
        Primitive::Boolean,
        Primitive::Null,
    ];
    ALL.iter()
        .map(|primitive| match primitive {
            Primitive::String => "string",
            Primitive::Number => "number",
            Primitive::Integer => "integer",
            Primitive::Boolean => "bool",
            Primitive::Null => "null",
        })
        .collect()
}

/// The builtin parameters whose value is a contract TYPE: `field(ty)` and
/// `list_of(element)`.
const TYPE_PARAMS: [&str; 2] = ["ty", "element"];

pub(super) struct SymbolIndex {
    catalog: DslCatalog,
}

impl SymbolIndex {
    pub(super) fn new() -> Self {
        Self {
            catalog: dsl_catalog(),
        }
    }

    pub(super) fn builtins(&self) -> &[DslBuiltin] {
        &self.catalog.builtins
    }

    pub(super) fn builtin(&self, name: &str) -> Option<&DslBuiltin> {
        self.catalog.builtins.iter().find(|b| b.name == name)
    }

    /// The closed values of keyword `kwarg` of `callee`: the catalog's enum
    /// domain for it (`<callee>_<kwarg>`, else `<kwarg>`; the `memory_*`
    /// builtins' `kind(s)`/`status(es)` read the memory object domains), or
    /// the primitive type spellings for a contract-type parameter.
    pub(super) fn values(&self, callee: &str, kwarg: &str) -> Vec<String> {
        if TYPE_PARAMS.contains(&kwarg) && self.builtin(callee).is_some() {
            return primitive_spellings()
                .into_iter()
                .map(str::to_owned)
                .collect();
        }
        self.domain(callee, kwarg)
            .map(|d| d.values.clone())
            .unwrap_or_default()
    }

    fn domain(&self, callee: &str, kwarg: &str) -> Option<&DslEnumDomain> {
        let find = |name: &str| self.catalog.enum_domains.iter().find(|d| d.name == name);
        let memory = match kwarg {
            "kind" | "kinds" => Some("memory_object_kind"),
            "status" | "statuses" => Some("memory_object_status"),
            _ => None,
        }
        .filter(|_| callee.starts_with("memory_"));
        find(&format!("{callee}_{kwarg}"))
            .or_else(|| find(kwarg))
            .or_else(|| memory.and_then(find))
    }
}

/// The helpers `text` loads, by local name, plus every standard-library helper
/// it does not (marked unloaded).
pub(super) fn helpers_for(text: &str, roots: &[PathBuf]) -> Helpers {
    let mut by_name = BTreeMap::new();
    for load in scan_loads(text) {
        let Some(source) = read_module(&load.module, roots) else {
            continue;
        };
        let defs = scan_defs(&source);
        for (local, their) in &load.symbols {
            if let Some(def) = defs.iter().find(|d| d.name == *their) {
                by_name.insert(
                    local.clone(),
                    Helper {
                        def: def.clone(),
                        module: load.module.clone(),
                        loaded: true,
                    },
                );
            }
        }
    }
    if let Some(source) = read_module(STDLIB_MODULE, roots) {
        for def in scan_defs(&source) {
            by_name.entry(def.name.clone()).or_insert_with(|| Helper {
                def,
                module: STDLIB_MODULE.to_owned(),
                loaded: false,
            });
        }
    }
    Helpers { by_name }
}

impl SymbolIndex {
    /// Markdown for a builtin: signature, docstring, parameters, and the
    /// closed values of each parameter that has them.
    pub(super) fn builtin_markdown(&self, builtin: &DslBuiltin) -> String {
        let mut out = format!("```python\n{}\n```\n", builtin_signature(builtin));
        if !builtin.summary.is_empty() {
            let _ = write!(out, "\n{}\n", builtin.summary);
        }
        if let Some(details) = &builtin.details {
            let _ = write!(out, "\n{details}\n");
        }
        let params: Vec<&DslParam> = builtin.params.iter().collect();
        if !params.is_empty() {
            out.push_str("\n**Parameters**\n\n");
            for param in params {
                let _ = writeln!(out, "- {}", self.param_line(&builtin.name, param));
            }
        }
        let _ = write!(
            out,
            "\n*kata DSL builtin (`kata workflows schema`, family `{}`)*",
            match builtin.family {
                crate::dsl::catalog::DslFamily::Graph => "graph",
                crate::dsl::catalog::DslFamily::Contract => "contract",
            }
        );
        out
    }

    /// Markdown for one keyword of a builtin.
    pub(super) fn param_markdown(&self, builtin: &DslBuiltin, param: &DslParam) -> String {
        format!(
            "```python\n{}({}: {})\n```\n\n{}",
            builtin.name,
            param.name,
            param.r#type,
            self.param_line(&builtin.name, param)
        )
    }

    fn param_line(&self, callee: &str, param: &DslParam) -> String {
        let mut line = format!("`{}{}`: `{}`", sigil(param.kind), param.name, param.r#type);
        if param.required {
            line.push_str(" (required)");
        } else if let Some(default) = &param.default {
            let _ = write!(line, " = `{default}`");
        }
        if let Some(doc) = &param.doc {
            let _ = write!(line, " — {doc}");
        }
        let values = self.values(callee, &param.name);
        if !values.is_empty() {
            let _ = write!(line, " — one of {}", backticked(&values));
        }
        line
    }
}

fn sigil(kind: DslParamKind) -> &'static str {
    match kind {
        DslParamKind::Args => "*",
        DslParamKind::Kwargs => "**",
        DslParamKind::PositionalOnly
        | DslParamKind::PositionalOrNamed
        | DslParamKind::NamedOnly => "",
    }
}

pub(super) fn builtin_signature(builtin: &DslBuiltin) -> String {
    let params: Vec<String> = builtin
        .params
        .iter()
        .map(|p| {
            let mut s = format!("{}{}: {}", sigil(p.kind), p.name, p.r#type);
            if let Some(default) = &p.default {
                let _ = write!(s, " = {default}");
            }
            s
        })
        .collect();
    format!(
        "{}({}) -> {}",
        builtin.name,
        params.join(", "),
        builtin.returns
    )
}

fn backticked(values: &[String]) -> String {
    values
        .iter()
        .map(|v| format!("`\"{v}\"`"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The helpers visible to one document.
pub(super) struct Helpers {
    pub(super) by_name: BTreeMap<String, Helper>,
}

impl Helpers {
    pub(super) fn get(&self, name: &str) -> Option<&Helper> {
        self.by_name.get(name)
    }
}

/// A helper `def` and the module it comes from.
pub(super) struct Helper {
    pub(super) def: HelperDef,
    /// The `load(..)` path of its module.
    pub(super) module: String,
    /// Whether the document loads it (an unloaded one is a standard-library
    /// helper offered with its `load(..)`).
    pub(super) loaded: bool,
}

impl Helper {
    pub(super) fn signature(&self) -> String {
        let params: Vec<String> = self
            .def
            .params
            .iter()
            .map(|p| match &p.default {
                Some(default) => format!("{}{} = {default}", p.sigil, p.name),
                None => format!("{}{}", p.sigil, p.name),
            })
            .collect();
        format!("{}({})", self.def.name, params.join(", "))
    }

    pub(super) fn markdown(&self) -> String {
        let mut out = format!("```python\ndef {}\n```\n", self.signature());
        if !self.def.doc.is_empty() {
            let _ = write!(out, "\n{}\n", self.def.doc);
        }
        let hinted: Vec<&HelperParam> = self
            .def
            .params
            .iter()
            .filter(|p| !p.values.is_empty())
            .collect();
        if !hinted.is_empty() {
            out.push_str("\n**Values**\n\n");
            for param in hinted {
                let _ = writeln!(out, "- `{}`: {}", param.name, backticked(&param.values));
            }
        }
        let _ = write!(out, "\n*Defined in `{}`*", self.module);
        if !self.loaded {
            let _ = write!(
                out,
                " — not loaded: `load(\"{}\", \"{}\")`",
                self.module, self.def.name
            );
        }
        out
    }

    pub(super) fn param(&self, name: &str) -> Option<&HelperParam> {
        self.def
            .params
            .iter()
            .find(|p| p.sigil.is_empty() && p.name == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HelperDef {
    pub(super) name: String,
    pub(super) params: Vec<HelperParam>,
    /// The `#` comment block directly above the `def`, and its docstring.
    pub(super) doc: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HelperParam {
    pub(super) name: String,
    /// `""`, `"*"` or `"**"`.
    pub(super) sigil: &'static str,
    /// The default's source text.
    pub(super) default: Option<String>,
    /// The string values the module itself gives this parameter meaning by:
    /// a non-empty string default, and every literal it is compared with
    /// (`name == "v"`) or tested for membership in (`name in ["a", "b"]`).
    pub(super) values: Vec<String>,
}

/// Read the module a `load(..)` names, resolved as the evaluator's loader
/// resolves it: relative, under one of `roots` after canonicalization. The
/// standard library falls back to the copy compiled into this binary.
fn read_module(module: &str, roots: &[PathBuf]) -> Option<String> {
    let requested = Path::new(module);
    if !requested.is_absolute() {
        for root in roots {
            let Ok(root) = std::fs::canonicalize(root) else {
                continue;
            };
            let Ok(target) = std::fs::canonicalize(root.join(requested)) else {
                continue;
            };
            let small = std::fs::metadata(&target)
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_MODULE_BYTES);
            if target.starts_with(&root) && small {
                return std::fs::read_to_string(&target).ok();
            }
        }
    }
    (module == STDLIB_MODULE).then(|| {
        crate::embedded_stdlib::embedded_std_files()
            .iter()
            .find(|(rel, _)| *rel == STDLIB_MODULE)
            .map(|(_, source)| (*source).to_owned())
    })?
}

/// One `load(..)` statement.
#[derive(Debug, PartialEq, Eq)]
struct Load {
    module: String,
    /// `(local name, name in the module)`.
    symbols: Vec<(String, String)>,
}

/// The `load(..)` statements of a document, read lexically so a buffer with a
/// syntax error further on still resolves what it loads: Starlark allows
/// `load` only as a top-level statement, so each starts a line.
fn scan_loads(text: &str) -> Vec<Load> {
    let mut loads = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let Some(rest) = line.strip_prefix("load") else {
            continue;
        };
        if !rest.trim_start().starts_with('(') {
            continue;
        }
        let open = start + 4 + (rest.len() - rest.trim_start().len());
        let Some(close) = matching_paren(text, open) else {
            continue;
        };
        let mut args = split_top_level(&text[open + 1..close]).into_iter();
        let Some(module) = args.next().and_then(string_literal) else {
            continue;
        };
        let symbols = args
            .filter_map(|arg| {
                if let Some((local, their)) = arg.split_once('=') {
                    return Some((local.trim().to_owned(), string_literal(their)?.to_owned()));
                }
                let name = string_literal(arg)?;
                Some((name.to_owned(), name.to_owned()))
            })
            .collect();
        loads.push(Load {
            module: module.to_owned(),
            symbols,
        });
    }
    loads
}

/// The public top-level `def`s of a module (a `_`-prefixed name is private).
pub(super) fn scan_defs(source: &str) -> Vec<HelperDef> {
    let lines: Vec<&str> = source.lines().collect();
    let mut line_starts = Vec::with_capacity(lines.len());
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        line_starts.push(offset);
        offset += line.len();
    }
    let mut defs = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(rest) = line.strip_prefix("def ") else {
            continue;
        };
        let rest = rest.trim_start();
        let name: String = rest.chars().take_while(|c| is_ident_char(*c)).collect();
        if name.is_empty() || name.starts_with('_') {
            continue;
        }
        let Some(open) = source[line_starts[i]..]
            .find('(')
            .map(|o| line_starts[i] + o)
        else {
            continue;
        };
        let Some(close) = matching_paren(source, open) else {
            continue;
        };
        let params = split_top_level(&source[open + 1..close])
            .into_iter()
            .filter_map(|piece| parse_param(piece, source))
            .collect();
        let header_end = line_starts.partition_point(|&s| s <= close);
        defs.push(HelperDef {
            name,
            params,
            doc: doc_for(&lines, i, header_end),
        });
    }
    defs
}

fn parse_param(piece: &str, module: &str) -> Option<HelperParam> {
    let piece = piece.trim();
    if piece.is_empty() {
        return None;
    }
    let (sigil, rest) = if let Some(r) = piece.strip_prefix("**") {
        ("**", r)
    } else if let Some(r) = piece.strip_prefix('*') {
        ("*", r)
    } else {
        ("", piece)
    };
    let (name, default) = match rest.split_once('=') {
        Some((name, default)) => (name.trim(), Some(default.trim().to_owned())),
        None => (rest.trim(), None),
    };
    if name.is_empty() || !name.chars().all(is_ident_char) {
        return None;
    }
    let mut values = Vec::new();
    if sigil.is_empty() {
        if let Some(value) = default.as_deref().and_then(string_literal)
            && !value.is_empty()
        {
            values.push(value.to_owned());
        }
        for value in compared_literals(module, name) {
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }
    Some(HelperParam {
        name: name.to_owned(),
        sigil,
        default,
        values,
    })
}

/// The content of a one-line `"..."` / `'...'` literal without escapes.
fn string_literal(text: &str) -> Option<&str> {
    let text = text.trim();
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
    (!inner.contains(quote) && !inner.contains('\\')).then_some(inner)
}

/// The literals `module` compares the identifier `name` with: `name == "v"`,
/// `name in ["a", "b"]`, `name not in ["a", "b"]`.
fn compared_literals(module: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in module.match_indices(name) {
        let before_ok = module[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c) && c != '.');
        let after = &module[at + name.len()..];
        if !before_ok || after.chars().next().is_some_and(is_ident_char) {
            continue;
        }
        let after = after.trim_start();
        if let Some(rhs) = after.strip_prefix("==") {
            let rhs = rhs.trim_start();
            if let Some(literal) = leading_literal(rhs) {
                out.push(literal.to_owned());
            }
            continue;
        }
        let list = after
            .strip_prefix("not in")
            .or_else(|| after.strip_prefix("in"))
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('['))
            .and_then(|r| r.split_once(']'))
            .map(|(items, _)| items);
        if let Some(items) = list {
            let literals: Option<Vec<&str>> = items
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(string_literal)
                .collect();
            out.extend(literals.into_iter().flatten().map(str::to_owned));
        }
    }
    out
}

/// The string literal `text` begins with.
fn leading_literal(text: &str) -> Option<&str> {
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let end = text[1..].find(quote)? + 1;
    string_literal(&text[..=end])
}

/// The byte offset of the `)` closing the `(` at `open`, skipping strings and
/// nested brackets.
fn matching_paren(source: &str, open: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a parameter list on its top-level commas.
fn split_top_level(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut pieces = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'#' => {
                // A comment inside the list runs to its line's end.
                let end = text[i..].find('\n').map_or(text.len(), |e| i + e);
                pieces.push(&text[start..i]);
                start = end;
                i = end;
                continue;
            }
            b',' if depth == 0 => {
                pieces.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    pieces.push(&text[start..]);
    pieces
}

/// The `#` comment block directly above line `def_line`, then the docstring
/// opening the body that starts at line `body_line`.
fn doc_for(lines: &[&str], def_line: usize, body_line: usize) -> String {
    let mut comments: Vec<&str> = lines[..def_line]
        .iter()
        .rev()
        .map_while(|l| l.trim().strip_prefix('#'))
        .map(|c| c.strip_prefix(' ').unwrap_or(c))
        .collect();
    comments.reverse();
    let mut doc = comments.join("\n");
    let body = lines.get(body_line..).unwrap_or_default().join("\n");
    let body = body.trim_start();
    let docstring = ["\"\"\"", "'''"].into_iter().find_map(|quote| {
        let (inner, _) = body.strip_prefix(quote)?.split_once(quote)?;
        Some(
            inner
                .lines()
                .map(str::trim)
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_owned(),
        )
    });
    if let Some(docstring) = docstring.filter(|d| !d.is_empty()) {
        if !doc.is_empty() {
            doc.push_str("\n\n");
        }
        doc.push_str(&docstring);
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_spellings_are_exactly_what_the_dsl_parses() {
        for spelling in primitive_spellings() {
            assert!(
                Primitive::parse(spelling).is_some(),
                "`{spelling}` is not a primitive the DSL parses"
            );
        }
        assert!(Primitive::parse("boolean").is_none());
    }

    #[test]
    fn scan_defs_reads_signature_comments_docstring_and_compared_values() {
        let module = "\
# Build a thing.
# Second line.
def build(id, mode = \"fast\", reads = None, *rest, **kw):
    \"\"\"The docstring.\"\"\"
    if reads == \"whole-tree\":
        return []
    if mode not in [\"fast\", \"slow\"]:
        fail(\"bad\")

def _private(x):
    return x
";
        let defs = scan_defs(module);
        assert_eq!(defs.len(), 1);
        let def = &defs[0];
        assert_eq!(def.name, "build");
        assert_eq!(def.doc, "Build a thing.\nSecond line.\n\nThe docstring.");
        let names: Vec<_> = def
            .params
            .iter()
            .map(|p| (p.sigil, p.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("", "id"),
                ("", "mode"),
                ("", "reads"),
                ("*", "rest"),
                ("**", "kw")
            ]
        );
        assert_eq!(def.params[1].values, ["fast", "slow"]);
        assert_eq!(def.params[2].values, ["whole-tree"]);
        assert_eq!(def.params[2].default.as_deref(), Some("None"));
    }

    #[test]
    fn scan_loads_reads_loads_before_a_syntax_error() {
        let text = "# header\nload(\"kata/std.star\", \"agent_stage\", eff = \"effect_stage\")\nx = stage(\n";
        assert_eq!(
            scan_loads(text),
            [Load {
                module: "kata/std.star".to_owned(),
                symbols: vec![
                    ("agent_stage".to_owned(), "agent_stage".to_owned()),
                    ("eff".to_owned(), "effect_stage".to_owned()),
                ],
            }]
        );
    }

    #[test]
    fn the_embedded_stdlib_documents_its_public_helpers() {
        let source = read_module(STDLIB_MODULE, &[]).expect("embedded std.star");
        let defs = scan_defs(&source);
        let agent_stage = defs
            .iter()
            .find(|d| d.name == "agent_stage")
            .expect("agent_stage");
        let reads = agent_stage
            .params
            .iter()
            .find(|p| p.name == "reads")
            .expect("reads");
        assert_eq!(reads.values, ["whole-tree"]);
        let effect = defs
            .iter()
            .find(|d| d.name == "effect_stage")
            .expect("effect_stage");
        let op = effect.params.iter().find(|p| p.name == "op").expect("op");
        assert!(op.values.iter().any(|v| v == "promote"), "{:?}", op.values);
        assert!(defs.iter().all(|d| !d.name.starts_with('_')));
    }
}
