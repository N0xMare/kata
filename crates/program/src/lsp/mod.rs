//! The analysis behind `kata lsp`: a Starlark language server's answers for one
//! open workflow pack — its diagnostics, hover documentation and completions —
//! computed by kata's own compiler and DSL catalog, never by a second model of
//! the language.
//!
//! * **Diagnostics** ([`Analyzer::diagnostics`]) compile the buffer through the
//!   same checked path `kata check` takes
//!   ([`build_starlark_workflow_compiled_artifact_with_facts`](crate::preflight::build_starlark_workflow_compiled_artifact_with_facts),
//!   node-less), resolving `load(..)` against the library roots plus the
//!   pack's own directory. A refusal maps onto ERROR diagnostics at the span the
//!   compiler names; a checked program yields its verifier diagnostics plus the
//!   budget and posture lints, each read off the checked IR.
//! * **Hover** ([`Analyzer::hover`]) renders a builtin from [`crate::dsl_catalog`]
//!   (the document `kata workflows schema` prints) and a `load(..)`ed or
//!   standard-library helper from the `def` in the module that defines it.
//! * **Completion** ([`Analyzer::completion`]) offers the builtins and helpers,
//!   the keywords of the call the cursor is in, and the closed values of the
//!   slot it is in — each set read off the same authorities.
//!
//! Positions are LSP positions: 0-based lines, UTF-16 code-unit columns.
//! The JSON-RPC transport lives in the `kata` binary; this module is pure.

mod complete;
mod diagnose;
mod symbols;
mod text;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, Serializer};

use self::symbols::SymbolIndex;

/// A 0-based line and UTF-16 code-unit column in a document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Position {
    pub line: u32,
    pub character: u32,
}

/// A half-open `[start, end)` range of a document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub start: Position,
    pub end: Position,
}

/// LSP `DiagnosticSeverity`, serialized as its protocol integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Information,
    Hint,
}

impl Serialize for DiagnosticSeverity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(match self {
            Self::Error => 1,
            Self::Warning => 2,
            Self::Information => 3,
            Self::Hint => 4,
        })
    }
}

/// The `source` every kata diagnostic carries.
pub const DIAGNOSTIC_SOURCE: &str = "kata";

/// One LSP diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub range: Range,
    pub severity: DiagnosticSeverity,
    /// A stable machine code: a verifier code, a lint code, or the class of a
    /// compile refusal (`syntax_error`, `compile_error`, `dsl_definition_error`).
    pub code: String,
    pub source: &'static str,
    pub message: String,
}

/// LSP `MarkupContent`; kata always answers in Markdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MarkupContent {
    pub kind: &'static str,
    pub value: String,
}

impl MarkupContent {
    fn markdown(value: String) -> Self {
        Self {
            kind: "markdown",
            value,
        }
    }
}

/// An LSP hover answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hover {
    pub contents: MarkupContent,
    pub range: Range,
}

/// LSP `CompletionItemKind`, serialized as its protocol integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionItemKind {
    Function,
    Property,
    EnumMember,
}

impl Serialize for CompletionItemKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(match self {
            Self::Function => 3,
            Self::Property => 10,
            Self::EnumMember => 20,
        })
    }
}

/// An LSP text edit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextEdit {
    pub range: Range,
    pub new_text: String,
}

/// One LSP completion item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletionItem {
    pub label: String,
    pub kind: CompletionItemKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<MarkupContent>,
    pub insert_text: String,
    pub sort_text: String,
    /// The `load(..)` an unloaded standard-library helper needs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub additional_text_edits: Vec<TextEdit>,
}

/// Answers diagnostics, hover and completion for workflow packs against one
/// set of workflow-library roots.
pub struct Analyzer {
    library_roots: Vec<PathBuf>,
    symbols: SymbolIndex,
}

impl Analyzer {
    /// An analyzer resolving `load(..)` against `library_roots` — plus, per
    /// document, the document's own directory, ahead of them, exactly as
    /// `kata check <file>` does.
    #[must_use]
    pub fn new(library_roots: Vec<PathBuf>) -> Self {
        Self {
            library_roots,
            symbols: SymbolIndex::new(),
        }
    }

    /// Compile `text` (the buffer of the pack at `path`, `None` for an unsaved
    /// buffer) and report its refusal, or its checked program's verifier
    /// diagnostics and lints.
    #[must_use]
    pub fn diagnostics(&self, path: Option<&Path>, text: &str) -> Vec<Diagnostic> {
        diagnose::diagnostics(path, text, &self.roots_for(path))
    }

    /// The documentation of the symbol at `position`, if it names a kata
    /// builtin, a keyword of one, or a `load(..)`ed / standard-library helper.
    #[must_use]
    pub fn hover(&self, path: Option<&Path>, text: &str, position: Position) -> Option<Hover> {
        let helpers = symbols::helpers_for(text, &self.roots_for(path));
        complete::hover(&self.symbols, &helpers, text, position)
    }

    /// The completions at `position`.
    #[must_use]
    pub fn completion(
        &self,
        path: Option<&Path>,
        text: &str,
        position: Position,
    ) -> Vec<CompletionItem> {
        let helpers = symbols::helpers_for(text, &self.roots_for(path));
        complete::completion(&self.symbols, &helpers, text, position)
    }

    fn roots_for(&self, path: Option<&Path>) -> Vec<PathBuf> {
        let mut roots = self.library_roots.clone();
        if let Some(parent) = path.and_then(Path::parent)
            && !parent.as_os_str().is_empty()
            && !roots.iter().any(|root| root == parent)
        {
            roots.insert(0, parent.to_path_buf());
        }
        roots
    }
}
