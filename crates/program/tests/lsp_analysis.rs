//! `kata_program::lsp::Analyzer` against real packs: every expected position is
//! computed from the document text with std's own UTF-16 encoder, and every
//! expected vocabulary is read from the committed DSL catalog golden
//! (`tests/goldens/dsl_catalog.json`) or the shipped `workflows/std` sources —
//! never from the analyzer's own tables.

use std::path::{Path, PathBuf};

use kata_program::library::WorkflowLibrary;
use kata_program::lsp::{
    Analyzer, CompletionItem, Diagnostic, DiagnosticSeverity, Position, Range,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The roots `kata lsp` itself serves with.
fn analyzer() -> Analyzer {
    Analyzer::new(WorkflowLibrary::default_roots().roots().to_vec())
}

fn golden() -> serde_json::Value {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/goldens/dsl_catalog.json"),
    )
    .expect("read the catalog golden");
    serde_json::from_str(&raw).expect("parse the catalog golden")
}

fn golden_builtin(name: &str) -> serde_json::Value {
    golden()["builtins"]
        .as_array()
        .expect("builtins")
        .iter()
        .find(|b| b["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("golden has no builtin {name}"))
}

/// The LSP position of the `nth` occurrence of `needle` in `text`, by std's
/// UTF-16 encoder.
fn pos_of(text: &str, needle: &str, nth: usize) -> Position {
    let at = text
        .match_indices(needle)
        .nth(nth)
        .unwrap_or_else(|| panic!("{needle:?} #{nth} not in text"))
        .0;
    let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    Position {
        line: u32::try_from(text[..at].matches('\n').count()).unwrap(),
        character: u32::try_from(text[line_start..at].encode_utf16().count()).unwrap(),
    }
}

fn span_of(text: &str, needle: &str) -> Range {
    let start = pos_of(text, needle, 0);
    Range {
        start,
        end: Position {
            line: start.line,
            character: start.character + u32::try_from(needle.encode_utf16().count()).unwrap(),
        },
    }
}

fn end_of(text: &str) -> Position {
    let line_start = text.rfind('\n').map_or(0, |i| i + 1);
    Position {
        line: u32::try_from(text.matches('\n').count()).unwrap(),
        character: u32::try_from(text[line_start..].encode_utf16().count()).unwrap(),
    }
}

fn diagnose(text: &str) -> Vec<Diagnostic> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pack.star");
    std::fs::write(&path, text).expect("write pack");
    analyzer().diagnostics(Some(&path), text)
}

fn errors(diagnostics: &[Diagnostic]) -> Vec<&Diagnostic> {
    diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .collect()
}

fn with_code<'a>(diagnostics: &'a [Diagnostic], code: &str) -> Vec<&'a Diagnostic> {
    diagnostics.iter().filter(|d| d.code == code).collect()
}

fn labels(items: &[CompletionItem]) -> Vec<&str> {
    items.iter().map(|i| i.label.as_str()).collect()
}

#[test]
fn a_syntax_error_is_located_at_the_offending_token() {
    let text =
        "x = stage(id = \"a\", agent = \"shell\", run = \"echo hi\"\nworkflow(\"w\", root = [x])\n";
    let found = diagnose(text);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].severity, DiagnosticSeverity::Error);
    assert_eq!(found[0].code, "syntax_error");
    assert_eq!(found[0].range, span_of(text, "workflow"));
}

#[test]
fn an_eval_error_after_astral_characters_is_located_in_utf16_units() {
    // Each `𝄞` is one Starlark character and two UTF-16 units: a column that
    // counted characters (or bytes) would miss `missing_name` here.
    let text = "x = \"𝄞𝄞\" + missing_name\nworkflow(\"w\", root = [])\n";
    let found = diagnose(text);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].code, "compile_error");
    assert!(
        found[0].message.contains("missing_name"),
        "{}",
        found[0].message
    );
    assert_eq!(found[0].range, span_of(text, "missing_name"));
}

#[test]
fn an_unknown_stage_keyword_is_located_at_its_call_with_the_accepted_menu() {
    let text = "s = stage(id = \"a\", agent = \"shell\", run = \"true\", modle = \"x\")\nworkflow(\"w\", root = [s])\n";
    let found = diagnose(text);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].code, "dsl_definition_error");
    assert_eq!(found[0].range, span_of(text, "stage"));
    assert!(found[0].message.contains("`modle`"), "{}", found[0].message);
    assert!(found[0].message.contains("accepted stage() keywords:"));
}

#[test]
fn a_failure_inside_a_loaded_helper_lands_on_the_calling_line() {
    let text = "load(\"kata/std.star\", \"effect_stage\")\ne = effect_stage(id = \"c\", op = \"bogus\")\nworkflow(\"w\", root = [e])\n";
    let found = diagnose(text);
    assert_eq!(found.len(), 1, "{found:#?}");
    let line = "e = effect_stage(id = \"c\", op = \"bogus\")";
    assert_eq!(found[0].range, span_of(text, line));
    assert!(
        found[0].message.contains("effect_stage op must be"),
        "{}",
        found[0].message
    );
}

#[test]
fn an_unbounded_agent_stage_warns_and_a_token_bound_clears_it() {
    let unbounded = "s = stage(id = \"draft\", agent = \"default\", prompt = \"write\")\nworkflow(\"w\", root = [s])\n";
    let found = diagnose(unbounded);
    assert!(errors(&found).is_empty(), "{found:#?}");
    let lint = with_code(&found, "agent_stage_unbounded");
    assert_eq!(lint.len(), 1, "{found:#?}");
    assert_eq!(lint[0].severity, DiagnosticSeverity::Warning);
    assert_eq!(lint[0].range, span_of(unbounded, "stage"));

    let time_only = unbounded.replace("root = [s]", "root = [s], bounds = [time_bound(60000)]");
    let found = diagnose(&time_only);
    assert!(
        with_code(&found, "agent_stage_unbounded").is_empty(),
        "{found:#?}"
    );
    let hint = with_code(&found, "agent_stage_spend_unbounded");
    assert_eq!(hint.len(), 1, "{found:#?}");
    assert_eq!(hint[0].severity, DiagnosticSeverity::Hint);

    let bounded = unbounded.replace("root = [s]", "root = [s], bounds = [token_bound(100000)]");
    let found = diagnose(&bounded);
    assert!(
        with_code(&found, "agent_stage_unbounded").is_empty(),
        "{found:#?}"
    );
    assert!(
        with_code(&found, "agent_stage_spend_unbounded").is_empty(),
        "{found:#?}"
    );
}

#[test]
fn shell_posture_lints_name_egress_whole_tree_reads_and_hand_built_json() {
    let text = "s = stage(id = \"fetch\", agent = \"shell\", sandbox = sandbox_profile(net = \"host\"), run = \"printf '{\\\"ok\\\": true}'\", outputs = {\"ok\": \"bool\"})\nworkflow(\"w\", root = [s])\n";
    let found = diagnose(text);
    assert!(errors(&found).is_empty(), "{found:#?}");
    for code in [
        "shell_stage_network_egress",
        "shell_stage_whole_tree_reads",
        "shell_stage_hand_built_json",
    ] {
        let lint = with_code(&found, code);
        assert_eq!(lint.len(), 1, "{code}: {found:#?}");
        assert_eq!(lint[0].range, span_of(text, "stage"), "{code}");
    }

    let captured = "load(\"kata/std.star\", \"shell_capture_stage\")\ns = shell_capture_stage(id = \"check\", run = \"true\", reads = [\"src/**\"])\nworkflow(\"w\", root = [s])\n";
    let found = diagnose(captured);
    assert!(errors(&found).is_empty(), "{found:#?}");
    for code in [
        "shell_stage_network_egress",
        "shell_stage_whole_tree_reads",
        "shell_stage_hand_built_json",
    ] {
        assert!(with_code(&found, code).is_empty(), "{code}: {found:#?}");
    }
}

#[test]
fn a_writable_stage_outside_worktree_isolation_warns_at_its_id() {
    let text = "load(\"kata/std.star\", \"agent_stage\")\na = agent_stage(id = \"impl\", prompt = \"do it\")\nworkflow(\"w\", root = [a], bounds = [token_bound(1000)])\n";
    let found = diagnose(text);
    assert!(errors(&found).is_empty(), "{found:#?}");
    let lint = with_code(&found, "writable_stage_not_worktree_isolated");
    assert_eq!(lint.len(), 1, "{found:#?}");
    // The stage is authored inside std.star, so it is placed on its id.
    assert_eq!(lint[0].range, span_of(text, "\"impl\""));

    let isolated = text.replace("root = [a]", "root = [a], worktree_isolated = True");
    let found = diagnose(&isolated);
    assert!(
        with_code(&found, "writable_stage_not_worktree_isolated").is_empty(),
        "{found:#?}"
    );
}

#[test]
fn every_shipped_std_pack_has_no_error_diagnostic() {
    let dir = repo().join("workflows/std");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("read workflows/std") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "star") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read pack");
        let found = analyzer().diagnostics(Some(&path), &text);
        assert!(errors(&found).is_empty(), "{}: {found:#?}", path.display());
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} std packs found");
}

#[test]
fn hover_renders_catalog_builtins_and_loaded_helpers() {
    let text = "load(\"kata/std.star\", \"agent_stage\")\nc = contract(\"Out\", {\"x\": field(\"string\")})\na = agent_stage(id = \"impl\", prompt = \"p\", reads = \"whole-tree\")\nworkflow(\"w\", root = [a])\n";
    let analyzer = analyzer();
    let hover = |needle: &str, nth: usize| {
        analyzer
            .hover(None, text, pos_of(text, needle, nth))
            .unwrap_or_else(|| panic!("no hover on {needle}"))
    };

    for name in ["contract", "workflow", "field"] {
        let found = hover(name, 0);
        assert_eq!(found.range, span_of(text, name));
        let golden = golden_builtin(name);
        let summary = golden["summary"].as_str().expect("summary");
        assert!(
            found.contents.value.contains(summary),
            "{name}: {}",
            found.contents.value
        );
        for param in golden["params"].as_array().expect("params") {
            let name = param["name"].as_str().expect("param name");
            // `*args` / `**kwargs` render with their sigil inside the backticks.
            assert!(found.contents.value.contains(&format!("{name}`")), "{name}");
        }
    }

    let helper = hover("agent_stage", 1).contents.value;
    assert!(helper.contains("def agent_stage(id, prompt,"), "{helper}");
    assert!(helper.contains("`kata/std.star`"), "{helper}");
    assert!(!helper.contains("not loaded"), "{helper}");

    let kwarg = hover("reads", 0).contents.value;
    assert!(kwarg.contains("\"whole-tree\""), "{kwarg}");
    assert!(
        analyzer
            .hover(None, text, pos_of(text, "whole-tree", 0))
            .is_none()
    );
}

#[test]
fn completion_offers_keywords_types_and_closed_values() {
    let analyzer = analyzer();

    // Inside `stage(`: every named keyword of the golden signature not yet given.
    let text = "s = stage(id = \"x\", ";
    let items = analyzer.completion(None, text, end_of(text));
    let offered = labels(&items);
    for param in golden_builtin("stage")["params"]
        .as_array()
        .expect("params")
    {
        let name = param["name"].as_str().expect("name");
        let named = matches!(
            param["kind"].as_str(),
            Some("named_only" | "positional_or_named")
        );
        assert_eq!(offered.contains(&name), named && name != "id", "{name}");
    }
    let timeout = items
        .iter()
        .find(|i| i.label == "timeout_ms")
        .expect("timeout_ms");
    assert_eq!(timeout.insert_text, "timeout_ms = ");

    // Inside `field("`: the primitive spellings, and nothing else.
    let text = "c = contract(\"C\", {\"f\": field(\"";
    let items = analyzer.completion(None, text, end_of(text));
    assert_eq!(
        labels(&items),
        ["string", "number", "integer", "bool", "null"]
    );

    // `capture = "`: the golden's `capture` enum domain.
    let capture: Vec<String> = golden()["enum_domains"]
        .as_array()
        .expect("enum_domains")
        .iter()
        .find(|d| d["name"] == "capture")
        .expect("capture domain")["values"]
        .as_array()
        .expect("values")
        .iter()
        .map(|v| v.as_str().expect("value").to_owned())
        .collect();
    let text = "s = stage(id = \"x\", agent = \"shell\", capture = \"";
    let items = analyzer.completion(None, text, end_of(text));
    assert_eq!(
        labels(&items),
        capture.iter().map(String::as_str).collect::<Vec<_>>()
    );
    // Unquoted, the same values come quoted.
    let text = "s = stage(capture = ";
    let items = analyzer.completion(None, text, end_of(text));
    let quoted = items
        .iter()
        .find(|i| i.label == capture[0])
        .expect("quoted value");
    assert_eq!(quoted.insert_text, format!("\"{}\"", capture[0]));

    // A helper's `reads = "`: the literal std.star tests it against.
    let std_source =
        std::fs::read_to_string(repo().join("workflows/std/kata/std.star")).expect("read std.star");
    assert!(std_source.contains("reads == \"whole-tree\""));
    let text = "load(\"kata/std.star\", \"agent_stage\")\na = agent_stage(id = \"i\", reads = \"";
    let items = analyzer.completion(None, text, end_of(text));
    assert_eq!(labels(&items), ["whole-tree"]);

    // At an expression: builtins and std helpers; an unloaded helper brings its load.
    let text = "# pack\n\nx = ";
    let items = analyzer.completion(None, text, end_of(text));
    let offered = labels(&items);
    assert!(offered.contains(&"workflow") && offered.contains(&"contract"));
    let helper = items
        .iter()
        .find(|i| i.label == "shell_capture_stage")
        .expect("helper");
    assert_eq!(helper.additional_text_edits.len(), 1);
    assert_eq!(
        helper.additional_text_edits[0].range.start,
        Position {
            line: 2,
            character: 0
        }
    );
    assert_eq!(
        helper.additional_text_edits[0].new_text,
        "load(\"kata/std.star\", \"shell_capture_stage\")\n"
    );

    // In a comment: nothing.
    let text = "# stage(";
    assert!(analyzer.completion(None, text, end_of(text)).is_empty());

    // `build_cache(mode = "`: the golden's `build_cache_mode` enum domain, plus hover.
    let bc_modes: Vec<String> = golden()["enum_domains"]
        .as_array()
        .expect("enum_domains")
        .iter()
        .find(|d| d["name"] == "build_cache_mode")
        .expect("build_cache_mode domain")["values"]
        .as_array()
        .expect("values")
        .iter()
        .map(|v| v.as_str().expect("value").to_owned())
        .collect();
    let text = "b = build_cache(\"proj\", mode = \"";
    let items = analyzer.completion(None, text, end_of(text));
    assert_eq!(
        labels(&items),
        bc_modes.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let hover_doc = "b = build_cache(\"proj\", mode = \"read_write\")\n";
    let hover = analyzer
        .hover(None, hover_doc, pos_of(hover_doc, "build_cache", 0))
        .expect("hover on build_cache");
    assert!(
        hover.contents.value.contains("read_only") && hover.contents.value.contains("read_write"),
        "build_cache hover must document modes: {}",
        hover.contents.value
    );
}

#[test]
fn agent_stage_defaults_to_4096mb_and_256_pids_and_respects_overrides() {
    let source = r#"
load("kata/std.star", "agent_stage")
default_box = agent_stage(id = "default_box", prompt = "implement")
large_box = agent_stage(id = "large_box", prompt = "compile", memory_mb = 8192, pids = 512)
engine_box = agent_stage(id = "engine_box", prompt = "tiny", memory_mb = None, pids = None)
workflow("mem-defaults", root = [default_box, large_box, engine_box], bounds = [token_bound(10000)])
"#;
    let program = kata_program::execution_program::compile_starlark_execution_program(
        source,
        "mem_defaults.star",
        &[repo().join("workflows/std")],
    )
    .expect("compile agent_stage memory_mb pack");

    let image_of = |id: &str| {
        let st = &program.stages[&kata_types::workflow::StageId(id.into())];
        match st.policies.sandbox.as_ref() {
            Some(kata_types::sandbox::SandboxRef::Inline(p)) => p.image.clone(),
            other => panic!("expected inline sandbox on {id}, got {other:?}"),
        }
    };

    let def = image_of("default_box").expect("default agent_stage carries image bounds");
    assert_eq!(def.memory_mb, Some(4096));
    assert_eq!(def.pids, Some(256));

    let large = image_of("large_box").expect("override agent_stage carries image bounds");
    assert_eq!(large.memory_mb, Some(8192));
    assert_eq!(large.pids, Some(512));

    assert!(
        image_of("engine_box").is_none(),
        "explicit None opts back into engine default"
    );
}
