use super::*;
use crate::test_support::json_roundtrip;
use ulid::Ulid;

use smol_str::SmolStr;
use std::collections::BTreeSet;

use super::budget::{default_work_delta_bytes, default_work_delta_entries};
use super::guest::GUEST_ROOTS;
use super::operation::hash_path;
use crate::KataResult;
use crate::agent::AdapterKind;
use crate::cache::{ActionManifest, hash_field};
use crate::execution_platform::ExecutorTerm;
use crate::workflow::{ExecutionId, StageId};

fn hash(byte: u8) -> ContentHash {
    ContentHash::new([byte; 32])
}

/// One fixed executor term, for every cell whose subject is the capsule half of
/// the reuse key.
fn test_executor() -> ExecutorTerm {
    ExecutorTerm::derive(&[("test_executor", b"one")]).unwrap()
}

fn operation() -> OperationContractId {
    OperationContractId(hash(1))
}

fn occurrence() -> OccurrenceRef {
    OccurrenceRef::new(
        ExecutionId(Ulid::from_bytes([7; 16])),
        hash(2),
        operation(),
        OperationPath(vec![3, 5]),
    )
}

fn agent_contract(drivers: &[&str]) -> OperationContract {
    OperationContract::new(
        StageId(SmolStr::new("build")),
        RuntimeOperation::Execute(ExecuteOperation {
            executor: ActionExecutor::Agent {
                drivers: drivers.iter().map(|d| SmolStr::new(*d)).collect(),
            },
            contract_hash: hash(11),
        }),
    )
}

fn budgets() -> CapsuleBudgets {
    CapsuleBudgets {
        wall_time_ms: 10,
        output_bytes: 20,
        memory_bytes: 30,
        process_count: 2,
        result_bytes: 40,
        result_entries: 5,
        work_delta_bytes: default_work_delta_bytes(),
        work_delta_entries: default_work_delta_entries(),
    }
}

fn mapping(byte: u8, path: &str) -> GuestMapping {
    GuestMapping {
        artifact: ArtifactId(hash(byte)),
        guest_path: GuestPath::new(path).unwrap(),
        access: GuestAccess::ReadOnly,
    }
}

fn capsule(inputs: Vec<GuestMapping>) -> KataResult<Capsule> {
    Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        inputs,
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
        },
        CapsuleNetwork::Offline,
        None,
        budgets(),
        None,
    )
}

/// One deterministic v10 view — the payload an agent capsule that maps
/// `/work` may carry. `history` is the published artifact's full ref; the
/// identity is the operator's own pair, not the sandbox-agent refusal one.
fn git_view() -> CapsuleGitView {
    CapsuleGitView {
        history: ArtifactRef::new(hash(0x66), 128, ArtifactPrivacy::Private),
        base_commit: SmolStr::new("f".repeat(40)),
        branch: Some(GitViewRef {
            name: SmolStr::new("main"),
            commit: SmolStr::new("e".repeat(40)),
        }),
        identity: GitIdentity {
            name: SmolStr::new("Operator"),
            email: SmolStr::new("operator@host.test"),
        },
    }
}

/// A Command capsule mapping `/work` and declaring `include` as its work
/// view — the shape `work_view`'s cells share.
fn viewed_capsule(include: &[&str]) -> Capsule {
    Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        vec![mapping(5, "/work")],
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh")],
        },
        CapsuleNetwork::Offline,
        None,
        budgets(),
        Some(CapsuleWorkView {
            include: include.iter().map(|p| SmolStr::new(*p)).collect(),
        }),
    )
    .expect("a viewed capsule constructs")
}

/// An `Agent` process capsule over caller-chosen mappings, carrying
/// caller-chosen git view — the shape `git_view_requires_work` rules on.
fn agent_capsule(
    inputs: Vec<GuestMapping>,
    git_view: Option<CapsuleGitView>,
) -> KataResult<Capsule> {
    Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        inputs,
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter: AdapterKind::NanocodeOpenai,
            provider: None,
            model: None,
            reasoning_effort: None,
            output_schema: None,
            prompt: ArtifactId(hash(7)),
            credential: None,
            env: std::collections::BTreeMap::new(),
        }),
        CapsuleNetwork::Offline,
        git_view,
        budgets(),
        None,
    )
}

/// **The git-view gate refuses exactly the capsules the view cannot render.** Its refused set
/// (`git_view_requires_work`) is a `Some` view with no `/work` mapping — the view describes the
/// working tree's history, and without one the claim is empty. A COMMAND capsule may carry a
/// view too (a shell stage whose profile `requires` `git`), so the process arm is no part of
/// the gate. `None` stays admitted on every shape.
///
/// **Would red if:** the gate still checked the process arm (the Command
/// row would be refused), or dropped the mapping check (the no-`/work` row
/// would construct).
#[test]
fn the_git_view_gate_requires_a_work_mapping_and_nothing_else() {
    let command = Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        vec![mapping(5, "/work")],
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh")],
        },
        CapsuleNetwork::Offline,
        Some(git_view()),
        budgets(),
        None,
    )
    .expect("a Command capsule mapping /work carries a view");
    assert_eq!(command.git_view(), Some(&git_view()));
    json_roundtrip(command);

    let error = agent_capsule(
        vec![mapping(5, "/out"), mapping(6, "/work/src")],
        Some(git_view()),
    )
    .expect_err("a capsule without a /work mapping is refused")
    .to_string();
    assert!(
        error.contains("git_view_requires_work"),
        "no /work mapping: {error}"
    );

    capsule(vec![mapping(5, "/work")]).expect("a Command capsule with NO view is admitted");
    agent_capsule(vec![mapping(5, "/out")], None)
        .expect("an agent capsule with no /work and no view is admitted");

    let capsule = agent_capsule(vec![mapping(5, "/work")], Some(git_view()))
        .expect("an agent capsule that maps /work");
    assert_eq!(capsule.git_view(), Some(&git_view()));
    json_roundtrip(capsule);
}

/// The v11 sibling of the gate above: `work_view_requires_work` — a
/// `/work` confinement view on a capsule mapping no `/work` is refused, on
/// either process arm, because the view is a claim about the tree the
/// mapping carries and a capsule with none cannot render it.
///
/// **Would red if:** the gate read the wrong mapping set (the `Some`
/// without-`/work` row would construct), or `Capsule::new` skipped the
/// check (both rows would construct).
#[test]
fn the_work_view_gate_requires_a_work_mapping_and_nothing_else() {
    fn viewed(inputs: Vec<GuestMapping>) -> KataResult<Capsule> {
        Capsule::new(
            OccurrenceId(hash(1)),
            PreparedActionId(hash(2)),
            EnvironmentId(hash(3)),
            PlatformId(hash(4)),
            inputs,
            CapsuleProcess::Command {
                argv: vec![SmolStr::new("sh")],
            },
            CapsuleNetwork::Offline,
            None,
            budgets(),
            Some(CapsuleWorkView {
                include: vec![SmolStr::new("src")],
            }),
        )
    }
    let viewed_capsule =
        viewed(vec![mapping(5, "/work")]).expect("a capsule mapping /work carries the view");
    assert_eq!(
        viewed_capsule
            .work_view()
            .map(|view| view.include.as_slice()),
        Some(&[SmolStr::new("src")][..])
    );
    json_roundtrip(viewed_capsule);

    let error = viewed(vec![mapping(5, "/out"), mapping(6, "/work/src")])
        .expect_err("a capsule without a /work mapping is refused")
        .to_string();
    assert!(
        error.contains("work_view_requires_work"),
        "no /work mapping: {error}"
    );
    capsule(vec![mapping(5, "/work")]).expect("a Command capsule with NO view stays admitted");
}

/// **A v10 body is refused by the schema-version door, before the new
/// field is even read.** v11 added `work_view` to the capsule; a
/// v10-encoded capsule — which does not spell it — must not decode under
/// v11's field meanings. (`current_schema_version` refuses by name; the
/// field would otherwise default to `None` and the id recompute would read
/// a v10 id against v11's fold.)
///
/// **Would red if:** the schema bump were missed (the body decodes — a
/// v10 fold would alias a v11 capsule), or the refusal lost the version
/// number.
#[test]
fn a_v10_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let mut document = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/work")], None).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    document["schema_version"] = serde_json::json!(10);
    let error = serde_json::from_value::<Capsule>(document)
        .expect_err("a v10 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 10 is not supported"),
        "the refusal names the version: {error}"
    );
}

/// **A v11 body is refused.** v12 turned `git_view.branch` from a bare
/// name into an optional name-and-commit ref off the execution's frozen
/// target. A body stamped 11 is refused by the schema-version door, naming
/// the version, even when every field already has v12's shape — so a v11
/// id is never read against v12's fold. A body in the genuine v11 shape (a
/// bare-string branch) does not decode either: serde reaches `git_view`
/// before `schema_version` in that document, so it is refused by the
/// branch's shape.
///
/// **Would red if:** the schema bump were missed (the v12-shaped body
/// stamped 11 decodes), or the refusal lost the version number.
#[test]
fn a_v11_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let mut document = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/work")], Some(git_view())).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    document["schema_version"] = serde_json::json!(11);
    let error = serde_json::from_value::<Capsule>(document.clone())
        .expect_err("a v11 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 11 is not supported"),
        "the refusal names the version: {error}"
    );

    document["git_view"]["branch"] = serde_json::json!("main");
    let error = serde_json::from_value::<Capsule>(document)
        .expect_err("a v11-shaped view does not decode")
        .to_string();
    assert!(
        error.contains("expected struct GitViewRef"),
        "refused by the branch's shape: {error}"
    );
}

/// **A v12 body is refused, even one whose every value v13 still admits.**
/// v13 narrowed [`AdapterKind`] to the two nanocode kinds and
/// [`CredentialSource`] to `kata_login` and `env:<VAR>`. A v12 body naming
/// a nanocode kind is refused by the schema-version door, naming the
/// version, so a v12 id is never read against v13's fold; a body naming a
/// removed vendor adapter or a host login does not decode at all, whatever
/// its stamp.
///
/// **Would red if:** the bump were missed (the 12-stamped body decodes), or
/// a removed adapter or host-login spelling decoded.
#[test]
fn a_v12_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let document = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/work")], Some(git_view())).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    assert_eq!(
        document["process"]["adapter"], "nanocode_openai",
        "{document}"
    );
    let mut stamped = document.clone();
    stamped["schema_version"] = serde_json::json!(12);
    let error = serde_json::from_value::<Capsule>(stamped)
        .expect_err("a v12 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 12 is not supported"),
        "the refusal names the version: {error}"
    );
    for removed in ["codex_app_server", "generic_acp", "grok_acp", "pi_rpc"] {
        let mut body = document.clone();
        body["process"]["adapter"] = serde_json::json!(removed);
        let error = serde_json::from_value::<Capsule>(body)
            .expect_err("a removed adapter does not decode")
            .to_string();
        assert!(
            error.contains(&format!("unknown variant `{removed}`")),
            "{removed}: {error}"
        );
    }
    for host_login in [
        "codex_login",
        "pi_login",
        "opencode_login",
        "grok_login",
        "claude_login",
    ] {
        let mut body = document.clone();
        body["process"]["credential"] =
            serde_json::json!({"mode": "subscription", "source": {"kind": host_login}});
        let error = serde_json::from_value::<Capsule>(body)
            .expect_err("a host login does not decode")
            .to_string();
        assert!(
            error.contains(&format!("unknown variant `{host_login}`")),
            "{host_login}: {error}"
        );
    }
}

/// **A v13 body is refused, even one whose every value v14 still admits.**
/// v14 reserved `http_proxy`, `https_proxy`, `ALL_PROXY`, `all_proxy` and
/// `XDG_RUNTIME_DIR` in an agent turn's declared env and as `env:<VAR>`
/// sources. A v13 body declaring none of them is refused by the
/// schema-version door, naming the version, so a v13 id is never read
/// against v14's fold; a body declaring one is refused by
/// `capsule_agent_env_channel_owned`, whatever its stamp.
///
/// **Would red if:** the bump were missed (the 13-stamped body decodes), or
/// a newly reserved name decoded.
#[test]
fn a_v13_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let document = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/work")], Some(git_view())).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    let mut stamped = document.clone();
    stamped["schema_version"] = serde_json::json!(13);
    let error = serde_json::from_value::<Capsule>(stamped)
        .expect_err("a v13 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 13 is not supported"),
        "the refusal names the version: {error}"
    );
    for reserved in [
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "XDG_RUNTIME_DIR",
    ] {
        let mut body = document.clone();
        body["process"]["env"][reserved] = serde_json::json!("x");
        let error = serde_json::from_value::<Capsule>(body)
            .expect_err("a newly reserved name does not decode")
            .to_string();
        assert!(
            error.contains("capsule_agent_env_channel_owned") && error.contains(reserved),
            "{reserved}: {error}"
        );
    }
}

/// **`CapsuleWorkView::covers`'s refused set and reach**, stated in the
/// manifest terms the worker matches on: a scope covers itself and its
/// subtree, a glob covers its match AND the subtree of any ancestor it
/// names (a directory granted read carries its contents — the parity with
/// the shim's Landlock `PathBeneath` rule), and an escaping pattern covers
/// nothing. `.` alone is the root.
///
/// **Would red if:** scope entries stopped covering their subtree (the
/// `src/lib.rs` assert fails), globs stopped honoring ancestors (`*` no
/// longer reaches `src/lib.rs`), or the escape drop turned into a match.
#[test]
fn a_work_view_covers_scopes_globs_and_nothing_past_them() {
    let view = |include: &[&str]| CapsuleWorkView {
        include: include.iter().map(|p| SmolStr::new(*p)).collect(),
    };
    // A directory scope covers its subtree, a file scope itself.
    let v = view(&["src", "kata/brief.md"]);
    assert!(v.covers("src/lib.rs") && v.covers("src") && v.covers("kata/brief.md"));
    assert!(!v.covers("docs/b") && !v.covers("srcx/lib.rs") && !v.covers("kata"));
    // A glob covers its match and any ancestor directory it names — `*`
    // reaching `src/lib.rs` because it names `src` is the Landlock
    // directory-grant parity.
    let v = view(&["*.md"]);
    assert!(v.covers("notes.md") && !v.covers("docs/notes.md"));
    let v = view(&["*"]);
    assert!(
        v.covers("src/lib.rs"),
        "* names the dir, the dir carries the file"
    );
    let v = view(&["src/**/fixtures/*.txt"]);
    assert!(v.covers("src/a/fixtures/x.txt"));
    assert!(!v.covers("src/a/b/x.txt") && !v.covers("docs/x.txt"));
    // `dir/**`'s literal prefix scopes the subtree even past glob edges —
    // the bare dir itself is covered through the literal prefix (the
    // compiled `**` does not reach a zero-component tail).
    let v = view(&["src/**"]);
    assert!(v.covers("src") && v.covers("src/deep/x.rs") && !v.covers("srcx/y.rs"));
    // A non-`**` glob matches one component only: the file it names, never
    // a deeper one and never a sibling the pattern does not spell.
    let v = view(&["src/*.rs"]);
    assert!(v.covers("src/a.rs"));
    assert!(
        !v.covers("src/sub/b.rs") && !v.covers("src/notes.md") && !v.covers("docs/x.rs"),
        "`src/*.rs` names `src`'s own .rs members, nothing past them"
    );
    // An escape-shaped pattern covers nothing; a `.`-only one names the
    // root and covers everything.
    let v = view(&["../outside", "/abs", "a/../b"]);
    assert!(!v.covers("a/b") && !v.covers("outside"));
    let v = view(&["."]);
    assert!(v.covers("anything/at/all.rs"));
    // Order and duplicates are presentation, not identity: the mint sorts
    // and dedups them.
    let text = serde_json::to_string(&view(&["b", "a", "a"])).unwrap();
    let _ = text;
}

/// The ONE view-pattern normalizer's refused set, each arm alone: empty,
/// absolute, and `..`-escaping patterns drop to `None` (the covers check
/// answers false for them), while `.`/`./` reduce to the tree root and a
/// real pattern keeps its components.
#[test]
fn a_work_view_pattern_drops_the_refused_set() {
    for pattern in ["", "   ", "/abs", "/abs/x", "a/../b", "../x", "//"] {
        assert_eq!(
            work_view_pattern_components(pattern),
            None,
            "{pattern:?} is dropped"
        );
    }
    assert_eq!(work_view_pattern_components("."), Some(vec![]));
    assert_eq!(work_view_pattern_components("./"), Some(vec![]));
    assert_eq!(
        work_view_pattern_components(" a//b/./c "),
        Some(vec!["a", "b", "c"]),
        "trim, empty and `.` components drop out"
    );
}

/// A child-invocation stage name decodes only with BOTH sides non-empty —
/// `#child-w` (no base) and `base#child-` (no role) are no coordinate.
#[test]
fn a_child_invocation_stage_name_needs_a_base_and_a_role() {
    assert_eq!(
        parse_child_invocation_stage_name("implement#child-reviewer"),
        Some(("implement".into(), "reviewer".into()))
    );
    for name in ["#child-w", "base#child-", "#child-", "plain", ""] {
        assert_eq!(
            parse_child_invocation_stage_name(name),
            None,
            "{name:?} decodes to no coordinate"
        );
    }
}

/// **`Capsule::new`'s work-view door on the DECODE path and the sorted
/// mint:** a serialized capsule whose `work_view` is tampered with, or
/// declared with an unsorted include list, must decode to the capsule the
/// mint would have produced — so the body names one identity, never the
/// writer's order.
///
/// **Would red if:** the mint skipped the sort (the unsorted body would
/// recompute to a different id and refuse — the wrong half red), or the
/// decode skipped the recompute (the tampered body would decode).
#[test]
fn a_work_view_mints_sorted_and_a_tampered_view_is_refused_on_decode() {
    let ordered = viewed_capsule(&["b/x", "a/y", "a/y"]);
    let reordered = viewed_capsule(&["a/y", "b/x"]);
    assert_eq!(
        ordered.id(),
        reordered.id(),
        "include order and duplicates are not the capsule's identity"
    );
    let mut document = serde_json::to_value(&reordered).expect("the capsule encodes");
    document["work_view"]["include"] = serde_json::json!(["other/**"]);
    let error = serde_json::from_value::<Capsule>(document)
        .expect_err("a tampered include must not match the minted id")
        .to_string();
    assert!(
        error.contains("does not match its body"),
        "the recompute door: {error}"
    );

    // And the gate on decode: a view on a body that maps no `/work` is
    // refused before the id check is reached.
    let mut bare =
        serde_json::to_value(capsule(vec![mapping(5, "/out")]).expect("a no-/work capsule"))
            .expect("the capsule encodes");
    bare["work_view"] = serde_json::to_value(CapsuleWorkView {
        include: vec![SmolStr::new("src")],
    })
    .expect("the view encodes");
    let error = serde_json::from_value::<Capsule>(bare)
        .expect_err("a body with no /work carrying a view is refused on decode")
        .to_string();
    assert!(
        error.contains("work_view_requires_work"),
        "the gate runs on decode: {error}"
    );
}

/// **`Capsule::new`'s git-view door on the DECODE path:** a serialized
/// capsule whose `git_view` is tampered with — or declared where the gate
/// forbids it — is refused by the same `new` every reader funnels through,
/// so a forged body never reaches the worker's renderer.
///
/// **Would red if:** `Capsule`'s Deserialize skipped `new` (both bodies
/// would decode), or the id recomputation dropped the view (the tampered
/// `branch` would decode).
#[test]
fn a_tampered_or_out_of_shape_git_view_is_refused_on_deserialize() {
    let viewed = agent_capsule(vec![mapping(5, "/work")], Some(git_view()))
        .expect("the admitted shape constructs");
    let mut document = serde_json::to_value(&viewed).expect("the capsule encodes");
    document["git_view"]["branch"]["name"] = serde_json::json!("trunk");
    let error = serde_json::from_value::<Capsule>(document.clone())
        .expect_err("a tampered git_view body must not match the minted id")
        .to_string();
    assert!(
        error.contains("does not match its body"),
        "the recompute door: {error}"
    );

    // The gate on decode: hand a body that maps no `/work` the view — the
    // recompute in `new` refuses before the id check is even reached.
    let mut bare = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/out")], None).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    bare["git_view"] = serde_json::to_value(git_view()).expect("the view encodes");
    let error = serde_json::from_value::<Capsule>(bare)
        .expect_err("a body with no /work carrying a view is refused on decode")
        .to_string();
    assert!(
        error.contains("git_view_requires_work"),
        "the gate runs on decode: {error}"
    );
}

/// **A v9 body is refused by the schema-version door, before the new field
/// is even read.** v10 added `git_view` to the capsule; a v9-encoded
/// capsule — which does not spell it — must not decode under v10's field
/// meanings. (`current_schema_version` refuses by name; the field would
/// otherwise default to `None` and the id recompute would read a v9 id
/// against v10's fold.)
///
/// **Would red if:** the schema bump were missed (the body decodes — v9's
/// fold would alias a v10 capsule), or the refusal lost the version number.
#[test]
fn a_v9_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let mut document = serde_json::to_value(
        agent_capsule(vec![mapping(5, "/work")], None).expect("an agent capsule"),
    )
    .expect("the capsule encodes");
    document["schema_version"] = serde_json::json!(9);
    let error = serde_json::from_value::<Capsule>(document)
        .expect_err("a v9 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 9 is not supported"),
        "the refusal names the version: {error}"
    );
}

#[test]
fn occurrence_identity_changes_for_expansion_path_not_retry_facts() {
    let base = occurrence();
    assert_eq!(base.id(), base.clone().id());
    assert_ne!(
        base.id(),
        OccurrenceRef {
            path: base.path.child(8),
            ..base
        }
        .id()
    );
}

fn prepared() -> PreparedAction {
    PreparedAction::new(
        operation(),
        ActionManifest::new(hash(2), vec![SmolStr::new("out/**")]),
        EnvironmentId(hash(4)),
        hash(5),
        PlatformId(hash(6)),
    )
}

#[test]
fn every_semantic_binding_rotates_prepared_action_identity() {
    let base = prepared();
    let id = base.id();
    let mut changed = base.clone();
    changed.operation = OperationContractId(hash(9));
    assert_ne!(id, changed.id());
    let mut changed = base.clone();
    changed.manifest.command = hash(9);
    assert_ne!(id, changed.id());
    let mut changed = base.clone();
    changed.manifest.declared_outputs = vec![SmolStr::new("other/**")];
    assert_ne!(id, changed.id());
    let mut changed = base.clone();
    changed.environment = EnvironmentId(hash(9));
    assert_ne!(id, changed.id());
    let mut changed = base.clone();
    changed.permissions = hash(9);
    assert_ne!(id, changed.id());
    let mut changed = base;
    changed.platform = PlatformId(hash(9));
    assert_ne!(id, changed.id());
}

#[test]
fn capsule_is_portable_and_input_order_independent() {
    let one = capsule(vec![mapping(5, "/work/b"), mapping(6, "/work/a")]).unwrap();
    let two = capsule(vec![mapping(6, "/work/a"), mapping(5, "/work/b")]).unwrap();
    assert_eq!(one, two);
    assert!(!serde_json::to_string(&one).unwrap().contains("/home/"));
    assert!(GuestPath::new("/work/../host").is_err());
    assert!(serde_json::from_str::<GuestPath>("\"relative\"").is_err());
    json_roundtrip(one);
}

/// **THE EXECUTOR TERM MOVES THE REUSE KEY AND NOTHING IDENTITY-BEARING.**
/// One capsule keyed under two executor terms — a kata upgrade that changed the
/// fence — answers two keys, so the upgraded node misses; the capsule itself (its
/// id, its occurrence, its platform and its encoded bytes) is the same value under
/// both, because the term is a parameter of the key and never a capsule field.
///
/// **Would red if:** `reuse_key` ignored its executor term (the upgraded node would
/// adopt a result computed under the old fence), or the term were folded into a
/// capsule field (the id and the encoded bytes would move with it).
#[test]
fn the_executor_term_moves_the_reuse_key_and_not_the_capsule() {
    let capsule = capsule(vec![mapping(5, "/work")]).unwrap();
    let before = ExecutorTerm::derive(&[("oci_seccomp_rules", b"deny ptrace")]).unwrap();
    let after = ExecutorTerm::derive(&[("oci_seccomp_rules", b"deny ptrace, bpf")]).unwrap();
    assert_ne!(
        capsule.reuse_key(&before),
        capsule.reuse_key(&after),
        "an executor change must miss"
    );
    assert_eq!(capsule.reuse_key(&before), capsule.reuse_key(&before));
    let encoded = serde_json::to_vec(&capsule).unwrap();
    let reread: Capsule = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(reread.reuse_key(&after), capsule.reuse_key(&after));
    assert_eq!(
        (reread.id(), reread.occurrence(), reread.platform()),
        (capsule.id(), capsule.occurrence(), capsule.platform()),
        "the term is no capsule field: identity is the same value under either term"
    );
}

/// **EQUAL REUSE INPUTS ARE EQUAL KEYS UNDER EVERY TERM** — the operational door's
/// executor-free re-check agrees with the key: two capsules differing only in the
/// occurrence have equal reuse inputs and one key per term; one changed mapping
/// makes the inputs unequal and the keys unequal under any term.
///
/// **Would red if:** `has_reuse_inputs_of` folded a field `reuse_key` does not (the
/// occurrence: no hint would ever be adopted), or dropped one it does (the door
/// would adopt a result computed over other bytes).
#[test]
fn equal_reuse_inputs_are_equal_keys_under_every_term() {
    let baseline = capsule(vec![mapping(5, "/work")]).unwrap();
    let fields = baseline.fields();
    let other_occurrence = Capsule::new(
        OccurrenceId(hash(9)),
        fields.action,
        fields.environment,
        fields.platform,
        fields.inputs.to_vec(),
        fields.process.clone(),
        fields.network.clone(),
        None,
        fields.budgets,
        None,
    )
    .unwrap();
    let changed = capsule(vec![mapping(6, "/work")]).unwrap();
    assert_ne!(other_occurrence.id(), baseline.id());
    assert!(other_occurrence.has_reuse_inputs_of(&baseline));
    assert!(!changed.has_reuse_inputs_of(&baseline));
    for term in [
        test_executor(),
        ExecutorTerm::derive(&[("oci_seccomp_rules", b"other")]).unwrap(),
    ] {
        assert_eq!(other_occurrence.reuse_key(&term), baseline.reuse_key(&term));
        assert_ne!(changed.reuse_key(&term), baseline.reuse_key(&term));
    }
}

/// **THE REUSE KEY IS EVERY CAPSULE FIELD BUT THE OCCURRENCE** — the rotation
/// table. Each row changes exactly one field of one capsule; every row but the
/// occurrence's must rotate the key, and the occurrence's must rotate the capsule id
/// while leaving the key equal.
///
/// **Would red if:** a field were dropped from `Capsule::reuse_key` (its row keeps
/// the key equal), or the occurrence were folded into it (its row rotates the key,
/// and no two executions could ever share a result).
#[test]
fn the_reuse_key_is_every_capsule_field_but_the_occurrence() {
    struct Body {
        occurrence: OccurrenceId,
        action: PreparedActionId,
        environment: EnvironmentId,
        platform: PlatformId,
        inputs: Vec<GuestMapping>,
        process: CapsuleProcess,
        network: CapsuleNetwork,
        git_view: Option<CapsuleGitView>,
        budgets: CapsuleBudgets,
        work_view: Option<CapsuleWorkView>,
    }
    fn base() -> Body {
        Body {
            occurrence: OccurrenceId(hash(1)),
            action: PreparedActionId(hash(2)),
            environment: EnvironmentId(hash(3)),
            platform: PlatformId(hash(4)),
            inputs: vec![mapping(5, "/work"), mapping(6, "/out")],
            process: CapsuleProcess::Command {
                argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
            },
            network: CapsuleNetwork::Offline,
            git_view: None,
            budgets: budgets(),
            work_view: None,
        }
    }
    fn build(body: Body) -> Capsule {
        Capsule::new(
            body.occurrence,
            body.action,
            body.environment,
            body.platform,
            body.inputs,
            body.process,
            body.network,
            body.git_view,
            body.budgets,
            body.work_view,
        )
        .unwrap()
    }
    let baseline = build(base());
    type Rotation = (&'static str, fn(&mut Body));
    let rotations: [Rotation; 16] = [
        ("action", |body| body.action = PreparedActionId(hash(9))),
        ("environment", |body| {
            body.environment = EnvironmentId(hash(9));
        }),
        ("platform", |body| body.platform = PlatformId(hash(9))),
        ("inputs.artifact (/work bytes)", |body| {
            body.inputs[0].artifact = ArtifactId(hash(9));
        }),
        ("inputs.guest_path", |body| {
            body.inputs[0].guest_path = GuestPath::new("/work/other").unwrap();
        }),
        ("inputs.access", |body| {
            body.inputs[0].access = GuestAccess::ReadWrite;
        }),
        ("inputs.count", |body| {
            body.inputs.push(mapping(7, "/tmp"));
        }),
        ("process.argv", |body| {
            let CapsuleProcess::Command { argv } = &mut body.process else {
                unreachable!("the base capsule is a Command");
            };
            argv[2] = SmolStr::new("false");
        }),
        ("process.tag (Command becomes Agent)", |body| {
            body.process = CapsuleProcess::Agent(AgentTurnSpec {
                adapter: AdapterKind::NanocodeOpenai,
                provider: None,
                model: None,
                reasoning_effort: None,
                output_schema: None,
                prompt: ArtifactId(hash(7)),
                credential: None,
                env: std::collections::BTreeMap::new(),
            });
        }),
        ("network.tag (Offline becomes Egress)", |body| {
            body.network = CapsuleNetwork::Egress {
                allowlist: BTreeSet::from([EgressAuthority::new("api.vendor.test", 443).unwrap()]),
            };
        }),
        ("budgets.wall_time_ms", |body| {
            body.budgets.wall_time_ms += 1;
        }),
        ("budgets.output_bytes", |body| {
            body.budgets.output_bytes += 1;
        }),
        ("budgets.memory_bytes", |body| {
            body.budgets.memory_bytes += 1;
        }),
        ("budgets.process_count", |body| {
            body.budgets.process_count += 1;
        }),
        ("budgets.result_bytes", |body| {
            body.budgets.result_bytes += 1;
        }),
        ("budgets.result_entries", |body| {
            body.budgets.result_entries += 1;
        }),
    ];
    for (field, rotate) in rotations {
        let mut body = base();
        rotate(&mut body);
        let rotated = build(body);
        assert_ne!(
            rotated.reuse_key(&test_executor()),
            baseline.reuse_key(&test_executor()),
            "changing {field} must rotate the reuse key: a container observes it"
        );
    }
    // The AGENT arm's own fields, one flip each, Agent→Agent so the row
    // isolates the field rather than the tag.
    fn agent_body() -> Body {
        Body {
            process: CapsuleProcess::Agent(AgentTurnSpec {
                adapter: AdapterKind::NanocodeOpenai,
                provider: None,
                model: Some(SmolStr::new("vendor/small")),
                reasoning_effort: None,
                output_schema: None,
                prompt: ArtifactId(hash(7)),
                credential: None,
                env: std::collections::BTreeMap::new(),
            }),
            ..base()
        }
    }
    let agent_baseline = build(agent_body());
    type AgentRotation = (&'static str, fn(&mut AgentTurnSpec));
    let agent_rotations: [AgentRotation; 4] = [
        ("adapter", |turn| {
            turn.adapter = AdapterKind::NanocodeAnthropic;
        }),
        ("model", |turn| {
            turn.model = Some(SmolStr::new("vendor/big"));
        }),
        // The baseline's `reasoning_effort` is `None` — the same row pins
        // both halves: a declared effort ROTATES the reuse key (it is
        // part of the reuse key by construction), and `None` itself is
        // the baseline, so a capsule spec written before the field
        // existed hashes to the same id it always did.
        ("reasoning_effort", |turn| {
            turn.reasoning_effort = Some(SmolStr::new("low"));
        }),
        ("prompt", |turn| turn.prompt = ArtifactId(hash(8))),
    ];
    for (field, rotate) in agent_rotations {
        let mut body = agent_body();
        let CapsuleProcess::Agent(turn) = &mut body.process else {
            unreachable!("agent_body is the Agent arm");
        };
        rotate(turn);
        assert_ne!(
            build(body).reuse_key(&test_executor()),
            agent_baseline.reuse_key(&test_executor()),
            "changing the agent turn's {field} must rotate the reuse key"
        );
    }
    // `output_schema` rides only a kind that carries one, so its row is
    // its own: on a codex turn, a sent schema rotates the key against no
    // schema, and two different schemas rotate it against each other.
    fn codex_body(schema: Option<serde_json::Value>) -> Body {
        let mut body = agent_body();
        let CapsuleProcess::Agent(turn) = &mut body.process else {
            unreachable!("agent_body is the Agent arm");
        };
        turn.adapter = AdapterKind::NanocodeOpenai;
        turn.output_schema = schema;
        body
    }
    let unschema = build(codex_body(None)).reuse_key(&test_executor());
    let one = build(codex_body(Some(
        serde_json::json!({"type": "object", "a": 1}),
    )))
    .reuse_key(&test_executor());
    let other = build(codex_body(Some(
        serde_json::json!({"type": "object", "a": 2}),
    )))
    .reuse_key(&test_executor());
    assert_ne!(
        one, unschema,
        "a sent output schema must rotate the reuse key"
    );
    assert_ne!(
        one, other,
        "a different output schema must rotate the reuse key"
    );
    // The v10 VIEW's own fields, one flip each, over an agent capsule that
    // maps /work — the only shape `Capsule::new` lets carry `Some`.
    fn viewed_body() -> Body {
        Body {
            git_view: Some(git_view()),
            ..agent_body()
        }
    }
    let viewed_baseline = build(viewed_body());
    type ViewRotation = (&'static str, fn(&mut CapsuleGitView));
    let view_rotations: [ViewRotation; 7] = [
        ("history", |view| {
            view.history = ArtifactRef::new(hash(0x77), 64, ArtifactPrivacy::Private);
        }),
        ("base_commit", |view| {
            view.base_commit = SmolStr::new("0".repeat(40));
        }),
        ("branch.name", |view| {
            if let Some(branch) = &mut view.branch {
                branch.name = SmolStr::new("trunk");
            }
        }),
        ("branch.commit", |view| {
            if let Some(branch) = &mut view.branch {
                branch.commit = SmolStr::new("1".repeat(40));
            }
        }),
        ("branch absent", |view| view.branch = None),
        ("identity.name", |view| {
            view.identity.name = SmolStr::new("Other");
        }),
        ("identity.email", |view| {
            view.identity.email = SmolStr::new("other@host.test");
        }),
    ];
    for (field, rotate) in view_rotations {
        let mut body = viewed_body();
        let Some(view) = &mut body.git_view else {
            unreachable!("viewed_body declares a git view");
        };
        rotate(view);
        assert_ne!(
            build(body).reuse_key(&test_executor()),
            viewed_baseline.reuse_key(&test_executor()),
            "changing the git view's {field} must rotate the reuse key"
        );
    }
    let mut dropped = viewed_body();
    dropped.git_view = None;
    assert_ne!(
        build(dropped).reuse_key(&test_executor()),
        viewed_baseline.reuse_key(&test_executor()),
        "None and Some fold under different bytes: a capsule without the view \
         must not share an identity with one that has it"
    );

    // The v11 WORK VIEW, same rule: the confined `/work` subset is part of
    // what the capsule IS — two capsules differing only in the view show the
    // action different trees, so neither the id nor the reuse key may merge
    // them, and `None` never aliases a declared view.
    let mut confined = base();
    confined.work_view = Some(CapsuleWorkView {
        include: vec![SmolStr::new("src"), SmolStr::new("out/**")],
    });
    let confined = build(confined);
    assert_ne!(
        confined.reuse_key(&test_executor()),
        baseline.reuse_key(&test_executor()),
        "a declared work view must rotate the reuse key: the stage reads a \
         different tree"
    );
    let mut narrowed = base();
    narrowed.work_view = Some(CapsuleWorkView {
        include: vec![SmolStr::new("src")],
    });
    let narrowed = build(narrowed);
    assert_ne!(
        narrowed.reuse_key(&test_executor()),
        confined.reuse_key(&test_executor()),
        "two views differing in the include list must not share an identity"
    );
    let other_occurrence = build(Body {
        occurrence: OccurrenceId(hash(9)),
        ..base()
    });
    assert_ne!(
        other_occurrence.id(),
        baseline.id(),
        "the capsule id folds the occurrence"
    );
    assert_eq!(
        other_occurrence.reuse_key(&test_executor()),
        baseline.reuse_key(&test_executor()),
        "the reuse key must NOT fold the occurrence: it recognises equal work across \
         occurrences"
    );
}

/// **A turn whose init is `kata-toolhost` encodes no launch vector, and
/// kata owns its `HOME`.** Both nanocode kinds mint a capsule whose encoded
/// turn carries no `argv` — the kind fixes what the container execs — and
/// which decodes back to itself. A declared `HOME` is refused as a name
/// kata renders — naming the tool host's init, its owner, and the kind.
///
/// **Would red if:** the Agent arm encoded a launch vector (a second answer
/// to what the container execs), or `HOME` left
/// `kata_rendered_env` for the nanocode kinds (a declared `HOME` would
/// render twice), or the refusal named another channel as its owner
/// (watched: the credential carrier's text, which a nanocode turn's
/// in-process credential never renders).
#[test]
fn a_toolhost_kind_turn_encodes_no_launch_vector_and_kata_renders_its_home() {
    let build = |adapter: AdapterKind, env: std::collections::BTreeMap<SmolStr, SmolStr>| {
        Capsule::new(
            OccurrenceId(hash(1)),
            PreparedActionId(hash(2)),
            EnvironmentId(hash(3)),
            PlatformId(hash(4)),
            vec![mapping(5, "/work")],
            CapsuleProcess::Agent(AgentTurnSpec {
                adapter,
                provider: None,
                model: None,
                reasoning_effort: None,
                output_schema: None,
                prompt: ArtifactId(hash(7)),
                credential: None,
                env,
            }),
            CapsuleNetwork::Offline,
            None,
            budgets(),
            None,
        )
    };
    let home =
        || std::collections::BTreeMap::from([(SmolStr::new("HOME"), SmolStr::new("/tmp/h"))]);
    for kind in AdapterKind::ALL {
        let capsule = build(kind, std::collections::BTreeMap::new())
            .unwrap_or_else(|error| panic!("{kind:?}: the turn constructs: {error}"));
        let encoded = serde_json::to_value(&capsule).expect("the capsule encodes");
        assert_eq!(
            encoded["process"]["kind"], "agent",
            "{kind:?}: the Agent arm: {encoded}"
        );
        assert!(
            encoded["process"].get("argv").is_none(),
            "{kind:?}: the encoded turn carries no launch vector: {encoded}"
        );
        json_roundtrip(capsule);
        let error = build(kind, home())
            .expect_err("a declared HOME is kata's")
            .to_string();
        // The owner named is the tool host's init, for this kind — a
        // nanocode turn's credential is carried in-process and renders
        // no env at all, so "credential carrier" would name a channel
        // that writes nothing here.
        assert!(
            error.contains("capsule_agent_env_channel_owned")
                && error.contains("`kata-toolhost`")
                && error.contains(kind.as_label())
                && !error.contains("credential carrier"),
            "{kind:?}: the refusal names the tool host's init as `HOME`'s owner: {error}"
        );
    }
}

/// **`Capsule::new`'s v8 refusal: an Egress with no authorities is refused
/// by name**, beside the Agent arm's own: an empty declared model and an
/// output schema on a kind with no channel for one. Each refusal is pinned
/// rather than assumed: an empty egress allowlist would assert a posture
/// that grants nothing.
///
/// **Would red if:** the empty-allowlist guard were dropped (the capsule
/// constructs).
#[test]
fn capsule_new_refuses_an_empty_egress_and_the_agent_arms_empty_declarations() {
    let build = |process: CapsuleProcess| {
        Capsule::new(
            OccurrenceId(hash(1)),
            PreparedActionId(hash(2)),
            EnvironmentId(hash(3)),
            PlatformId(hash(4)),
            vec![mapping(5, "/work")],
            process,
            CapsuleNetwork::Offline,
            None,
            budgets(),
            None,
        )
    };
    let turn = || {
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter: AdapterKind::NanocodeOpenai,
            provider: None,
            model: None,
            reasoning_effort: None,
            output_schema: None,
            prompt: ArtifactId(hash(7)),
            credential: None,
            env: std::collections::BTreeMap::new(),
        })
    };
    build(turn()).expect("an agent turn constructs");

    let error = Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        vec![mapping(5, "/work")],
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh")],
        },
        CapsuleNetwork::Egress {
            allowlist: BTreeSet::new(),
        },
        None,
        budgets(),
        None,
    )
    .expect_err("an egress with no authorities is refused");
    assert!(
        error.to_string().contains("capsule_egress_allowlist_empty"),
        "the refusal is named: {error}"
    );

    // `model: Some("")` is refused too: it and `None` hash alike under
    // `hash_capsule_process`, so without this door two capsules could
    // disagree about a declared field while sharing an id.
    let error = build(CapsuleProcess::Agent(AgentTurnSpec {
        adapter: AdapterKind::NanocodeOpenai,
        provider: None,
        model: Some(SmolStr::new("")),
        reasoning_effort: None,
        output_schema: None,
        prompt: ArtifactId(hash(7)),
        credential: None,
        env: std::collections::BTreeMap::new(),
    }))
    .expect_err("an empty declared model is refused");
    assert!(
        error.to_string().contains("capsule_agent_model_empty"),
        "the refusal is named: {error}"
    );
    // and a DESERIALIZED `Some("")` meets the same door, because
    // `Capsule`'s Deserialize re-runs `new`.
    let spec = build(turn()).expect("the base capsule constructs");
    let mut body = serde_json::to_value(&spec).expect("the capsule encodes");
    body["process"]["model"] = serde_json::json!("");
    let error = serde_json::from_value::<Capsule>(body)
        .expect_err("a decoded empty-model capsule is refused too");
    assert!(
        error.to_string().contains("capsule_agent_model_empty"),
        "the refusal is named on decode: {error}"
    );

    // An output schema on a kind whose protocol has no channel for one is
    // refused, on every kind answering false; a kind that carries one
    // constructs; and a DECODED capsule meets the same door.
    let schema = serde_json::json!({"type": "object"});
    let with_schema = |adapter: AdapterKind| {
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter,
            provider: None,
            model: None,
            reasoning_effort: None,
            output_schema: Some(schema.clone()),
            prompt: ArtifactId(hash(7)),
            credential: None,
            env: std::collections::BTreeMap::new(),
        })
    };
    for adapter in AdapterKind::ALL {
        // The measured table, written here and NOT read from the switch
        // under test: an arm flipped in `carries_strict_output_schema`
        // reds this row instead of moving the expectation with it.
        let carries = match adapter {
            AdapterKind::NanocodeOpenai => true,
            AdapterKind::NanocodeAnthropic | AdapterKind::NanocodeAntigravity => false,
        };
        assert_eq!(
            adapter.carries_strict_output_schema(),
            carries,
            "{adapter:?}: the switch answers the measured table"
        );
        let constructed = build(with_schema(adapter));
        if carries {
            constructed.expect("a kind that carries a schema constructs with one");
        } else {
            let error = constructed.expect_err("a kind with no schema channel refuses one");
            assert!(
                error
                    .to_string()
                    .contains("capsule_agent_output_schema_uncarried"),
                "{adapter:?}: the refusal is named: {error}"
            );
        }
    }
    let mut unschemaed = with_schema(AdapterKind::NanocodeAnthropic);
    if let CapsuleProcess::Agent(turn) = &mut unschemaed {
        turn.output_schema = None;
    }
    let unschemaed =
        build(unschemaed).expect("a nanocode_anthropic turn with no schema constructs");
    let mut body = serde_json::to_value(&unschemaed).expect("the capsule encodes");
    body["process"]["output_schema"] = schema.clone();
    let error = serde_json::from_value::<Capsule>(body)
        .expect_err("a decoded nanocode_anthropic capsule with a schema is refused too");
    assert!(
        error
            .to_string()
            .contains("capsule_agent_output_schema_uncarried"),
        "the refusal is named on decode: {error}"
    );
}

/// **`EgressAuthority`'s refused set refuses, every clause.** The capsule field and
/// `kata_worker::egress_proxy::EgressAllowlist`'s matched set are both built through
/// [`EgressAuthority::new`], so they are one rule. Each row is the entry
/// [`EgressAuthority::new`] must refuse and the clause's fingerprint in the refusal text.
///
/// **Would red if:** any clause of `EgressAuthority::new` were dropped (its
/// row constructs), or the normalisation were dropped (`API.Example.COM`
/// would round-trip case-sensitively).
#[test]
fn egress_authority_refuses_its_whole_refused_set() {
    for (entry, clause) in [
        ("", "EMPTY"),
        ("*.example.com", "PATTERN"),
        ("example?.com", "PATTERN"),
        ("exa mple.com", "not an ASCII alphanumeric or `-`"),
        ("example.com\n", "not an ASCII alphanumeric or `-`"),
        ("example..com", "empty label"),
        ("-example.com", "begins or ends with `-`"),
        (".example.com", "begins or ends with `.`"),
        ("::1", "BRACKETED"),
        ("[example.com]", "an IPv6 literal"),
    ] {
        let error = EgressAuthority::new(entry, 443).unwrap_err().to_string();
        assert!(
            error.contains("egress authority refused"),
            "{entry:?}: {error}"
        );
        assert!(
            error.contains(clause),
            "{entry:?} must hit {clause}: {error}"
        );
    }
    let over = "a".repeat(254) + ".com";
    assert!(
        EgressAuthority::new(&over, 443)
            .unwrap_err()
            .to_string()
            .contains("253-byte"),
        "the 253-byte bound refuses"
    );
    assert!(
        EgressAuthority::new("example.com", 0)
            .unwrap_err()
            .to_string()
            .contains("port 0"),
        "port 0 refuses"
    );
    // The whole point of normalising: the same host spelled in caps is the
    // same authority.
    let authority = EgressAuthority::new("API.Example.COM", 443).expect("a valid pair");
    assert_eq!(authority.host(), "api.example.com");
    assert_eq!(authority.port(), 443);
    EgressAuthority::new("[::1]", 443).expect("a bracketed IPv6 literal");
    EgressAuthority::new("127.0.0.1", 443).expect("a dotted IPv4 literal");
    // A malformed entry INSIDE a serialized allowlist meets the same rule:
    // the raw-mirror decode re-runs `new`.
    let bad = serde_json::json!({"host": "*.example.com", "port": 443});
    serde_json::from_value::<EgressAuthority>(bad)
        .expect_err("a wildcard host must be refused on deserialize");
}

/// **The posture labels the capsule's OWN allowlist, never a re-derived one**,
/// and its wire shape is the one every face serializes: an `Egress`
/// capsule is `egress` over exactly its allowlist, sorted; an `Offline`
/// capsule is `offline`.
#[test]
fn the_capsule_network_posture_labels_the_capsules_own_allowlist() {
    let egress = CapsuleNetwork::Egress {
        allowlist: BTreeSet::from([
            EgressAuthority::new("registry.example", 443).unwrap(),
            EgressAuthority::new("crates.example", 443).unwrap(),
        ]),
    };
    let posture = CapsuleNetworkPosture::of(&egress);
    assert_eq!(
        posture,
        CapsuleNetworkPosture::Egress {
            allowlist: vec![
                "crates.example:443".to_owned(),
                "registry.example:443".to_owned(),
            ],
        }
    );
    assert_eq!(
        serde_json::to_value(&posture).unwrap(),
        serde_json::json!({
            "posture": "egress",
            "allowlist": ["crates.example:443", "registry.example:443"],
        })
    );
    assert_eq!(
        posture.summary(),
        "egress (crates.example:443, registry.example:443)"
    );
    assert_eq!(
        serde_json::from_value::<CapsuleNetworkPosture>(serde_json::to_value(&posture).unwrap())
            .unwrap(),
        posture
    );
    let offline = CapsuleNetworkPosture::of(&CapsuleNetwork::Offline);
    assert_eq!(offline, CapsuleNetworkPosture::Offline);
    assert!(offline.allowlist().is_empty());
    assert_eq!(
        serde_json::to_value(&offline).unwrap(),
        serde_json::json!({"posture": "offline"})
    );
}

/// **The v8 arms' serde shape is pinned: `kind` tags and the id
/// separation.** `CapsuleProcess::Command` and `::Agent` are
/// `kind`-tagged, `CapsuleNetwork::Offline`/`::Egress` are `kind`-tagged,
/// and a Command and an Agent produce different capsule ids — the variant
/// tag folds before any field does.
///
/// **Would red if:** the tags' spellings drifted, or the fold dropped the
/// tag (the two capsules would share an id).
#[test]
fn the_v8_process_and_network_arms_have_their_serde_shape_and_own_ids() {
    let command = CapsuleProcess::Command {
        argv: vec![SmolStr::new("vendor"), SmolStr::new("--stdio")],
    };
    assert_eq!(
        serde_json::to_value(&command).unwrap()["kind"],
        serde_json::json!("command")
    );
    let agent = CapsuleProcess::Agent(AgentTurnSpec {
        adapter: AdapterKind::NanocodeOpenai,
        provider: None,
        model: Some(SmolStr::new("vendor/small")),
        reasoning_effort: None,
        output_schema: None,
        prompt: ArtifactId(hash(7)),
        credential: None,
        env: std::collections::BTreeMap::new(),
    });
    let agent_json = serde_json::to_value(&agent).unwrap();
    assert_eq!(agent_json["kind"], serde_json::json!("agent"));
    assert_eq!(
        serde_json::from_value::<CapsuleProcess>(agent_json).unwrap(),
        agent
    );
    assert_eq!(
        serde_json::to_value(&CapsuleNetwork::Offline).unwrap()["kind"],
        serde_json::json!("offline")
    );
    let egress = CapsuleNetwork::Egress {
        allowlist: BTreeSet::from([EgressAuthority::new("api.vendor.test", 443).unwrap()]),
    };
    let egress_json = serde_json::to_value(&egress).unwrap();
    assert_eq!(egress_json["kind"], serde_json::json!("egress"));
    assert_eq!(
        serde_json::from_value::<CapsuleNetwork>(egress_json).unwrap(),
        egress
    );

    // The domain-separation the design names: different kinds, different
    // capsules — and different reuse keys.
    let build = |process| {
        Capsule::new(
            OccurrenceId(hash(1)),
            PreparedActionId(hash(2)),
            EnvironmentId(hash(3)),
            PlatformId(hash(4)),
            vec![mapping(5, "/work")],
            process,
            CapsuleNetwork::Offline,
            None,
            budgets(),
            None,
        )
        .unwrap()
    };
    let command_capsule = build(CapsuleProcess::Command {
        argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
    });
    let agent_capsule = build(CapsuleProcess::Agent(AgentTurnSpec {
        adapter: AdapterKind::NanocodeOpenai,
        provider: None,
        model: None,
        reasoning_effort: None,
        output_schema: None,
        prompt: ArtifactId(hash(7)),
        credential: None,
        env: std::collections::BTreeMap::new(),
    }));
    assert_ne!(command_capsule.id(), agent_capsule.id());
    assert_ne!(
        command_capsule.reuse_key(&test_executor()),
        agent_capsule.reuse_key(&test_executor())
    );
}

/// **A v7 capsule is refused cleanly by the decode every reader funnels
/// through.** The v7 body spelled the process as a bare `argv` field and
/// carried no `network`; `current_schema_version` refuses it by name before
/// the missing fields are even considered. (`capsule_frame::resolve` wraps
/// the same refusal — the worker-side cell pins the wrap.)
///
/// **Would red if:** a v7-shaped body were silently upgraded (the decode
/// would succeed), or the refusal lost the version number.
#[test]
fn a_v7_capsule_is_refused_by_its_schema_version_on_deserialize() {
    let mut document = serde_json::to_value(capsule(vec![mapping(5, "/work/a")]).unwrap()).unwrap();
    // Shape the body as v7 spelled it: `argv`, no `process`, no `network`.
    let CapsuleProcess::Command { argv } = capsule(vec![mapping(5, "/work/a")])
        .unwrap()
        .process()
        .clone()
    else {
        unreachable!();
    };
    let body = document.as_object_mut().unwrap();
    body.remove("process");
    body.remove("network");
    body.insert("argv".to_owned(), serde_json::to_value(&argv).unwrap());
    body["schema_version"] = serde_json::json!(7);
    let error = serde_json::from_value::<Capsule>(document)
        .expect_err("a v7 capsule body must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 7 is not supported"),
        "the refusal names the version: {error}"
    );
}

#[test]
fn capsule_refuses_a_duplicate_guest_path() {
    let error = capsule(vec![mapping(5, "/work/a"), mapping(6, "/work/a")])
        .expect_err("duplicate guest path must be refused");
    let message = error.to_string();
    assert!(message.contains("/work/a"), "{message}");
    assert!(message.contains("more than once"), "{message}");
}

#[test]
fn guest_path_accepts_every_root_and_refuses_everything_else() {
    for root in GUEST_ROOTS {
        GuestPath::new(*root).unwrap_or_else(|error| panic!("{root} refused: {error}"));
        GuestPath::new(format!("{root}/child")).unwrap();
    }
    for refused in [
        "/home/alice/x",
        "/",
        "/work/../x",
        "/workx",
        "/work/a\u{0}",
        "relative",
        "/work/./a",
        "/work//a",
    ] {
        assert!(
            GuestPath::new(refused).is_err(),
            "{refused:?} must be refused"
        );
    }
    // Exactly PATH_MAX is accepted; one byte more is refused. "/work/" is 6
    // bytes, so the accepted tail is 4090 bytes and the refused one 4091.
    let at_limit = format!("/work/{}", "a".repeat(4096 - "/work/".len()));
    assert_eq!(at_limit.len(), 4096);
    GuestPath::new(at_limit).expect("a 4096-byte guest path is accepted");
    let over_limit = format!("/work/{}", "a".repeat(4097 - "/work/".len()));
    assert_eq!(over_limit.len(), 4097);
    assert!(
        GuestPath::new(over_limit).is_err(),
        "a 4097-byte guest path must be refused"
    );
}

/// Every schema-version carrier in this module, not a sample of them: a
/// carrier whose refusal was never wired would otherwise read a foreign body
/// under this build's field meanings.
#[test]
fn a_foreign_schema_version_is_refused_on_deserialize() {
    fn refuses<T>(carrier: &str, value: &T)
    where
        T: Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let mut document = serde_json::to_value(value).expect("the carrier serializes");
        assert!(
            document.get("schema_version").is_some(),
            "{carrier} must serialize a schema_version to be version-checked"
        );
        // DERIVED from the current version, never a literal: a literal
        // becomes the CURRENT version at the next bump, and the test would
        // then assert that the live schema is refused.
        let foreign = EXECUTION_CONTRACT_SCHEMA_VERSION + 1;
        document["schema_version"] = serde_json::json!(foreign);
        let error = serde_json::from_value::<T>(document)
            .expect_err("a foreign schema_version must be refused")
            .to_string();
        assert!(
            error.contains(&format!("schema_version {foreign}")),
            "{carrier}: {error}"
        );
    }

    refuses("OperationContract", &agent_contract(&["claude"]));
    refuses("OccurrenceRef", &occurrence());
    refuses("PreparedAction", &prepared());
    refuses(
        "ArtifactRef",
        &ArtifactRef::new(hash(7), 99, ArtifactPrivacy::Private),
    );
    refuses(
        "EnvironmentRef",
        &EnvironmentRef::new(ArtifactId(hash(1)), hash(2)),
    );
    refuses("PlatformRef", &PlatformRef::new("x86_64-linux", hash(3)));
    refuses("Capsule", &capsule(vec![mapping(5, "/work/a")]).unwrap());
}

#[test]
fn a_tampered_capsule_id_is_refused_on_deserialize() {
    let mut value = serde_json::to_value(capsule(vec![mapping(5, "/work/a")]).unwrap()).unwrap();
    value["id"] = serde_json::json!(ContentHash::new([0xab; 32]).to_string());
    let error = serde_json::from_value::<Capsule>(value).unwrap_err();
    assert!(
        error.to_string().contains("does not match its body"),
        "{error}"
    );
}

#[test]
fn a_tampered_artifact_id_is_refused_on_deserialize() {
    json_roundtrip(ArtifactRef::new(hash(7), 99, ArtifactPrivacy::Private));
    json_roundtrip(EnvironmentRef::new(ArtifactId(hash(1)), hash(2)));
    json_roundtrip(PlatformRef::new("x86_64-linux", hash(3)));
    let mut value =
        serde_json::to_value(ArtifactRef::new(hash(7), 99, ArtifactPrivacy::Private)).unwrap();
    value["id"] = serde_json::json!(ContentHash::new([0xcd; 32]).to_string());
    assert!(serde_json::from_value::<ArtifactRef>(value).is_err());
}

#[test]
fn wait_shape_and_driver_order_rotate_operation_identity() {
    let wait = |operation| OperationContract::new(StageId(SmolStr::new("pause")), operation);
    let delay = wait(RuntimeOperation::Wait(WaitOperation::For { delay_ms: 0 }));
    let deadline = wait(RuntimeOperation::Wait(WaitOperation::Until { epoch_ms: 0 }));
    assert_ne!(delay.id(), deadline.id());

    let forward = agent_contract(&["claude", "codex"]);
    let reversed = agent_contract(&["codex", "claude"]);
    assert_ne!(forward.id(), reversed.id());
    assert_eq!(forward.id(), agent_contract(&["claude", "codex"]).id());
    json_roundtrip(forward);
    json_roundtrip(delay);
}

/// ONE ENCODING for the durable column and for the content id — the property
/// [`OperationPath::canonical_bytes`] exists to hold.
///
/// It is asserted by REBUILDING the fold from the stored bytes alone, not by
/// comparing `canonical_bytes` to a copy of itself: the 8-byte prefix is fed as
/// the `path` field and each following 4-byte chunk as a `coordinate` field,
/// which is exactly what a reader of `occurrences.operation_path` can do. If the
/// two ever diverge, SQL occurrence uniqueness and `OccurrenceId` would be
/// answering different questions and nothing else in the tree would notice.
#[test]
fn hash_path_folds_exactly_the_canonical_bytes_field_wise() {
    for path in [
        OperationPath(Vec::new()),
        OperationPath(vec![0]),
        OperationPath(vec![3, 5]),
        OperationPath(vec![u32::MAX, 0, 7]),
    ] {
        let mut folded = blake3::Hasher::new();
        hash_path(&mut folded, "path", &path);

        let bytes = path.canonical_bytes();
        assert_eq!(
            bytes.len() % 4,
            0,
            "the stored column CHECK is length(operation_path) % 4 = 0"
        );
        let (count, coordinates) = bytes.split_at(8);
        assert_eq!(
            usize::try_from(u64::from_le_bytes(
                count.try_into().expect("eight-byte count prefix")
            ))
            .expect("coordinate count fits usize"),
            coordinates.len() / 4,
            "the count prefix must agree with the coordinates that follow it"
        );
        let mut rebuilt = blake3::Hasher::new();
        hash_field(&mut rebuilt, "path", count);
        for chunk in coordinates.chunks(4) {
            hash_field(&mut rebuilt, "coordinate", chunk);
        }
        assert_eq!(folded.finalize(), rebuilt.finalize(), "{path:?}");
    }
}

/// The pre-v6 carrier is refused, not read under v6 field meanings. A literal
/// `5` on purpose: this is the version whose `Invoke` named a PACK, and no later
/// bump may make it acceptable again.
#[test]
fn a_v5_contract_is_refused_by_the_schema_version_door() {
    assert_ne!(EXECUTION_CONTRACT_SCHEMA_VERSION, 5);
    let mut document = serde_json::to_value(OperationContract::new(
        StageId(SmolStr::new("child")),
        RuntimeOperation::Invoke {
            program: hash(4),
            params_hash: hash(5),
        },
    ))
    .expect("the contract serializes");
    document["schema_version"] = serde_json::json!(5);
    let error = serde_json::from_value::<OperationContract>(document)
        .expect_err("a v5 contract must be refused")
        .to_string();
    assert!(
        error.contains("schema_version 5 is not supported"),
        "{error}"
    );
}

fn request_fields() -> InputRequestFields<'static> {
    InputRequestFields {
        id: "confirm",
        stage: Some("deploy"),
        question: "Ship it?",
        default_assumption: "no",
        timeout_ms: Some(60_000),
        priority: "high",
        context: Some("release notes"),
    }
}

/// Every field [`input_request_selector`] claims to hash rotates it, and an
/// absent optional field is distinct from an empty one.
#[test]
fn every_input_request_field_rotates_the_selector() {
    let base = input_request_selector(request_fields());
    assert_eq!(base, input_request_selector(request_fields()));
    let rotations: [(&str, InputRequestFields<'static>); 11] = [
        (
            "id",
            InputRequestFields {
                id: "confirm2",
                ..request_fields()
            },
        ),
        (
            "stage",
            InputRequestFields {
                stage: Some("deploy2"),
                ..request_fields()
            },
        ),
        (
            "stage absent",
            InputRequestFields {
                stage: None,
                ..request_fields()
            },
        ),
        (
            "question",
            InputRequestFields {
                question: "Ship it now?",
                ..request_fields()
            },
        ),
        (
            "default_assumption",
            InputRequestFields {
                default_assumption: "yes",
                ..request_fields()
            },
        ),
        (
            "timeout_ms",
            InputRequestFields {
                timeout_ms: Some(60_001),
                ..request_fields()
            },
        ),
        (
            "timeout absent",
            InputRequestFields {
                timeout_ms: None,
                ..request_fields()
            },
        ),
        (
            "priority",
            InputRequestFields {
                priority: "low",
                ..request_fields()
            },
        ),
        (
            "context",
            InputRequestFields {
                context: Some("notes"),
                ..request_fields()
            },
        ),
        (
            "context absent",
            InputRequestFields {
                context: None,
                ..request_fields()
            },
        ),
        (
            "context empty",
            InputRequestFields {
                context: Some(""),
                ..request_fields()
            },
        ),
    ];
    let mut seen = std::collections::HashSet::from([base]);
    for (field, fields) in rotations {
        assert!(
            seen.insert(input_request_selector(fields)),
            "rotating {field} must produce a selector no other rotation produced"
        );
    }
    // Absent and empty are distinct for every optional field, not only context.
    assert_ne!(
        input_request_selector(InputRequestFields {
            stage: None,
            ..request_fields()
        }),
        input_request_selector(InputRequestFields {
            stage: Some(""),
            ..request_fields()
        }),
    );
}

/// Both new operation shapes fold every field they carry into the operation
/// identity, and the new wait mode is distinct from the other two.
#[test]
fn the_v6_operation_shapes_fold_every_field() {
    let contract = |operation| OperationContract::new(StageId(SmolStr::new("s")), operation);
    let invoke = |program, params_hash| {
        contract(RuntimeOperation::Invoke {
            program,
            params_hash,
        })
        .id()
    };
    assert_ne!(
        invoke(hash(1), hash(2)),
        invoke(hash(3), hash(2)),
        "program"
    );
    assert_ne!(
        invoke(hash(1), hash(2)),
        invoke(hash(1), hash(3)),
        "params_hash"
    );
    assert_ne!(
        invoke(hash(1), hash(2)),
        invoke(hash(2), hash(1)),
        "program and params_hash are distinct fields"
    );

    let input = |request| contract(RuntimeOperation::Wait(WaitOperation::Input { request })).id();
    assert_ne!(input(hash(1)), input(hash(2)), "request");
    let zero_wait = |wait| contract(RuntimeOperation::Wait(wait)).id();
    let ids = [
        zero_wait(WaitOperation::Input {
            request: ContentHash::new([0; 32]),
        }),
        zero_wait(WaitOperation::For { delay_ms: 0 }),
        zero_wait(WaitOperation::Until { epoch_ms: 0 }),
    ];
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[0], ids[2]);

    json_roundtrip(contract(RuntimeOperation::Invoke {
        program: hash(1),
        params_hash: hash(2),
    }));
    json_roundtrip(contract(RuntimeOperation::Wait(WaitOperation::Input {
        request: hash(9),
    })));
}

/// The program-operation coordinate and its ONE inverse agree on every path, and the
/// inverse refuses every spelling that does not render back to itself.
#[test]
fn the_program_operation_coordinate_round_trips() {
    for path in [
        OperationPath(vec![0]),
        OperationPath(vec![7]),
        OperationPath(vec![3, 0, 12]),
        OperationPath(vec![u32::MAX, 1]),
    ] {
        let rendered = path.program_operation_stage_id();
        assert_eq!(
            OperationPath::from_program_operation_stage_id(&rendered),
            Some(path.clone()),
            "{rendered}"
        );
    }
    assert_eq!(
        OperationPath(vec![3, 0, 12]).program_operation_stage_id(),
        "#op/3.0.12"
    );
    for refused in [
        "classify",
        "#op/",
        "#op",
        "op/1",
        "#op/1.",
        "#op/.1",
        "#op/1..2",
        "#op/01",
        "#op/+1",
        "#op/-1",
        "#op/4294967296",
        "#op/1 ",
        "x#op/1",
        "#branch-skip",
    ] {
        assert_eq!(
            OperationPath::from_program_operation_stage_id(refused),
            None,
            "{refused:?} is not a program-operation coordinate"
        );
    }
}

/// `env:<VAR>`'s refused set, stated: every name that is not the POSIX
/// `[A-Za-z_][A-Za-z0-9_]*` shape, and every name kata's own boundary
/// plumbing renders into a capsule's `process.env`, which in the worker's
/// environment holds a plumbing value, not a key — the two ways a
/// credential source arrives misdelivered.
#[test]
fn env_credential_source_refuses_malformed_and_plumbing_owned_names() {
    for declared in [
        // Not the POSIX shape: empty, a digit first, a `=` that would split
        // the rendered `KEY=value` entry into two variables, a NUL, a dash.
        "env:",
        "env:1KEY",
        "env:BAD-NAME",
        "env:TWO=ONE",
        "env:HAS\0NUL",
        // The plumbing-owned names — `CREDENTIAL_ENV_RESERVED` verbatim.
        "env:PATH",
        "env:HTTP_PROXY",
        "env:HTTPS_PROXY",
        "env:http_proxy",
        "env:https_proxy",
        "env:ALL_PROXY",
        "env:all_proxy",
        "env:NO_PROXY",
        "env:no_proxy",
        "env:HOME",
        "env:XDG_RUNTIME_DIR",
    ] {
        assert_eq!(
            CredentialSource::from_declared(declared),
            None,
            "{declared} must refuse"
        );
    }
    // The user-manager variable is refused naming its own owner, not as a
    // value the capsule's plumbing would shadow.
    let why = credential_env_refusal(USER_MANAGER_ENV).expect("XDG_RUNTIME_DIR refuses");
    assert!(
        why.contains("user-manager clients")
            && why.contains("`systemd-run`")
            && why.contains("`systemctl`")
            && !why.contains("shadow"),
        "{why}"
    );
    // And the whole set is named: a name added to the plumbing without a
    // matching reservation fails here rather than silently colliding.
    for name in CREDENTIAL_ENV_RESERVED {
        assert!(
            credential_env_refusal(name).is_some(),
            "{name} is plumbing-owned and must refuse"
        );
    }
    // The admitted side: a credential-shaped name is the point of this
    // channel — only the declared `env` map bans `*_KEY` spellings.
    for declared in ["env:KATA_API_KEY", "env:_PRIVATE", "env:VENDOR_TOKEN"] {
        let Some(CredentialSource::EnvVar { var }) = CredentialSource::from_declared(declared)
        else {
            panic!("{declared} is the shape the channel exists to carry");
        };
        assert_eq!(format!("env:{var}"), declared, "as_declared is the inverse");
    }
}

/// **A declared `env` name kata itself renders is refused — under the
/// name of the channel that owns it.** [`kata_rendered_env`] is the one
/// statement of what the worker writes into `process.env` beside the
/// declared map: `PATH`, the egress plumbing's eight, and the toolhost
/// init's `HOME`. Each row declares one of them and the refusal names both
/// the refusal and the owning channel — a name kata renders would shadow
/// or be shadowed.
///
/// **Would red if:** a rendered name dropped out of the refused set (its
/// row constructs), or `Deserialize` stopped re-running `Capsule::new` (the
/// decode row admits a colliding key).
#[test]
fn a_declared_env_naming_a_channel_kata_renders_is_refused_under_its_owner() {
    let capsule_with_env = |key: &str| -> KataResult<Capsule> {
        Capsule::new(
            OccurrenceId(hash(1)),
            PreparedActionId(hash(2)),
            EnvironmentId(hash(3)),
            PlatformId(hash(4)),
            vec![mapping(5, "/work")],
            CapsuleProcess::Agent(AgentTurnSpec {
                adapter: AdapterKind::NanocodeOpenai,
                provider: None,
                model: None,
                reasoning_effort: None,
                output_schema: None,
                prompt: ArtifactId(hash(7)),
                credential: None,
                env: [(SmolStr::new(key), SmolStr::new("x"))]
                    .into_iter()
                    .collect(),
            }),
            CapsuleNetwork::Offline,
            None,
            budgets(),
            None,
        )
    };
    for (key, channel) in [
        ("PATH", "path_prepend"),
        ("HTTP_PROXY", "the egress plumbing"),
        ("HTTPS_PROXY", "the egress plumbing"),
        ("http_proxy", "the egress plumbing"),
        ("https_proxy", "the egress plumbing"),
        ("ALL_PROXY", "the egress plumbing"),
        ("all_proxy", "the egress plumbing"),
        ("NO_PROXY", "the egress plumbing"),
        ("no_proxy", "the egress plumbing"),
        ("HOME", "`kata-toolhost`"),
        ("XDG_RUNTIME_DIR", "user-manager clients"),
    ] {
        let error = capsule_with_env(key)
            .expect_err("a declared name kata renders is refused")
            .to_string();
        assert!(
            error.contains("capsule_agent_env_channel_owned"),
            "{key}: the refusal is BY NAME: {error}"
        );
        assert!(
            error.contains(key) && error.contains(channel),
            "{key}: the refusal must name the variable and its owning channel ({channel}): {error}"
        );
    }
    // THE DECODE DOOR — `Capsule`'s Deserialize re-runs `new`, so a
    // serialized capsule carrying a colliding key meets the same refusal.
    let spec = capsule_with_env("TERM").expect("a clean capsule constructs");
    let mut body = serde_json::to_value(&spec).expect("the capsule encodes");
    body["process"]["env"]["PATH"] = serde_json::json!("x");
    let error = serde_json::from_value::<Capsule>(body)
        .expect_err("a decoded collision is refused too")
        .to_string();
    assert!(
        error.contains("capsule_agent_env_channel_owned"),
        "the refusal is named on decode: {error}"
    );
    // The reserved set is still exactly the eleven names the toolhost init
    // and the plumbing render or the worker keeps for its user-manager
    // clients — a twelfth arrives only through the constants it is built
    // from.
    assert_eq!(
        CREDENTIAL_ENV_RESERVED.len(),
        11,
        "PATH + EGRESS_PLUMBING_ENV + HOME + XDG_RUNTIME_DIR"
    );
}

/// **`kata_login` parses, spells and serializes as itself** — the persisted
/// `TurnCredentialRef` shape is `{"kind":"kata_login"}` — an `env:<VAR>`
/// source parses and spells as itself, and a host login's spelling
/// (`codex_login`) parses to no source.
///
/// **Would red if:** either spelling drifted from its parse or its wire
/// shape, or a host login parsed.
#[test]
fn the_credential_sources_parse_spell_and_persist_as_themselves() {
    let kata_login = CredentialSource::KataLogin;
    assert_eq!(
        CredentialSource::from_declared("kata_login"),
        Some(kata_login.clone())
    );
    assert_eq!(kata_login.as_declared(), "kata_login");
    let reference = TurnCredentialRef {
        mode: crate::metering::CredentialMode::Subscription,
        source: kata_login,
    };
    let json = serde_json::to_string(&reference).unwrap();
    assert_eq!(
        json,
        r#"{"mode":"subscription","source":{"kind":"kata_login"}}"#
    );
    assert_eq!(
        serde_json::from_str::<TurnCredentialRef>(&json).unwrap(),
        reference
    );
    let env = CredentialSource::EnvVar {
        var: SmolStr::new("OPENAI_API_KEY"),
    };
    assert_eq!(
        CredentialSource::from_declared("env:OPENAI_API_KEY"),
        Some(env.clone())
    );
    assert_eq!(env.as_declared(), "env:OPENAI_API_KEY");
    assert_eq!(CredentialSource::from_declared("codex_login"), None);
}

#[test]
fn shell_capture_spec_is_skip_serialized_when_absent_and_folds_identity_when_present() {
    let base = Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        vec![mapping(5, "/work")],
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
        },
        CapsuleNetwork::Offline,
        None,
        budgets(),
        None,
    )
    .expect("base command capsule constructs");

    let base_json = serde_json::to_value(&base).expect("serialize base");
    assert!(
        base_json.get("shell_capture").is_none(),
        "default command capsule omits shell_capture so existing goldens stay byte-identical"
    );

    let structured = base
        .clone()
        .with_shell_capture(ShellCaptureSpec::structured(4096).expect("valid spec"))
        .expect("structured capture attaches to command capsule");
    let verdict = base
        .clone()
        .with_shell_capture(ShellCaptureSpec::structured_verdict(4096).expect("valid spec"))
        .expect("structured_verdict capture attaches to command capsule");
    let smaller_tail = base
        .clone()
        .with_shell_capture(ShellCaptureSpec::structured(1024).expect("valid spec"))
        .expect("custom tail_bytes attaches");

    assert_ne!(base.id(), structured.id());
    assert_ne!(structured.id(), verdict.id());
    assert_ne!(structured.id(), smaller_tail.id());
    assert!(!base.has_reuse_inputs_of(&structured));
    assert!(!structured.has_reuse_inputs_of(&verdict));
    assert!(!structured.has_reuse_inputs_of(&smaller_tail));

    // JSON roundtrip recomputes and accepts the id.
    let encoded = serde_json::to_string(&verdict).expect("encode verdict capsule");
    let decoded: Capsule = serde_json::from_str(&encoded).expect("decode verdict capsule");
    assert_eq!(decoded, verdict);
    assert_eq!(
        decoded.shell_capture(),
        Some(&ShellCaptureSpec {
            mode: ShellCaptureMode::StructuredVerdict,
            tail_bytes: 4096,
        })
    );
}

#[test]
fn shell_capture_refuses_raw_spec_invalid_tail_and_agent_capsules() {
    let raw_err = ShellCaptureSpec {
        mode: ShellCaptureMode::Raw,
        tail_bytes: DEFAULT_SHELL_CAPTURE_TAIL_BYTES,
    }
    .validate()
    .expect_err("Raw is refused inside ShellCaptureSpec");
    assert!(raw_err.to_string().contains("shell_capture_raw_disallowed"));

    let zero_err = ShellCaptureSpec::structured(0).expect_err("0 tail_bytes refused");
    assert!(
        zero_err
            .to_string()
            .contains("shell_capture_tail_bytes_out_of_range")
    );

    let huge_err = ShellCaptureSpec::structured(MAX_SHELL_CAPTURE_TAIL_BYTES + 1)
        .expect_err("over-ceiling tail_bytes refused");
    assert!(
        huge_err
            .to_string()
            .contains("shell_capture_tail_bytes_out_of_range")
    );

    let agent_capsule = Capsule::new(
        OccurrenceId(hash(1)),
        PreparedActionId(hash(2)),
        EnvironmentId(hash(3)),
        PlatformId(hash(4)),
        vec![mapping(5, "/work")],
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter: AdapterKind::NanocodeOpenai,
            provider: None,
            model: None,
            reasoning_effort: None,
            output_schema: None,
            prompt: ArtifactId(hash(7)),
            credential: None,
            env: std::collections::BTreeMap::new(),
        }),
        CapsuleNetwork::Offline,
        None,
        budgets(),
        None,
    )
    .expect("agent capsule constructs");

    let agent_err = agent_capsule
        .with_shell_capture(ShellCaptureSpec::structured(4096).unwrap())
        .expect_err("shell_capture on Agent must be refused");
    assert!(
        agent_err
            .to_string()
            .contains("shell_capture_requires_command")
    );
}

#[test]
fn build_cache_policy_validates_scope_and_bounds_on_construct_and_deserialize() {
    let rw = BuildCachePolicy::read_write("kata.rust-ci_01").unwrap();
    assert_eq!(rw.scope(), "kata.rust-ci_01");
    assert_eq!(rw.mode(), BuildCacheMode::ReadWrite);
    assert_eq!(rw.max_object_bytes(), DEFAULT_BUILD_CACHE_MAX_OBJECT_BYTES);
    assert_eq!(rw.max_write_bytes(), DEFAULT_BUILD_CACHE_MAX_WRITE_BYTES);
    json_roundtrip(rw);

    let ro = BuildCachePolicy::read_only("a").unwrap();
    assert_eq!(ro.mode(), BuildCacheMode::ReadOnly);
    assert_eq!(ro.max_write_bytes(), 0);
    json_roundtrip(ro);

    // Omitted optional ceilings default cleanly on deserialize.
    let minimal: BuildCachePolicy =
        serde_json::from_str(r#"{"scope":"proj-1","mode":"read_write"}"#).unwrap();
    assert_eq!(
        minimal.max_object_bytes(),
        DEFAULT_BUILD_CACHE_MAX_OBJECT_BYTES
    );
    assert_eq!(
        minimal.max_write_bytes(),
        DEFAULT_BUILD_CACHE_MAX_WRITE_BYTES
    );

    // Scope refused set.
    let bad_scopes = [
        "",
        "Upper",
        "-leading-dash",
        ".leading-dot",
        "_leading_underscore",
        "a/b",
        "a\\b",
        "a..b",
        "proj with space",
        "proj\0nul",
        &"a".repeat(65),
    ];
    for bad in bad_scopes {
        assert!(
            BuildCachePolicy::read_only(bad).is_err(),
            "scope {bad:?} must be refused"
        );
        let raw = serde_json::json!({
            "scope": bad,
            "mode": "read_only",
            "max_object_bytes": 1024,
            "max_write_bytes": 0,
        });
        assert!(
            serde_json::from_value::<BuildCachePolicy>(raw).is_err(),
            "deserializing bad scope {bad:?} must be refused"
        );
    }

    // Object and write ceiling bounds.
    assert!(
        BuildCachePolicy::new("ok", BuildCacheMode::ReadWrite, 0, 1024).is_err(),
        "zero max_object_bytes must be refused"
    );
    assert!(
        BuildCachePolicy::new(
            "ok",
            BuildCacheMode::ReadWrite,
            HARD_MAX_BUILD_CACHE_OBJECT_BYTES + 1,
            1024,
        )
        .is_err(),
        "max_object_bytes above hard ceiling must be refused"
    );
    assert!(
        BuildCachePolicy::new(
            "ok",
            BuildCacheMode::ReadWrite,
            1024,
            HARD_MAX_BUILD_CACHE_WRITE_BYTES + 1,
        )
        .is_err(),
        "max_write_bytes above hard ceiling must be refused"
    );
}

#[test]
fn capsule_build_cache_is_omitted_when_none_and_deterministically_hashed_when_some() {
    let base = capsule(vec![mapping(5, "/work")]).unwrap();
    let base_json = serde_json::to_value(&base).unwrap();
    assert!(
        base_json.get("build_cache").is_none(),
        "serialized capsule must omit build_cache when None"
    );
    json_roundtrip(base.clone());

    let read_only_policy = BuildCachePolicy::read_only("repo-a").unwrap();
    let read_write_policy = BuildCachePolicy::read_write("repo-a").unwrap();
    let other_scope = BuildCachePolicy::read_only("repo-b").unwrap();
    let smaller_obj = BuildCachePolicy::read_write("repo-a")
        .unwrap()
        .with_max_object_bytes(1024 * 1024)
        .unwrap();

    let cap_reader = base.clone().with_build_cache(read_only_policy.clone());
    let cap_reader_again = base.clone().with_build_cache(read_only_policy);
    let cap_writer = base.clone().with_build_cache(read_write_policy);
    let cap_other = base.clone().with_build_cache(other_scope);
    let cap_smaller = base.clone().with_build_cache(smaller_obj);

    // Deterministic id and reuse key.
    assert_eq!(cap_reader.id(), cap_reader_again.id());
    assert_eq!(
        cap_reader.reuse_key(&test_executor()),
        cap_reader_again.reuse_key(&test_executor())
    );

    // Every policy axis moves both CapsuleId and CapsuleReuseKey.
    for (label, other) in [
        ("none vs ro", &base),
        ("ro vs rw", &cap_writer),
        ("scope", &cap_other),
        ("max_object_bytes", &cap_smaller),
    ] {
        assert_ne!(cap_reader.id(), other.id(), "{label} must move CapsuleId");
        assert_ne!(
            cap_reader.reuse_key(&test_executor()),
            other.reuse_key(&test_executor()),
            "{label} must move CapsuleReuseKey"
        );
    }

    // Roundtrip succeeds and preserves build_cache.
    let raw_writer = serde_json::to_string(&cap_writer).unwrap();
    let roundtripped: Capsule = serde_json::from_str(&raw_writer).unwrap();
    assert_eq!(roundtripped, cap_writer);
    assert_eq!(roundtripped.build_cache(), cap_writer.build_cache());

    // Combining build_cache and shell_capture preserves both in either builder order.
    let spec = ShellCaptureSpec::structured(4096).unwrap();
    let policy = BuildCachePolicy::read_write("repo-a").unwrap();
    let bc_then_sc = base
        .clone()
        .with_build_cache(policy.clone())
        .with_shell_capture(spec.clone())
        .unwrap();
    let sc_then_bc = base
        .clone()
        .with_shell_capture(spec)
        .unwrap()
        .with_build_cache(policy);
    assert_eq!(bc_then_sc, sc_then_bc);
    json_roundtrip(bc_then_sc);

    // Tampering with build_cache without updating capsule id is refused on deserialize.
    let mut tampered = serde_json::to_value(&cap_reader).unwrap();
    tampered["build_cache"]["mode"] = serde_json::json!("read_write");
    let err = serde_json::from_value::<Capsule>(tampered)
        .expect_err("tampered build_cache mode must fail capsule id check")
        .to_string();
    assert!(
        err.contains("does not match its body"),
        "unexpected error: {err}"
    );
}
