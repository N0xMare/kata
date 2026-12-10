# kata workflow standard-library helpers.
#
# This module is an authoring layer on kata's native workflow DSL:
# stage builders call the native `stage(...)` builtin (returning a StageRef).
# The consumer calls `workflow(...)` to drain its graph into a checked workflow.
# Runtime effects still belong to checked IR stages and native
# Rust execution primitives. `cost_budget` is a native kata DSL builtin
# (globally available, no load needed): the native
# `workflow(cost_budget=..)` and `sandbox_profile(net=..)` builtins accept the
# dict shapes they produce.
#
# This module only DEFINES functions at module scope; it never calls stage() or
# workflow() at import time, so it stays clean under the loader's isolation. A
# consumer pack composes these builders before calling the native workflow().

def json_only(shape):
    return (
        "Respond with exactly one JSON object and nothing else. " +
        "No markdown fence, no prose before or after. Shape:\n\n" + shape
    )

def _stage_deps(depends_on):
    if depends_on == None:
        return []
    return depends_on

def _json_string(value):
    text = str(value)
    text = text.replace("\\", "\\\\")
    text = text.replace("\"", "\\\"")
    text = text.replace("\n", "\\n")
    text = text.replace("\r", "\\r")
    text = text.replace("\t", "\\t")
    return "\"" + text + "\""

def _json_string_array(values):
    return "[" + ", ".join([_json_string(value) for value in values]) + "]"

_MEMORY_KINDS = [
    "objective",
    "task",
    "scenario",
    "validation_criterion",
    "decision",
    "finding",
    "claim",
    "artifact",
    "candidate",
    "risk",
    "memory_link",
    "summary",
]

_MEMORY_STATUSES = [
    "proposed",
    "active",
    "superseded",
    "resolved",
    "rejected",
    "parked",
]

def _validate_memory_filter(name, value, allowed):
    if value == None:
        return
    if type(value) != "string" or value not in allowed:
        fail(name + " must be one of " + str(allowed))

def memory_snapshot_stage(id, kind = None, status = "active", depends_on = None):
    _validate_memory_filter("memory_snapshot_stage.kind", kind, _MEMORY_KINDS)
    _validate_memory_filter("memory_snapshot_stage.status", status, _MEMORY_STATUSES)
    # The native `memory_snapshot()` builtin: a typed main-side
    # read of the node's memory store, resolved through the same durable
    # accepted-completion path a worker result would take — no process,
    # capsule, worker, sandbox, or loopback API. A shell stage shelling
    # `kata --api-url ... memory snapshot` would need the `kata` binary on
    # the operator's `$PATH`, `$KATA_API_URL` from the ambient environment
    # and host networking to reach 127.0.0.1 — that is, `sandbox = "host"`,
    # which every `oci` node refuses by name
    # (`host_sandbox_unsupported_under_oci`). The
    # snapshot is still never content-cached (`cache_policy = "disabled"` is
    # authored on the lowered stage): its answer is a function of the node's
    # live memory revision, not of any declared input.
    #
    # The stage's output envelope declares the snapshot's five fields, so
    # `{{ stages.<id>.parsed.* }}` reads exactly the shape the loopback stage
    # produced: `schema_version`, `generated_at_ms`, `revision_head`,
    # `object_count`, `objects`.
    return memory_snapshot(
        id = id,
        kind = kind if kind != None else "",
        status = status if status != None else "",
        depends_on = _stage_deps(depends_on),
    )

# None is only an omission sentinel: the caller must explicitly choose a
# repo-relative read closure or the coarse whole-tree key.
def _declared_reads(reads):
    if reads == "whole-tree":
        return []
    if type(reads) != "list":
        fail("reads is required: use a list of repo-relative globs or \"whole-tree\"")
    return reads

def shell_json_stage(
    id,
    run,
    outputs = None,
    produces = None,
    reads = None,
    depends_on = None,
    timeout_ms = 0,
    capture = "",
    exit_policy = "",
    allow_nonzero_exit = False,
    build_cache = None,
):
    if allow_nonzero_exit and exit_policy and exit_policy != "content":
        fail("allow_nonzero_exit = True conflicts with exit_policy = " + repr(exit_policy))
    resolved_exit_policy = "content" if allow_nonzero_exit else exit_policy
    kwargs = {
        "id": id,
        "agent": "shell",
        "run": "set -eu\n" + run,
        "reads": _declared_reads(reads),
        "depends_on": depends_on or [],
        "timeout_ms": timeout_ms,
        "progress_visibility": "summary",
    }
    if capture:
        kwargs["capture"] = capture
    if resolved_exit_policy:
        kwargs["exit_policy"] = resolved_exit_policy
    if outputs != None:
        kwargs["outputs"] = outputs
    if produces != None:
        kwargs["produces"] = produces
    if build_cache != None:
        kwargs["build_cache"] = build_cache
    return stage(**kwargs)

def shell_capture_stage(
    id,
    run,
    outputs = None,
    produces = None,
    reads = None,
    depends_on = None,
    timeout_ms = 0,
    allow_nonzero_exit = False,
    verdict = False,
    build_cache = None,
):
    return shell_json_stage(
        id = id,
        run = run,
        outputs = outputs,
        produces = produces,
        reads = reads,
        depends_on = depends_on,
        timeout_ms = timeout_ms,
        capture = "structured_verdict" if verdict else "structured",
        allow_nonzero_exit = allow_nonzero_exit,
        build_cache = build_cache,
    )

def workspace_write_stage(
    id,
    run,
    outputs,
    reads = None,
    produces_files = None,
    depends_on = None,
    timeout_ms = 0,
    build_cache = None,
):
    read_closure = _declared_reads(reads)
    if produces_files == None:
        produces_files = []
    if type(produces_files) != "list":
        fail("produces_files must be a list of repo-relative globs")
    if bool(read_closure) != bool(produces_files):
        fail("reads and produces_files must both be non-empty lists, or both empty (reads may be \"whole-tree\")")
    kwargs = {
        "id": id,
        "agent": "shell",
        # The materialized default is read-only, so the writable view is declared.
        "sandbox": sandbox_profile(workspace = "rw"),
        "run": "set -eu\n" + run,
        "outputs": outputs,
        "reads": read_closure,
        "produces_files": produces_files,
        "depends_on": depends_on or [],
        "timeout_ms": timeout_ms,
        "progress_visibility": "summary",
    }
    if build_cache != None:
        kwargs["build_cache"] = build_cache
    return stage(**kwargs)

def effect_stage(id, op, depends_on = None, label = None, approval = False, approval_reason = "", title = None, body = None):
    if op not in ["commit", "park", "promote", "forge_export"]:
        fail("effect_stage op must be commit, park, promote, or forge_export")
    if op == "park" and (label == None or not label.strip()):
        fail("effect_stage park requires a non-empty label")
    if op != "forge_export" and (title != None or body != None):
        fail("effect_stage title/body are only valid on op = \"forge_export\"")
    return stage(
        id = id,
        agent = "workspace_effect",
        op = op,
        depends_on = depends_on or [],
        label = label or "",
        approval = approval,
        approval_reason = approval_reason,
        title = title or "",
        body = body or "",
        progress_visibility = "summary",
    )

def agent_stage(
    id,
    prompt,
    agent = "default",
    outputs = None,
    produces = None,
    reads = "whole-tree",
    produces_files = None,
    depends_on = None,
    writable = True,
    approval = False,
    approval_reason = "",
    timeout_ms = 0,
    memory_mb = 4096,
    pids = 256,
):
    read_closure = _declared_reads(reads)
    ws = "rw" if writable else "ro"
    image = {}
    if memory_mb != None:
        image["memory_mb"] = memory_mb
    if pids != None:
        image["pids"] = pids
    sandbox = sandbox_profile(workspace = ws, image = image) if image else sandbox_profile(workspace = ws)
    kwargs = {
        "id": id,
        "agent": agent,
        "prompt": prompt,
        "sandbox": sandbox,
        "reads": read_closure,
        "depends_on": depends_on or [],
        "approval": approval,
        "approval_reason": approval_reason,
        "timeout_ms": timeout_ms,
        "progress_visibility": "summary",
    }
    if outputs != None:
        kwargs["outputs"] = outputs
    if produces != None:
        kwargs["produces"] = produces
    if produces_files != None:
        kwargs["produces_files"] = produces_files
    return stage(**kwargs)

def _is_variant_label_char(ch):
    return (
        ("a" <= ch and ch <= "z") or
        ("A" <= ch and ch <= "Z") or
        ("0" <= ch and ch <= "9") or
        ch == "_" or
        ch == "-"
    )

def _normalize_ab_variants(variants):
    entries = []
    if type(variants) == "dict":
        for key in sorted(variants.keys()):
            if type(key) != "string" or not key.strip():
                fail("ab_eval variant key must be a non-empty string: " + repr(key))
            cfg = variants[key]
            if type(cfg) != "dict":
                fail("ab_eval variant " + repr(key) + " must be a dict")
            item = dict(cfg)
            item["name"] = key
            entries.append((key, item))
    elif type(variants) == "list":
        for raw in variants:
            if type(raw) != "dict":
                fail("ab_eval variants list entries must be dicts with a 'name' key")
            label = raw.get("name")
            if type(label) != "string" or not label.strip():
                fail("ab_eval variant dict requires a non-empty string 'name'")
            item = dict(raw)
            entries.append((label, item))
    else:
        fail("ab_eval variants must be a list of dicts or a dict mapping variant name to config")
    if len(entries) < 2 or len(entries) > 16:
        fail("ab_eval requires between 2 and 16 variants (got " + str(len(entries)) + ")")
    seen = {}
    for pair in entries:
        label = pair[0]
        if label in seen:
            fail("ab_eval duplicate variant name: " + repr(label))
        for i in range(len(label)):
            if not _is_variant_label_char(label[i]):
                fail("ab_eval variant name must use only [a-zA-Z0-9_-]: " + repr(label))
        seen[label] = True
    return entries

def ab_eval(
    name,
    variants,
    stage_fn,
    depends_on = None,
    summary_reads = "whole-tree",
    timeout_ms = 0,
):
    if type(name) != "string" or not name.strip():
        fail("ab_eval requires a non-empty string name")
    for i in range(len(name)):
        if not _is_variant_label_char(name[i]):
            fail("ab_eval name must use only [a-zA-Z0-9_-]: " + repr(name))
    normalized = _normalize_ab_variants(variants)
    upstream = _stage_deps(depends_on)
    branch_refs = []
    variant_meta = []
    for pair in normalized:
        label = pair[0]
        cfg = pair[1]
        branch_id = name + "__" + label
        meta = dict(cfg)
        meta["name"] = label
        meta["stage_id"] = branch_id
        meta["depends_on"] = list(upstream)
        ref = stage_fn(branch_id, meta)
        branch_refs.append(ref)
        variant_meta.append({
            "name": label,
            "stage_id": branch_id,
            "stage": ref,
        })
    join_ref = parallel(*branch_refs)
    names_json = _json_string_array([m["name"] for m in variant_meta])
    stage_ids_json = _json_string_array([m["stage_id"] for m in variant_meta])
    summary_ref = shell_json_stage(
        id = name + "__summary",
        run = (
            "printf '{\"eval\":%s,\"variant_count\":%d,\"variants\":%s,\"stage_ids\":%s}\\n'" % (
                _json_string(name),
                len(variant_meta),
                names_json,
                stage_ids_json,
            )
        ),
        outputs = {
            "eval": "string",
            "variant_count": "int",
            "variants": "list[string]",
            "stage_ids": "list[string]",
        },
        reads = summary_reads,
        depends_on = [join_ref],
        timeout_ms = timeout_ms,
    )
    return {
        "name": name,
        "roots": branch_refs,
        "join": join_ref,
        "summary": summary_ref,
        "variants": variant_meta,
    }
