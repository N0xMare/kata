# debug-fix — reproduce bug with failing regression test first, then fix & verify.
#
# 1. `reproduce` writes a minimal regression test reproducing the bug before fixing.
# 2. `fix` implements the root-cause fix without weakening the regression test.
# 3. `verify` runs the deterministic test command offline to prove green.
#
# Usage:
#   kata run debug-fix --param bug="Panic on empty input" --param test_cmd="cargo test parse_empty"

load("kata/std.star", "agent_stage", "json_only", "shell_json_stage")

reproduce = agent_stage(
    id = "reproduce",
    agent = "default",
    writable = True,
    prompt = (
        "Write a minimal, deterministic regression test that reproduces this bug:\n\n" +
        "{{ params.bug }}\n\n" +
        "Do NOT fix the bug yet — only add the failing regression test.\n\n" +
        json_only("{\"test_file\": \"<path>\", \"repro_summary\": \"<why it fails>\"}")
    ),
    outputs = {
        "test_file": "string",
        "repro_summary": "string",
    },
)

fix = agent_stage(
    id = "fix",
    agent = "default",
    writable = True,
    depends_on = [reproduce],
    prompt = (
        "Fix the root cause of this bug without weakening the regression test in " +
        "`{{ stages.reproduce.parsed.test_file }}`:\n\n" +
        "{{ params.bug }}\n\n" +
        "Reproduction notes: {{ stages.reproduce.parsed.repro_summary }}\n" +
        "{% if review.iteration > 0 %}Previous test run failed (iteration {{ review.iteration }}):\n{{ review.feedback }}\n{% endif %}\n" +
        json_only("{\"root_cause\": \"<cause>\", \"fix_summary\": \"<summary>\"}")
    ),
    outputs = {
        "root_cause": "string",
        "fix_summary": "string",
    },
)

verify = shell_json_stage(
    id = "verify",
    reads = "whole-tree",
    depends_on = [fix],
    run = """
cmd={{ params.test_cmd | shquote }}
log_file="$(mktemp)"
rc=0
sh -lc "$cmd" >"$log_file" 2>&1 || rc=$?
tail_text="$(tail -c 4096 "$log_file" | LC_ALL=C tr -c '\\040-\\176' ' ' | tr '\\\\"' '  ')"
rm -f "$log_file"
if [ "$rc" -eq 0 ]; then
  printf '{"verdict":"passed","exit_code":0,"feedback":"%s"}\n' "$tail_text"
else
  printf '{"verdict":"failed","exit_code":%d,"feedback":"%s"}\n' "$rc" "$tail_text"
fi
""",
    produces = contract("debug_verify_verdict", {
        "verdict": field(enum("passed", "failed", "blocked")),
        "exit_code": field("integer"),
        "feedback": field("string"),
    }),
    timeout_ms = 600000,
)

fix_loop = loop(
    body = fix,
    gate = verify,
    max_iterations = 4,
    on_exhaustion = "escalate",
    gate_verdict = {
        "field": "verdict",
        "approve": ["passed"],
        "refine": ["failed"],
        "block": ["blocked"],
    },
    bounds = [time_bound(1800000)],
)

workflow(
    "debug-fix",
    description = "Reproduce a bug with a failing regression test, then loop fix -> verify until green.",
    tags = ["std", "debug", "loop"],
    worktree_isolated = True,
    params = {
        "bug": field("string"),
        "test_cmd": field("string", default = "true"),
    },
    root = [reproduce],
)
