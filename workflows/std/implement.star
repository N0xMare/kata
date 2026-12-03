# implement — repo-agnostic agent implementation + deterministic gate-fix loop.
#
# 1. `implement` applies the requested task in an isolated writable workspace.
# 2. `verify` runs the deterministic verification command offline and emits a
#    typed verdict (`passed` | `failed`) driving the review loop.
# 3. On `passed`, `commit` parks on a human approval gate before committing the
#    verified candidate workspace.
#
# Usage:
#   kata run implement --param task="Add healthcheck endpoint" --param verify_cmd="pytest -q"

load("kata/std.star", "agent_stage", "effect_stage", "json_only", "shell_json_stage")

impl = agent_stage(
    id = "implement",
    agent = "default",
    writable = True,
    prompt = (
        "Implement the requested change in this repository:\n\n" +
        "{{ params.task }}\n\n" +
        "{% if review.iteration > 0 %}Previous verification failed (iteration {{ review.iteration }}) — fix the issue:\n" +
        "{{ review.feedback }}\n\n{% endif %}" +
        "Keep the diff minimal, clean, and well-tested.\n\n" +
        json_only("{\"summary\": \"<concise summary of edits>\", \"files_changed\": [\"path\"]}")
    ),
    outputs = {
        "summary": "string",
        "files_changed": "list",
    },
)

verify = shell_json_stage(
    id = "verify",
    reads = "whole-tree",
    depends_on = [impl],
    run = """
cmd={{ params.verify_cmd | shquote }}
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
    produces = contract("verify_verdict", {
        "verdict": field(enum("passed", "failed", "blocked")),
        "exit_code": field("integer"),
        "feedback": field("string"),
    }),
    timeout_ms = 600000,
)

fix_loop = loop(
    body = impl,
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

commit = effect_stage(
    id = "commit",
    op = "commit",
    depends_on = [fix_loop],
    approval = True,
    approval_reason = "Approve verified implementation before committing candidate workspace.",
)

workflow(
    "implement",
    description = "Implement a task with a deterministic verification gate-fix loop and approval before commit.",
    tags = ["std", "implement", "loop"],
    worktree_isolated = True,
    params = {
        "task": field("string"),
        "verify_cmd": field("string", default = "true"),
    },
    root = [fix_loop],
)
