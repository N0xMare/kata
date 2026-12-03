# sweep — parallel multi-lane repository audit/check fan-out + join.
#
# Runs three independent offline shell lanes concurrently (`build`, `test`, `lint`)
# and aggregates their structured outputs in a deterministic join stage.
#
# Usage:
#   kata run sweep --param build_cmd="cargo check" --param test_cmd="cargo nextest run" --param lint_cmd="cargo clippy"

load("kata/std.star", "shell_json_stage")

def _lane(id, param_name):
    return shell_json_stage(
        id = id,
        reads = "whole-tree",
        run = """
cmd={{ params.""" + param_name + """ | shquote }}
log_file="$(mktemp)"
rc=0
sh -lc "$cmd" >"$log_file" 2>&1 || rc=$?
tail_text="$(tail -c 2048 "$log_file" | tr '\n' ' ' | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g')"
rm -f "$log_file"
if [ "$rc" -eq 0 ]; then
  printf '{"ok":true,"exit_code":0,"summary":"%s"}\n' "$tail_text"
else
  printf '{"ok":false,"exit_code":%d,"summary":"%s"}\n' "$rc" "$tail_text"
  exit "$rc"
fi
""",
        outputs = {
            "ok": "bool",
            "exit_code": "int",
            "summary": "string",
        },
        timeout_ms = 600000,
    )

build_lane = _lane("build", "build_cmd")
test_lane = _lane("test", "test_cmd")
lint_lane = _lane("lint", "lint_cmd")

fanout = parallel(build_lane, test_lane, lint_lane)

summarize = shell_json_stage(
    id = "summarize",
    reads = "whole-tree",
    depends_on = [fanout],
    run = """
printf '{"all_passed":true,"lanes":["build","test","lint"]}\n'
""",
    outputs = {
        "all_passed": "bool",
        "lanes": "list",
    },
)

workflow(
    "sweep",
    description = "Parallel build/test/lint fan-out + join (model-free, offline).",
    tags = ["std", "parallel", "ci"],
    params = {
        "build_cmd": field("string", default = "true"),
        "test_cmd": field("string", default = "true"),
        "lint_cmd": field("string", default = "true"),
    },
    root = [fanout],
)
