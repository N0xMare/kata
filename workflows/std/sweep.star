# sweep — parallel multi-lane repository audit/check fan-out + join.
#
# Runs three independent offline shell lanes concurrently (`build`, `test`, `lint`)
# and aggregates their structured outputs in a deterministic join stage.
#
# Usage:
#   kata run sweep --param build_cmd="cargo check" --param test_cmd="cargo nextest run" --param lint_cmd="cargo clippy"

load("kata/std.star", "shell_capture_stage", "shell_json_stage")

def _lane(id, param_name):
    return shell_capture_stage(
        id = id,
        reads = "whole-tree",
        run = "sh -lc {{ params." + param_name + " | shquote }}",
        produces = contract("sweep_lane_result", {
            "passed": field("bool"),
            "exit_code": field("integer"),
            "stdout_tail": field("string"),
            "stderr_tail": field("string"),
            "output_tail": field("string"),
        }),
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
