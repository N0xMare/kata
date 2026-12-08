# ci-gate — deterministic, model-free hermetic build & test gate.
#
# Runs a caller-supplied verification command inside an offline, read-only
# sandbox (OCI or Firecracker EROFS) and emits structured pass/fail JSON.
#
# Usage:
#   kata run ci-gate --param cmd="cargo check --workspace"
#   kata run ci-gate --param cmd="pytest -q"

load("kata/std.star", "shell_capture_stage")

verify = shell_capture_stage(
    id = "verify",
    reads = "whole-tree",
    run = "sh -lc {{ params.cmd | shquote }}",
    produces = contract("ci_gate_result", {
        "passed": field("bool"),
        "exit_code": field("integer"),
        "stdout_tail": field("string"),
        "stderr_tail": field("string"),
        "output_tail": field("string"),
    }),
    timeout_ms = 600000,
)

workflow(
    "ci-gate",
    description = "Deterministic offline verification command gate (zero model spend).",
    tags = ["std", "ci", "hermetic"],
    params = {
        "cmd": field("string", default = "true"),
    },
    root = [verify],
)
