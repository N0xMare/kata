# ci-gate — deterministic, model-free hermetic build & test gate.
#
# Runs a caller-supplied verification command inside an offline, read-only
# sandbox (OCI or Firecracker EROFS) and emits structured pass/fail JSON.
#
# Usage:
#   kata run ci-gate --param cmd="cargo check --workspace"
#   kata run ci-gate --param cmd="pytest -q"

load("kata/std.star", "shell_json_stage")

verify = shell_json_stage(
    id = "verify",
    reads = "whole-tree",
    run = """
cmd={{ params.cmd | shquote }}
log_file="$(mktemp)"
rc=0
sh -lc "$cmd" >"$log_file" 2>&1 || rc=$?
tail_text="$(tail -c 4096 "$log_file" | tr '\n' ' ' | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g')"
rm -f "$log_file"
if [ "$rc" -eq 0 ]; then
  printf '{"passed":true,"exit_code":0,"summary":"%s"}\n' "$tail_text"
else
  printf '{"passed":false,"exit_code":%d,"summary":"%s"}\n' "$rc" "$tail_text"
  exit "$rc"
fi
""",
    outputs = {
        "passed": "bool",
        "exit_code": "int",
        "summary": "string",
    },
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
