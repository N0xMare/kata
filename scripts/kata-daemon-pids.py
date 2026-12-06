#!/usr/bin/env python3
"""Locate active Kata daemons and non-MCP `kata` CLI processes via `/proc`.

Under ADR 0003's split-plane architecture, `kata-control`, `kata-effects`,
`kata-worker`, and `kata-gateway` are the long-lived daemon binaries, while
`kata` is a thin stateless CLI whose one long-lived subcommand (`kata mcp`) is
a stateless stdio JSON-RPC proxy attached to an editor or agent.

Refused / reported set:
  1. Every non-zombie process whose `/proc/<pid>/comm` is one of
     `kata-control`, `kata-effects`, `kata-worker`, or `kata-gateway`.
  2. Every non-zombie process whose `/proc/<pid>/comm` is `kata`, UNLESS its
     `/proc/<pid>/cmdline` positively proves the subcommand is `mcp` (after
     skipping only `kata`'s documented global options `--api-url`, `--context`,
     and `--format`). Missing, empty, or ambiguous cmdlines fail closed and are
     reported as `kata`.

Exit codes:
  - default / `--by-name` / `--pids` / `--describe`: exits 0 if at least one
    matching process was found (printing matches to stdout), exits 1 if none.
  - `--any`: exits 0 if at least one matching process was found (silent),
    exits 1 if none.
  - `--self-test`: runs pure unit + synthetic `/proc` tests and exits 0 on pass.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

DAEMON_NAMES: tuple[str, ...] = (
    "kata-control",
    "kata-effects",
    "kata-worker",
    "kata-gateway",
)
CLI_NAME = "kata"
ALL_REPORTED_ORDER: tuple[str, ...] = (*DAEMON_NAMES, CLI_NAME)
KATA_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--api-url", "--context", "--format"}
)


def is_stateless_kata_mcp(argv: list[str]) -> bool:
    """Return True iff `argv` positively names a stateless `kata mcp` invocation.

    Fails closed (returns False) on empty argv, unknown flags before the
    subcommand, missing option values, or any subcommand other than `mcp`.
    """
    if len(argv) < 2:
        return False
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in KATA_GLOBAL_VALUE_FLAGS:
            idx += 2
            if idx > len(argv):
                return False
            continue
        if any(tok.startswith(f"{flag}=") for flag in KATA_GLOBAL_VALUE_FLAGS):
            idx += 1
            continue
        return tok == "mcp"
    return False


def _read_proc_state(pid_dir: Path) -> str:
    try:
        stat_text = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return ""
    rest = stat_text[rparen + 1 :].lstrip()
    return rest[:1]


def _read_proc_argv(pid_dir: Path) -> list[str]:
    try:
        raw = (pid_dir / "cmdline").read_bytes()
    except OSError:
        return []
    if not raw:
        return []
    parts = raw.split(b"\x00")
    if parts and parts[-1] == b"":
        parts.pop()
    return [p.decode("utf-8", errors="replace") for p in parts]


def scan_proc(proc_root: Path = Path("/proc"), self_pid: int | None = None) -> list[tuple[str, int, list[str]]]:
    """Return `(comm, pid, argv)` for every active Kata daemon or non-MCP `kata`."""
    if self_pid is None:
        self_pid = os.getpid()
    matches: list[tuple[str, int, list[str]]] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return matches

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == self_pid:
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if comm not in DAEMON_NAMES and comm != CLI_NAME:
            continue
        if _read_proc_state(entry) == "Z":
            continue
        argv = _read_proc_argv(entry)
        if comm == CLI_NAME and is_stateless_kata_mcp(argv):
            continue
        matches.append((comm, pid, argv))

    order = {name: i for i, name in enumerate(ALL_REPORTED_ORDER)}
    matches.sort(key=lambda item: (order[item[0]], item[1]))
    return matches


def _self_test() -> None:
    # 1. Pure argv classification: positive `kata mcp` forms.
    positive_mcp = [
        ["/home/jm/.local/bin/kata", "mcp"],
        ["kata", "mcp", "--connect", "http://127.0.0.1:8400"],
        ["kata", "mcp", "--no-engine"],
        ["kata", "--api-url", "http://127.0.0.1:8400", "mcp"],
        ["kata", "--api-url=http://127.0.0.1:8400", "--context", "prod", "mcp"],
        ["kata", "--format=json", "--context=dev", "mcp", "--connect", "http://127.0.0.1:8400"],
    ]
    for argv in positive_mcp:
        assert is_stateless_kata_mcp(argv), f"expected stateless mcp: {argv}"

    # 2. Pure argv classification: fail-closed non-MCP / ambiguous forms.
    non_mcp = [
        [],
        ["kata"],
        ["kata", "watch", "01ABC"],
        ["kata", "run", "--watch", "mcp.star"],
        ["kata", "run", "mcp"],
        ["kata", "mcp-proxy"],
        ["kata", "--api-url"],
        ["kata", "--api-url", "mcp"],
        ["kata", "--unknown-flag", "mcp"],
        ["kata", "--", "mcp"],
    ]
    for argv in non_mcp:
        assert not is_stateless_kata_mcp(argv), f"must NOT treat as stateless mcp: {argv}"

    # 3. End-to-end synthetic `/proc` scan.
    with tempfile.TemporaryDirectory(prefix="kata-daemon-pids-test-") as td:
        proc = Path(td)

        def add_proc(pid: int, comm: str, argv: list[str], state: str = "S") -> None:
            p = proc / str(pid)
            p.mkdir()
            (p / "comm").write_text(f"{comm}\n", encoding="utf-8")
            (p / "stat").write_text(f"{pid} ({comm}) {state} 1 1 1 0 -1\n", encoding="utf-8")
            if argv:
                (p / "cmdline").write_bytes(b"\x00".join(a.encode() for a in argv) + b"\x00")
            else:
                (p / "cmdline").write_bytes(b"")

        # Excluded: stateless `kata mcp` (plain + with global flags), zombie daemon, unrelated process.
        add_proc(101, "kata", ["/usr/local/bin/kata", "mcp"])
        add_proc(102, "kata", ["kata", "--api-url", "http://127.0.0.1:8400", "mcp", "--connect", "http://127.0.0.1:8400"])
        add_proc(103, "kata-control", ["kata-control", "serve"], state="Z")
        add_proc(104, "python3", ["python3", "kata-control"])

        # Included: all 4 split-plane daemons (even with "mcp" in argv), non-mcp `kata`, empty-cmdline `kata`.
        add_proc(201, "kata-control", ["kata-control", "serve", "--config", "/tmp/kata.toml"])
        add_proc(202, "kata-effects", ["kata-effects", "mcp"])
        add_proc(203, "kata-worker", ["kata-worker", "connect"])
        add_proc(204, "kata-gateway", ["kata-gateway", "serve"])
        add_proc(205, "kata", ["kata", "run", "--watch", "wf.star"])
        add_proc(206, "kata", [])

        found = scan_proc(proc, self_pid=999999)
        got = [(comm, pid) for comm, pid, _ in found]
        expected = [
            ("kata-control", 201),
            ("kata-effects", 202),
            ("kata-worker", 203),
            ("kata-gateway", 204),
            ("kata", 205),
            ("kata", 206),
        ]
        assert got == expected, f"synthetic /proc scan mismatch:\n  got:      {got}\n  expected: {expected}"

    print(
        "kata-daemon-pids self-test: PASS "
        "(matches kata-control/kata-effects/kata-worker/kata-gateway and non-mcp kata; "
        "excludes stateless kata mcp and zombies; fails closed on empty/ambiguous cmdline)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="List active Kata daemons and non-MCP kata CLI processes.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="Run built-in self-tests.")
    mode.add_argument("--pids", action="store_true", help="Print matching PIDs, one per line.")
    mode.add_argument("--by-name", action="store_true", help="Print `<name>\\t<pid1> <pid2>...`, one line per binary name.")
    mode.add_argument("--describe", action="store_true", help="Print `<pid> <comm> <cmdline>`, one per line.")
    mode.add_argument("--name", choices=ALL_REPORTED_ORDER, help="Print matching PIDs for one binary name, one per line.")
    mode.add_argument("--any", action="store_true", help="Exit 0 if any matching process exists, 1 otherwise.")
    args = parser.parse_args()

    if args.self_test:
        _self_test()
        return 0

    matches = scan_proc()
    if args.name:
        matches = [m for m in matches if m[0] == args.name]
    if not matches:
        return 1

    if args.any:
        return 0
    if args.pids or args.name:
        for _, pid, _ in matches:
            print(pid)
        return 0
    if args.by_name:
        grouped: dict[str, list[str]] = {}
        for comm, pid, _ in matches:
            grouped.setdefault(comm, []).append(str(pid))
        for name in ALL_REPORTED_ORDER:
            if name in grouped:
                print(f"{name}\t{' '.join(grouped[name])}")
        return 0
    if args.describe:
        for comm, pid, argv in matches:
            cmd = " ".join(argv) if argv else "<cmdline unavailable>"
            print(f"{pid}  ({comm})  {cmd}")
        return 0

    for comm, pid, _ in matches:
        print(f"{pid} {comm}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
