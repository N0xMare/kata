#!/usr/bin/env python3
"""Validate a release tag against Cargo.toml + SDK manifests and render GitHub Release notes from CHANGELOG.md.

Used by `.github/workflows/release.yml` (and locally to preview release notes).
Refuses:
- Tags not matching `v<major>.<minor>.<patch>` (optional semver prerelease/build).
- A tag whose version disagrees with `Cargo.toml` `[workspace.package].version`.
- `sdk/typescript/package.json#version` or `sdk/python/pyproject.toml#project.version`
  missing, unreadable, malformed, or disagreeing with `Cargo.toml`.
- A `CHANGELOG.md` missing a `## [<version>]` heading or having an empty section.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TS_SDK_MANIFEST_REL = Path("sdk/typescript/package.json")
PY_SDK_MANIFEST_REL = Path("sdk/python/pyproject.toml")
TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
HEADING_RE = re.compile(r"^## \[([^\]]+)\](?:\s*-\s*.*)?$")


class Refusal(Exception):
    """Named refusal for an invalid release tag, version mismatch, or missing changelog."""


def parse_tag(tag: str) -> str:
    m = TAG_RE.match(tag.strip())
    if not m:
        raise Refusal(
            f"invalid release tag {tag!r}: expected semver tag like v0.0.2"
        )
    return m.group(1)


def read_workspace_version(cargo_toml: Path) -> str:
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    version = data.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not version.strip():
        raise Refusal(f"{cargo_toml} does not define [workspace.package].version")
    return version.strip()


def read_ts_sdk_version(package_json: Path) -> str:
    if not package_json.is_file():
        raise Refusal(f"TypeScript SDK manifest not found: {package_json}")
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise Refusal(f"invalid JSON in {package_json}: {err}") from err
    if not isinstance(data, dict):
        raise Refusal(f"{package_json} top-level JSON value must be an object")
    version = data.get("version")
    if not isinstance(version, str) or not version or version != version.strip():
        raise Refusal(
            f"{package_json} `version` must be a non-empty string without surrounding whitespace"
        )
    return version


def read_py_sdk_version(pyproject_toml: Path) -> str:
    if not pyproject_toml.is_file():
        raise Refusal(f"Python SDK manifest not found: {pyproject_toml}")
    try:
        data = tomllib.loads(pyproject_toml.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as err:
        raise Refusal(f"invalid TOML in {pyproject_toml}: {err}") from err
    project = data.get("project")
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str) or not version or version != version.strip():
        raise Refusal(
            f"{pyproject_toml} [project].version must be a non-empty string without surrounding whitespace"
        )
    return version


def verify_sdk_versions(
    *,
    workspace_version: str,
    ts_package_json: Path,
    py_pyproject_toml: Path,
) -> None:
    ts_version = read_ts_sdk_version(ts_package_json)
    if ts_version != workspace_version:
        raise Refusal(
            f"{ts_package_json} version ({ts_version}) does not match "
            f"Cargo.toml [workspace.package].version ({workspace_version})"
        )
    py_version = read_py_sdk_version(py_pyproject_toml)
    if py_version != workspace_version:
        raise Refusal(
            f"{py_pyproject_toml} [project].version ({py_version}) does not match "
            f"Cargo.toml [workspace.package].version ({workspace_version})"
        )


def extract_changelog_section(changelog_text: str, version: str) -> str:
    lines = changelog_text.splitlines()
    start: int | None = None
    end = len(lines)
    for idx, line in enumerate(lines):
        m = HEADING_RE.match(line.strip())
        if not m:
            continue
        heading_ver = m.group(1).strip()
        if start is None:
            if heading_ver == version:
                start = idx + 1
        else:
            end = idx
            break
    if start is None:
        raise Refusal(f"CHANGELOG.md has no `## [{version}]` section")
    body = "\n".join(lines[start:end]).strip()
    if not body:
        raise Refusal(f"CHANGELOG.md section `## [{version}]` is empty")
    return body


def find_previous_tag(repo_root: Path, current_tag: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "tag", "-l", "v*", "--sort=-v:refname"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    tags = [t.strip() for t in proc.stdout.splitlines() if TAG_RE.match(t.strip())]
    seen_current = False
    for tag in tags:
        if tag == current_tag:
            seen_current = True
            continue
        if seen_current:
            return tag
    # When previewing before creating `current_tag`, return the newest existing tag.
    for tag in tags:
        if tag != current_tag:
            return tag
    return None


def render_release_notes(
    *,
    tag: str,
    cargo_toml: Path,
    changelog: Path,
    ts_package_json: Path,
    py_pyproject_toml: Path,
    repo: str,
    prev_tag: str | None,
) -> tuple[str, str]:
    version = parse_tag(tag)
    workspace_version = read_workspace_version(cargo_toml)
    if workspace_version != version:
        raise Refusal(
            f"tag {tag} (version {version}) does not match "
            f"{cargo_toml.name} [workspace.package].version ({workspace_version})"
        )
    verify_sdk_versions(
        workspace_version=workspace_version,
        ts_package_json=ts_package_json,
        py_pyproject_toml=py_pyproject_toml,
    )
    section = extract_changelog_section(changelog.read_text(encoding="utf-8"), version)
    parts = [f"# kata {version}", "", section]
    if prev_tag:
        parts.extend(
            [
                "",
                f"**Full Changelog:** https://github.com/{repo}/compare/{prev_tag}...{tag}",
            ]
        )
    parts.extend(
        [
            "",
            "## License",
            "",
            f"Apache-2.0 or MIT, at your option. Report vulnerabilities privately as "
            f"described in [SECURITY.md](https://github.com/{repo}/blob/{tag}/SECURITY.md).",
            "",
        ]
    )
    return version, "\n".join(parts)


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="kata-release-notes-test-") as td:
        tmp = Path(td)
        cargo = tmp / "Cargo.toml"
        changelog = tmp / "CHANGELOG.md"
        ts_pkg = tmp / TS_SDK_MANIFEST_REL
        py_proj = tmp / PY_SDK_MANIFEST_REL
        ts_pkg.parent.mkdir(parents=True, exist_ok=True)
        py_proj.parent.mkdir(parents=True, exist_ok=True)

        cargo.write_text('[workspace.package]\nversion = "0.0.2"\n', encoding="utf-8")
        ts_pkg.write_text('{"name": "@kata/sdk", "version": "0.0.2"}\n', encoding="utf-8")
        py_proj.write_text('[project]\nname = "kata-sdk"\nversion = "0.0.2"\n', encoding="utf-8")
        changelog.write_text(
            "# Changelog\n\n## [Unreleased]\n\n"
            "## [0.0.2] - 2026-12-06\n\n### Added\n\n- Split-plane release.\n\n"
            "## [0.0.1] - 2026-11-17\n\n- First release.\n",
            encoding="utf-8",
        )

        # Happy path: renders notes with compare link and footer.
        ver, notes = render_release_notes(
            tag="v0.0.2",
            cargo_toml=cargo,
            changelog=changelog,
            ts_package_json=ts_pkg,
            py_pyproject_toml=py_proj,
            repo="N0xMare/kata",
            prev_tag="v0.0.1",
        )
        assert ver == "0.0.2", ver
        assert "# kata 0.0.2" in notes
        assert "- Split-plane release." in notes
        assert "First release." not in notes
        assert "compare/v0.0.1...v0.0.2" in notes
        assert "blob/v0.0.2/SECURITY.md" in notes

        # Refuses non-semver tag.
        for bad_tag in ("0.0.2", "v0.0", "release-0.0.2", "v0.0.2; rm -rf /"):
            try:
                parse_tag(bad_tag)
            except Refusal:
                pass
            else:
                raise AssertionError(f"expected Refusal for bad tag {bad_tag!r}")

        # Refuses version mismatch between tag and Cargo.toml.
        try:
            render_release_notes(
                tag="v0.0.3",
                cargo_toml=cargo,
                changelog=changelog,
                ts_package_json=ts_pkg,
                py_pyproject_toml=py_proj,
                repo="N0xMare/kata",
                prev_tag="v0.0.2",
            )
        except Refusal as err:
            assert "does not match" in str(err), err
        else:
            raise AssertionError("expected Refusal on tag/Cargo.toml mismatch")

        # Refuses TypeScript SDK version drift and missing/malformed manifest.
        ts_pkg.write_text('{"name": "@kata/sdk", "version": "0.0.99"}\n', encoding="utf-8")
        try:
            render_release_notes(
                tag="v0.0.2",
                cargo_toml=cargo,
                changelog=changelog,
                ts_package_json=ts_pkg,
                py_pyproject_toml=py_proj,
                repo="N0xMare/kata",
                prev_tag="v0.0.1",
            )
        except Refusal as err:
            assert "package.json" in str(err) and "0.0.99" in str(err), err
        else:
            raise AssertionError("expected Refusal on TypeScript SDK version drift")

        ts_pkg.write_text('{"name": "@kata/sdk"}\n', encoding="utf-8")
        try:
            read_ts_sdk_version(ts_pkg)
        except Refusal as err:
            assert "version" in str(err), err
        else:
            raise AssertionError("expected Refusal on missing TS package.json version")

        ts_pkg.write_text('{"name": "@kata/sdk", "version": " 0.0.2 "}\n', encoding="utf-8")
        try:
            read_ts_sdk_version(ts_pkg)
        except Refusal as err:
            assert "whitespace" in str(err), err
        else:
            raise AssertionError("expected Refusal on whitespace-padded TS version")

        ts_pkg.write_text("{not valid json\n", encoding="utf-8")
        try:
            read_ts_sdk_version(ts_pkg)
        except Refusal as err:
            assert "invalid JSON" in str(err), err
        else:
            raise AssertionError("expected Refusal on malformed TS package.json")

        ts_pkg.write_text('["0.0.2"]\n', encoding="utf-8")
        try:
            read_ts_sdk_version(ts_pkg)
        except Refusal as err:
            assert "must be an object" in str(err), err
        else:
            raise AssertionError("expected Refusal on non-object TS package.json")

        ts_pkg.unlink()
        try:
            read_ts_sdk_version(ts_pkg)
        except Refusal as err:
            assert "not found" in str(err), err
        else:
            raise AssertionError("expected Refusal on missing TS package.json")
        ts_pkg.write_text('{"name": "@kata/sdk", "version": "0.0.2"}\n', encoding="utf-8")

        # Refuses Python SDK version drift and missing/malformed manifest.
        py_proj.write_text('[project]\nname = "kata-sdk"\nversion = "0.0.99"\n', encoding="utf-8")
        try:
            render_release_notes(
                tag="v0.0.2",
                cargo_toml=cargo,
                changelog=changelog,
                ts_package_json=ts_pkg,
                py_pyproject_toml=py_proj,
                repo="N0xMare/kata",
                prev_tag="v0.0.1",
            )
        except Refusal as err:
            assert "pyproject.toml" in str(err) and "0.0.99" in str(err), err
        else:
            raise AssertionError("expected Refusal on Python SDK version drift")

        py_proj.write_text('[project]\nname = "kata-sdk"\n', encoding="utf-8")
        try:
            read_py_sdk_version(py_proj)
        except Refusal as err:
            assert "[project].version" in str(err), err
        else:
            raise AssertionError("expected Refusal on missing Python pyproject.toml version")

        py_proj.write_text('[project]\nname = "kata-sdk"\nversion = " 0.0.2 "\n', encoding="utf-8")
        try:
            read_py_sdk_version(py_proj)
        except Refusal as err:
            assert "whitespace" in str(err), err
        else:
            raise AssertionError("expected Refusal on whitespace-padded Python version")

        py_proj.write_text("[project\nbroken toml\n", encoding="utf-8")
        try:
            read_py_sdk_version(py_proj)
        except Refusal as err:
            assert "invalid TOML" in str(err), err
        else:
            raise AssertionError("expected Refusal on malformed Python pyproject.toml")

        py_proj.unlink()
        try:
            read_py_sdk_version(py_proj)
        except Refusal as err:
            assert "not found" in str(err), err
        else:
            raise AssertionError("expected Refusal on missing Python pyproject.toml")

        # Refuses missing changelog section.
        cargo.write_text('[workspace.package]\nversion = "0.0.9"\n', encoding="utf-8")
        ts_pkg.write_text('{"name": "@kata/sdk", "version": "0.0.9"}\n', encoding="utf-8")
        py_proj.write_text('[project]\nname = "kata-sdk"\nversion = "0.0.9"\n', encoding="utf-8")
        try:
            render_release_notes(
                tag="v0.0.9",
                cargo_toml=cargo,
                changelog=changelog,
                ts_package_json=ts_pkg,
                py_pyproject_toml=py_proj,
                repo="N0xMare/kata",
                prev_tag="v0.0.2",
            )
        except Refusal as err:
            assert "no `## [0.0.9]` section" in str(err), err
        else:
            raise AssertionError("expected Refusal on missing CHANGELOG section")

        # Refuses empty changelog section.
        changelog.write_text("## [0.0.9] - 2026-12-07\n\n## [0.0.2]\n- x\n", encoding="utf-8")
        try:
            render_release_notes(
                tag="v0.0.9",
                cargo_toml=cargo,
                changelog=changelog,
                ts_package_json=ts_pkg,
                py_pyproject_toml=py_proj,
                repo="N0xMare/kata",
                prev_tag="v0.0.2",
            )
        except Refusal as err:
            assert "is empty" in str(err), err
        else:
            raise AssertionError("expected Refusal on empty CHANGELOG section")

    # Verify the real checkout's Cargo.toml, SDK manifests, and CHANGELOG.md agree cleanly.
    real_ver = read_workspace_version(ROOT / "Cargo.toml")
    _, real_notes = render_release_notes(
        tag=f"v{real_ver}",
        cargo_toml=ROOT / "Cargo.toml",
        changelog=ROOT / "CHANGELOG.md",
        ts_package_json=ROOT / TS_SDK_MANIFEST_REL,
        py_pyproject_toml=ROOT / PY_SDK_MANIFEST_REL,
        repo="N0xMare/kata",
        prev_tag=None,
    )
    assert f"# kata {real_ver}" in real_notes


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="Release tag (e.g. v0.0.2)")
    parser.add_argument("--repo", default="N0xMare/kata", help="GitHub owner/repo slug")
    parser.add_argument("--prev-tag", help="Previous release tag for compare link")
    parser.add_argument("--out", type=Path, help="Output file path (defaults to stdout)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-tests")
    args = parser.parse_args(argv)

    if args.self_test:
        run_self_test()
        print("release-notes: self-test OK")
        return 0

    if not args.tag:
        parser.error("--tag is required unless --self-test is set")

    prev = args.prev_tag if args.prev_tag is not None else find_previous_tag(ROOT, args.tag)
    try:
        _, notes = render_release_notes(
            tag=args.tag,
            cargo_toml=ROOT / "Cargo.toml",
            changelog=ROOT / "CHANGELOG.md",
            ts_package_json=ROOT / TS_SDK_MANIFEST_REL,
            py_pyproject_toml=ROOT / PY_SDK_MANIFEST_REL,
            repo=args.repo,
            prev_tag=prev or None,
        )
    except Refusal as err:
        print(f"release-notes: REFUSED — {err}", file=sys.stderr)
        return 1

    if args.out:
        args.out.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
