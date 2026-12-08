"""Zero-dependency pure-Python BLAKE3 + canonical `SourceBundle` builder
matching `kata_types::bundle::SourceBundle::new` byte-for-byte.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Mapping

from .types import SourceBundle

SOURCE_BUNDLE_SCHEMA_VERSION: int = 1

_WORKFLOW_SOURCE_DOMAIN = b"kata.workflow.frontend_source.v1"
_SOURCE_BUNDLE_DIGEST_DOMAIN = b"kata.source_bundle.v1\0"

_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

_CHUNK_LEN = 1024
_BLOCK_LEN = 64
_CHUNK_START = 1
_CHUNK_END = 2
_PARENT = 4
_ROOT = 8
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: list[int], m: list[int]) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    cv: list[int],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _IV[0],
        _IV[1],
        _IV[2],
        _IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for round_idx in range(7):
        _round(state, m)
        if round_idx < 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _block_to_words(block: bytes) -> list[int]:
    if len(block) < _BLOCK_LEN:
        block = block + b"\x00" * (_BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", block))


def _words_to_bytes32(words: list[int]) -> bytes:
    return struct.pack("<8I", *words[:8])


def blake3(data: bytes) -> bytes:
    """Compute the standard 32-byte BLAKE3 digest of `data`."""
    if len(data) <= _CHUNK_LEN:
        cv = list(_IV)
        total_blocks = max(1, (len(data) + _BLOCK_LEN - 1) // _BLOCK_LEN)
        for block_idx in range(total_blocks):
            start = block_idx * _BLOCK_LEN
            block = data[start : start + _BLOCK_LEN]
            flags = 0
            if block_idx == 0:
                flags |= _CHUNK_START
            if block_idx == total_blocks - 1:
                flags |= _CHUNK_END | _ROOT
            out = _compress(cv, _block_to_words(block), 0, len(block), flags)
            if block_idx == total_blocks - 1:
                return _words_to_bytes32(out)
            cv = out[:8]

    cv_stack: list[list[int]] = []
    chunk_counter = 0
    for offset in range(0, len(data), _CHUNK_LEN):
        chunk_end = min(len(data), offset + _CHUNK_LEN)
        chunk = data[offset:chunk_end]
        cv = list(_IV)
        total_blocks = max(1, (len(chunk) + _BLOCK_LEN - 1) // _BLOCK_LEN)
        for block_idx in range(total_blocks):
            start = block_idx * _BLOCK_LEN
            block = chunk[start : start + _BLOCK_LEN]
            flags = 0
            if block_idx == 0:
                flags |= _CHUNK_START
            if block_idx == total_blocks - 1:
                flags |= _CHUNK_END
            cv = _compress(cv, _block_to_words(block), chunk_counter, len(block), flags)[:8]

        chunk_counter += 1
        is_last = chunk_end == len(data)
        if not is_last:
            total_chunks = chunk_counter
            while (total_chunks & 1) == 0:
                left = cv_stack.pop()
                cv = _compress(list(_IV), left + cv, 0, _BLOCK_LEN, _PARENT)[:8]
                total_chunks >>= 1
            cv_stack.append(cv)
        else:
            right = cv
            while cv_stack:
                left = cv_stack.pop()
                flags = (_PARENT | _ROOT) if not cv_stack else _PARENT
                right = _compress(list(_IV), left + right, 0, _BLOCK_LEN, flags)[:8]
            return _words_to_bytes32(right)

    raise AssertionError("unreachable BLAKE3 state")


def workflow_source_hash(source: str) -> str:
    """Compute `kata_types::workflow::workflow_source_hash` (64 lowercase hex chars)."""
    body = source.encode("utf-8")
    preimage = (
        struct.pack("<Q", len(_WORKFLOW_SOURCE_DOMAIN))
        + _WORKFLOW_SOURCE_DOMAIN
        + struct.pack("<Q", len(body))
        + body
    )
    return blake3(preimage).hex()


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_bundle_path(raw: str) -> None:
    if not raw or raw.startswith("/") or raw.endswith("/") or "\\" in raw or "\0" in raw:
        raise ValueError(
            f"bundle_invalid_path: {raw!r} must be a non-empty normalized relative POSIX path"
        )
    for segment in raw.split("/"):
        if segment in ("", ".", ".."):
            raise ValueError(
                f"bundle_invalid_path: {raw!r} contains disallowed path segment {segment!r}"
            )


def _decode_hex32(digest_hex: str) -> bytes:
    if not _HEX64_RE.match(digest_hex):
        raise ValueError(f"expected 64-character lowercase hex digest, got {digest_hex!r}")
    return bytes.fromhex(digest_hex)


def _len_prefixed(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def build_source_bundle(
    starlark_source: str,
    *,
    entry: str = "inline.star",
    files: Mapping[str, str] | None = None,
    subworkflows: Mapping[str, str] | None = None,
    expected_program_hash: str | None = None,
) -> SourceBundle:
    """Construct a canonical self-verifying `SourceBundle` matching
    `kata_types::bundle::SourceBundle::new` byte-for-byte.
    """
    _validate_bundle_path(entry)
    merged_files = dict(files or {})
    merged_files[entry] = starlark_source

    sorted_files = {k: merged_files[k] for k in sorted(merged_files.keys())}
    for path in sorted_files:
        _validate_bundle_path(path)
    sorted_subs = {k: (subworkflows or {})[k] for k in sorted((subworkflows or {}).keys())}
    for pack, target_path in sorted_subs.items():
        _validate_bundle_path(target_path)
        if target_path not in sorted_files:
            raise ValueError(
                f"bundle_subworkflow_target_missing: subworkflow {pack!r} targets missing file {target_path!r}"
            )
    file_hashes = {k: workflow_source_hash(v) for k, v in sorted_files.items()}

    parts: list[bytes] = [
        _SOURCE_BUNDLE_DIGEST_DOMAIN,
        struct.pack("<I", SOURCE_BUNDLE_SCHEMA_VERSION),
        _len_prefixed(entry),
        struct.pack("<Q", len(sorted_files)),
    ]
    for path, content in sorted_files.items():
        parts.append(_len_prefixed(path))
        parts.append(_len_prefixed(content))

    parts.append(struct.pack("<Q", len(sorted_subs)))
    for pack, path in sorted_subs.items():
        parts.append(_len_prefixed(pack))
        parts.append(_len_prefixed(path))

    parts.append(struct.pack("<Q", len(file_hashes)))
    for path, digest_hex in file_hashes.items():
        parts.append(_len_prefixed(path))
        parts.append(bytes.fromhex(digest_hex))

    if expected_program_hash is not None:
        raw_expected = _decode_hex32(expected_program_hash)
        parts.append(b"\x01")
        parts.append(raw_expected)
    else:
        parts.append(b"\x00")

    digest = blake3(b"".join(parts)).hex()
    return SourceBundle(
        schema_version=SOURCE_BUNDLE_SCHEMA_VERSION,
        entry=entry,
        files=sorted_files,
        subworkflows=sorted_subs,
        file_hashes=file_hashes,
        expected_program_hash=expected_program_hash,
        digest=digest,
    )
