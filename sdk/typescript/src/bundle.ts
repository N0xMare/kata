/**
 * Zero-dependency pure-TypeScript BLAKE3 + canonical `SourceBundle` builder
 * matching `kata_types::bundle::SourceBundle::new` byte-for-byte.
 */

import type { SourceBundle } from "./types.ts";

export const SOURCE_BUNDLE_SCHEMA_VERSION = 1 as const;

const WORKFLOW_SOURCE_DOMAIN = new TextEncoder().encode("kata.workflow.frontend_source.v1");
const SOURCE_BUNDLE_DIGEST_DOMAIN = new TextEncoder().encode("kata.source_bundle.v1\0");

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

const CHUNK_LEN = 1024;
const BLOCK_LEN = 64;
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function round(state: Uint32Array, m: Uint32Array): void {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m: Uint32Array): Uint32Array {
  const next = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    next[i] = m[MSG_PERMUTATION[i]];
  }
  return next;
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array(16);
  state.set(cv, 0);
  state[8] = IV[0];
  state[9] = IV[1];
  state[10] = IV[2];
  state[11] = IV[3];
  state[12] = Number(counter & 0xffffffffn);
  state[13] = Number((counter >> 32n) & 0xffffffffn);
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  let m: Uint32Array = new Uint32Array(blockWords);
  round(state, m);
  m = permute(m);
  round(state, m);
  m = permute(m);
  round(state, m);
  m = permute(m);
  round(state, m);
  m = permute(m);
  round(state, m);
  m = permute(m);
  round(state, m);
  m = permute(m);
  round(state, m);

  for (let i = 0; i < 8; i += 1) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return state;
}

function bytesToWords(bytes: Uint8Array, offset: number, len: number): Uint32Array {
  const padded = new Uint8Array(BLOCK_LEN);
  padded.set(bytes.subarray(offset, offset + len), 0);
  const view = new DataView(padded.buffer);
  const words = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function wordsToBytes32(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    view.setUint32(i * 4, words[i], true);
  }
  return out;
}

function parentWords(left: Uint32Array, right: Uint32Array): Uint32Array {
  const block = new Uint32Array(16);
  block.set(left, 0);
  block.set(right, 8);
  return block;
}

/** Compute the standard 32-byte BLAKE3 digest of `input`. */
export function blake3(input: Uint8Array): Uint8Array {
  if (input.length <= CHUNK_LEN) {
    let cv: Uint32Array = new Uint32Array(IV);
    const totalBlocks = Math.max(1, Math.ceil(input.length / BLOCK_LEN));
    for (let blockIdx = 0; blockIdx < totalBlocks; blockIdx += 1) {
      const start = blockIdx * BLOCK_LEN;
      const len = Math.min(BLOCK_LEN, input.length - start);
      const words = bytesToWords(input, start, len);
      let flags = 0;
      if (blockIdx === 0) flags |= CHUNK_START;
      if (blockIdx === totalBlocks - 1) flags |= CHUNK_END | ROOT;
      const out = compress(cv, words, 0n, len, flags);
      if (blockIdx === totalBlocks - 1) {
        return wordsToBytes32(out.subarray(0, 8));
      }
      cv = out.subarray(0, 8);
    }
  }

  const cvStack: Uint32Array[] = [];
  let chunkCounter = 0n;
  for (let offset = 0; offset < input.length; offset += CHUNK_LEN) {
    const chunkEnd = Math.min(input.length, offset + CHUNK_LEN);
    const chunk = input.subarray(offset, chunkEnd);
    let cv: Uint32Array = new Uint32Array(IV);
    const totalBlocks = Math.max(1, Math.ceil(chunk.length / BLOCK_LEN));
    for (let blockIdx = 0; blockIdx < totalBlocks; blockIdx += 1) {
      const start = blockIdx * BLOCK_LEN;
      const len = Math.min(BLOCK_LEN, chunk.length - start);
      const words = bytesToWords(chunk, start, len);
      let flags = 0;
      if (blockIdx === 0) flags |= CHUNK_START;
      if (blockIdx === totalBlocks - 1) flags |= CHUNK_END;
      cv = compress(cv, words, chunkCounter, len, flags).subarray(0, 8);
    }

    chunkCounter += 1n;
    const isLastChunk = chunkEnd === input.length;
    if (!isLastChunk) {
      let totalChunks = chunkCounter;
      while ((totalChunks & 1n) === 0n) {
        const left = cvStack.pop()!;
        cv = compress(IV, parentWords(left, cv), 0n, BLOCK_LEN, PARENT).subarray(0, 8);
        totalChunks >>= 1n;
      }
      cvStack.push(cv);
    } else {
      let right = cv;
      while (cvStack.length > 0) {
        const left = cvStack.pop()!;
        const flags = cvStack.length === 0 ? PARENT | ROOT : PARENT;
        right = compress(IV, parentWords(left, right), 0n, BLOCK_LEN, flags).subarray(0, 8);
      }
      return wordsToBytes32(right);
    }
  }

  throw new Error("unreachable BLAKE3 state");
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes32(hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error(`expected 64-character lowercase hex digest, got ${JSON.stringify(hex)}`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function u32Le(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value >>> 0, true);
  return buf;
}

function u64Le(value: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), true);
  return buf;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

const UTF8_ENCODER = new TextEncoder();

function compareUtf8Bytes(a: string, b: string): number {
  const ab = UTF8_ENCODER.encode(a);
  const bb = UTF8_ENCODER.encode(b);
  const len = Math.min(ab.length, bb.length);
  for (let i = 0; i < len; i += 1) {
    if (ab[i] !== bb[i]) {
      return ab[i] - bb[i];
    }
  }
  return ab.length - bb.length;
}

function validateBundlePath(raw: string): void {
  if (
    raw.length === 0 ||
    raw.startsWith("/") ||
    raw.endsWith("/") ||
    raw.includes("\\") ||
    raw.includes("\0")
  ) {
    throw new Error(
      `bundle_invalid_path: ${JSON.stringify(raw)} must be a non-empty normalized relative POSIX path`,
    );
  }
  for (const segment of raw.split("/")) {
    if (segment === "" || segment === "." || segment === "..") {
      throw new Error(
        `bundle_invalid_path: ${JSON.stringify(raw)} contains disallowed path segment ${JSON.stringify(segment)}`,
      );
    }
  }
}

/**
 * Compute `kata_types::workflow::workflow_source_hash` (64 lowercase hex chars).
 */
export function workflowSourceHash(source: string): string {
  const body = new TextEncoder().encode(source);
  const preimage = concatBytes([
    u64Le(WORKFLOW_SOURCE_DOMAIN.length),
    WORKFLOW_SOURCE_DOMAIN,
    u64Le(body.length),
    body,
  ]);
  return bytesToHex(blake3(preimage));
}

export interface BuildSourceBundleOptions {
  /** Root `.star` relative POSIX path inside `files` (defaults to `"inline.star"`). */
  entry?: string;
  /** Additional Starlark modules / subworkflows keyed by canonical relative path. */
  files?: Record<string, string>;
  /** Mapping from `subworkflow(pack = "...")` pack name to relative path inside `files`. */
  subworkflows?: Record<string, string>;
  /** Optional expected compiled `ExecutionProgram::program_hash` (64 lowercase hex chars). */
  expectedProgramHash?: string | null;
}

/**
 * Construct a canonical, self-verifying `SourceBundle` matching
 * `kata_types::bundle::SourceBundle::new` byte-for-byte.
 */
export function buildSourceBundle(
  starlarkSource: string,
  options: BuildSourceBundleOptions = {},
): SourceBundle {
  const entry = options.entry ?? "inline.star";
  validateBundlePath(entry);
  const mergedFiles: Record<string, string> = { ...(options.files ?? {}), [entry]: starlarkSource };
  const subworkflows: Record<string, string> = { ...(options.subworkflows ?? {}) };

  const sortedFileKeys = Object.keys(mergedFiles).sort(compareUtf8Bytes);
  const sortedSubKeys = Object.keys(subworkflows).sort(compareUtf8Bytes);

  const files: Record<string, string> = {};
  const fileHashes: Record<string, string> = {};
  const sortedSubs: Record<string, string> = {};

  for (const path of sortedFileKeys) {
    validateBundlePath(path);
    const content = mergedFiles[path];
    files[path] = content;
    fileHashes[path] = workflowSourceHash(content);
  }
  for (const pack of sortedSubKeys) {
    const targetPath = subworkflows[pack];
    validateBundlePath(targetPath);
    if (!(targetPath in files)) {
      throw new Error(
        `bundle_subworkflow_target_missing: subworkflow ${JSON.stringify(pack)} targets missing file ${JSON.stringify(targetPath)}`,
      );
    }
    sortedSubs[pack] = targetPath;
  }

  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [
    SOURCE_BUNDLE_DIGEST_DOMAIN,
    u32Le(SOURCE_BUNDLE_SCHEMA_VERSION),
  ];

  const pushLenPrefixed = (text: string): void => {
    const bytes = encoder.encode(text);
    parts.push(u64Le(bytes.length), bytes);
  };

  pushLenPrefixed(entry);

  parts.push(u64Le(sortedFileKeys.length));
  for (const path of sortedFileKeys) {
    pushLenPrefixed(path);
    pushLenPrefixed(files[path]);
  }

  parts.push(u64Le(sortedSubKeys.length));
  for (const pack of sortedSubKeys) {
    pushLenPrefixed(pack);
    pushLenPrefixed(sortedSubs[pack]);
  }

  parts.push(u64Le(sortedFileKeys.length));
  for (const path of sortedFileKeys) {
    pushLenPrefixed(path);
    parts.push(hexToBytes32(fileHashes[path]));
  }

  const expectedHash = options.expectedProgramHash ?? null;
  if (expectedHash !== null) {
    parts.push(new Uint8Array([1]), hexToBytes32(expectedHash));
  } else {
    parts.push(new Uint8Array([0]));
  }

  const digest = bytesToHex(blake3(concatBytes(parts)));
  const bundle: SourceBundle = {
    schema_version: SOURCE_BUNDLE_SCHEMA_VERSION,
    entry,
    files,
    subworkflows: sortedSubs,
    file_hashes: fileHashes,
    digest,
  };
  if (expectedHash !== null) {
    bundle.expected_program_hash = expectedHash;
  }
  return bundle;
}
