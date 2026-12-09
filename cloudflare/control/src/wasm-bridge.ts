/**
 * Zero-dependency WASI Preview 1 stdin/stdout/exit runner for `kata-control-wasm`.
 *
 * Executes a compiled `WebAssembly.Module` (`control_wasm.wasm`) identically in
 * Node 26 and Cloudflare Workers (`workerd`), enforcing a fail-closed import
 * allowlist (zero ambient clock, RNG, filesystem, or socket imports), bounded
 * stdin/stdout/stderr caps, and strict guest pointer bounds validation (`EFAULT`).
 */

export const ALLOWED_WASI_IMPORTS: ReadonlySet<string> = new Set([
  "fd_read",
  "fd_write",
  "fd_close",
  "fd_fdstat_get",
  "fd_prestat_get",
  "fd_prestat_dir_name",
  "args_sizes_get",
  "args_get",
  "environ_sizes_get",
  "environ_get",
  // Rust libstd `RandomState` (SipHash key init in `IndexMap`/`minijinja`/`regex`)
  // imports `random_get` on `wasm32-wasip1`. Stubbed below with deterministic
  // constant zero-entropy bytes (NEVER `crypto.getRandomValues`) so every WASM
  // invocation remains 100% bit-for-bit deterministic.
  "random_get",
  "proc_exit",
]);

/** Hard maximum accepted command payload on `stdin` (16 MiB, matching `kata-control-wasm`). */
export const MAX_WASM_STDIN_BYTES = 16 * 1024 * 1024;

/** Hard maximum captured `stdout` bytes per invocation (16 MiB). */
export const MAX_WASM_STDOUT_BYTES = 16 * 1024 * 1024;

/** Hard maximum captured `stderr` bytes per invocation (1 MiB). */
export const MAX_WASM_STDERR_BYTES = 1 * 1024 * 1024;

const EBADF = 8;
const EFAULT = 21;
const EFBIG = 27;

class WasiExit extends Error {
  readonly code: number;
  constructor(code: number) {
    super(`wasi proc_exit(${code})`);
    this.code = code;
  }
}

/**
 * Audit a compiled `WebAssembly.Module` fail-closed before instantiation:
 * every import MUST come from `wasi_snapshot_preview1` and belong strictly
 * to `ALLOWED_WASI_IMPORTS` (zero `clock_time_get`, `clock_res_get`, `path_*`, `poll_oneoff`, `sock_*`).
 */
export function assertSansIoWasmImports(module: WebAssembly.Module): void {
  for (const imp of WebAssembly.Module.imports(module)) {
    if (imp.module !== "wasi_snapshot_preview1" || !ALLOWED_WASI_IMPORTS.has(imp.name)) {
      throw new Error(
        `Refusing non-sans-IO WASM import '${imp.module}::${imp.name}' in control_wasm.wasm`,
      );
    }
  }
}

/** Compile raw `.wasm` bytes into a verified sans-IO `WebAssembly.Module`. */
export function loadControlWasmModuleFromBytes(wasmBytes: Uint8Array): WebAssembly.Module {
  const module = new WebAssembly.Module(wasmBytes as BufferSource);
  assertSansIoWasmImports(module);
  return module;
}

function concatChunks(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function inGuestBounds(memLen: number, ptr: number, len: number): boolean {
  const uPtr = ptr >>> 0;
  const uLen = len >>> 0;
  return uPtr <= memLen && uLen <= memLen - uPtr;
}

export interface WasiIoLimits {
  maxStdinBytes?: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
}

/**
 * Execute one sans-IO `WebAssembly.Module` with bounded WASI Preview 1 stdio
 * and strict guest pointer bounds checking (`EFAULT` / `EFBIG`).
 */
export function runSansIoWasmBytes(
  module: WebAssembly.Module,
  stdinBytes: Uint8Array,
  limits: WasiIoLimits = {},
): { exitCode: number; stdout: Uint8Array; stderr: Uint8Array } {
  assertSansIoWasmImports(module);

  const maxStdin = limits.maxStdinBytes ?? MAX_WASM_STDIN_BYTES;
  const maxStdout = limits.maxStdoutBytes ?? MAX_WASM_STDOUT_BYTES;
  const maxStderr = limits.maxStderrBytes ?? MAX_WASM_STDERR_BYTES;

  if (stdinBytes.byteLength > maxStdin) {
    throw new Error(
      `control_wasm stdin payload (${stdinBytes.byteLength} bytes) exceeds hard cap of ${maxStdin} bytes`,
    );
  }

  let stdinOffset = 0;
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let stdoutTotalBytes = 0;
  let stderrTotalBytes = 0;
  let memory!: WebAssembly.Memory;

  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);

  const wasi: Record<string, (...args: number[]) => number | void> = {
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      if (fd !== 0) return EBADF;
      const mem = bytes();
      const memLen = mem.byteLength;
      const count = iovsLen >>> 0;
      if (count > 0x1000_0000 || !inGuestBounds(memLen, iovsPtr, count * 8)) return EFAULT;
      if (!inGuestBounds(memLen, nreadPtr, 4)) return EFAULT;

      const dv = view();
      const baseIov = iovsPtr >>> 0;
      let totalRead = 0;
      for (let i = 0; i < count; i += 1) {
        const ptr = dv.getUint32(baseIov + i * 8, true);
        const len = dv.getUint32(baseIov + i * 8 + 4, true);
        if (!inGuestBounds(memLen, ptr, len)) return EFAULT;
        const remaining = stdinBytes.byteLength - stdinOffset;
        if (remaining <= 0) break;
        const n = Math.min(len, remaining);
        if (n > 0) {
          mem.set(stdinBytes.subarray(stdinOffset, stdinOffset + n), ptr);
          stdinOffset += n;
          totalRead += n;
        }
      }
      dv.setUint32(nreadPtr >>> 0, totalRead, true);
      return 0;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      if (fd !== 1 && fd !== 2) return EBADF;
      const mem = bytes();
      const memLen = mem.byteLength;
      const count = iovsLen >>> 0;
      if (count > 0x1000_0000 || !inGuestBounds(memLen, iovsPtr, count * 8)) return EFAULT;
      if (!inGuestBounds(memLen, nwrittenPtr, 4)) return EFAULT;

      const dv = view();
      const baseIov = iovsPtr >>> 0;
      const target = fd === 1 ? stdoutChunks : stderrChunks;
      const cap = fd === 1 ? maxStdout : maxStderr;
      let runningTotal = fd === 1 ? stdoutTotalBytes : stderrTotalBytes;

      // Validate every iovec pointer/length and output byte ceiling before committing chunks.
      const pendingSlices: Array<[number, number]> = [];
      let totalWritten = 0;
      for (let i = 0; i < count; i += 1) {
        const ptr = dv.getUint32(baseIov + i * 8, true);
        const len = dv.getUint32(baseIov + i * 8 + 4, true);
        if (!inGuestBounds(memLen, ptr, len)) return EFAULT;
        if (len > cap - runningTotal) return EFBIG;
        runningTotal += len;
        totalWritten += len;
        if (len > 0) pendingSlices.push([ptr, len]);
      }

      for (const [ptr, len] of pendingSlices) {
        target.push(mem.slice(ptr, ptr + len));
      }
      if (fd === 1) {
        stdoutTotalBytes = runningTotal;
      } else {
        stderrTotalBytes = runningTotal;
      }
      dv.setUint32(nwrittenPtr >>> 0, totalWritten, true);
      return 0;
    },
    fd_close(fd) {
      return fd >= 0 && fd <= 2 ? 0 : EBADF;
    },
    fd_fdstat_get(fd, statPtr) {
      if (fd < 0 || fd > 2) return EBADF;
      const mem = bytes();
      if (!inGuestBounds(mem.byteLength, statPtr, 24)) return EFAULT;
      const base = statPtr >>> 0;
      mem.fill(0, base, base + 24);
      mem[base] = 2; // FILETYPE_CHARACTER_DEVICE
      return 0;
    },
    fd_prestat_get() {
      return EBADF;
    },
    fd_prestat_dir_name() {
      return EBADF;
    },
    args_sizes_get(argcPtr, argvBufSizePtr) {
      const memLen = bytes().byteLength;
      if (!inGuestBounds(memLen, argcPtr, 4) || !inGuestBounds(memLen, argvBufSizePtr, 4)) {
        return EFAULT;
      }
      const dv = view();
      dv.setUint32(argcPtr >>> 0, 0, true);
      dv.setUint32(argvBufSizePtr >>> 0, 0, true);
      return 0;
    },
    args_get() {
      return 0;
    },
    environ_sizes_get(countPtr, bufSizePtr) {
      const memLen = bytes().byteLength;
      if (!inGuestBounds(memLen, countPtr, 4) || !inGuestBounds(memLen, bufSizePtr, 4)) {
        return EFAULT;
      }
      const dv = view();
      dv.setUint32(countPtr >>> 0, 0, true);
      dv.setUint32(bufSizePtr >>> 0, 0, true);
      return 0;
    },
    environ_get() {
      return 0;
    },
    random_get(bufPtr, bufLen) {
      const mem = bytes();
      if (!inGuestBounds(mem.byteLength, bufPtr, bufLen)) {
        return EFAULT;
      }
      const base = bufPtr >>> 0;
      const len = bufLen >>> 0;
      // Deterministic constant pattern (never OS/ambient entropy) solely for
      // `libstd` HashMap/IndexMap SipHash seeding.
      mem.fill(0x5a, base, base + len);
      return 0;
    },
    proc_exit(code) {
      throw new WasiExit(code);
    },
  };

  const instance = new WebAssembly.Instance(module, {
    wasi_snapshot_preview1: wasi,
  });
  memory = instance.exports.memory as WebAssembly.Memory;
  if (!(memory instanceof WebAssembly.Memory)) {
    throw new Error("control_wasm module missing exported linear memory");
  }
  const start = instance.exports._start as () => void;
  if (typeof start !== "function") {
    throw new Error("control_wasm module missing exported _start function");
  }

  let exitCode = 0;
  try {
    start();
  } catch (err) {
    if (err instanceof WasiExit) {
      exitCode = err.code;
    } else {
      throw err;
    }
  }

  return {
    exitCode,
    stdout: concatChunks(stdoutChunks),
    stderr: concatChunks(stderrChunks),
  };
}

/**
 * Execute one sans-IO `ControlCoreCommand` JSON object through `control_wasm.wasm`
 * and return the parsed `ControlCoreResponse` JSON object plus raw compact stdout text.
 */
export function dispatchControlCoreRaw(
  module: WebAssembly.Module,
  commandJson: string,
): { rawJson: string; parsed: Record<string, unknown> } {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const stdinBytes = encoder.encode(commandJson);

  const { exitCode, stdout, stderr } = runSansIoWasmBytes(module, stdinBytes);
  if (exitCode !== 0) {
    const stderrText = decoder.decode(stderr);
    throw new Error(`control_wasm exited with code ${exitCode}${stderrText ? `: ${stderrText}` : ""}`);
  }

  const rawJson = decoder.decode(stdout);
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  return { rawJson, parsed };
}

/** Dispatch a typed `ControlCoreCommand` through `control_wasm.wasm`. */
export function dispatchControlCore<T = Record<string, unknown>>(
  module: WebAssembly.Module,
  cmd: Record<string, unknown>,
): T {
  return dispatchControlCoreRaw(module, JSON.stringify(cmd)).parsed as T;
}
