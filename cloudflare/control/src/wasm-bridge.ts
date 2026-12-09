/**
 * Zero-dependency WASI Preview 1 stdin/stdout/exit runner for `kata-control-wasm`.
 *
 * Executes a compiled `WebAssembly.Module` (`control_wasm.wasm`) identically in
 * Node 26 and Cloudflare Workers (`workerd`), enforcing a fail-closed import
 * allowlist that refuses any ambient clock, RNG, filesystem, or socket import.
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
  "proc_exit",
]);

const EBADF = 8;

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
 * to `ALLOWED_WASI_IMPORTS` (zero `clock_time_get`, `random_get`, `path_*`, `sock_*`).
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

/**
 * Execute one sans-IO `ControlCoreCommand` JSON object through `control_wasm.wasm`
 * and return the parsed `ControlCoreResponse` JSON object plus raw compact stdout text.
 */
export function dispatchControlCoreRaw(
  module: WebAssembly.Module,
  commandJson: string,
): { rawJson: string; parsed: Record<string, unknown> } {
  assertSansIoWasmImports(module);

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const stdinBytes = encoder.encode(commandJson);
  let stdinOffset = 0;
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let memory!: WebAssembly.Memory;

  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);

  const wasi: Record<string, (...args: number[]) => number | void> = {
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      if (fd !== 0) return EBADF;
      const dv = view();
      const mem = bytes();
      let totalRead = 0;
      for (let i = 0; i < iovsLen; i += 1) {
        const ptr = dv.getUint32(iovsPtr + i * 8, true);
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
        const remaining = stdinBytes.byteLength - stdinOffset;
        if (remaining <= 0) break;
        const n = Math.min(len, remaining);
        mem.set(stdinBytes.subarray(stdinOffset, stdinOffset + n), ptr);
        stdinOffset += n;
        totalRead += n;
      }
      dv.setUint32(nreadPtr, totalRead, true);
      return 0;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      if (fd !== 1 && fd !== 2) return EBADF;
      const target = fd === 1 ? stdoutChunks : stderrChunks;
      const dv = view();
      const mem = bytes();
      let totalWritten = 0;
      for (let i = 0; i < iovsLen; i += 1) {
        const ptr = dv.getUint32(iovsPtr + i * 8, true);
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
        if (len > 0) {
          target.push(mem.slice(ptr, ptr + len));
          totalWritten += len;
        }
      }
      dv.setUint32(nwrittenPtr, totalWritten, true);
      return 0;
    },
    fd_close(fd) {
      return fd >= 0 && fd <= 2 ? 0 : EBADF;
    },
    fd_fdstat_get(fd, statPtr) {
      if (fd < 0 || fd > 2) return EBADF;
      const mem = bytes();
      mem.fill(0, statPtr, statPtr + 24);
      mem[statPtr] = 2; // FILETYPE_CHARACTER_DEVICE
      return 0;
    },
    fd_prestat_get() {
      return EBADF;
    },
    fd_prestat_dir_name() {
      return EBADF;
    },
    args_sizes_get(argcPtr, argvBufSizePtr) {
      const dv = view();
      dv.setUint32(argcPtr, 0, true);
      dv.setUint32(argvBufSizePtr, 0, true);
      return 0;
    },
    args_get() {
      return 0;
    },
    environ_sizes_get(countPtr, bufSizePtr) {
      const dv = view();
      dv.setUint32(countPtr, 0, true);
      dv.setUint32(bufSizePtr, 0, true);
      return 0;
    },
    environ_get() {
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
  const start = instance.exports._start as () => void;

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

  if (exitCode !== 0) {
    const stderrText = decoder.decode(concatChunks(stderrChunks));
    throw new Error(`control_wasm exited with code ${exitCode}${stderrText ? `: ${stderrText}` : ""}`);
  }

  const rawJson = decoder.decode(concatChunks(stdoutChunks));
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
