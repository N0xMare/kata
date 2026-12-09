/**
 * Zero-dependency WebCrypto AWS S3 Signature Version 4 (`AWS4-HMAC-SHA256`)
 * presigner and `HEAD` commit-verification helper for Cloudflare R2.
 *
 * Byte-for-byte compatible with `crates/content-plane/src/r2_sigv4.rs` and
 * runnable identically in Node 26+ and Cloudflare Workers (`workerd`).
 *
 * - `PUT` requests ALWAYS bind `content-length`, `host`, and
 *   `x-amz-content-sha256` into `X-Amz-SignedHeaders` (with literal
 *   `UNSIGNED-PAYLOAD` as the SigV4 query `HashedPayload` line per AWS S3 / R2
 *   Query-String Auth), so R2 rejects any byte tampering or length mismatch at
 *   the storage layer before committing.
 * - `GET` and `HEAD` requests sign `host` with `UNSIGNED-PAYLOAD`.
 */

export const SIGV4_ALGORITHM = "AWS4-HMAC-SHA256";
export const S3_SERVICE = "s3";
export const UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";
export const HEADER_AMZ_CONTENT_SHA256 = "x-amz-content-sha256";
export const MAX_SIGV4_EXPIRES_SECONDS = 604_800;

export type R2PresignMethod = "GET" | "PUT" | "HEAD";

/** Exact payload length and SHA-256 bound into a presigned `PUT` URL. */
export interface R2PutIntegrity {
  /** Exact byte length signed in `content-length`. */
  contentLength: number;
  /** Lowercase 64-hex SHA-256 signed in `x-amz-content-sha256`. */
  contentSha256Hex: string;
}

export interface R2PresignInput {
  endpoint: string;
  bucket: string;
  objectKey: string;
  method: R2PresignMethod;
  accessKeyId: string;
  secretAccessKey: string;
  expiresSeconds: number;
  region?: string;
  nowMs?: number;
  /** Required for `PUT`; forbidden for `GET` and `HEAD`. */
  putIntegrity?: R2PutIntegrity;
}

export interface PresignedR2Url {
  /** Complete URL including SigV4 query parameters and `X-Amz-Signature`. */
  url: string;
  /** Required request headers (excluding `host`, which HTTP clients set). */
  requiredHeaders: Record<string, string>;
  /** Unix epoch expiry timestamp in seconds. */
  expiresAtUnix: number;
}

export interface ParsedR2Endpoint {
  scheme: "http" | "https";
  hostHeader: string;
  basePath: string;
}

export type R2HeadInput = Omit<R2PresignInput, "method" | "putIntegrity">;

export interface SignedR2HeadRequest {
  url: string;
  request: Request;
  expiresAtUnix: number;
}

export type R2CommitVerifyResult =
  | { ok: true; sizeBytes: number }
  | { ok: false; reason: string; status?: number };

const TEXT_ENCODER = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * AWS SigV4 URI-encoding (RFC 3986 unreserved characters only).
 * When `encodeSlash` is `false`, `/` path separators are preserved.
 */
export function awsUriEncode(input: string, encodeSlash: boolean): string {
  const bytes = TEXT_ENCODER.encode(input);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    const isAlnum =
      (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
    const isUnreserved = isAlnum || b === 0x2d || b === 0x5f || b === 0x2e || b === 0x7e;
    if (isUnreserved || (!encodeSlash && b === 0x2f)) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? TEXT_ENCODER.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const rawKey = typeof key === "string" ? TEXT_ENCODER.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, TEXT_ENCODER.encode(data));
  return new Uint8Array(sig);
}

/** Validate an R2/S3 bucket name strictly (DNS-safe, no path separators or traversal). */
export function validateR2BucketName(bucket: string): void {
  if (
    typeof bucket !== "string" ||
    bucket.length < 3 ||
    bucket.length > 63 ||
    bucket.includes("..") ||
    !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)
  ) {
    throw new Error(`Invalid R2 bucket name: ${JSON.stringify(bucket)}`);
  }
}

/** Validate an R2 object key fail-closed against traversal, leading slashes, NUL, and control chars. */
export function validateR2ObjectKey(objectKey: string): void {
  if (typeof objectKey !== "string" || objectKey.length === 0 || objectKey.length > 1024) {
    throw new Error("Invalid R2 objectKey: must be 1..=1024 chars");
  }
  if (objectKey.startsWith("/") || objectKey.endsWith("/")) {
    throw new Error("Invalid R2 objectKey: leading or trailing '/' is forbidden");
  }
  if (objectKey.includes("\\") || /[\x00-\x1f\x7f]/.test(objectKey)) {
    throw new Error("Invalid R2 objectKey: backslashes and control characters are forbidden");
  }
  const lower = objectKey.toLowerCase();
  if (
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c") ||
    lower.includes("%00")
  ) {
    throw new Error("Invalid R2 objectKey: encoded traversal or separator sequences are forbidden");
  }
  for (const seg of objectKey.split("/")) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new Error(`Invalid R2 objectKey segment '${seg}'`);
    }
  }
}

/** Canonical CAS object key (`cas/<aa>/<64-hex>.sha256`) matching `kata-content-contract`. */
export function casObjectKey(sha256HexStr: string): string {
  if (typeof sha256HexStr !== "string" || !/^[0-9a-fA-F]{64}$/.test(sha256HexStr)) {
    throw new Error("Invalid CAS sha256: expected 64 hex chars");
  }
  const lower = sha256HexStr.toLowerCase();
  return `cas/${lower.slice(0, 2)}/${lower}.sha256`;
}

/** Parse an R2 / S3 endpoint URL into scheme, `Host` header, and optional base path. */
export function parseR2Endpoint(endpoint: string): ParsedR2Endpoint {
  const trimmed = endpoint.trim().replace(/\/+$/, "");
  let scheme: "http" | "https";
  let rest: string;
  if (trimmed.startsWith("https://")) {
    scheme = "https";
    rest = trimmed.slice("https://".length);
  } else if (trimmed.startsWith("http://")) {
    scheme = "http";
    rest = trimmed.slice("http://".length);
  } else {
    throw new Error(`Invalid R2 endpoint protocol: ${JSON.stringify(endpoint)}`);
  }

  const slashIdx = rest.indexOf("/");
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const basePath = slashIdx === -1 ? "" : rest.slice(slashIdx).replace(/\/+$/, "");
  if (!authority) {
    throw new Error(`R2 endpoint missing host authority: ${JSON.stringify(endpoint)}`);
  }

  // Strip default ports (80 for http, 443 for https) to match HTTP Host headers.
  let hostHeader = authority;
  const lastColon = authority.lastIndexOf(":");
  if (lastColon !== -1 && !authority.endsWith("]")) {
    const port = authority.slice(lastColon + 1);
    if ((scheme === "http" && port === "80") || (scheme === "https" && port === "443")) {
      hostHeader = authority.slice(0, lastColon);
    }
  }

  return { scheme, hostHeader, basePath };
}

function formatAmzDate(nowMs: number): { amzDate: string; dateStamp: string } {
  const d = new Date(nowMs);
  if (Number.isNaN(d.getTime())) {
    throw new Error(`Invalid R2 presign timestamp: ${String(nowMs)}`);
  }
  const yyyy = String(d.getUTCFullYear()).padStart(4, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mi = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  const dateStamp = `${yyyy}${mm}${dd}`;
  return { amzDate: `${dateStamp}T${hh}${mi}${ss}Z`, dateStamp };
}

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Compute an AWS S3 / Cloudflare R2 SigV4 query-string presigned request
 * (`GET`, `PUT`, or `HEAD`), byte-identical to `crates/content-plane/src/r2_sigv4.rs`.
 */
export async function presignR2Request(input: R2PresignInput): Promise<PresignedR2Url> {
  if (input.method !== "GET" && input.method !== "PUT" && input.method !== "HEAD") {
    throw new Error(`Invalid R2 presign method: ${String(input.method)}`);
  }
  validateR2BucketName(input.bucket);
  validateR2ObjectKey(input.objectKey);
  if (!input.accessKeyId?.trim() || !input.secretAccessKey?.trim()) {
    throw new Error("R2 presign requires non-empty accessKeyId and secretAccessKey");
  }
  if (
    !Number.isInteger(input.expiresSeconds) ||
    input.expiresSeconds < 1 ||
    input.expiresSeconds > MAX_SIGV4_EXPIRES_SECONDS
  ) {
    throw new Error(
      `SigV4 X-Amz-Expires must be an integer within 1..=${MAX_SIGV4_EXPIRES_SECONDS} seconds, got ${String(input.expiresSeconds)}`,
    );
  }

  const endpoint = parseR2Endpoint(input.endpoint);
  const region = (input.region ?? "auto").trim() || "auto";
  const nowMs = input.nowMs ?? Date.now();
  const { amzDate, dateStamp } = formatAmzDate(nowMs);
  const credentialScope = `${dateStamp}/${region}/${S3_SERVICE}/aws4_request`;
  const credential = `${input.accessKeyId}/${credentialScope}`;

  const canonicalUri = awsUriEncode(
    `${endpoint.basePath}/${input.bucket}/${input.objectKey}`,
    false,
  );

  const signedHeaderEntries: Array<[string, string]> = [["host", endpoint.hostHeader]];
  const requiredHeaders: Record<string, string> = {};

  if (input.method === "PUT") {
    const integrity = input.putIntegrity;
    if (!integrity) {
      throw new Error(
        "R2 presign PUT requires putIntegrity (contentLength and contentSha256Hex)",
      );
    }
    if (!Number.isSafeInteger(integrity.contentLength) || integrity.contentLength < 0) {
      throw new Error(
        `Invalid R2 PUT contentLength: expected non-negative integer, got ${String(integrity.contentLength)}`,
      );
    }
    if (
      typeof integrity.contentSha256Hex !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(integrity.contentSha256Hex)
    ) {
      throw new Error("Invalid R2 PUT contentSha256Hex: expected 64 hex chars");
    }
    const lenStr = String(integrity.contentLength);
    const shaLower = integrity.contentSha256Hex.toLowerCase();
    signedHeaderEntries.push(["content-length", lenStr]);
    signedHeaderEntries.push([HEADER_AMZ_CONTENT_SHA256, shaLower]);
    requiredHeaders["content-length"] = lenStr;
    requiredHeaders[HEADER_AMZ_CONTENT_SHA256] = shaLower;
  } else if (input.putIntegrity !== undefined) {
    throw new Error(`R2 presign ${input.method} must not specify putIntegrity`);
  }

  signedHeaderEntries.sort((a, b) => asciiCompare(a[0], b[0]));
  const signedHeadersList = signedHeaderEntries.map(([k]) => k).join(";");
  const canonicalHeaders = signedHeaderEntries.map(([k, v]) => `${k}:${v.trim()}\n`).join("");

  const queryParams: Array<[string, string]> = [
    ["X-Amz-Algorithm", SIGV4_ALGORITHM],
    ["X-Amz-Credential", credential],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(input.expiresSeconds)],
    ["X-Amz-SignedHeaders", signedHeadersList],
  ];
  queryParams.sort((a, b) => asciiCompare(a[0], b[0]));
  const canonicalQuery = queryParams
    .map(([k, v]) => `${awsUriEncode(k, true)}=${awsUriEncode(v, true)}`)
    .join("&");

  // AWS SigV4 Query-String Auth ALWAYS uses literal `UNSIGNED-PAYLOAD` as the
  // final line of CanonicalRequest; PUT payload integrity is bound via the
  // signed `content-length` and `x-amz-content-sha256` headers.
  const canonicalRequest = [
    input.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeadersList,
    UNSIGNED_PAYLOAD,
  ].join("\n");

  const canonicalRequestHash = await sha256Hex(canonicalRequest);
  const stringToSign = [
    SIGV4_ALGORITHM,
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join("\n");

  const kDate = await hmacSha256(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, S3_SERVICE);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = bytesToHex(await hmacSha256(kSigning, stringToSign));

  const url = `${endpoint.scheme}://${endpoint.hostHeader}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
  const nowUnix = Math.max(0, Math.floor(nowMs / 1000));
  return {
    url,
    requiredHeaders,
    expiresAtUnix: nowUnix + input.expiresSeconds,
  };
}

/**
 * Convenience wrapper returning only the presigned URL string (`GET`, `PUT`,
 * or `HEAD`).
 */
export async function presignR2ObjectUrl(input: R2PresignInput): Promise<string> {
  return (await presignR2Request(input)).url;
}

/**
 * Build a zero-body SigV4-signed `HEAD` `Request` for bytes-before-reference
 * R2 commit verification (confirms presence and exact `Content-Length` without
 * transferring object bytes through the control plane).
 */
export async function buildSignedR2HeadRequest(
  input: R2HeadInput,
): Promise<SignedR2HeadRequest> {
  const signed = await presignR2Request({ ...input, method: "HEAD" });
  return {
    url: signed.url,
    request: new Request(signed.url, { method: "HEAD" }),
    expiresAtUnix: signed.expiresAtUnix,
  };
}

/**
 * Execute a zero-body SigV4-signed `HEAD` request against R2 and verify that
 * the object exists with exact `Content-Length === expectedSizeBytes`.
 */
export async function verifyR2CommittedObject(
  input: R2HeadInput & {
    expectedSizeBytes: number;
    fetchFn?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  },
): Promise<R2CommitVerifyResult> {
  if (!Number.isSafeInteger(input.expectedSizeBytes) || input.expectedSizeBytes < 0) {
    throw new Error(
      `Invalid expectedSizeBytes: expected non-negative integer, got ${String(input.expectedSizeBytes)}`,
    );
  }
  const { request } = await buildSignedR2HeadRequest(input);
  const doFetch = input.fetchFn ?? fetch;
  let resp: Response;
  try {
    resp = await doFetch(request);
  } catch (err) {
    return {
      ok: false,
      reason: `R2 HEAD transport error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (resp.status === 404) {
    return { ok: false, reason: "R2 object not found", status: 404 };
  }
  if (!resp.ok) {
    return { ok: false, reason: `R2 HEAD failed with HTTP ${resp.status}`, status: resp.status };
  }

  const rawLen = resp.headers.get("content-length")?.trim() ?? "";
  if (!/^\d+$/.test(rawLen)) {
    return {
      ok: false,
      reason: "R2 HEAD response missing valid Content-Length header",
      status: resp.status,
    };
  }
  const actualSize = Number(rawLen);
  if (!Number.isSafeInteger(actualSize) || actualSize !== input.expectedSizeBytes) {
    return {
      ok: false,
      reason: `R2 HEAD Content-Length mismatch: expected ${input.expectedSizeBytes}, got ${rawLen}`,
      status: resp.status,
    };
  }
  return { ok: true, sizeBytes: actualSize };
}
