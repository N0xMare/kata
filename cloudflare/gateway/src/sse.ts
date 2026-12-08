/**
 * Protocol-aware incremental SSE stream observer, wire usage extractor, and
 * post-head stream-cut sentinel (ADR 0003 §5 M0 F3).
 *
 * Parity mirror of `crates/gateway/src/sse.rs`.
 */

import type { MarkUsage, ModelPricingRate, ModelProtocol } from "../../generated/types.ts";

export function sseCutSentinel(reason: string): Uint8Array {
  const payload = JSON.stringify({
    type: "error",
    error: {
      type: "kata_gateway_stream_cut",
      message: reason,
      should_retry: false,
    },
    should_retry: false,
  });
  return new TextEncoder().encode(`event: error\ndata: ${payload}\n\n`);
}

export function priceTokensCeilMicros(
  rate: ModelPricingRate,
  uncachedInputTokens: number,
  outputTokens: number,
  cacheReadTokens: number,
  cacheCreationTokens: number,
): number {
  const weighted =
    BigInt(Math.max(0, Math.trunc(uncachedInputTokens))) * BigInt(Math.trunc(rate.input_micro_usd_per_mtok)) +
    BigInt(Math.max(0, Math.trunc(outputTokens))) * BigInt(Math.trunc(rate.output_micro_usd_per_mtok)) +
    BigInt(Math.max(0, Math.trunc(cacheReadTokens))) * BigInt(Math.trunc(rate.cache_read_micro_usd_per_mtok)) +
    BigInt(Math.max(0, Math.trunc(cacheCreationTokens))) * BigInt(Math.trunc(rate.cache_write_micro_usd_per_mtok));
  if (weighted === 0n) {
    return 0;
  }
  return Number((weighted + 999_999n) / 1_000_000n);
}

export function applyModelRate(usage: MarkUsage, rate: ModelPricingRate | null): MarkUsage {
  if (usage.cost_micros !== null || !rate) {
    return usage;
  }
  const cacheRead = usage.cache_read_tokens ?? 0;
  const cacheCreate = usage.cache_creation_tokens ?? 0;
  const uncachedInput = Math.max(0, usage.input_tokens - cacheRead - cacheCreate);
  return {
    ...usage,
    cost_micros: priceTokensCeilMicros(
      rate,
      uncachedInput,
      usage.output_tokens,
      cacheRead,
      cacheCreate,
    ),
  };
}

function extractErrorMessage(val: Record<string, unknown>, fallback: string): string {
  const err = val.error;
  if (typeof err === "string" && err.length > 0) {
    return err;
  }
  if (err && typeof err === "object" && typeof (err as Record<string, unknown>).message === "string") {
    return String((err as Record<string, unknown>).message);
  }
  const resp = val.response;
  if (resp && typeof resp === "object") {
    const respErr = (resp as Record<string, unknown>).error;
    if (
      respErr &&
      typeof respErr === "object" &&
      typeof (respErr as Record<string, unknown>).message === "string"
    ) {
      return String((respErr as Record<string, unknown>).message);
    }
  }
  if (typeof val.message === "string" && val.message.length > 0) {
    return val.message;
  }
  return fallback;
}

export function isJsonErrorPayload(protocol: ModelProtocol, parsed: unknown): string | null {
  if (!parsed || typeof parsed !== "object") {
    return null;
  }
  const rec = parsed as Record<string, unknown>;
  if (protocol === "anthropic_messages") {
    if (rec.type === "error") {
      return extractErrorMessage(rec, "anthropic_json_error");
    }
  } else if (protocol === "open_ai_responses") {
    if (
      (rec.error !== undefined && rec.error !== null) ||
      rec.status === "failed" ||
      rec.status === "incomplete"
    ) {
      return extractErrorMessage(rec, "openai_responses_json_error");
    }
  } else if (protocol === "open_ai_chat_completions") {
    if (rec.error !== undefined && rec.error !== null) {
      return extractErrorMessage(rec, "openai_chat_json_error");
    }
  } else if (protocol === "google_antigravity") {
    const respObj =
      rec.response && typeof rec.response === "object"
        ? (rec.response as Record<string, unknown>)
        : null;
    if (
      (rec.error !== undefined && rec.error !== null) ||
      (respObj !== null && respObj.error !== undefined && respObj.error !== null) ||
      rec.status === "failed"
    ) {
      return extractErrorMessage(rec, "google_antigravity_json_error");
    }
  }
  return null;
}

function finiteNonNeg(val: unknown): number {
  const n = Number(val ?? 0);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
}

export function extractUsageFromJson(parsed: unknown): MarkUsage {
  const empty: MarkUsage = {
    input_tokens: 0,
    output_tokens: 0,
    cache_read_tokens: 0,
    cache_creation_tokens: 0,
    cost_micros: null,
  };
  if (!parsed || typeof parsed !== "object") {
    return empty;
  }
  const rec = parsed as {
    usage?: Record<string, unknown>;
    usageMetadata?: Record<string, unknown>;
    message?: { usage?: Record<string, unknown> };
    response?: { usage?: Record<string, unknown>; usageMetadata?: Record<string, unknown> };
    interaction?: { usage?: Record<string, unknown> };
  };
  const geminiMeta = rec.usageMetadata ?? rec.response?.usageMetadata;
  if (geminiMeta && typeof geminiMeta === "object") {
    const inputTokens = finiteNonNeg(geminiMeta.promptTokenCount);
    const candidates = finiteNonNeg(geminiMeta.candidatesTokenCount);
    const thoughts = finiteNonNeg(geminiMeta.thoughtsTokenCount);
    const cached = finiteNonNeg(geminiMeta.cachedContentTokenCount);
    let costMicros: number | null = null;
    if (
      typeof geminiMeta.cost_micros === "number" &&
      Number.isFinite(geminiMeta.cost_micros) &&
      geminiMeta.cost_micros >= 0
    ) {
      costMicros = Math.trunc(geminiMeta.cost_micros);
    }
    return {
      input_tokens: inputTokens,
      output_tokens: candidates + thoughts,
      cache_read_tokens: Math.min(inputTokens, cached),
      cache_creation_tokens: 0,
      cost_micros: costMicros,
    };
  }
  const interactionUsage = rec.interaction?.usage;
  if (interactionUsage && typeof interactionUsage === "object") {
    const inputTokens = finiteNonNeg(interactionUsage.total_input_tokens);
    const outputTokens =
      finiteNonNeg(interactionUsage.total_output_tokens) +
      finiteNonNeg(interactionUsage.total_thought_tokens);
    const cached = finiteNonNeg(interactionUsage.total_cached_tokens);
    return {
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cache_read_tokens: Math.min(inputTokens, cached),
      cache_creation_tokens: 0,
      cost_micros: null,
    };
  }
  const u = rec.usage ?? rec.message?.usage ?? rec.response?.usage;
  if (!u || typeof u !== "object") {
    return empty;
  }

  let baseInput = finiteNonNeg(u.input_tokens ?? u.prompt_tokens);
  let anthropicCacheRead = finiteNonNeg(u.cache_read_input_tokens);
  let anthropicCacheCreate = finiteNonNeg(u.cache_creation_input_tokens);

  const details = (u.input_tokens_details ?? u.prompt_tokens_details) as
    | Record<string, unknown>
    | undefined;
  const openaiCached =
    details && typeof details === "object" ? finiteNonNeg(details.cached_tokens) : 0;
  const openaiCacheWrite =
    details && typeof details === "object" ? finiteNonNeg(details.cache_write_tokens) : 0;

  let outputTokens = finiteNonNeg(u.output_tokens ?? u.completion_tokens);

  // Anthropic server-side tool/compaction turns can report all-zero top-level
  // counts with billed tokens inside `usage.iterations[]` (parity with Rust).
  if (
    baseInput === 0 &&
    outputTokens === 0 &&
    anthropicCacheRead === 0 &&
    anthropicCacheCreate === 0 &&
    openaiCached === 0 &&
    Array.isArray(u.iterations)
  ) {
    for (const item of u.iterations) {
      if (!item || typeof item !== "object") continue;
      const it = item as Record<string, unknown>;
      baseInput += finiteNonNeg(it.input_tokens);
      outputTokens += finiteNonNeg(it.output_tokens);
      anthropicCacheRead += finiteNonNeg(it.cache_read_input_tokens);
      anthropicCacheCreate += finiteNonNeg(it.cache_creation_input_tokens);
    }
  }

  const inputTokens = baseInput + anthropicCacheRead + anthropicCacheCreate;
  const cacheReadTokens = Math.min(inputTokens, Math.max(anthropicCacheRead, openaiCached));
  const cacheCreationTokens = Math.min(
    Math.max(0, inputTokens - cacheReadTokens),
    Math.max(anthropicCacheCreate, openaiCacheWrite),
  );

  let costMicros: number | null = null;
  if (typeof u.cost_micros === "number" && Number.isFinite(u.cost_micros) && u.cost_micros >= 0) {
    costMicros = Math.trunc(u.cost_micros);
  } else if (typeof u.cost === "number" && Number.isFinite(u.cost) && u.cost >= 0) {
    costMicros = Math.ceil(u.cost * 1_000_000);
  }

  return {
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    cache_read_tokens: cacheReadTokens,
    cache_creation_tokens: cacheCreationTokens,
    cost_micros: costMicros,
  };
}

export class SseStreamObserver {
  private readonly protocol: ModelProtocol;
  private readonly modelRate: ModelPricingRate | null;
  private readonly decoder = new TextDecoder("utf-8", { fatal: false });
  private textBuf = "";
  private currentEventType: string | null = null;
  private currentDataLines: string[] = [];
  private _delivered = false;
  private _completed = false;
  private sawNonDoneChunk = false;
  private _streamError: string | null = null;
  private inputTokens = 0;
  private outputTokens = 0;
  private cacheReadTokens = 0;
  private cacheCreationTokens = 0;
  private upstreamCostMicros: number | null = null;

  constructor(protocol: ModelProtocol, modelRate: ModelPricingRate | null = null) {
    this.protocol = protocol;
    this.modelRate = modelRate;
  }

  feed(chunk: Uint8Array): void {
    this.textBuf += this.decoder.decode(chunk, { stream: true });
    let idx = this.textBuf.indexOf("\n");
    while (idx !== -1) {
      let line = this.textBuf.slice(0, idx);
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      this.textBuf = this.textBuf.slice(idx + 1);
      this.processLine(line);
      idx = this.textBuf.indexOf("\n");
    }
  }

  feedJsonEvent(data: string): void {
    this.dispatchEvent(null, data.trim());
  }

  finish(): void {
    this.textBuf += this.decoder.decode();
    if (this.textBuf.length > 0) {
      let line = this.textBuf;
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      this.textBuf = "";
      this.processLine(line);
    }
    this.flushEvent();
  }

  delivered(): boolean {
    return this._delivered;
  }

  isCleanlyCompleted(): boolean {
    return this._completed && this._streamError === null;
  }

  streamError(): string | null {
    return this._streamError;
  }

  usage(): MarkUsage {
    return applyModelRate(
      {
        input_tokens: this.inputTokens,
        output_tokens: this.outputTokens,
        cache_read_tokens: this.cacheReadTokens,
        cache_creation_tokens: this.cacheCreationTokens,
        cost_micros: this.upstreamCostMicros,
      },
      this.modelRate,
    );
  }

  private processLine(line: string): void {
    if (line === "") {
      this.flushEvent();
      return;
    }
    if (line.startsWith(":")) {
      return;
    }
    if (line.startsWith("event:")) {
      this.currentEventType = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      const rest = line.slice(5);
      this.currentDataLines.push(rest.startsWith(" ") ? rest.slice(1) : rest);
    }
  }

  private flushEvent(): void {
    if (this.currentDataLines.length === 0) {
      this.currentEventType = null;
      return;
    }
    const eventName = this.currentEventType;
    this.currentEventType = null;
    const data = this.currentDataLines.join("\n").trim();
    this.currentDataLines = [];
    this.dispatchEvent(eventName, data);
  }

  private dispatchEvent(eventName: string | null, data: string): void {
    if (!data) {
      return;
    }
    if (data === "[DONE]") {
      if (this.protocol === "open_ai_chat_completions") {
        if (this._streamError === null && this.sawNonDoneChunk) {
          this._completed = true;
        }
      } else {
        this._delivered = true;
      }
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      // ADR 0003 §5: An event the gateway cannot classify counts as output.
      this._delivered = true;
      return;
    }
    if (!parsed || typeof parsed !== "object") {
      this._delivered = true;
      return;
    }
    const rec = parsed as Record<string, unknown>;

    const u = extractUsageFromJson(rec);
    this.inputTokens = Math.max(this.inputTokens, u.input_tokens);
    this.outputTokens = Math.max(this.outputTokens, u.output_tokens);
    this.cacheReadTokens = Math.max(this.cacheReadTokens, u.cache_read_tokens ?? 0);
    this.cacheCreationTokens = Math.max(this.cacheCreationTokens, u.cache_creation_tokens ?? 0);
    if (u.cost_micros !== null) {
      this.upstreamCostMicros =
        this.upstreamCostMicros === null
          ? u.cost_micros
          : Math.max(this.upstreamCostMicros, u.cost_micros);
    }

    if (this.protocol === "anthropic_messages") {
      const ty = typeof rec.type === "string" ? rec.type : eventName;
      if (ty === "ping" || ty === "message_start") {
        return;
      }
      if (ty === "error") {
        if (this._streamError === null) {
          this._streamError = extractErrorMessage(rec, "anthropic_sse_error");
        }
        return;
      }
      if (
        ty === "content_block_start" ||
        ty === "content_block_delta" ||
        ty === "content_block_stop" ||
        ty === "message_delta"
      ) {
        this._delivered = true;
        return;
      }
      if (ty === "message_stop") {
        if (this._streamError === null) {
          this._completed = true;
        }
        return;
      }
      this._delivered = true;
    } else if (this.protocol === "open_ai_responses") {
      const ty = typeof rec.type === "string" ? rec.type : eventName;
      if (
        ty === "response.created" ||
        ty === "response.in_progress" ||
        ty === "response.queued" ||
        ty === "codex.rate_limits" ||
        ty === "codex.response.metadata" ||
        ty === "response.metadata" ||
        ty === "responsesapi.websocket_timing"
      ) {
        return;
      }
      if (ty === "error" || ty === "response.failed" || ty === "response.incomplete") {
        if (this._streamError === null) {
          this._streamError = extractErrorMessage(rec, ty);
        }
        return;
      }
      if (ty === "response.completed") {
        if (this._streamError === null) {
          this._completed = true;
        }
        return;
      }
      if (
        ty !== null &&
        (ty.startsWith("response.output_") ||
          ty.startsWith("response.content_part_") ||
          ty.startsWith("response.text.") ||
          ty.startsWith("response.refusal.") ||
          ty.startsWith("response.reasoning") ||
          ty.startsWith("response.function_call_") ||
          ty.startsWith("response.audio."))
      ) {
        this._delivered = true;
        return;
      }
      this._delivered = true;
    } else if (this.protocol === "google_antigravity") {
      const inner =
        rec.response && typeof rec.response === "object"
          ? (rec.response as Record<string, unknown>)
          : rec;
      if (
        (rec.error !== undefined && rec.error !== null) ||
        (inner.error !== undefined && inner.error !== null)
      ) {
        if (this._streamError === null) {
          this._streamError = extractErrorMessage(rec, "google_antigravity_error");
        }
        return;
      }
      if (typeof rec.event_type === "string") {
        if (rec.event_type === "interaction.start") return;
        if (rec.event_type === "interaction.completed") {
          if (this._streamError === null) this._completed = true;
          return;
        }
        if (rec.event_type === "interaction.failed" || rec.event_type === "error") {
          if (this._streamError === null) {
            this._streamError = extractErrorMessage(rec, rec.event_type);
          }
          return;
        }
        this._delivered = true;
        return;
      }
      if (Array.isArray(inner.candidates)) {
        for (const cand of inner.candidates) {
          if (!cand || typeof cand !== "object") continue;
          const c = cand as Record<string, unknown>;
          const content = c.content as { parts?: unknown[] } | undefined;
          if (content && Array.isArray(content.parts) && content.parts.length > 0) {
            this._delivered = true;
          }
          if (typeof c.finishReason === "string" && c.finishReason.length > 0) {
            this._delivered = true;
            if (this._streamError === null) {
              this._completed = true;
            }
          }
        }
        return;
      }
      if (inner.usageMetadata === undefined) {
        this._delivered = true;
      }
    } else {
      // open_ai_chat_completions
      this.sawNonDoneChunk = true;
      if (rec.error !== undefined && rec.error !== null) {
        if (this._streamError === null) {
          this._streamError = extractErrorMessage(rec, "openai_chat_sse_error");
        }
        return;
      }
      if (!Array.isArray(rec.choices)) {
        if (rec.usage === undefined) {
          this._delivered = true;
        }
        return;
      }
      for (const ch of rec.choices) {
        if (!ch || typeof ch !== "object") {
          continue;
        }
        const c = ch as Record<string, unknown>;
        if (c.finish_reason !== undefined && c.finish_reason !== null) {
          this._delivered = true;
          return;
        }
        if (c.delta && typeof c.delta === "object") {
          for (const [k, v] of Object.entries(c.delta as Record<string, unknown>)) {
            if (k === "role") continue;
            const nonEmpty =
              v !== null &&
              v !== undefined &&
              (typeof v === "string"
                ? v.length > 0
                : Array.isArray(v)
                  ? v.length > 0
                  : typeof v === "object"
                    ? Object.keys(v as Record<string, unknown>).length > 0
                    : true);
            if (nonEmpty) {
              this._delivered = true;
              return;
            }
          }
        }
      }
    }
  }
}
