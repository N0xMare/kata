//! Protocol-aware incremental SSE stream observer, wire usage extractor, and
//! post-head stream-cut sentinel (ADR 0003 §5 M0 F3).
//!
//! Mirrored identically in `cloudflare/gateway/src/sse.ts`.

use kata_gateway_contract::{MarkUsage, ModelPricingRate, ModelProtocol};

/// Build the in-band SSE refusal sentinel emitted downstream whenever the
/// gateway cuts, truncates, or loses an HTTP 200 `text/event-stream` after
/// headers were already sent (ADR 0003 §5 M0 F3).
#[must_use]
pub fn sse_cut_sentinel(reason: &str) -> Vec<u8> {
    let payload = serde_json::json!({
        "type": "error",
        "error": {
            "type": "kata_gateway_stream_cut",
            "message": reason,
            "should_retry": false,
        },
        "should_retry": false,
    });
    format!("event: error\ndata: {payload}\n\n").into_bytes()
}

/// Apply `rate` (from `SliceGrantRequest::model_rates`) when the upstream
/// response did not report an explicit `cost_micros` / OpenRouter `cost`.
#[must_use]
pub fn apply_model_rate(mut usage: MarkUsage, rate: Option<ModelPricingRate>) -> MarkUsage {
    if usage.cost_micros.is_none()
        && let Some(rate) = rate
    {
        let uncached_input = usage
            .input_tokens
            .saturating_sub(usage.cache_read_tokens)
            .saturating_sub(usage.cache_creation_tokens);
        usage.cost_micros = Some(rate.price_tokens_ceil_micros(
            uncached_input,
            usage.output_tokens,
            usage.cache_read_tokens,
            usage.cache_creation_tokens,
        ));
    }
    usage
}

/// Check whether a non-SSE HTTP 200 JSON body actually carries an upstream error
/// object (e.g. Anthropic `"type": "error"` or top-level `"error"` object).
#[must_use]
pub fn is_json_error_payload(protocol: ModelProtocol, val: &serde_json::Value) -> Option<String> {
    match protocol {
        ModelProtocol::AnthropicMessages => {
            if val.get("type").and_then(serde_json::Value::as_str) == Some("error") {
                return Some(extract_error_message(val, "anthropic_json_error"));
            }
        }
        ModelProtocol::OpenAiResponses => {
            if val.get("error").is_some_and(|e| !e.is_null())
                || matches!(
                    val.get("status").and_then(serde_json::Value::as_str),
                    Some("failed" | "incomplete")
                )
            {
                return Some(extract_error_message(val, "openai_responses_json_error"));
            }
        }
        ModelProtocol::OpenAiChatCompletions => {
            if val.get("error").is_some_and(|e| !e.is_null()) {
                return Some(extract_error_message(val, "openai_chat_json_error"));
            }
        }
        ModelProtocol::GoogleAntigravity => {
            if val.get("error").is_some_and(|e| !e.is_null())
                || val
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .is_some_and(|e| !e.is_null())
                || matches!(
                    val.get("status").and_then(serde_json::Value::as_str),
                    Some("failed")
                )
            {
                return Some(extract_error_message(val, "google_antigravity_json_error"));
            }
        }
    }
    None
}

/// Extract 4-bucket wire usage from a single JSON object (plain JSON response
/// or one SSE `data:` frame) across Anthropic Messages, OpenAI Responses,
/// OpenAI-compatible Chat Completions (including OpenRouter USD `usage.cost`),
/// and Google Gemini / Antigravity (`usageMetadata` & `interaction.usage`).
#[must_use]
pub fn extract_usage_from_json(val: &serde_json::Value) -> MarkUsage {
    if let Some(meta) = val
        .get("usageMetadata")
        .filter(|v| v.is_object())
        .or_else(|| {
            val.get("response")
                .and_then(|r| r.get("usageMetadata"))
                .filter(|v| v.is_object())
        })
    {
        return extract_gemini_usage_metadata(meta);
    }
    if let Some(i_usage) = val
        .get("interaction")
        .and_then(|i| i.get("usage"))
        .filter(|v| v.is_object())
    {
        return extract_google_interaction_usage(i_usage);
    }

    let usage = val
        .get("usage")
        .filter(|v| v.is_object())
        .or_else(|| {
            val.get("message")
                .and_then(|m| m.get("usage"))
                .filter(|v| v.is_object())
        })
        .or_else(|| {
            val.get("response")
                .and_then(|r| r.get("usage"))
                .filter(|v| v.is_object())
        });
    let Some(u) = usage else {
        return MarkUsage::default();
    };

    let mut base_input_tokens = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    // Anthropic reports `input_tokens` exclusive of prompt-cache tokens; OpenAI
    // reports `input_tokens`/`prompt_tokens` inclusive of `cached_tokens`.
    let mut anthropic_cache_read = u
        .get("cache_read_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut anthropic_cache_creation = u
        .get("cache_creation_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let openai_cached = u
        .get("input_tokens_details")
        .or_else(|| u.get("prompt_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let openai_cache_write = u
        .get("input_tokens_details")
        .or_else(|| u.get("prompt_tokens_details"))
        .and_then(|d| d.get("cache_write_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let mut output_tokens = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    // Anthropic server-side tool/compaction turns can report all-zero top-level
    // counts with billed tokens inside `usage.iterations[]` (parity with `wire.rs`).
    if base_input_tokens == 0
        && output_tokens == 0
        && anthropic_cache_read == 0
        && anthropic_cache_creation == 0
        && openai_cached == 0
        && let Some(iterations) = u.get("iterations").and_then(serde_json::Value::as_array)
    {
        for iter in iterations {
            base_input_tokens = base_input_tokens.saturating_add(
                iter.get("input_tokens")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
            output_tokens = output_tokens.saturating_add(
                iter.get("output_tokens")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
            anthropic_cache_read = anthropic_cache_read.saturating_add(
                iter.get("cache_read_input_tokens")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
            anthropic_cache_creation = anthropic_cache_creation.saturating_add(
                iter.get("cache_creation_input_tokens")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
        }
    }

    let input_tokens = base_input_tokens
        .saturating_add(anthropic_cache_read)
        .saturating_add(anthropic_cache_creation);
    let cache_read_tokens = anthropic_cache_read.max(openai_cached).min(input_tokens);
    let cache_creation_tokens = anthropic_cache_creation
        .max(openai_cache_write)
        .min(input_tokens.saturating_sub(cache_read_tokens));

    let cost_micros = u
        .get("cost_micros")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| {
            u.get("cost")
                .and_then(serde_json::Value::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|usd| {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let micros = (usd * 1_000_000.0).ceil() as u64;
                    micros
                })
        });

    MarkUsage {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_creation_tokens,
        cost_micros,
    }
}

/// Incremental SSE parser and protocol-completion state machine.
///
/// Tracks:
/// * Whether any model output byte (or unclassifiable event, per ADR 0003 §5)
///   has reached the node (`delivered`).
/// * Whether the upstream stream emitted its protocol's clean terminal event
///   without a prior mid-stream error (`is_cleanly_completed`).
/// * Exact wire-measured 4-bucket token counts and cost across every frame.
#[derive(Clone, Debug)]
pub struct SseStreamObserver {
    protocol: ModelProtocol,
    model_rate: Option<ModelPricingRate>,
    line_buf: Vec<u8>,
    current_event_type: Option<String>,
    current_data_lines: Vec<String>,
    delivered: bool,
    completed: bool,
    saw_non_done_chunk: bool,
    stream_error: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_tokens: u64,
    upstream_cost_micros: Option<u64>,
}

impl SseStreamObserver {
    /// Construct a fresh observer for `protocol` and optional per-model pricing `model_rate`.
    #[must_use]
    pub const fn new(protocol: ModelProtocol, model_rate: Option<ModelPricingRate>) -> Self {
        Self {
            protocol,
            model_rate,
            line_buf: Vec::new(),
            current_event_type: None,
            current_data_lines: Vec::new(),
            delivered: false,
            completed: false,
            saw_non_done_chunk: false,
            stream_error: None,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_creation_tokens: 0,
            upstream_cost_micros: None,
        }
    }

    /// Feed raw bytes arriving from the upstream HTTP body stream.
    pub fn feed(&mut self, chunk: &[u8]) {
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let mut raw_line = self.line_buf.drain(..=pos).collect::<Vec<u8>>();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line).into_owned();
            self.process_line(&line);
        }
    }

    /// Feed one complete JSON event payload (e.g. a WebSocket text frame) into
    /// the protocol-aware observer without SSE line framing.
    pub fn feed_json_event(&mut self, data: &str) {
        self.dispatch_event(None, data.trim());
    }

    /// Flush any final partial line / event upon upstream EOF.
    pub fn finish(&mut self) {
        if !self.line_buf.is_empty() {
            let mut raw_line = std::mem::take(&mut self.line_buf);
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line).into_owned();
            self.process_line(&line);
        }
        self.flush_event();
    }

    /// Whether any model output (or unclassifiable event) was observed on this stream.
    #[must_use]
    pub const fn delivered(&self) -> bool {
        self.delivered
    }

    /// Whether the upstream stream reached its protocol's clean terminal event
    /// with zero mid-stream error events.
    #[must_use]
    pub const fn is_cleanly_completed(&self) -> bool {
        self.completed && self.stream_error.is_none()
    }

    /// Mid-stream SSE error message if the upstream emitted an in-band error event.
    #[must_use]
    pub fn stream_error(&self) -> Option<&str> {
        self.stream_error.as_deref()
    }

    /// Accumulated wire-measured usage, priced via `model_rate` when upstream omits cost.
    #[must_use]
    pub fn usage(&self) -> MarkUsage {
        apply_model_rate(
            MarkUsage {
                input_tokens: self.input_tokens,
                output_tokens: self.output_tokens,
                cache_read_tokens: self.cache_read_tokens,
                cache_creation_tokens: self.cache_creation_tokens,
                cost_micros: self.upstream_cost_micros,
            },
            self.model_rate,
        )
    }

    fn process_line(&mut self, line: &str) {
        if line.is_empty() {
            self.flush_event();
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.current_event_type = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            self.current_data_lines
                .push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
        }
    }

    fn flush_event(&mut self) {
        if self.current_data_lines.is_empty() {
            self.current_event_type = None;
            return;
        }
        let event_name = self.current_event_type.take();
        let data = self.current_data_lines.join("\n");
        self.current_data_lines.clear();
        self.dispatch_event(event_name.as_deref(), data.trim());
    }

    fn dispatch_event(&mut self, event_name: Option<&str>, data: &str) {
        if data.is_empty() {
            return;
        }
        if data == "[DONE]" {
            if self.protocol == ModelProtocol::OpenAiChatCompletions {
                if self.stream_error.is_none() && self.saw_non_done_chunk {
                    self.completed = true;
                }
            } else {
                // Unexpected `[DONE]` under another protocol is unclassifiable.
                self.delivered = true;
            }
            return;
        }

        let Ok(val) = serde_json::from_str::<serde_json::Value>(data) else {
            // ADR 0003 §5: An event the gateway cannot classify counts as output.
            self.delivered = true;
            return;
        };
        if !val.is_object() {
            self.delivered = true;
            return;
        }

        let u = extract_usage_from_json(&val);
        self.input_tokens = self.input_tokens.max(u.input_tokens);
        self.output_tokens = self.output_tokens.max(u.output_tokens);
        self.cache_read_tokens = self.cache_read_tokens.max(u.cache_read_tokens);
        self.cache_creation_tokens = self.cache_creation_tokens.max(u.cache_creation_tokens);
        if let Some(c) = u.cost_micros {
            self.upstream_cost_micros =
                Some(self.upstream_cost_micros.map_or(c, |prev| prev.max(c)));
        }

        match self.protocol {
            ModelProtocol::AnthropicMessages => self.classify_anthropic(event_name, &val),
            ModelProtocol::OpenAiResponses => self.classify_openai_responses(event_name, &val),
            ModelProtocol::OpenAiChatCompletions => self.classify_openai_chat(&val),
            ModelProtocol::GoogleAntigravity => self.classify_google_antigravity(&val),
        }
    }

    fn classify_anthropic(&mut self, event_name: Option<&str>, val: &serde_json::Value) {
        let ty = val
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or(event_name);
        match ty {
            Some("ping" | "message_start") => {}
            Some("error") => {
                if self.stream_error.is_none() {
                    self.stream_error = Some(extract_error_message(val, "anthropic_sse_error"));
                }
            }
            Some(
                "content_block_start"
                | "content_block_delta"
                | "content_block_stop"
                | "message_delta",
            ) => {
                self.delivered = true;
            }
            Some("message_stop") => {
                if self.stream_error.is_none() {
                    self.completed = true;
                }
            }
            _ => {
                // Unknown / unclassifiable Anthropic SSE event counts as output.
                self.delivered = true;
            }
        }
    }

    fn classify_openai_responses(&mut self, event_name: Option<&str>, val: &serde_json::Value) {
        let ty = val
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or(event_name);
        match ty {
            Some(
                "response.created"
                | "response.in_progress"
                | "response.queued"
                | "codex.rate_limits"
                | "codex.response.metadata"
                | "response.metadata"
                | "responsesapi.websocket_timing",
            ) => {}
            Some("error" | "response.failed" | "response.incomplete") => {
                if self.stream_error.is_none() {
                    self.stream_error =
                        Some(extract_error_message(val, ty.unwrap_or("openai_sse_error")));
                }
            }
            Some("response.completed") => {
                if self.stream_error.is_none() {
                    self.completed = true;
                }
            }
            Some(other)
                if other.starts_with("response.output_")
                    || other.starts_with("response.content_part_")
                    || other.starts_with("response.text.")
                    || other.starts_with("response.refusal.")
                    || other.starts_with("response.reasoning")
                    || other.starts_with("response.function_call_")
                    || other.starts_with("response.audio.") =>
            {
                self.delivered = true;
            }
            _ => {
                self.delivered = true;
            }
        }
    }

    fn classify_openai_chat(&mut self, val: &serde_json::Value) {
        self.saw_non_done_chunk = true;
        if val.get("error").is_some_and(|e| !e.is_null()) {
            if self.stream_error.is_none() {
                self.stream_error = Some(extract_error_message(val, "openai_chat_sse_error"));
            }
            return;
        }
        let Some(choices) = val.get("choices").and_then(serde_json::Value::as_array) else {
            // Usage-only final chunk (`choices` absent, `usage` present) is non-output;
            // any other object without `choices` is unclassifiable -> counts as output.
            if val.get("usage").is_none() {
                self.delivered = true;
            }
            return;
        };
        for choice in choices {
            if choice.get("finish_reason").is_some_and(|r| !r.is_null()) {
                self.delivered = true;
                return;
            }
            if let Some(delta) = choice.get("delta").and_then(serde_json::Value::as_object) {
                for (k, v) in delta {
                    if k == "role" {
                        continue;
                    }
                    let non_empty = match v {
                        serde_json::Value::Null => false,
                        serde_json::Value::String(s) => !s.is_empty(),
                        serde_json::Value::Array(a) => !a.is_empty(),
                        serde_json::Value::Object(o) => !o.is_empty(),
                        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => true,
                    };
                    if non_empty {
                        self.delivered = true;
                        return;
                    }
                }
            }
        }
    }

    fn classify_google_antigravity(&mut self, val: &serde_json::Value) {
        let inner = val.get("response").filter(|v| v.is_object()).unwrap_or(val);

        if val.get("error").is_some_and(|e| !e.is_null())
            || inner.get("error").is_some_and(|e| !e.is_null())
        {
            if self.stream_error.is_none() {
                self.stream_error = Some(extract_error_message(val, "google_antigravity_error"));
            }
            return;
        }

        if let Some(ev) = val.get("event_type").and_then(serde_json::Value::as_str) {
            match ev {
                "interaction.start" => return,
                "interaction.completed" => {
                    if self.stream_error.is_none() {
                        self.completed = true;
                    }
                    return;
                }
                "interaction.failed" | "error" => {
                    if self.stream_error.is_none() {
                        self.stream_error = Some(extract_error_message(val, ev));
                    }
                    return;
                }
                _ => {
                    self.delivered = true;
                    return;
                }
            }
        }

        if let Some(candidates) = inner
            .get("candidates")
            .and_then(serde_json::Value::as_array)
        {
            for cand in candidates {
                if cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|parts| !parts.is_empty())
                {
                    self.delivered = true;
                }
                if cand
                    .get("finishReason")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|r| !r.is_empty())
                {
                    self.delivered = true;
                    if self.stream_error.is_none() {
                        self.completed = true;
                    }
                }
            }
            return;
        }

        // Pure usage-metadata chunk without candidates is non-output; anything else
        // is unclassifiable and counts as output (ADR 0003 §5).
        if inner.get("usageMetadata").is_none() {
            self.delivered = true;
        }
    }
}

fn extract_gemini_usage_metadata(meta: &serde_json::Value) -> MarkUsage {
    let input_tokens = meta
        .get("promptTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let candidates = meta
        .get("candidatesTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let thoughts = meta
        .get("thoughtsTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cached = meta
        .get("cachedContentTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cost_micros = meta.get("cost_micros").and_then(serde_json::Value::as_u64);
    MarkUsage {
        input_tokens,
        output_tokens: candidates.saturating_add(thoughts),
        cache_read_tokens: cached.min(input_tokens),
        cache_creation_tokens: 0,
        cost_micros,
    }
}

fn extract_google_interaction_usage(u: &serde_json::Value) -> MarkUsage {
    let input_tokens = u
        .get("total_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let output = u
        .get("total_output_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let thought = u
        .get("total_thought_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cached = u
        .get("total_cached_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    MarkUsage {
        input_tokens,
        output_tokens: output.saturating_add(thought),
        cache_read_tokens: cached.min(input_tokens),
        cache_creation_tokens: 0,
        cost_micros: None,
    }
}

fn extract_error_message(val: &serde_json::Value, fallback: &str) -> String {
    if let Some(msg) = val.get("error").and_then(|e| {
        e.get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| e.as_str())
    }) {
        return msg.to_owned();
    }
    if let Some(msg) = val
        .get("response")
        .and_then(|r| r.get("error"))
        .and_then(|e| e.get("message"))
        .and_then(serde_json::Value::as_str)
    {
        return msg.to_owned();
    }
    if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
        return msg.to_owned();
    }
    fallback.to_owned()
}
