//! kata's wire: every model request nanocode sends, on both kinds, seen at the
//! lowest hook each client exposes, so kata, not the harness, bounds its
//! retrying and meters what each attempt cost.
//!
//! # Where kata stands
//!
//! * Responses: below nanocode's own retry layer. nanocode's client is built
//!   with a layer ([`ResponsesWireLayer`]) that takes nanocode's standard
//!   service apart (`Retry::into_inner`) and puts it back together as
//!   `Retry<CappedWaits, ResponsesWire>`: nanocode's own retry policy
//!   (`ResponsesRetryPolicy`, its default five attempts) decides every re-send,
//!   and every attempt it, its stream re-sends after a cut or its 429-to-529
//!   patience makes reaches [`ResponsesWire`] before nanocode's transport, on
//!   either transport, with its typed result. What this costs, stated: the
//!   policy is rebuilt from its public constructor, which carries no
//!   WebSocket-to-HTTPS fallback (`with_standard_transport_fallback` is
//!   crate-private), so a WebSocket the provider refuses (`426`, or one whose
//!   attempts failed) is not retried over HTTPS: the call fails, and kata's
//!   runner re-runs a transient stage.
//! * Messages: the client's HTTP layer ([`super::session::MessagesMark`]),
//!   which sees every request the client sends, its own retries included, and
//!   each response's head and body.
//!
//! # The attempt budget
//!
//! A model call gets at most [`ATTEMPTS`] attempts that fail, in a row, and a
//! request past them is refused before it leaves ([`Refusal::Budget`]); so is a
//! re-send of a request the provider answered `x-should-retry: false`
//! ([`Refusal::DoNotRetry`], ADR 0003's finding F3, which nanocode's Responses
//! client does not honour on its 5xx re-send path), or whose answer kata
//! classes the provider's refusal (a WebSocket `error` event stating a 4xx, a
//! plan's usage limit asking an hour: nanocode would re-send both, and no
//! re-send outlasts them). A refusal is unsent and not
//! retryable, which ends the call at once on either client. The calls of a
//! turn are counted together: the count of failed attempts restarts only when
//! an attempt completes. A failure nanocode does not re-send followed by a new
//! call (a compaction after a context overflow) counts toward that call's
//! budget, so the budget can only be tighter than per call, never looser.
//!
//! The call ends on the provider's LAST REAL failure, never on kata's refusal.
//! On the Responses kind the retry policy makes no re-send once the call's last
//! failed attempt is its last ([`CappedWaits`]), so nanocode's retry layer hands
//! that attempt's own typed failure back at once; a re-send from above that
//! layer (a stream re-sent after a cut) is refused. On the Messages kind the
//! wire refuses the next request, which nanocode makes only after its own wait.
//! Either way the wire has recorded each failed attempt's failure as
//! nanocode's own typed error classifies it, and the session classifies a call
//! the wire refused by that record ([`Wire::ended`], [`classified`]):
//! `Transient`, `Refused` or ambiguous exactly as the same failure ending the
//! call without kata.
//!
//! Every wait nanocode makes between attempts is capped at [`wait_cap`] of the
//! failed attempts so far, kata's own backoff at 2ac77424 (1, 2, 4, 8 s, each
//! 10% over at most): on the Responses kind the retry policy's wait is cut
//! there ([`CappedWaits`]); on the Messages kind a `retry-after` the provider
//! asks for past it, or that kata cannot read, is removed from the error answer
//! before nanocode reads it, so nanocode waits its own backoff (500 ms
//! doubling). What it costs, stated: on the Messages kind nanocode waits its
//! backoff once more after the call's last allowed attempt (8 s, up to 25%
//! over) before the request kata refuses, so a call that fails every attempt
//! ends 15.5 s to 19.4 s in, where at 2ac77424 it ended after the fourth wait;
//! on the Responses kind it ends after the fourth, 1 + 2 + 4 + 8 s.
//!
//! # Metering
//!
//! Every attempt is charged at the wire, never read off nanocode's events: an
//! attempt that completed its response is charged the usage the response
//! states (a Responses `usage`; a Messages stream's `message_start` and
//! `message_delta` usage, through its `message_stop`; a Messages 2xx
//! `application/json` answer's `usage` object, as a non-streaming call such
//! as nanocode's prompt-cache keep-warm gets); one the provider
//! refused with a 4xx error answer (or a WebSocket `error` event stating a 4xx),
//! or that never left, is charged nothing;
//! every other attempt (a 5xx, a stream cut or ended early, an error event, a
//! transport failure after the request left, a completed response that states
//! no usage) is UNKNOWN, which makes the whole turn's charge unknown
//! ([`Wire::usage`], [`Wire::failed_turn_charge`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use kata_agent::adapter::{FailedTurnCharge, IssuanceFrame, act_on_marked_frame};
use kata_types::cache::TokenUsage;
use kata_types::effect::ProviderFailureClass;
use nanocode_backend_claude::ClaudeError;
use nanocode_backend_claude::transport::{HttpError, layer};
use nanocode_backend_codex::client::tower as nanocode_tower;
use nanocode_backend_codex::client::{
    DefaultResponsesService, ResponsesOutput, ResponsesRetryPolicy, ResponsesService,
    ResponsesServiceError, ResponsesServiceResponse,
};
use nanocode_backend_codex::transport::{ResponsesAttempt, ResponsesAttemptKind, ResponsesError};
use nanocode_backend_codex::{NanocodeError, ResponseError};

use super::session::TurnStopped;
use super::toolhost_client::TurnGate;

/// The failed attempts in a row a model call may make; the next is refused.
/// kata's at 2ac77424, nanocode's own default then on both clients.
pub(crate) const ATTEMPTS: u32 = 5;

/// The longest kata lets nanocode wait after a call's `failed`th failed
/// attempt in a row: kata's own backoff at 2ac77424, 1, 2, 4 and 8 s, at its
/// most (10% over).
pub(crate) fn wait_cap(failed: u32) -> Duration {
    Duration::from_millis(1_100).saturating_mul(1 << failed.clamp(1, ATTEMPTS).saturating_sub(1))
}

/// What the wire answers a request it does not send, as its error's message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The call's [`ATTEMPTS`] failed attempts are spent.
    Budget,
    /// The provider answered this request `x-should-retry: false`, or kata
    /// classes its answer the provider's refusal.
    DoNotRetry,
}

impl Refusal {
    const BUDGET: &'static str = "kata's attempt budget for this model call is spent: its last \
         attempts failed, and kata sends no further attempt of it";
    const DO_NOT_RETRY: &'static str = "the provider refused this model request, or answered \
         it `x-should-retry: false`, and kata does not send it again";

    const fn message(self) -> &'static str {
        match self {
            Self::Budget => Self::BUDGET,
            Self::DoNotRetry => Self::DO_NOT_RETRY,
        }
    }

    /// Whether `detail` is a refusal's message.
    fn is_message(detail: &str) -> bool {
        detail == Self::BUDGET || detail == Self::DO_NOT_RETRY
    }
}

/// Whether `error` is, or has among its sources, the wire's refusal of a
/// request ([`Refusal`]), as either client hands it back: the Messages
/// client's unsent transport error, or the Responses client's `HttpRequest`
/// failure, carrying a refusal's message. Any other failure is not.
pub(crate) fn ended_by_the_wire(error: &NanocodeError) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        let refused = match error.downcast_ref::<HttpError>() {
            Some(HttpError::Transport {
                unsent: true,
                detail,
                ..
            }) => Refusal::is_message(detail),
            _ => matches!(
                error
                    .downcast_ref::<ResponseError>()
                    .and_then(ResponseError::responses_error),
                Some(ResponsesError::HttpRequest { detail, .. }) if Refusal::is_message(detail)
            ),
        };
        if refused {
            return true;
        }
        source = error.source();
    }
    false
}

/// A request's identity on the wire: its kind and model call on the Responses
/// kind (a re-send after a cut carries more input but is the same call), the
/// hash of the JSON nanocode prepared on the Messages kind (it re-sends that
/// JSON unchanged; the gzip and padding around it differ per attempt).
type Key = String;

/// The provider's last real failure of an attempt, as kata classifies it.
pub(crate) enum Failure {
    /// A Responses attempt's failure, classified when it came back
    /// ([`super::session::responses_failure`]): its class, or `None` for one
    /// kata leaves ambiguous, and the provider's account of it.
    Classified(Option<(ProviderFailureClass, String)>, String),
    /// A Messages attempt's failure, rebuilt as the error nanocode's client
    /// makes of what the wire saw: an error answer's status, body and headers,
    /// a transport failure, an error event, or a stream that ended before its
    /// `message_stop`.
    Messages(ClaudeError),
}

/// What one attempt cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Charge {
    /// It completed and its response stated this usage.
    Metered(TokenUsage),
    /// The provider refused it with an error answer that promises no
    /// processing, or it never left.
    Nothing,
    /// Anything else: what it billed is not known.
    Unknown,
}

#[derive(Default)]
struct State {
    /// Failed attempts since the last that completed.
    failed: u32,
    /// The last failed attempt's failure.
    last: Option<Failure>,
    /// The request the provider answered `x-should-retry: false`.
    do_not_retry: Option<Key>,
    /// The last failed attempt was that answer.
    last_said_do_not_retry: bool,
    /// The failure the wire ended a call on, once it refused a request.
    ended: Option<Failure>,
    /// Usage summed over the attempts that completed.
    usage: TokenUsage,
    /// Whether any attempt completed with usage.
    metered: bool,
    /// Whether any attempt's charge is unknown.
    unknown: bool,
}

/// One turn's wire: the attempt budget and the meter, shared by every attempt
/// of the turn.
#[derive(Default)]
pub(crate) struct Wire {
    state: Mutex<State>,
    /// Set if the wire refused an attempt because the turn's gate was closed
    /// (used by the Antigravity sender, whose interrupted error nanocode maps
    /// to `NanocodeError::TurnStopped`).
    gate_refused: std::sync::atomic::AtomicBool,
    /// Set by `ResponsesHttpLayer` when the current HTTP 200 head carried
    /// `x-should-retry: false` (or an in-band SSE cut sentinel carried
    /// `"should_retry": false`), so `ResponsesWire::record_failed` refuses any
    /// retry after a post-head stream cut (ADR 0003 §5 M0 F3).
    inflight_no_retry_on_cut: std::sync::atomic::AtomicBool,
    /// Latched once a proactive low-water `SliceRefill` returns a terminal
    /// refusal (`Exhausted`, `Frozen`, or `Fenced`) so subsequent 200 responses
    /// in this turn do not spam futile refill requests against a frozen/exhausted scope.
    proactive_refill_disabled: std::sync::atomic::AtomicBool,
}

impl Wire {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a request `key` may leave: refused once the budget is spent, or
    /// when it re-sends a request the provider said not to retry. A refusal
    /// keeps the last real failure as the one the call ended on.
    fn admit(&self, key: &str) -> Result<(), Refusal> {
        let mut state = self.state();
        let refusal = if state.do_not_retry.as_deref() == Some(key) {
            Refusal::DoNotRetry
        } else if state.failed >= ATTEMPTS {
            Refusal::Budget
        } else {
            return Ok(());
        };
        if let Some(last) = state.last.take() {
            state.ended = Some(last);
        }
        Err(refusal)
    }

    fn charge(state: &mut State, charge: Charge) {
        match charge {
            Charge::Metered(usage) => {
                state.metered = true;
                state.usage.input = state.usage.input.saturating_add(usage.input);
                state.usage.output = state.usage.output.saturating_add(usage.output);
                state.usage.cache_read = state.usage.cache_read.saturating_add(usage.cache_read);
                state.usage.cache_write = state.usage.cache_write.saturating_add(usage.cache_write);
            }
            Charge::Nothing => {}
            Charge::Unknown => state.unknown = true,
        }
    }

    /// An attempt completed, charged `usage` (unknown when it stated none).
    fn completed(&self, usage: Option<TokenUsage>) {
        let mut state = self.state();
        state.failed = 0;
        state.last = None;
        state.last_said_do_not_retry = false;
        Self::charge(&mut state, usage.map_or(Charge::Unknown, Charge::Metered));
    }

    /// An attempt failed with `failure`, charged `charge`; `do_not_retry` names
    /// it when the provider said not to send it again.
    fn failed(&self, failure: Failure, charge: Charge, do_not_retry: Option<Key>) {
        let mut state = self.state();
        state.failed = state.failed.saturating_add(1);
        state.last = Some(failure);
        state.last_said_do_not_retry = do_not_retry.is_some();
        if do_not_retry.is_some() {
            state.do_not_retry = do_not_retry;
        }
        Self::charge(&mut state, charge);
    }

    /// Whether the call's attempt budget is spent: when so, records the last
    /// real failure as what the call ended on and returns `true`, so the
    /// Messages or Antigravity wire can end immediately without waiting for
    /// nanocode's next post-attempt backoff sleep just to hit `Refusal::Budget`.
    fn finish_on_budget(&self) -> bool {
        let mut state = self.state();
        if state.failed < ATTEMPTS {
            return false;
        }
        if let Some(last) = state.last.take() {
            state.ended = Some(last);
        }
        true
    }

    /// Record the last real failure as what the call ended on when the
    /// Antigravity wire halts a retry due to `x-should-retry: false`.
    fn finish_on_do_not_retry(&self) {
        let mut state = self.state();
        if let Some(last) = state.last.take() {
            state.ended = Some(last);
        }
    }

    /// Record that the wire refused an attempt because the turn's gate was closed.
    fn mark_gate_refused(&self) {
        self.gate_refused
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether the wire refused an attempt because the turn's gate was closed.
    pub(crate) fn was_gate_refused(&self) -> bool {
        self.gate_refused.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Clear the per-attempt post-head cut refusal latch before sending.
    pub(crate) fn clear_inflight_no_retry_on_cut(&self) {
        self.inflight_no_retry_on_cut
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Latch post-head cut no-retry for the in-flight Responses attempt (M0 F3).
    pub(crate) fn set_inflight_no_retry_on_cut(&self) {
        self.inflight_no_retry_on_cut
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Take and clear the per-attempt post-head cut refusal latch.
    pub(crate) fn take_inflight_no_retry_on_cut(&self) -> bool {
        self.inflight_no_retry_on_cut
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    /// Whether proactive low-water slice refills are permanently disabled for this turn.
    pub(crate) fn is_proactive_refill_disabled(&self) -> bool {
        self.proactive_refill_disabled
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Permanently disable proactive low-water slice refills for this turn after
    /// a terminal refill denial (`Exhausted`, `Frozen`, or `Fenced`).
    pub(crate) fn disable_proactive_refill(&self) {
        self.proactive_refill_disabled
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether the wire ended a call due to its attempt budget or `x-should-retry: false`.
    pub(crate) fn has_ended(&self) -> bool {
        self.state().ended.is_some()
    }

    /// The last classified failure recorded by the wire (used by the
    /// Antigravity backend, whose crate-private `ModelFailure` does not expose
    /// its HTTP status to downcasting).
    pub(crate) fn last_classified(&self) -> Option<(ProviderFailureClass, String)> {
        let state = self.state();
        match state.last.as_ref() {
            Some(Failure::Classified(Some(classified), _)) => Some(classified.clone()),
            _ => None,
        }
    }

    /// Whether the call's last failed attempt is its last: its budget is spent,
    /// or the provider said not to send it again. Then no wait before another
    /// attempt is worth making, and none is sent.
    fn ends_the_call(&self) -> bool {
        let state = self.state();
        state.failed >= ATTEMPTS || state.last_said_do_not_retry
    }

    /// How long nanocode may wait before the next attempt:
    /// [`wait_cap`] of the failed attempts in a row so far.
    fn wait_cap(&self) -> Duration {
        wait_cap(self.state().failed)
    }

    /// The provider's last real failure of the call the wire ended, taken
    /// once.
    pub(crate) fn ended(&self) -> Option<Failure> {
        self.state().ended.take()
    }

    /// The turn's usage, summed over every attempt: `None` when any attempt's
    /// charge is unknown, or none completed with usage.
    pub(crate) fn usage(&self) -> Option<TokenUsage> {
        let state = self.state();
        (state.metered && !state.unknown).then_some(state.usage)
    }

    /// What a turn its provider failed is charged: unknown when any attempt's
    /// charge is; else the usage of the attempts that completed, or nothing
    /// when none did.
    pub(crate) fn failed_turn_charge(&self) -> FailedTurnCharge {
        let state = self.state();
        if state.unknown {
            FailedTurnCharge::Unknown
        } else if state.metered {
            FailedTurnCharge::Metered(state.usage)
        } else {
            FailedTurnCharge::Nothing
        }
    }
}

// ── Responses ────────────────────────────────────────────────────────────────

/// Rebuilds nanocode's standard Responses service with kata's wire below its
/// retry layer (module doc, "Where kata stands").
#[derive(Clone)]
pub(crate) struct ResponsesWireLayer {
    pub(crate) gate: Arc<TurnGate>,
    pub(crate) wire: Arc<Wire>,
}

impl nanocode_tower::Layer<DefaultResponsesService> for ResponsesWireLayer {
    type Service = nanocode_tower::Retry<CappedWaits, ResponsesWire>;

    fn layer(&self, standard: DefaultResponsesService) -> Self::Service {
        nanocode_tower::Retry::new(
            CappedWaits {
                policy: ResponsesRetryPolicy::default(),
                wire: Arc::clone(&self.wire),
            },
            ResponsesWire {
                inner: standard.into_inner(),
                gate: Arc::clone(&self.gate),
                wire: Arc::clone(&self.wire),
            },
        )
    }
}

/// nanocode's own retry policy, deciding every re-send, except that it makes
/// none once the wire says the call's last failed attempt is its last
/// ([`Wire::ends_the_call`]): nanocode's retry layer then hands back that
/// attempt's own failure at once, as it does after its own last attempt. Every
/// wait it asks for is cut at [`Wire::wait_cap`].
#[derive(Clone)]
pub(crate) struct CappedWaits {
    policy: ResponsesRetryPolicy,
    wire: Arc<Wire>,
}

impl nanocode_tower::Policy<ResponsesAttempt, ResponsesServiceResponse, ResponsesServiceError>
    for CappedWaits
{
    type Future = Pin<Box<dyn Future<Output = ()> + Send>>;

    fn retry(
        &mut self,
        request: &mut ResponsesAttempt,
        result: &mut Result<ResponsesServiceResponse, ResponsesServiceError>,
    ) -> Option<Self::Future> {
        if result.is_err() && self.wire.ends_the_call() {
            return None;
        }
        let wait = self.policy.retry(request, result)?;
        let cap = self.wire.wait_cap();
        Some(Box::pin(async move {
            drop(tokio::time::timeout(cap, wait).await);
        }))
    }

    fn clone_request(&mut self, request: &ResponsesAttempt) -> Option<ResponsesAttempt> {
        self.policy.clone_request(request)
    }
}

/// HTTP layer for OpenAI Responses / Chat Completions clients:
/// 1. When `gateway` is configured, strips any placeholder client auth headers
///    and attaches signed Ed25519 node headers (ADR 0003 §5, ADR 0005 Layer 4).
/// 2. Inspects HTTP 200 response heads for `x-should-retry: false` (and in-band
///    SSE error events for `"should_retry": false`) so `ResponsesWire` never
///    re-sends a post-head stream cut (ADR 0003 §5 M0 F3).
#[derive(Clone)]
pub(crate) struct ResponsesHttpLayer {
    pub(crate) wire: Arc<Wire>,
    pub(crate) gateway: Option<super::GatewayAuthConfig>,
}

/// Maximum automatic `SliceRefill` retries per single logical model request
/// before giving up (bounds degenerate tiny-chunk configurations).
const MAX_SLICE_REFILL_ATTEMPTS: usize = 8;

/// Hard upper bound on a decoded Model Gateway request body (32 MiB) so a
/// high-ratio compressed payload (`gzip`, `deflate`, or `zstd`) can never cause
/// unbounded memory allocation in `decode_gateway_request_body`.
const MAX_GATEWAY_DECODED_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Decompress any request content-encoding used by nanocode backends (`gzip`
/// from Anthropic Messages, `zstd` from ChatGPT Responses HTTPS, or `deflate`)
/// into raw UTF-8 JSON bytes before computing the Model Gateway SHA-256 body
/// digest and Ed25519 signature, enforcing [`MAX_GATEWAY_DECODED_BODY_BYTES`].
async fn decode_gateway_request_body(request: &layer::Request) -> Result<(bool, Vec<u8>), String> {
    decode_gateway_request_body_capped(request, MAX_GATEWAY_DECODED_BODY_BYTES).await
}

async fn decode_gateway_request_body_capped(
    request: &layer::Request,
    max_bytes: usize,
) -> Result<(bool, Vec<u8>), String> {
    let raw = request.body.as_bytes().ok_or_else(|| {
        "kata_gateway_body_unreadable: streaming request body was not materialized".to_owned()
    })?;
    let Some(coding_hdr) = request.headers.get(nanocode_http::header::CONTENT_ENCODING) else {
        if raw.len() > max_bytes {
            return Err(format!(
                "kata_gateway_body_unreadable: request body exceeds maximum {max_bytes} bytes"
            ));
        }
        return Ok((false, raw.as_ref().to_vec()));
    };
    let coding = coding_hdr.to_str().map_or("", str::trim);
    if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
        if raw.len() > max_bytes {
            return Err(format!(
                "kata_gateway_body_unreadable: request body exceeds maximum {max_bytes} bytes"
            ));
        }
        return Ok((false, raw.as_ref().to_vec()));
    }
    let normalized_coding = if coding.eq_ignore_ascii_case("gzip") {
        "gzip"
    } else if coding.eq_ignore_ascii_case("deflate") {
        "deflate"
    } else if coding.eq_ignore_ascii_case("zstd") {
        "zstd"
    } else {
        return Err(format!(
            "kata_gateway_body_unreadable: unsupported request content-encoding `{}`",
            String::from_utf8_lossy(coding_hdr.as_bytes())
        ));
    };

    // Stream-decode incrementally (`flate::stream` yields 4 KiB chunks;
    // `zstd_stream` yields at most one decoded block) and abort immediately
    // before appending if the decompressed output would exceed `max_bytes`.
    let mut synthetic_headers = nanocode_http::types::HeaderMap::new();
    synthetic_headers.insert(
        nanocode_http::header::CONTENT_ENCODING,
        nanocode_http::header::HeaderValue::from_static(normalized_coding),
    );
    let raw_bytes = raw.clone();
    let synthetic_url = nanocode_http::Url::parse(&request.url).unwrap_or_else(|_| {
        nanocode_http::Url::parse("http://localhost/").expect("static fallback url")
    });
    let synthetic = nanocode_http::Response::from_stream(
        nanocode_http::StatusCode::OK,
        synthetic_headers,
        synthetic_url,
        nanocode_sync::stream::once(async move { Ok(raw_bytes) }),
    );
    let mut decoded_resp = nanocode_http::decode_response(synthetic);
    let mut out = Vec::new();
    while let Some(chunk) = decoded_resp.chunk().await.map_err(|err| {
        format!("kata_gateway_body_unreadable: invalid {normalized_coding} body: {err}")
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "kata_gateway_body_unreadable: decoded {normalized_coding} body exceeds maximum {max_bytes} bytes"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((true, out))
}

/// Send a Model Gateway request with Ed25519 signing, automatic
/// `SliceGrantExhausted` (HTTP 429) refill + re-sign without consuming `Wire`'s
/// retry budget, and non-blocking proactive refill on `x-kata-slice-low-water: true`
/// (ADR 0003 §5).
async fn send_with_gateway_refill(
    wire: &Arc<Wire>,
    gw: &super::GatewayAuthConfig,
    canonical_path: &str,
    mut request: layer::Request,
    next: layer::Next<'_>,
) -> Result<layer::Response, layer::Error> {
    use nanocode_sync::StreamExt as _;

    if request.body.as_bytes().is_none() {
        let collected = request
            .body
            .collect()
            .await
            .map_err(|err| err.unsent(true))?;
        request.body = collected.into();
    }
    request.headers.remove("x-api-key");
    request.headers.remove("x-goog-api-key");
    request.headers.remove("chatgpt-account-id");
    request.headers.remove(nanocode_http::header::AUTHORIZATION);

    // Decompress encoded request bodies (e.g. nanocode's Anthropic client sends
    // `Content-Encoding: gzip` and its ChatGPT Responses HTTPS client sends
    // `Content-Encoding: zstd`) into plain UTF-8 JSON bytes and strip
    // `Content-Encoding` / `Content-Length` BEFORE hashing, Ed25519-signing, and
    // forwarding to the Model Gateway so the gateway can parse `model` and
    // verify the signature against the exact JSON bytes on the wire.
    let (was_encoded, raw_body) = match decode_gateway_request_body(&request).await {
        Ok(decoded) => decoded,
        Err(reason) => return Err(layer::Error::new(reason).unsent(true)),
    };
    if was_encoded {
        request
            .headers
            .remove(nanocode_http::header::CONTENT_ENCODING);
        request
            .headers
            .remove(nanocode_http::header::CONTENT_LENGTH);
    }

    let method = request.method.clone();
    let url = request.url.clone();
    let base_headers = request.headers.clone();

    for attempt in 0..=MAX_SLICE_REFILL_ATTEMPTS {
        let mut headers = base_headers.clone();
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis().max(0)).unwrap_or(0);
        for (name, value) in gw.sign_request_headers(canonical_path, &raw_body, now_ms) {
            if let Ok(hval) = nanocode_http::header::HeaderValue::from_str(&value) {
                headers.insert(nanocode_http::header::HeaderName::from_static(name), hval);
            }
        }
        if let Some(cf) = &gw.cf_access {
            if let Ok(hval) = nanocode_http::header::HeaderValue::from_str(&cf.client_id) {
                headers.insert(
                    nanocode_http::header::HeaderName::from_static(
                        kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_ID,
                    ),
                    hval,
                );
            }
            if let Ok(hval) = nanocode_http::header::HeaderValue::from_str(&cf.client_secret) {
                headers.insert(
                    nanocode_http::header::HeaderName::from_static(
                        kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_SECRET,
                    ),
                    hval,
                );
            }
        }
        let signed_req = layer::Request {
            method: method.clone(),
            url: url.clone(),
            headers,
            body: raw_body.clone().into(),
        };
        let response = next.send(signed_req).await?;
        let status_u16 = response.status.as_u16();
        if (200..=299).contains(&status_u16) {
            let low_water = response
                .headers
                .get(kata_gateway_contract::HEADER_SLICE_LOW_WATER)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if low_water
                && !wire.is_proactive_refill_disabled()
                && let Some(refiller) = gw.refill_requester.clone()
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                let slice_id = gw.slice_id.clone();
                let attempt_id = gw.attempt_id.clone();
                let wire_for_proactive = Arc::clone(wire);
                handle.spawn(async move {
                    match refiller.request_refill(&slice_id, &attempt_id).await {
                        super::GatewayRefillOutcome::Refilled { .. } => {}
                        super::GatewayRefillOutcome::Exhausted { .. }
                        | super::GatewayRefillOutcome::Frozen { .. }
                        | super::GatewayRefillOutcome::Fenced { .. } => {
                            wire_for_proactive.disable_proactive_refill();
                        }
                    }
                });
            }
            return Ok(response);
        }

        if status_u16 == 429
            && let Some(refiller) = gw.refill_requester.as_ref()
        {
            let (status, mut resp_headers, mut body, events) = response.into_parts();
            let mut bytes = Vec::new();
            let mut read_err = None;
            while let Some(chunk) = body.next().await {
                match chunk {
                    Ok(chunk) => bytes.extend_from_slice(&chunk),
                    Err(err) => {
                        read_err = Some(err);
                        break;
                    }
                }
            }
            if read_err.is_none()
                && let Ok(err_body) =
                    serde_json::from_slice::<kata_gateway_contract::GatewayErrorBody>(&bytes)
                && err_body.code == kata_gateway_contract::GatewayRefusalCode::SliceGrantExhausted
            {
                if attempt < MAX_SLICE_REFILL_ATTEMPTS {
                    match refiller.request_refill(&gw.slice_id, &gw.attempt_id).await {
                        super::GatewayRefillOutcome::Refilled { .. } => {
                            // Zero marks were opened and zero bytes went upstream;
                            // re-sign fresh timestamp headers and re-send immediately.
                            continue;
                        }
                        outcome @ (super::GatewayRefillOutcome::Exhausted { .. }
                        | super::GatewayRefillOutcome::Frozen { .. }
                        | super::GatewayRefillOutcome::Fenced { .. }) => {
                            wire.disable_proactive_refill();
                            let (code, reason) = match outcome {
                                super::GatewayRefillOutcome::Exhausted { reason } => {
                                    ("bound_exhausted", reason)
                                }
                                super::GatewayRefillOutcome::Frozen { reason } => {
                                    ("scope_frozen", reason)
                                }
                                super::GatewayRefillOutcome::Fenced { reason } => {
                                    ("slice_fenced", reason)
                                }
                                super::GatewayRefillOutcome::Refilled { .. } => unreachable!(),
                            };
                            resp_headers.remove(nanocode_http::header::CONTENT_LENGTH);
                            resp_headers.insert(
                                nanocode_http::header::HeaderName::from_static("x-should-retry"),
                                nanocode_http::header::HeaderValue::from_static("false"),
                            );
                            let denied_body = serde_json::json!({
                                "code": code,
                                "message": format!("gateway slice refill denied: {reason}"),
                                "should_retry": false,
                            })
                            .to_string()
                            .into_bytes();
                            let rebuilt = layer::Response::new(
                                status,
                                resp_headers,
                                Box::pin(nanocode_sync::stream::iter(vec![Ok(denied_body)])),
                            );
                            return Ok(with_events(rebuilt, events));
                        }
                    }
                }
                resp_headers.insert(
                    nanocode_http::header::HeaderName::from_static("x-should-retry"),
                    nanocode_http::header::HeaderValue::from_static("false"),
                );
            }
            let stream_items = if let Some(err) = read_err {
                vec![Ok(bytes), Err(err)]
            } else {
                vec![Ok(bytes)]
            };
            let rebuilt = layer::Response::new(
                status,
                resp_headers,
                Box::pin(nanocode_sync::stream::iter(stream_items)),
            );
            return Ok(with_events(rebuilt, events));
        }
        return Ok(response);
    }
    Err(layer::Error::new("exceeded maximum gateway slice refill attempts").unsent(true))
}

impl nanocode_backend_codex::client::transport::layer::Layer for ResponsesHttpLayer {
    fn send<'a>(
        &'a self,
        request: layer::Request,
        next: layer::Next<'a>,
    ) -> layer::BoxFuture<'a, Result<layer::Response, layer::Error>> {
        let wire = Arc::clone(&self.wire);
        let gateway = self.gateway.clone();
        Box::pin(async move {
            let response = if let Some(gw) = gateway.as_ref() {
                let canonical_path = if request.url.contains("/chat/completions") {
                    kata_gateway_contract::ModelProtocol::OpenAiChatCompletions.canonical_path()
                } else {
                    kata_gateway_contract::ModelProtocol::OpenAiResponses.canonical_path()
                };
                send_with_gateway_refill(&wire, gw, canonical_path, request, next).await?
            } else {
                next.send(request).await?
            };
            if (200..=299).contains(&response.status.as_u16()) {
                if layer::retry::should_retry(&response.headers) == Some(false) {
                    wire.set_inflight_no_retry_on_cut();
                }
                if !is_json(&response.headers) {
                    let (status, headers, body, events) = response.into_parts();
                    let body = ResponsesCutWatchStream {
                        body,
                        watcher: SseCutWatcher::new(wire),
                    };
                    return Ok(with_events(
                        layer::Response::new(status, headers, Box::pin(body)),
                        events,
                    ));
                }
            }
            Ok(response)
        })
    }
}

/// Line-buffered SSE scanner that latches [`Wire::set_inflight_no_retry_on_cut`]
/// whenever an in-band gateway cut sentinel carries `"should_retry": false`
/// (ADR 0003 §5 M0 F3), shared by [`ResponsesHttpLayer`] and the in-capsule
/// [`super::relay::RelayHostTransport`].
pub(crate) struct SseCutWatcher {
    pending: Vec<u8>,
    wire: Arc<Wire>,
}

impl SseCutWatcher {
    pub(crate) const fn new(wire: Arc<Wire>) -> Self {
        Self {
            pending: Vec::new(),
            wire,
        }
    }

    fn inspect_line(&self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        if let Some(data) = text.trim_end().strip_prefix("data:") {
            let payload = data.trim();
            if payload.contains("should_retry")
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(payload)
                && sse_error_forbids_retry(&val)
            {
                self.wire.set_inflight_no_retry_on_cut();
            }
        }
    }

    pub(crate) fn inspect_chunk(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(end) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            self.inspect_line(&line);
        }
    }

    pub(crate) fn finish(&mut self) {
        if !self.pending.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            self.inspect_line(&tail);
        }
    }
}

/// Pass-through SSE wrapper for Responses HTTP 200 streams that detects an
/// in-band gateway cut sentinel carrying `"should_retry": false` even if an
/// intermediate proxy stripped response headers.
struct ResponsesCutWatchStream {
    body: layer::Body,
    watcher: SseCutWatcher,
}

impl nanocode_sync::Stream for ResponsesCutWatchStream {
    type Item = Result<Vec<u8>, layer::Error>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        match nanocode_sync::Stream::poll_next(this.body.as_mut(), context) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.watcher.inspect_chunk(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(None) => {
                this.watcher.finish();
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

pub(crate) fn sse_error_forbids_retry(val: &serde_json::Value) -> bool {
    let top_false = val.get("should_retry").and_then(serde_json::Value::as_bool) == Some(false);
    let nested_false = val
        .get("error")
        .and_then(|e| e.get("should_retry"))
        .and_then(serde_json::Value::as_bool)
        == Some(false);
    top_false || nested_false
}

/// The Responses wire: every attempt nanocode's retry layer makes. It marks
/// the issuance watermark `ModelTokens` on a Generation or Compaction attempt
/// before the attempt runs (a `Connect` or `Warmup` attempt carries no request
/// body and is not marked), refuses every attempt once the turn's gate is
/// closed ([`TurnStopped`]'s message) and every attempt the budget refuses
/// ([`Refusal`]), and records each attempt's outcome.
#[derive(Clone)]
pub(crate) struct ResponsesWire {
    inner: ResponsesService,
    gate: Arc<TurnGate>,
    wire: Arc<Wire>,
}

/// An attempt the wire does not send, failed with `detail`: unsent, not
/// retryable, no retry advice, so neither nanocode's retry policy nor its
/// stream re-sends send it again.
pub(super) fn unsent(detail: &str) -> ResponsesServiceError {
    ResponsesServiceError::from(ResponsesError::HttpRequest {
        detail: detail.to_owned(),
        retryable: false,
        timeout: false,
    })
}

impl nanocode_tower::Service<ResponsesAttempt> for ResponsesWire {
    type Response = ResponsesServiceResponse;
    type Error = ResponsesServiceError;
    type Future = Pin<
        Box<dyn Future<Output = Result<ResponsesServiceResponse, ResponsesServiceError>> + Send>,
    >;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        nanocode_tower::Service::<ResponsesAttempt>::poll_ready(&mut self.inner, context)
    }

    fn call(&mut self, attempt: ResponsesAttempt) -> Self::Future {
        let sends = match attempt.kind() {
            ResponsesAttemptKind::Connect | ResponsesAttemptKind::Warmup => false,
            // Generation and Compaction send a request body; a kind this rev
            // does not name counts too, so a new kind can only over-count.
            _ => true,
        };
        if !sends {
            if self.gate.is_closed() {
                return Box::pin(async { Err(unsent(&TurnStopped.to_string())) });
            }
            return Box::pin(nanocode_tower::Service::call(&mut self.inner, attempt));
        }
        let admitted = self
            .gate
            .mark_while_open(IssuanceFrame::ModelToken)
            .is_some_and(|marked| {
                matches!(act_on_marked_frame(&marked), IssuanceFrame::ModelToken)
            });
        if !admitted {
            return Box::pin(async { Err(unsent(&TurnStopped.to_string())) });
        }
        let key = format!("{:?}/{:?}", attempt.kind(), attempt.model_call_index());
        if let Err(refusal) = self.wire.admit(&key) {
            return Box::pin(async move { Err(unsent(refusal.message())) });
        }
        self.wire.clear_inflight_no_retry_on_cut();
        let wire = Arc::clone(&self.wire);
        let sent = nanocode_tower::Service::call(&mut self.inner, attempt);
        Box::pin(async move {
            match sent.await {
                Ok(response) => Ok(record_completed(&wire, response)),
                Err(error) => {
                    record_failed(&wire, &error, key);
                    Err(error)
                }
            }
        })
    }
}

/// Meters a completed Responses attempt, handing its response on whole.
fn record_completed(wire: &Wire, response: ResponsesServiceResponse) -> ResponsesServiceResponse {
    let attempt = response.attempt();
    let generation = response.connection_generation();
    let reasoning = response.server_reasoning_included();
    let output = response.into_output();
    let usage = match &output {
        ResponsesOutput::Generation(output) => Some(output.usage.as_ref()),
        ResponsesOutput::Compaction(output) => Some(output.usage.as_ref()),
        _ => None,
    };
    if let Some(usage) = usage {
        wire.completed(usage.map(|usage| {
            let details = usage.input_tokens_details.as_ref();
            let cached = details.map_or(0, |details| details.cached_tokens);
            let written = details.map_or(0, |details| details.cache_write_tokens);
            // OpenAI's `input_tokens` holds both cache details; kata's four
            // classes are disjoint.
            TokenUsage {
                input: usage
                    .input_tokens
                    .saturating_sub(cached)
                    .saturating_sub(written),
                output: usage.output_tokens,
                cache_read: cached,
                cache_write: written,
            }
        }));
    }
    ResponsesServiceResponse::new(output)
        .with_attempt(attempt)
        .with_connection_generation(generation)
        .with_server_reasoning_included(reasoning)
}

/// Records a failed Responses attempt: its class as kata reads nanocode's
/// typed error; its charge (nothing for an HTTP 4xx answer, or a WebSocket
/// `error` event stating a 4xx status, which promise no processing; unknown
/// for anything else); and whether the call must not be sent again: the
/// provider said so (`x-should-retry: false`), or kata classes the failure the
/// provider's refusal, which no re-send outlasts (nanocode re-sends some: a
/// WebSocket `error` event stating a 4xx, a plan's usage limit asking an hour).
fn record_failed(wire: &Wire, error: &ResponsesServiceError, key: Key) {
    let responses = error.responses_error();
    let class = responses.and_then(super::session::responses_failure);
    let refused = matches!(class, Some((ProviderFailureClass::Refused, _)));
    let (status, said_do_not_retry) = match responses {
        Some(
            ResponsesError::HttpRejected {
                status,
                should_retry,
                ..
            }
            | ResponsesError::HandshakeRejected {
                status,
                should_retry,
                ..
            },
        ) => (Some(*status), *should_retry == Some(false)),
        Some(ResponsesError::Api { event, .. }) => (
            super::session::websocket_error_event(event).and_then(|event| event.status),
            serde_json::from_str::<serde_json::Value>(event)
                .is_ok_and(|val| sse_error_forbids_retry(&val)),
        ),
        _ => (None, false),
    };
    let charge = if status.is_some_and(|status| (400..=499).contains(&status)) {
        Charge::Nothing
    } else {
        Charge::Unknown
    };
    let cut_no_retry = wire.take_inflight_no_retry_on_cut();
    wire.failed(
        Failure::Classified(class, error.to_string()),
        charge,
        (said_do_not_retry || refused || cut_no_retry).then_some(key),
    );
}

/// The class and account of the failure `ended` the wire ended a Responses
/// call on, `None` for one kata leaves ambiguous; with its account always.
pub(crate) fn classified(
    ended: Failure,
    turn_error: NanocodeError,
) -> (Option<(ProviderFailureClass, String)>, String) {
    match ended {
        Failure::Classified(class, account) => (class, account),
        Failure::Messages(claude) => {
            let account = claude.to_string();
            // The turn's own error with kata's refusal swapped out for the
            // provider's failure, rebuilt as nanocode's own `ClaudeError`, so
            // `provider_failure` reads it through nanocode's retry advice,
            // exactly as it reads that failure ending a call without kata.
            let mut error = turn_error;
            let NanocodeError::Response(backend) = &mut error else {
                return (None, account);
            };
            backend.0 = Box::new(claude);
            (super::session::provider_failure(&error), account)
        }
    }
}

// ── Messages ─────────────────────────────────────────────────────────────────

/// The Messages wire's part of [`super::session::MessagesMark`]: refuses a
/// request the budget refuses, and records the response's outcome, handing
/// nanocode the response as it came but for a `retry-after` past
/// [`Wire::wait_cap`].
pub(crate) fn send_messages<'a>(
    wire: &Arc<Wire>,
    gateway: Option<&super::GatewayAuthConfig>,
    mut request: layer::Request,
    next: layer::Next<'a>,
) -> layer::BoxFuture<'a, Result<layer::Response, layer::Error>> {
    let wire = Arc::clone(wire);
    let gateway = gateway.cloned();
    Box::pin(async move {
        if request.body.as_bytes().is_none() {
            let collected = request
                .body
                .collect()
                .await
                .map_err(|err| err.unsent(true))?;
            request.body = collected.into();
        }
        // The attempt is known by the JSON nanocode prepared for the call, which
        // it re-sends unchanged: its body decoded, less trailing whitespace. Not
        // the bytes on the wire, which differ on every attempt to Anthropic's own
        // host (nanocode gzips that body with fresh random whitespace padding each
        // time), so a re-send the provider marked not to retry would never match.
        // The edited body would know the same attempts (the edit is a function of
        // this body), but this is the form nanocode itself re-sends, read before
        // kata changes it. Trailing whitespace is not JSON's content.
        let key = match super::session::decoded_body(&request) {
            Ok((_, prepared)) => blake3::hash(prepared.trim_ascii_end()).to_hex().to_string(),
            Err(refusal) => return Err(layer::Error::new(refusal).unsent(true)),
        };
        if let Err(refusal) = wire.admit(&key) {
            return Err(layer::Error::new(refusal.message()).unsent(true));
        }
        let request = match super::session::without_claude_code_blocks(request) {
            Ok(request) => request,
            Err(refusal) => return Err(layer::Error::new(refusal).unsent(true)),
        };
        // Credential-free Model Gateway mode (ADR 0003 §5, ADR 0005 Layer 4):
        // strip placeholder client auth headers, sign Ed25519 node headers,
        // automatically refill on `SliceGrantExhausted` without consuming the
        // wire attempt budget, and proactively refill on `x-kata-slice-low-water`.
        let send_result = if let Some(gw) = gateway.as_ref() {
            send_with_gateway_refill(
                &wire,
                gw,
                kata_gateway_contract::ModelProtocol::AnthropicMessages.canonical_path(),
                request,
                next,
            )
            .await
        } else {
            next.send(request).await
        };
        match send_result {
            Err(error) => {
                let charge = if error.is_unsent() {
                    Charge::Nothing
                } else {
                    Charge::Unknown
                };
                wire.failed(
                    Failure::Messages(ClaudeError::Transport(HttpError::from(error.clone()))),
                    charge,
                    None,
                );
                Err(error)
            }
            Ok(response)
                if (200..=299).contains(&response.status.as_u16())
                    && is_json(&response.headers) =>
            {
                let no_retry_on_cut = layer::retry::should_retry(&response.headers) == Some(false);
                json_answer(&wire, key, no_retry_on_cut, response).await
            }
            Ok(response) if (200..=299).contains(&response.status.as_u16()) => {
                let no_retry_on_cut = layer::retry::should_retry(&response.headers) == Some(false);
                let (status, headers, body, events) = response.into_parts();
                let body = MessagesStream {
                    body,
                    sse: Sse::default(),
                    wire,
                    key,
                    no_retry_on_cut,
                    ended: false,
                };
                Ok(with_events(
                    layer::Response::new(status, headers, Box::pin(body)),
                    events,
                ))
            }
            Ok(response) => error_answer(&wire, key, response).await,
        }
    })
}

/// Whether `headers` state the media type `application/json`: a
/// non-streaming Messages answer. Any other type is read as an event stream,
/// whose metering fails closed on a body that is not one.
fn is_json(headers: &nanocode_http::header::HeaderMap) -> bool {
    headers
        .get(nanocode_http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|media| media.eq_ignore_ascii_case("application/json"))
}

fn with_events(
    response: layer::Response,
    events: Option<Box<dyn layer::EventHook>>,
) -> layer::Response {
    match events {
        Some(events) => response.with_events(EventsHook(events)),
        None => response,
    }
}

/// An already-boxed event hook, handed on as one.
struct EventsHook(Box<dyn layer::EventHook>);

impl layer::EventHook for EventsHook {
    fn event(
        &mut self,
        event: layer::Event<'_>,
    ) -> Option<layer::BoxFuture<'static, Result<(), layer::Error>>> {
        self.0.event(event)
    }
}

/// Reads a Messages error answer whole, records it as nanocode's
/// `ClaudeError::Http` of it (charged nothing for a 4xx, unknown for a 5xx),
/// and hands it on with the same body, a `retry-after` past [`Wire::wait_cap`],
/// or one kata cannot read, removed.
async fn error_answer(
    wire: &Wire,
    key: Key,
    response: layer::Response,
) -> Result<layer::Response, layer::Error> {
    use nanocode_sync::StreamExt as _;
    let (status, mut headers, mut body, events) = response.into_parts();
    let mut bytes = Vec::new();
    let mut cut = None;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(chunk) => bytes.extend(chunk),
            Err(error) => {
                cut = Some(error);
                break;
            }
        }
    }
    let code = status.as_u16();
    let should_retry = layer::retry::should_retry(&headers);
    let failure = match &cut {
        Some(error) => ClaudeError::Transport(HttpError::from(error.clone())),
        None => ClaudeError::Http {
            status: code,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            retry_after: layer::retry::retry_after(&headers),
            should_retry,
        },
    };
    let charge = if cut.is_none() && (400..=499).contains(&code) {
        Charge::Nothing
    } else {
        Charge::Unknown
    };
    wire.failed(
        Failure::Messages(failure),
        charge,
        (should_retry == Some(false)).then_some(key),
    );
    if wire.finish_on_budget() {
        return Err(layer::Error::new(Refusal::Budget.message()).unsent(true));
    }
    let stated = headers.contains_key("retry-after") || headers.contains_key("retry-after-ms");
    let cap = wire.wait_cap();
    if stated && layer::retry::retry_after(&headers).is_none_or(|wait| wait > cap) {
        headers.remove("retry-after");
        headers.remove("retry-after-ms");
    }
    Ok(with_events(
        layer::Response::new(
            status,
            headers,
            Box::pin(Buffered {
                bytes: Some(bytes),
                cut,
            }),
        ),
        events,
    ))
}

/// Reads a Messages 2xx `application/json` answer whole (a non-streaming
/// call's `MessageResponse`), records it completed with the `usage` its body
/// states (unknown when it states none or is not JSON), or failed with an
/// unknown charge when its body is cut, and hands it on unchanged.
async fn json_answer(
    wire: &Wire,
    key: Key,
    no_retry_on_cut: bool,
    response: layer::Response,
) -> Result<layer::Response, layer::Error> {
    use nanocode_sync::StreamExt as _;
    let (status, headers, mut body, events) = response.into_parts();
    let pending = PendingJson {
        wire: Some(wire),
        do_not_retry: no_retry_on_cut.then(|| key.clone()),
    };
    let mut bytes = Vec::new();
    let mut cut = None;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(chunk) => bytes.extend(chunk),
            Err(error) => {
                cut = Some(error);
                break;
            }
        }
    }
    pending.disarm();
    if let Some(error) = &cut {
        wire.failed(
            Failure::Messages(ClaudeError::Transport(HttpError::from(error.clone()))),
            Charge::Unknown,
            no_retry_on_cut.then_some(key),
        );
    } else {
        let usage = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("usage")
                    .and_then(serde_json::Value::as_object)
                    .map(messages_usage)
            });
        wire.completed(usage);
    }
    Ok(with_events(
        layer::Response::new(
            status,
            headers,
            Box::pin(Buffered {
                bytes: Some(bytes),
                cut,
            }),
        ),
        events,
    ))
}

/// A JSON answer [`json_answer`] is still reading: dropped before it is
/// disarmed (the read cancelled mid-body), the attempt is recorded failed with
/// an unknown charge, as a dropped [`MessagesStream`] is.
struct PendingJson<'a> {
    wire: Option<&'a Wire>,
    do_not_retry: Option<Key>,
}

impl PendingJson<'_> {
    fn disarm(mut self) {
        self.wire = None;
    }
}

impl Drop for PendingJson<'_> {
    fn drop(&mut self) {
        if let Some(wire) = self.wire.take() {
            wire.failed(
                Failure::Messages(ClaudeError::IncompleteStream),
                Charge::Unknown,
                self.do_not_retry.take(),
            );
        }
    }
}

/// A body read whole: its bytes, then the failure that cut it, if one did.
struct Buffered {
    bytes: Option<Vec<u8>>,
    cut: Option<layer::Error>,
}

impl nanocode_sync::Stream for Buffered {
    type Item = Result<Vec<u8>, layer::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(bytes) = self.bytes.take() {
            return Poll::Ready(Some(Ok(bytes)));
        }
        Poll::Ready(self.cut.take().map(Err))
    }
}

/// A Messages response stream, handed to nanocode as it arrives and read on
/// the way: once it ends (its end, a failure, or nanocode dropping it) the
/// attempt is recorded, completed with its usage when its `message_stop` came,
/// failed otherwise.
struct MessagesStream {
    body: layer::Body,
    sse: Sse,
    wire: Arc<Wire>,
    key: Key,
    no_retry_on_cut: bool,
    ended: bool,
}

impl MessagesStream {
    fn end(&mut self, cut: Option<&layer::Error>) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        if self.sse.stopped {
            self.wire.completed(self.sse.usage());
            return;
        }
        let failure = match (cut, self.sse.error.take()) {
            (_, Some((kind, message))) => ClaudeError::StreamError { kind, message },
            (Some(error), None) => ClaudeError::Transport(HttpError::from(error.clone())),
            (None, None) => ClaudeError::IncompleteStream,
        };
        let do_not_retry =
            (self.no_retry_on_cut || self.sse.said_do_not_retry).then(|| self.key.clone());
        self.wire
            .failed(Failure::Messages(failure), Charge::Unknown, do_not_retry);
    }
}

impl nanocode_sync::Stream for MessagesStream {
    type Item = Result<Vec<u8>, layer::Error>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        match nanocode_sync::Stream::poll_next(this.body.as_mut(), context) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.sse.feed(&chunk);
                // Commit usage immediately once `message_stop` is parsed, before
                // handing the chunk up to nanocode: on streaming proxies the HTTP
                // body may close (or `MessagesStream` drop) slightly after
                // nanocode finishes the turn and reads `Wire::usage()`.
                if this.sse.stopped {
                    this.end(None);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.end(Some(&error));
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.sse.finish();
                this.end(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for MessagesStream {
    fn drop(&mut self) {
        self.end(None);
    }
}

/// What a Messages event stream has said so far, read off its `data:` lines.
#[derive(Default)]
struct Sse {
    /// Bytes of a line not yet ended.
    pending: Vec<u8>,
    /// `message_start`'s usage, then each `message_delta`'s fields over it.
    usage: Option<serde_json::Map<String, serde_json::Value>>,
    /// The stream's `message_stop` came.
    stopped: bool,
    /// An `error` event's type and message.
    error: Option<(String, String)>,
    /// Whether an in-band SSE `error` event explicitly marked `"should_retry": false`.
    said_do_not_retry: bool,
}

impl Sse {
    fn feed(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            if let Some(data) = line.trim_end().strip_prefix("data:") {
                self.event(data.trim_start());
            }
        }
    }

    fn finish(&mut self) {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            let line = String::from_utf8_lossy(&line);
            if let Some(data) = line.trim_end().strip_prefix("data:") {
                self.event(data.trim_start());
            }
        }
    }

    fn event(&mut self, data: &str) {
        let Ok(event) = serde_json::from_str::<serde_json::Value>(data) else {
            return;
        };
        let stated = |usage: Option<&serde_json::Value>| {
            usage.and_then(serde_json::Value::as_object).cloned()
        };
        match event.get("type").and_then(serde_json::Value::as_str) {
            Some("message_start") => {
                self.usage = stated(
                    event
                        .get("message")
                        .and_then(|message| message.get("usage")),
                );
            }
            Some("message_delta") => {
                if let Some(delta) = stated(event.get("usage")) {
                    let usage = self.usage.get_or_insert_with(serde_json::Map::new);
                    for (field, value) in delta {
                        if !value.is_null() {
                            usage.insert(field, value);
                        }
                    }
                }
            }
            Some("message_stop") => self.stopped = true,
            Some("error") => {
                let field = |name: &str| {
                    event
                        .get("error")
                        .and_then(|error| error.get(name))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                self.error = Some((field("type"), field("message")));
                if sse_error_forbids_retry(&event) {
                    self.said_do_not_retry = true;
                }
            }
            _ => {}
        }
    }

    /// The usage the stream stated ([`messages_usage`]).
    fn usage(&self) -> Option<TokenUsage> {
        self.usage.as_ref().map(messages_usage)
    }
}

/// A Messages `usage` object's charge: the Messages API's four input and
/// output classes, disjoint as kata's are. When all four are zero they are
/// summed over its `iterations`, as nanocode's `Usage::count_iterations`
/// does; never added to non-zero top-level counts.
fn messages_usage(usage: &serde_json::Map<String, serde_json::Value>) -> TokenUsage {
    fn stated(usage: &serde_json::Map<String, serde_json::Value>) -> TokenUsage {
        let count = |field: &str| {
            usage
                .get(field)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        TokenUsage {
            input: count("input_tokens"),
            output: count("output_tokens"),
            cache_read: count("cache_read_input_tokens"),
            cache_write: count("cache_creation_input_tokens"),
        }
    }
    let top = stated(usage);
    if top != TokenUsage::default() {
        return top;
    }
    let Some(iterations) = usage
        .get("iterations")
        .and_then(serde_json::Value::as_array)
    else {
        return top;
    };
    iterations
        .iter()
        .filter_map(serde_json::Value::as_object)
        .map(stated)
        .fold(top, |sum, one| TokenUsage {
            input: sum.input.saturating_add(one.input),
            output: sum.output.saturating_add(one.output),
            cache_read: sum.cache_read.saturating_add(one.cache_read),
            cache_write: sum.cache_write.saturating_add(one.cache_write),
        })
}

// ── Antigravity / Gemini ─────────────────────────────────────────────────────

/// kata's HTTP sender for the `nanocode_antigravity` backend: enforces the
/// issuance watermark (`TurnGate`), attempt budget (`ATTEMPTS`),
/// `x-should-retry: false` refusal, error classification, and SSE token
/// metering across Gemini API, Vertex AI, Vertex Express, Antigravity
/// subscription, Google AI Plan, and Antigravity gateways.
pub(crate) struct AntigravityWireSender {
    pub(crate) inner: Arc<dyn nanocode_http::layer::Sender>,
    pub(crate) gate: Arc<TurnGate>,
    pub(crate) wire: Arc<Wire>,
    pub(crate) gateway: Option<super::GatewayAuthConfig>,
}

fn parse_antigravity_gateway_target(url: &str, body: &[u8]) -> (Option<String>, String) {
    let without_query = url.split('?').next().unwrap_or(url);
    if let Some((_, rest)) = without_query.rsplit_once("/models/")
        && let Some((model, action)) = rest.split_once(':')
        && !model.is_empty()
        && !action.is_empty()
    {
        return (Some(model.to_owned()), action.to_owned());
    }
    let body_model = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("model")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });
    if let Some((_, action)) = without_query.rsplit_once("/v1internal:")
        && !action.is_empty()
    {
        return (body_model, action.to_owned());
    }
    (body_model, "streamGenerateContent".to_owned())
}

impl nanocode_http::layer::Sender for AntigravityWireSender {
    fn send(
        &self,
        mut request: layer::Request,
    ) -> layer::BoxFuture<'_, Result<layer::Response, layer::Error>> {
        let inner = Arc::clone(&self.inner);
        let gate = Arc::clone(&self.gate);
        let wire = Arc::clone(&self.wire);
        let gateway = self.gateway.clone();
        Box::pin(async move {
            let admitted = gate
                .mark_while_open(IssuanceFrame::ModelToken)
                .is_some_and(|marked| {
                    matches!(act_on_marked_frame(&marked), IssuanceFrame::ModelToken)
                });
            if !admitted {
                wire.mark_gate_refused();
                return Err(layer::Error::new(TurnStopped.to_string())
                    .interrupted(true)
                    .unsent(true));
            }
            if request.body.as_bytes().is_none() {
                let collected = request
                    .body
                    .collect()
                    .await
                    .map_err(|err| err.unsent(true))?;
                request.body = collected.into();
            }
            let key = {
                let mut hasher = blake3::Hasher::new();
                hasher.update(request.url.as_bytes());
                hasher.update(&[0]);
                if let Some(bytes) = request.body.as_bytes() {
                    hasher.update(bytes.as_ref());
                }
                hasher.finalize().to_hex().to_string()
            };
            if let Err(refusal) = wire.admit(&key) {
                return Err(layer::Error::new(refusal.message())
                    .interrupted(true)
                    .unsent(true));
            }
            let send_result = if let Some(gw) = gateway.as_ref() {
                let body_slice = request.body.as_bytes().map_or(&[][..], AsRef::as_ref);
                let (model, action) = parse_antigravity_gateway_target(&request.url, body_slice);
                request
                    .headers
                    .remove(nanocode_http::header::ACCEPT_ENCODING);
                if let Some(model) = model
                    && let Ok(hval) = nanocode_http::header::HeaderValue::from_str(&model)
                {
                    request.headers.insert(
                        nanocode_http::header::HeaderName::from_static(
                            kata_gateway_contract::HEADER_MODEL,
                        ),
                        hval,
                    );
                }
                if let Ok(hval) = nanocode_http::header::HeaderValue::from_str(&action) {
                    request.headers.insert(
                        nanocode_http::header::HeaderName::from_static(
                            kata_gateway_contract::HEADER_UPSTREAM_ACTION,
                        ),
                        hval,
                    );
                }
                let canonical_path =
                    kata_gateway_contract::ModelProtocol::GoogleAntigravity.canonical_path();
                request.url = format!("{}{canonical_path}", gw.base_url.trim_end_matches('/'));
                send_with_gateway_refill(
                    &wire,
                    gw,
                    canonical_path,
                    request,
                    layer::Next::new(&*inner),
                )
                .await
            } else {
                inner.send(request).await
            };
            match send_result {
                Err(error) => {
                    let charge = if error.is_unsent() {
                        Charge::Nothing
                    } else {
                        Charge::Unknown
                    };
                    let account = format!("Gemini transport error: {}", error.detail());
                    let class = (!error.is_interrupted())
                        .then(|| (ProviderFailureClass::Transient, account.clone()));
                    wire.failed(Failure::Classified(class, account), charge, None);
                    if wire.finish_on_budget() {
                        return Err(layer::Error::new(Refusal::Budget.message())
                            .interrupted(true)
                            .unsent(true));
                    }
                    Err(error)
                }
                Ok(response) if (200..=299).contains(&response.status.as_u16()) => {
                    let (status, headers, body, events) = response.into_parts();
                    let no_retry_on_cut = layer::retry::should_retry(&headers) == Some(false);
                    let body = AntigravityStream {
                        body,
                        sse: AntigravitySse::default(),
                        wire,
                        key,
                        no_retry_on_cut,
                        ended: false,
                    };
                    Ok(with_events(
                        layer::Response::new(status, headers, Box::pin(body)),
                        events,
                    ))
                }
                Ok(response) => antigravity_error_answer(&wire, key, response).await,
            }
        })
    }
}

/// Read a non-2xx Antigravity / Gemini HTTP error answer whole, classify it
/// into `Wire` (enforcing `x-should-retry: false` and `ATTEMPTS`), and hand
/// the buffered response back to `nanocode-backend-antigravity-client`.
async fn antigravity_error_answer(
    wire: &Wire,
    key: Key,
    response: layer::Response,
) -> Result<layer::Response, layer::Error> {
    use nanocode_sync::StreamExt as _;
    let (status, mut headers, mut body, events) = response.into_parts();
    let mut bytes = Vec::new();
    let mut cut = None;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(chunk) => bytes.extend(chunk),
            Err(error) => {
                cut = Some(error);
                break;
            }
        }
    }
    let code = status.as_u16();
    let body_text = String::from_utf8_lossy(&bytes).into_owned();
    let should_retry = layer::retry::should_retry(&headers);
    let client_status_err = nanocode_backend_antigravity::ClientError::Status {
        status: code,
        body: body_text.clone(),
        hint: None,
    };
    let client_would_retry = client_status_err.retryable();
    let account = antigravity_error_account(code, &body_text);
    let (class, charge) = if let Some(error) = &cut {
        let msg = format!("Gemini transport error: {}", error.detail());
        (
            Some((ProviderFailureClass::Transient, msg)),
            Charge::Unknown,
        )
    } else {
        let charge = if (400..=499).contains(&code) {
            Charge::Nothing
        } else {
            Charge::Unknown
        };
        let class = if should_retry != Some(false) && client_would_retry {
            Some((ProviderFailureClass::Transient, account.clone()))
        } else if (400..=499).contains(&code) {
            Some((ProviderFailureClass::Refused, account.clone()))
        } else {
            None
        };
        (class, charge)
    };
    let refused = matches!(class, Some((ProviderFailureClass::Refused, _)));
    let do_not_retry = should_retry == Some(false) || refused;
    wire.failed(
        Failure::Classified(class, account),
        charge,
        do_not_retry.then_some(key),
    );
    if wire.finish_on_budget() {
        return Err(layer::Error::new(Refusal::Budget.message())
            .interrupted(true)
            .unsent(true));
    }
    if should_retry == Some(false) && client_would_retry {
        wire.finish_on_do_not_retry();
        return Err(layer::Error::new(Refusal::DoNotRetry.message())
            .interrupted(true)
            .unsent(true));
    }
    let stated = headers.contains_key("retry-after") || headers.contains_key("retry-after-ms");
    let cap = wire.wait_cap();
    if stated && layer::retry::retry_after(&headers).is_none_or(|wait| wait > cap) {
        headers.remove("retry-after");
        headers.remove("retry-after-ms");
    }
    Ok(with_events(
        layer::Response::new(
            status,
            headers,
            Box::pin(Buffered {
                bytes: Some(bytes),
                cut,
            }),
        ),
        events,
    ))
}

fn antigravity_error_account(code: u16, body: &str) -> String {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
        let error = value.get("error").unwrap_or(&value);
        let kind = error
            .get("type")
            .or_else(|| error.get("status"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty());
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty());
        match (kind, message) {
            (Some(kind), Some(message)) => return format!("HTTP {code} {kind}: {message}"),
            (None, Some(message)) => return format!("HTTP {code}: {message}"),
            (Some(kind), None) => return format!("HTTP {code} {kind}"),
            (None, None) => {}
        }
    }
    format!("HTTP {code}: {}", body.trim())
}

/// An Antigravity / Gemini SSE response stream metered on the wire.
struct AntigravityStream {
    body: layer::Body,
    sse: AntigravitySse,
    wire: Arc<Wire>,
    key: Key,
    no_retry_on_cut: bool,
    ended: bool,
}

impl AntigravityStream {
    fn end(&mut self, cut: Option<&layer::Error>) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        if cut.is_none() && self.sse.finished && self.sse.stream_error.is_none() {
            self.wire.completed(self.sse.usage);
            return;
        }
        let account = match (cut, self.sse.stream_error.take()) {
            (_, Some(err)) => format!("Gemini stream error: {err}"),
            (Some(err), None) => format!("Gemini transport error: {}", err.detail()),
            (None, None) => "Gemini SSE stream ended without a finish reason".to_owned(),
        };
        let class = cut
            .is_none_or(|err| !err.is_interrupted())
            .then(|| (ProviderFailureClass::Transient, account.clone()));
        let do_not_retry =
            (self.no_retry_on_cut || self.sse.said_do_not_retry).then(|| self.key.clone());
        self.wire.failed(
            Failure::Classified(class, account),
            Charge::Unknown,
            do_not_retry,
        );
    }
}

impl nanocode_sync::Stream for AntigravityStream {
    type Item = Result<Vec<u8>, layer::Error>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        match nanocode_sync::Stream::poll_next(this.body.as_mut(), context) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.sse.feed(&chunk);
                if this.sse.interaction_completed {
                    this.end(None);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.end(Some(&error));
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.sse.finish();
                this.end(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AntigravityStream {
    fn drop(&mut self) {
        self.end(None);
    }
}

/// Usage and completion state read off an Antigravity / Gemini / Google AI Plan
/// SSE stream (`data:` lines).
#[derive(Default)]
struct AntigravitySse {
    pending: Vec<u8>,
    usage: Option<TokenUsage>,
    finished: bool,
    interaction_completed: bool,
    stream_error: Option<String>,
    said_do_not_retry: bool,
}

impl AntigravitySse {
    fn feed(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            if let Some(data) = line.trim_end().strip_prefix("data:") {
                self.event(data.trim_start());
            }
        }
    }

    fn finish(&mut self) {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            let line = String::from_utf8_lossy(&line);
            if let Some(data) = line.trim_end().strip_prefix("data:") {
                self.event(data.trim_start());
            }
        }
    }

    fn event(&mut self, data: &str) {
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        let Ok(event) = serde_json::from_str::<serde_json::Value>(data) else {
            return;
        };
        // In-band gateway stream-cut sentinel (M0 F3).
        if event.get("type").and_then(serde_json::Value::as_str) == Some("error")
            && event.get("error").is_some()
        {
            self.stream_error = Some(
                event
                    .get("error")
                    .map_or_else(String::new, ToString::to_string),
            );
            if sse_error_forbids_retry(&event) {
                self.said_do_not_retry = true;
            }
            return;
        }
        // Google AI Plan Interactions API SSE events.
        if let Some(event_type) = event.get("event_type").and_then(serde_json::Value::as_str) {
            match event_type {
                "interaction.completed" => {
                    let interaction = event.get("interaction").unwrap_or(&serde_json::Value::Null);
                    let status = interaction
                        .get("status")
                        .and_then(serde_json::Value::as_str);
                    if status == Some("failed") {
                        self.stream_error = Some(
                            interaction
                                .get("errors")
                                .map_or_else(String::new, ToString::to_string),
                        );
                        return;
                    }
                    if let Some(usage) = interaction
                        .get("usage")
                        .and_then(serde_json::Value::as_object)
                    {
                        let count = |k: &str| {
                            usage
                                .get(k)
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0)
                        };
                        let prompt = count("total_input_tokens");
                        let cached = count("total_cached_tokens");
                        let output = count("total_output_tokens")
                            .saturating_add(count("total_thought_tokens"));
                        self.usage = Some(TokenUsage {
                            input: prompt.saturating_sub(cached),
                            output,
                            cache_read: cached,
                            cache_write: 0,
                        });
                    }
                    self.finished = true;
                    self.interaction_completed = true;
                }
                "error" => {
                    self.stream_error = Some(
                        event
                            .get("error")
                            .map_or_else(String::new, ToString::to_string),
                    );
                }
                _ => {}
            }
            return;
        }
        // Standard Gemini API / Vertex / Gateway or Antigravity Subscription
        // wrapper (`{"response": {...}}`).
        let payload = event
            .get("response")
            .filter(|v| v.is_object())
            .unwrap_or(&event);
        if let Some(usage) = payload
            .get("usageMetadata")
            .and_then(serde_json::Value::as_object)
        {
            let count = |k: &str| {
                usage
                    .get(k)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            };
            let prompt = count("promptTokenCount");
            let cached = count("cachedContentTokenCount");
            let output = count("candidatesTokenCount").saturating_add(count("thoughtsTokenCount"));
            self.usage = Some(TokenUsage {
                input: prompt.saturating_sub(cached),
                output,
                cache_read: cached,
                cache_write: 0,
            });
        }
        if payload
            .get("candidates")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|candidates| {
                candidates.iter().any(|candidate| {
                    candidate
                        .get("finishReason")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
                })
            })
        {
            self.finished = true;
        }
    }
}

/// The mock Messages endpoint the client cell runs against (loopback only).
#[cfg(test)]
#[path = "../../tests/fixtures/mock_provider.rs"]
#[allow(dead_code)]
mod mock_provider;

#[cfg(test)]
mod tests {
    use super::mock_provider;
    use super::*;

    /// Stream that yields a single chunk and then stays `Pending` indefinitely,
    /// modeling a streaming proxy (e.g. Cloudflare Workers) that has flushed
    /// `message_stop` before closing the HTTP body.
    struct YieldThenPending(Option<Vec<u8>>);

    impl nanocode_sync::Stream for YieldThenPending {
        type Item = Result<Vec<u8>, layer::Error>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            match self.0.take() {
                Some(bytes) => Poll::Ready(Some(Ok(bytes))),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn messages_stream_records_usage_on_message_stop_before_eof_or_drop() {
        use nanocode_sync::StreamExt as _;

        let wire = Arc::new(Wire::default());
        let sse_payload = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":4,\"cache_creation_input_tokens\":8984,\"cache_read_input_tokens\":8782,\"output_tokens\":1}}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":964}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        )
        .as_bytes()
        .to_vec();

        let mut stream = MessagesStream {
            body: Box::pin(YieldThenPending(Some(sse_payload))),
            sse: Sse::default(),
            wire: Arc::clone(&wire),
            key: "test-key".to_owned(),
            no_retry_on_cut: false,
            ended: false,
        };

        // Read the chunk carrying `message_stop`, keeping `stream` alive and
        // un-polled for EOF (matching nanocode returning TurnResult right on
        // `message_stop` while the proxy body hasn't sent EOF yet).
        let chunk = stream.next().await.expect("first chunk").expect("ok chunk");
        assert!(!chunk.is_empty());

        let usage = wire.usage().expect(
            "usage must already be committed to Wire as soon as message_stop arrives, before EOF or Drop",
        );
        assert_eq!(usage.input, 4);
        assert_eq!(usage.cache_write, 8984);
        assert_eq!(usage.cache_read, 8782);
        assert_eq!(usage.output, 964);

        // Dropping later must be idempotent and NOT double-count!
        drop(stream);
        let usage_after_drop = wire.usage().expect("usage after drop");
        assert_eq!(usage_after_drop, usage);
    }

    /// A transport that answers the one request it is handed with `response`.
    struct Answers(Mutex<Option<layer::Response>>);

    impl layer::Sender for Answers {
        fn send(
            &self,
            _request: layer::Request,
        ) -> layer::BoxFuture<'_, Result<layer::Response, layer::Error>> {
            let response = self.0.lock().expect("answer").take().expect("one request");
            Box::pin(async move { Ok(response) })
        }
    }

    /// A 200 answer of `content_type` whose body is `body`.
    fn answer(content_type: &'static str, body: layer::Body) -> layer::Response {
        let mut headers = nanocode_http::header::HeaderMap::new();
        headers.insert(
            nanocode_http::header::CONTENT_TYPE,
            nanocode_http::header::HeaderValue::from_static(content_type),
        );
        layer::Response::new(nanocode_http::StatusCode::OK, headers, body)
    }

    /// A body of these chunks, in order.
    fn chunks(chunks: Vec<Result<Vec<u8>, layer::Error>>) -> layer::Body {
        Box::pin(nanocode_sync::stream::iter(chunks))
    }

    /// Hands `response` to [`send_messages`] as the transport's answer to a
    /// non-streaming Messages request (`keep.rs`'s cache refresh).
    async fn sent(wire: &Arc<Wire>, response: layer::Response) -> layer::Response {
        let request = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: br#"{"model":"claude-mock","max_tokens":0,"stream":false,"messages":[]}"#
                .to_vec()
                .into(),
        };
        let transport = Answers(Mutex::new(Some(response)));
        send_messages(wire, None, request, layer::Next::new(&transport))
            .await
            .expect("the answer is handed on")
    }

    /// Reads a body whole: its bytes and the detail of the failure that cut
    /// it, if one did.
    async fn drained(response: layer::Response) -> (Vec<u8>, Option<String>) {
        use nanocode_sync::StreamExt as _;
        let (_, _, mut body, _) = response.into_parts();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next().await {
            match chunk {
                Ok(chunk) => bytes.extend(chunk),
                Err(error) => return (bytes, Some(error.detail().to_owned())),
            }
        }
        (bytes, None)
    }

    /// A Messages stream through `message_stop` whose `message_start` states
    /// `usage` and whose `message_delta` states `delta`.
    fn sse(usage: &serde_json::Value, delta: &serde_json::Value) -> Vec<u8> {
        format!(
            "event: message_start\ndata: {}\n\nevent: message_delta\ndata: {}\n\n\
             event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n",
            serde_json::json!({"type": "message_start", "message": {"usage": usage}}),
            serde_json::json!({"type": "message_delta", "usage": delta}),
        )
        .into_bytes()
    }

    /// A non-streaming `MessageResponse` stating `usage`.
    fn message_response(usage: &serde_json::Value) -> Vec<u8> {
        serde_json::json!({
            "id": "msg_keep", "type": "message", "role": "assistant",
            "model": "claude-mock", "content": [], "stop_reason": "max_tokens",
            "stop_sequence": null, "usage": usage,
        })
        .to_string()
        .into_bytes()
    }

    /// **A 2xx `application/json` Messages answer is metered from its
    /// `usage`, beside the turn's streams.** One streaming call and one
    /// non-streaming call (nanocode's prompt-cache keep-warm, `max_tokens: 0`,
    /// answered `application/json; charset=utf-8`) on one wire: the JSON body
    /// is handed on byte for byte and the turn's usage is the sum of both.
    ///
    /// **Would red if:** every 2xx were read as an event stream (watched: the
    /// JSON answer ended without `message_stop`, its charge unknown, and
    /// `wire.usage()` `None`).
    #[tokio::test]
    async fn send_messages_meters_200_application_json_without_poisoning_wire() {
        let wire = Arc::new(Wire::default());
        let stream = sse(
            &serde_json::json!({"input_tokens": 4, "cache_creation_input_tokens": 8984,
                "cache_read_input_tokens": 8782, "output_tokens": 1}),
            &serde_json::json!({"output_tokens": 964}),
        );
        let streamed = sent(
            &wire,
            answer("text/event-stream", chunks(vec![Ok(stream.clone())])),
        )
        .await;
        assert_eq!(drained(streamed).await, (stream, None));
        let refresh = message_response(&serde_json::json!({"input_tokens": 3,
            "cache_read_input_tokens": 17766, "cache_creation_input_tokens": 0,
            "output_tokens": 0}));
        let (head, tail) = refresh.split_at(10);
        let refreshed = sent(
            &wire,
            answer(
                "Application/JSON; charset=utf-8",
                chunks(vec![Ok(head.to_vec()), Ok(tail.to_vec())]),
            ),
        )
        .await;
        assert_eq!(drained(refreshed).await, (refresh, None));
        assert_eq!(
            wire.usage(),
            Some(TokenUsage {
                input: 4 + 3,
                output: 964,
                cache_read: 8782 + 17766,
                cache_write: 8984,
            })
        );
    }

    /// **A JSON answer that states no usage, or is cut, or is dropped unread,
    /// fails closed.** On a wire that already metered one answer: a 200
    /// `application/json` `{}`, one that is not JSON, one cut mid-body, one
    /// whose read is dropped mid-body, and a 200 `text/plain` dropped unread
    /// each make the turn's charge unknown.
    ///
    /// **Would red if:** an answer stating no usage were charged nothing, or a
    /// cut or cancelled read recorded nothing.
    #[tokio::test]
    async fn send_messages_200_json_fail_closed_on_missing_usage_or_cut() {
        use nanocode_sync::FutureExt as _;

        let metered = || async {
            let wire = Arc::new(Wire::default());
            let body =
                message_response(&serde_json::json!({"input_tokens": 3, "output_tokens": 0}));
            drained(sent(&wire, answer("application/json", chunks(vec![Ok(body)]))).await).await;
            assert!(wire.usage().is_some(), "the first answer is metered");
            wire
        };

        let wire = metered().await;
        let (bytes, cut) = drained(
            sent(
                &wire,
                answer("application/json", chunks(vec![Ok(b"{}".to_vec())])),
            )
            .await,
        )
        .await;
        assert_eq!((bytes.as_slice(), cut.is_none()), (&b"{}"[..], true));
        assert_eq!(wire.usage(), None, "an answer stating no usage");

        let wire = metered().await;
        let body = b"{\"usage\": {\"input_tokens\": 3".to_vec();
        drained(sent(&wire, answer("application/json", chunks(vec![Ok(body)]))).await).await;
        assert_eq!(wire.usage(), None, "an answer that is not JSON");

        let wire = metered().await;
        let body = chunks(vec![
            Ok(b"{\"usage\":".to_vec()),
            Err(layer::Error::new("reset")),
        ]);
        let (bytes, cut) = drained(sent(&wire, answer("application/json", body)).await).await;
        assert_eq!(bytes, b"{\"usage\":");
        assert_eq!(cut.as_deref(), Some("reset"));
        assert_eq!(wire.usage(), None, "an answer cut mid-body");

        let wire = metered().await;
        let body = Box::pin(YieldThenPending(Some(b"{\"usage\":".to_vec())));
        let request = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: br#"{"model":"claude-mock","max_tokens":0,"messages":[]}"#
                .to_vec()
                .into(),
        };
        let transport = Answers(Mutex::new(Some(answer("application/json", body))));
        let read = send_messages(&wire, None, request, layer::Next::new(&transport));
        assert!(
            read.now_or_never().is_none(),
            "the read is pending mid-body"
        );
        assert_eq!(
            wire.usage(),
            None,
            "an answer whose read was dropped mid-body"
        );

        let wire = metered().await;
        let body = chunks(vec![Ok(b"usage: none".to_vec())]);
        drop(sent(&wire, answer("text/plain", body)).await);
        assert_eq!(
            wire.usage(),
            None,
            "an unexpected content type dropped unread"
        );
    }

    /// **A `usage` whose top-level counts are all zero is summed over its
    /// `iterations`, on a stream and a JSON answer alike; one with non-zero
    /// counts is not summed again.** As nanocode's `Usage::count_iterations`.
    ///
    /// **Would red if:** the iterations were ignored (charged zero) or added
    /// to the top-level counts (charged twice).
    #[tokio::test]
    async fn messages_usage_sums_iterations_when_top_level_counts_are_zero() {
        let iterations = serde_json::json!([
            {"input_tokens": 2, "output_tokens": 5, "cache_read_input_tokens": 100,
                "cache_creation_input_tokens": 7},
            {"input_tokens": 1, "output_tokens": 3, "cache_read_input_tokens": 50,
                "cache_creation_input_tokens": 0},
        ]);
        let summed = TokenUsage {
            input: 3,
            output: 8,
            cache_read: 150,
            cache_write: 7,
        };
        let zero = serde_json::json!({"input_tokens": 0, "output_tokens": 0,
            "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
            "iterations": iterations});
        let stated = serde_json::json!({"input_tokens": 3, "output_tokens": 8,
            "cache_read_input_tokens": 150, "cache_creation_input_tokens": 7,
            "iterations": iterations});

        for usage in [&zero, &stated] {
            let wire = Arc::new(Wire::default());
            let stream = sse(
                usage,
                &serde_json::json!({"output_tokens": usage["output_tokens"]}),
            );
            drained(sent(&wire, answer("text/event-stream", chunks(vec![Ok(stream)]))).await).await;
            assert_eq!(wire.usage(), Some(summed), "a stream stating {usage}");

            let wire = Arc::new(Wire::default());
            let body = message_response(usage);
            drained(sent(&wire, answer("application/json", chunks(vec![Ok(body)]))).await).await;
            assert_eq!(wire.usage(), Some(summed), "a JSON answer stating {usage}");
        }
    }

    /// **A real nanocode Messages client's streaming and non-streaming calls
    /// are both metered through kata's [`MessagesMark`].** A
    /// `ClaudeClient` whose layer is the mark, against the mock provider: one
    /// `stream` call (answered `text/event-stream`) and one `create` call
    /// (answered `200 application/json`, as the keep-warm refresh is) on one
    /// wire; the turn's usage is the exact sum, read off the wire, and the
    /// mock logged both requests.
    ///
    /// **Would red if:** a 2xx `application/json` answer were read as an event
    /// stream (watched: `wire.usage()` `None`).
    ///
    /// [`MessagesMark`]: super::super::session::MessagesMark
    #[tokio::test]
    async fn a_claude_client_stream_and_create_through_the_mark_meter_their_sum() {
        use nanocode_sync::StreamExt as _;

        super::super::platform::install().expect("kata's platform host installs");
        let created = serde_json::json!({"input_tokens": 3, "cache_read_input_tokens": 17766,
            "cache_creation_input_tokens": 0, "output_tokens": 0});
        let provider = mock_provider::MockProvider::start(vec![
            mock_provider::claude_text_reply_using(
                "hello",
                serde_json::json!({"input_tokens": 10, "cache_read_input_tokens": 100,
                    "cache_creation_input_tokens": 20, "output_tokens": 1}),
                5,
            ),
            mock_provider::Reply::Status(
                200,
                serde_json::from_slice(&message_response(&created)).expect("JSON"),
            ),
        ])
        .await;
        let wire = Arc::new(Wire::default());
        let client = nanocode_backend_claude::ClaudeClient::with_api_key(
            format!("{}/messages", provider.url),
            "sk-ant-unit-not-a-key".to_owned(),
        )
        .with_http_layer(super::super::session::MessagesMark {
            gate: Arc::new(TurnGate::new()),
            wire: Arc::clone(&wire),
            gateway: None,
        });
        let request: nanocode_backend_claude::MessagesRequest =
            serde_json::from_value(serde_json::json!({
                "model": "claude-mock", "max_tokens": 64,
                "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
            }))
            .expect("a Messages request");

        let mut stream = client.stream(&request).await.expect("the stream opens");
        while let Some(event) = stream.next().await {
            event.expect("a stream event");
        }
        drop(stream);
        let response = client.create(&request).await.expect("the create answers");
        assert_eq!(response.usage.cache_read_input_tokens, 17766);

        assert_eq!(
            provider.requests().len(),
            2,
            "one stream and one create sent"
        );
        assert_eq!(
            wire.usage(),
            Some(TokenUsage {
                input: 10 + 3,
                output: 5,
                cache_read: 100 + 17766,
                cache_write: 20,
            })
        );
    }

    struct QueuedSender(Mutex<std::collections::VecDeque<layer::Response>>);

    impl layer::Sender for QueuedSender {
        fn send(
            &self,
            _request: layer::Request,
        ) -> layer::BoxFuture<'_, Result<layer::Response, layer::Error>> {
            let next = self
                .0
                .lock()
                .expect("queue lock")
                .pop_front()
                .expect("queued mock response");
            Box::pin(async move { Ok(next) })
        }
    }

    struct ScriptedRefiller {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        outcome: super::super::GatewayRefillOutcome,
    }

    #[async_trait::async_trait]
    impl super::super::SliceRefillRequester for ScriptedRefiller {
        async fn request_refill(
            &self,
            _slice_id: &str,
            _attempt_id: &str,
        ) -> super::super::GatewayRefillOutcome {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.outcome.clone()
        }
    }

    fn slice_exhausted_429() -> layer::Response {
        let mut headers = nanocode_http::header::HeaderMap::new();
        headers.insert(
            nanocode_http::header::CONTENT_TYPE,
            nanocode_http::header::HeaderValue::from_static("application/json"),
        );
        headers.insert(
            nanocode_http::header::HeaderName::from_static("x-should-retry"),
            nanocode_http::header::HeaderValue::from_static("true"),
        );
        let body = serde_json::to_vec(&kata_gateway_contract::GatewayErrorBody {
            code: kata_gateway_contract::GatewayRefusalCode::SliceGrantExhausted,
            message: "slice chunk exhausted; request refill".into(),
            should_retry: true,
        })
        .unwrap();
        layer::Response::new(
            nanocode_http::StatusCode::TOO_MANY_REQUESTS,
            headers,
            chunks(vec![Ok(body)]),
        )
    }

    #[tokio::test]
    async fn send_messages_refills_on_slice_grant_exhausted_without_consuming_wire_budget() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refiller = Arc::new(ScriptedRefiller {
            calls: Arc::clone(&calls),
            outcome: super::super::GatewayRefillOutcome::Refilled {
                added_tokens: 5_000,
                added_cost_micros: 0,
            },
        });
        let gw = super::super::GatewayAuthConfig {
            base_url: "http://127.0.0.1:9".to_owned(),
            slice_id: "slice-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            node_incarnation: 1,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: kata_crypto::SigningKey::from_seed([11u8; 32]),
            refill_requester: Some(refiller),
            cf_access: None,
            use_websocket: false,
        };
        let mut ok_headers = nanocode_http::header::HeaderMap::new();
        ok_headers.insert(
            nanocode_http::header::CONTENT_TYPE,
            nanocode_http::header::HeaderValue::from_static("application/json"),
        );
        ok_headers.insert(
            nanocode_http::header::HeaderName::from_static(
                kata_gateway_contract::HEADER_SLICE_LOW_WATER,
            ),
            nanocode_http::header::HeaderValue::from_static("true"),
        );
        let ok_body = message_response(&serde_json::json!({
            "input_tokens": 120,
            "output_tokens": 30,
        }));
        let ok_resp = layer::Response::new(
            nanocode_http::StatusCode::OK,
            ok_headers,
            chunks(vec![Ok(ok_body)]),
        );
        let sender = QueuedSender(Mutex::new(std::collections::VecDeque::from([
            slice_exhausted_429(),
            ok_resp,
        ])));
        let wire = Arc::new(Wire::default());
        let request = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: br#"{"model":"claude-sonnet-4-6","max_tokens":64,"stream":false,"messages":[]}"#
                .to_vec()
                .into(),
        };
        let resp = send_messages(&wire, Some(&gw), request, layer::Next::new(&sender))
            .await
            .expect("429 SliceGrantExhausted must automatically refill and return 200");
        assert_eq!(resp.status.as_u16(), 200);
        let _ = drained(resp).await;
        // Zero failures recorded on Wire -> attempt budget untouched!
        assert_eq!(
            wire.usage(),
            Some(TokenUsage {
                input: 120,
                output: 30,
                cache_read: 0,
                cache_write: 0
            })
        );
        // Wait briefly for the spawned proactive low-water refill to execute too.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "1 synchronous refill on 429 SliceGrantExhausted + 1 proactive low-water refill"
        );
    }

    #[tokio::test]
    async fn send_messages_latches_do_not_retry_when_slice_refill_is_exhausted() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refiller = Arc::new(ScriptedRefiller {
            calls: Arc::clone(&calls),
            outcome: super::super::GatewayRefillOutcome::Exhausted {
                reason: "scope exec:1 token ceiling spent".into(),
            },
        });
        let gw = super::super::GatewayAuthConfig {
            base_url: "http://127.0.0.1:9".to_owned(),
            slice_id: "slice-2".to_owned(),
            attempt_id: "att-2".to_owned(),
            node_incarnation: 1,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: kata_crypto::SigningKey::from_seed([12u8; 32]),
            refill_requester: Some(refiller),
            cf_access: None,
            use_websocket: false,
        };
        let sender = QueuedSender(Mutex::new(std::collections::VecDeque::from([
            slice_exhausted_429(),
        ])));
        let wire = Arc::new(Wire::default());
        let body = br#"{"model":"claude-sonnet-4-6","max_tokens":64,"stream":false,"messages":[]}"#;
        let request = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: body.to_vec().into(),
        };
        let resp = send_messages(&wire, Some(&gw), request, layer::Next::new(&sender))
            .await
            .expect("denied refill hands back 429 with x-should-retry: false");
        assert_eq!(resp.status.as_u16(), 429);
        assert_eq!(layer::retry::should_retry(&resp.headers), Some(false));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Re-sending the exact same logical request is now refused DoNotRetry by Wire.
        let key = blake3::hash(body).to_hex().to_string();
        assert!(matches!(wire.admit(&key), Err(Refusal::DoNotRetry)));
    }

    #[tokio::test]
    async fn responses_http_layer_refills_on_slice_grant_exhausted_and_resigns() {
        use nanocode_backend_codex::client::transport::layer::Layer as _;

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refiller = Arc::new(ScriptedRefiller {
            calls: Arc::clone(&calls),
            outcome: super::super::GatewayRefillOutcome::Refilled {
                added_tokens: 10_000,
                added_cost_micros: 0,
            },
        });
        let gw = super::super::GatewayAuthConfig {
            base_url: "http://127.0.0.1:9".to_owned(),
            slice_id: "slice-oai".to_owned(),
            attempt_id: "att-oai".to_owned(),
            node_incarnation: 2,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: kata_crypto::SigningKey::from_seed([13u8; 32]),
            refill_requester: Some(refiller),
            cf_access: None,
            use_websocket: false,
        };
        let mut ok_headers = nanocode_http::header::HeaderMap::new();
        ok_headers.insert(
            nanocode_http::header::CONTENT_TYPE,
            nanocode_http::header::HeaderValue::from_static("application/json"),
        );
        let ok_resp = layer::Response::new(
            nanocode_http::StatusCode::OK,
            ok_headers,
            chunks(vec![Ok(br#"{"id":"resp_1"}"#.to_vec())]),
        );
        let sender = QueuedSender(Mutex::new(std::collections::VecDeque::from([
            slice_exhausted_429(),
            ok_resp,
        ])));
        let layer = ResponsesHttpLayer {
            wire: Arc::new(Wire::default()),
            gateway: Some(gw),
        };
        let req = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/responses".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: br#"{"model":"gpt-5","input":"hi"}"#.to_vec().into(),
        };
        let resp = layer
            .send(req, layer::Next::new(&sender))
            .await
            .expect("OpenAI Responses layer must automatically refill and return 200");
        assert_eq!(resp.status.as_u16(), 200);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn send_messages_decompresses_gzip_body_before_gateway_signing_and_strips_encoding() {
        struct InspectSender {
            captured_headers: Arc<Mutex<Option<nanocode_http::header::HeaderMap>>>,
            captured_body: Arc<Mutex<Option<Vec<u8>>>>,
        }
        impl layer::Sender for InspectSender {
            fn send(
                &self,
                request: layer::Request,
            ) -> layer::BoxFuture<'_, Result<layer::Response, layer::Error>> {
                let captured_headers = Arc::clone(&self.captured_headers);
                let captured_body = Arc::clone(&self.captured_body);
                Box::pin(async move {
                    *captured_headers.lock().unwrap() = Some(request.headers.clone());
                    *captured_body.lock().unwrap() = request.body.as_bytes().map(|b| b.to_vec());
                    let mut h = nanocode_http::header::HeaderMap::new();
                    h.insert(
                        nanocode_http::header::CONTENT_TYPE,
                        nanocode_http::header::HeaderValue::from_static("application/json"),
                    );
                    Ok(layer::Response::new(
                        nanocode_http::StatusCode::OK,
                        h,
                        chunks(vec![Ok(message_response(&serde_json::json!({
                            "input_tokens": 10,
                            "output_tokens": 5
                        })))]),
                    ))
                })
            }
        }

        let signing_key = kata_crypto::SigningKey::from_seed([21u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let gw = super::super::GatewayAuthConfig {
            base_url: "http://127.0.0.1:9".to_owned(),
            slice_id: "slice-gz".to_owned(),
            attempt_id: "att-gz".to_owned(),
            node_incarnation: 3,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: signing_key,
            refill_requester: None,
            cf_access: Some(
                kata_gateway_contract::CfAccessAuth::new("cf-id-worker", "cf-sec-worker").unwrap(),
            ),
            use_websocket: false,
        };
        let plain_json =
            br#"{"model":"claude-sonnet-4-6","max_tokens":64,"stream":false,"messages":[]}"#;
        let gzipped = nanocode_http::gzip(plain_json, 2).unwrap();

        let mut req_headers = nanocode_http::header::HeaderMap::new();
        req_headers.insert(
            nanocode_http::header::CONTENT_ENCODING,
            nanocode_http::header::HeaderValue::from_static("gzip"),
        );
        req_headers.insert(
            nanocode_http::header::CONTENT_LENGTH,
            nanocode_http::header::HeaderValue::from_str(&gzipped.len().to_string()).unwrap(),
        );
        let request = layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: req_headers,
            body: gzipped.into(),
        };

        let captured_headers = Arc::new(Mutex::new(None));
        let captured_body = Arc::new(Mutex::new(None));
        let sender = InspectSender {
            captured_headers: Arc::clone(&captured_headers),
            captured_body: Arc::clone(&captured_body),
        };
        let wire = Arc::new(Wire::default());
        let resp = send_messages(&wire, Some(&gw), request, layer::Next::new(&sender))
            .await
            .expect("gzipped Anthropic request must decompress cleanly before gateway signing");
        assert_eq!(resp.status.as_u16(), 200);

        let out_headers = captured_headers.lock().unwrap().take().unwrap();
        let out_body = captured_body.lock().unwrap().take().unwrap();
        assert!(
            !out_headers.contains_key(nanocode_http::header::CONTENT_ENCODING),
            "content-encoding: gzip must be stripped before gateway dispatch"
        );
        assert!(
            !out_headers.contains_key(nanocode_http::header::CONTENT_LENGTH),
            "stale compressed content-length must be stripped"
        );
        assert_eq!(
            out_headers
                .get(kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_ID)
                .and_then(|v| v.to_str().ok()),
            Some("cf-id-worker"),
            "CF-Access-Client-Id must be attached when configured"
        );
        assert_eq!(
            out_headers
                .get(kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_SECRET)
                .and_then(|v| v.to_str().ok()),
            Some("cf-sec-worker"),
            "CF-Access-Client-Secret must be attached when configured"
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out_body).expect("gateway body must be plain JSON");
        assert_eq!(parsed["model"], "claude-sonnet-4-6");

        // Verify the Ed25519 signature validates against the plain decompressed JSON body.
        use sha2::Digest as _;
        let ts: u64 = out_headers
            .get(kata_gateway_contract::HEADER_NODE_TIMESTAMP)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let sig_bytes: [u8; 64] = hex::decode(
            out_headers
                .get(kata_gateway_contract::HEADER_NODE_SIG)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let body_sha = hex::encode(sha2::Sha256::digest(&out_body));
        let preimage = kata_gateway_contract::node_request_signing_bytes(
            "POST",
            kata_gateway_contract::ModelProtocol::AnthropicMessages.canonical_path(),
            "slice-gz",
            "att-gz",
            3,
            ts,
            &body_sha,
        );
        verifying_key
            .verify(&preimage, &kata_crypto::Signature::from_bytes(sig_bytes))
            .expect("Ed25519 signature must match decompressed JSON body");
    }

    #[tokio::test]
    async fn proactive_low_water_refill_latches_disabled_after_denial_and_cut_watch_flushes_eof() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refiller = Arc::new(ScriptedRefiller {
            calls: Arc::clone(&calls),
            outcome: super::super::GatewayRefillOutcome::Frozen {
                reason: "scope frozen".into(),
            },
        });
        let gw = super::super::GatewayAuthConfig {
            base_url: "http://127.0.0.1:9".to_owned(),
            slice_id: "slice-lw".to_owned(),
            attempt_id: "att-lw".to_owned(),
            node_incarnation: 1,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: kata_crypto::SigningKey::from_seed([22u8; 32]),
            refill_requester: Some(refiller),
            cf_access: None,
            use_websocket: false,
        };
        let make_ok = || {
            let mut h = nanocode_http::header::HeaderMap::new();
            h.insert(
                nanocode_http::header::CONTENT_TYPE,
                nanocode_http::header::HeaderValue::from_static("application/json"),
            );
            h.insert(
                nanocode_http::header::HeaderName::from_static(
                    kata_gateway_contract::HEADER_SLICE_LOW_WATER,
                ),
                nanocode_http::header::HeaderValue::from_static("true"),
            );
            layer::Response::new(
                nanocode_http::StatusCode::OK,
                h,
                chunks(vec![Ok(message_response(&serde_json::json!({
                    "input_tokens": 10,
                    "output_tokens": 5
                })))]),
            )
        };
        let sender = QueuedSender(Mutex::new(std::collections::VecDeque::from([
            make_ok(),
            make_ok(),
        ])));
        let wire = Arc::new(Wire::default());
        let mk_req = || layer::Request {
            method: nanocode_http::Method::POST,
            url: "http://127.0.0.1:9/v1/messages".to_owned(),
            headers: nanocode_http::header::HeaderMap::new(),
            body: br#"{"model":"claude-sonnet-4-6","max_tokens":64,"stream":false,"messages":[]}"#
                .to_vec()
                .into(),
        };
        let _ = send_messages(&wire, Some(&gw), mk_req(), layer::Next::new(&sender))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(wire.is_proactive_refill_disabled());
        // Second low-water 200 must NOT spam another refill request.
        let _ = send_messages(&wire, Some(&gw), mk_req(), layer::Next::new(&sender))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // P2-3: ResponsesCutWatchStream flushes trailing sentinel without `\n` on EOF.
        use nanocode_sync::StreamExt as _;
        let cut_wire = Arc::new(Wire::default());
        let mut watch = ResponsesCutWatchStream {
            body: chunks(vec![Ok(
                br#"data: {"type":"error","error":{"should_retry":false}}"#.to_vec(),
            )]),
            watcher: SseCutWatcher::new(Arc::clone(&cut_wire)),
        };
        while watch.next().await.is_some() {}
        assert!(
            cut_wire.take_inflight_no_retry_on_cut(),
            "EOF flush must detect sentinel lacking trailing newline"
        );
    }

    #[tokio::test]
    async fn decode_gateway_request_body_caps_gzip_deflate_and_zstd_zip_bombs() {
        let mk_req = |encoding: Option<&'static str>, body: Vec<u8>| {
            let mut headers = nanocode_http::header::HeaderMap::new();
            if let Some(enc) = encoding {
                headers.insert(
                    nanocode_http::header::CONTENT_ENCODING,
                    nanocode_http::header::HeaderValue::from_static(enc),
                );
            }
            layer::Request {
                method: nanocode_http::Method::POST,
                url: "http://127.0.0.1:9/v1/responses".to_owned(),
                headers,
                body: body.into(),
            }
        };

        // Build a valid zlib (`deflate`) payload from `nanocode_http::gzip` (which wraps raw
        // deflate with a 10-byte gzip header and 8-byte trailer). For N zero bytes, Adler-32
        // is `((N % 65521) << 16) | 1`.
        let zlib_of_zeros = |n: usize| -> Vec<u8> {
            let gz = nanocode_http::gzip(&vec![0u8; n], 6).expect("gzip zeros");
            let raw_deflate = &gz[10..gz.len() - 8];
            let s2 = u32::try_from(n % 65_521).unwrap();
            let adler32 = (s2 << 16) | 1;
            let mut out = Vec::with_capacity(2 + raw_deflate.len() + 4);
            out.extend_from_slice(&[0x78, 0x9c]);
            out.extend_from_slice(raw_deflate);
            out.extend_from_slice(&adler32.to_be_bytes());
            out
        };

        // Build a 10-byte RFC 8878 RLE zstd frame expanding to `n` copies of `byte`
        // (FHD=0x00, Window_Descriptor=0x38 => 128 KiB window, single last RLE block).
        let zstd_rle = |n: u32, byte: u8| -> Vec<u8> {
            let hdr = (n << 3) | (1 << 1) | 1; // last=1, block_type=RLE(1), size=n
            let le = hdr.to_le_bytes();
            vec![
                0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38, le[0], le[1], le[2], byte,
            ]
        };

        // 1. Valid small payloads under the 4096-byte cap succeed across all codecs.
        let small_gz = nanocode_http::gzip(br#"{"model":"claude-sonnet-4-6"}"#, 6).unwrap();
        let (encoded, dec) =
            decode_gateway_request_body_capped(&mk_req(Some("gzip"), small_gz), 4096)
                .await
                .expect("small gzip");
        assert!(encoded);
        assert_eq!(dec, br#"{"model":"claude-sonnet-4-6"}"#);

        let small_zlib = zlib_of_zeros(256);
        let (encoded, dec) =
            decode_gateway_request_body_capped(&mk_req(Some("deflate"), small_zlib), 4096)
                .await
                .expect("small deflate");
        assert!(encoded);
        assert_eq!(dec, vec![0u8; 256]);

        let small_zstd = zstd_rle(128, b'A');
        let (encoded, dec) =
            decode_gateway_request_body_capped(&mk_req(Some("zstd"), small_zstd), 4096)
                .await
                .expect("small zstd");
        assert!(encoded);
        assert_eq!(dec, vec![b'A'; 128]);

        // 2. High-ratio compressed payloads exceeding the 4096-byte cap MUST fail cleanly!
        let bomb_gz = nanocode_http::gzip(&vec![0u8; 65_536], 6).unwrap();
        assert!(bomb_gz.len() < 512, "gzip bomb should be high-ratio");
        let err = decode_gateway_request_body_capped(&mk_req(Some("gzip"), bomb_gz), 4096)
            .await
            .expect_err("gzip bomb must be rejected");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");

        let bomb_zlib = zlib_of_zeros(65_536);
        assert!(bomb_zlib.len() < 512, "deflate bomb should be high-ratio");
        let err = decode_gateway_request_body_capped(&mk_req(Some("deflate"), bomb_zlib), 4096)
            .await
            .expect_err("deflate bomb must be rejected");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");

        let bomb_zstd = zstd_rle(65_536, b'A');
        assert_eq!(bomb_zstd.len(), 10, "zstd RLE bomb is 10 bytes -> 64 KiB");
        let err = decode_gateway_request_body_capped(&mk_req(Some("zstd"), bomb_zstd), 4096)
            .await
            .expect_err("zstd bomb must be rejected");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");

        // 3. Uncompressed body exceeding cap is also refused.
        let err = decode_gateway_request_body_capped(&mk_req(None, vec![b'x'; 5000]), 4096)
            .await
            .expect_err("oversized raw body must be rejected");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");
    }
}
