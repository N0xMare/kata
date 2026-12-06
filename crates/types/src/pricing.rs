//! Static `(BillingBackend, model) -> USD/token` pricing table and operator
//! override registry shared across `kata-control`, `kata-workflow`, and
//! `kata-worker` (ADR 0003 §5: *"Prices move to kata-control, keyed on protocol
//! and model"*).
//!
//! # Unit: micro-USD
//!
//! A metered cost is carried as integer micro-USD (USD × 10⁶), so sub-cent
//! precision is preserved across long workflow runs; a reader recovers USD by
//! dividing by `1_000_000`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use crate::agent::BillingBackend;
use crate::cache::TokenUsage;
use crate::config::{PriceOverride, PricingConfig};
use crate::error::{KataError, KataResult};
use crate::metering::{CredentialMode, EstimateBasis, MeteredCost, ProviderCost};

/// The `YYYY-MM` the shipped [`PRICE_TABLE`] list prices were captured.
///
/// Bump this in the SAME commit that revises a rate. [`PRICE_TABLE_STALE_AFTER_MONTHS`]
/// turns a forgotten bump into a warning rather than silence.
pub const PRICE_TABLE_AS_OF: &str = "2026-11";

/// How old [`PRICE_TABLE_AS_OF`] may get before an estimate derived from it warns.
pub const PRICE_TABLE_STALE_AFTER_MONTHS: u32 = 3;

/// Conservative per-million-token fallback rates for an unmodeled `(backend, model)`
/// (the unknown-model safety floor). Set at a frontier/Opus tier so an unknown model
/// is assumed EXPENSIVE — budgets and bounds trip early rather than under-counting to `$0`.
pub const UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK: f64 = 15.0;
pub const UNKNOWN_MODEL_FALLBACK_OUTPUT_RATE_PER_MTOK: f64 = 75.0;

/// Integer micro-USD per million tokens for a single model across all 4 token buckets,
/// suitable for deterministic integer pricing on the Model Gateway (both Rust and
/// Cloudflare Workers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelMicroUsdRates {
    /// Uncached input rate in micro-USD per 1,000,000 tokens (e.g. `$2.00/MTok` = `2_000_000`).
    pub input_micro_usd_per_mtok: u64,
    /// Output rate in micro-USD per 1,000,000 tokens (e.g. `$10.00/MTok` = `10_000_000`).
    pub output_micro_usd_per_mtok: u64,
    /// Prompt-cache read rate in micro-USD per 1,000,000 tokens.
    pub cache_read_micro_usd_per_mtok: u64,
    /// Prompt-cache write rate in micro-USD per 1,000,000 tokens.
    pub cache_write_micro_usd_per_mtok: u64,
}

impl ModelMicroUsdRates {
    /// Convert floating-point USD/MTok rates and cache multipliers into integer
    /// micro-USD/MTok rates (rounding upward to avoid under-counting small bounds).
    #[must_use]
    pub fn from_usd_per_mtok(
        input_usd_per_mtok: f64,
        output_usd_per_mtok: f64,
        cache_read_multiplier: f64,
        cache_write_multiplier: f64,
    ) -> Self {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let to_micro = |usd: f64| -> u64 {
            let scaled = usd.max(0.0) * 1_000_000.0;
            let rounded = scaled.round();
            if (scaled - rounded).abs() <= 1e-6 {
                rounded as u64
            } else {
                scaled.ceil() as u64
            }
        };
        Self {
            input_micro_usd_per_mtok: to_micro(input_usd_per_mtok),
            output_micro_usd_per_mtok: to_micro(output_usd_per_mtok),
            cache_read_micro_usd_per_mtok: to_micro(input_usd_per_mtok * cache_read_multiplier),
            cache_write_micro_usd_per_mtok: to_micro(input_usd_per_mtok * cache_write_multiplier),
        }
    }

    /// Compute ceiling integer micro-USD cost for a 4-bucket token count.
    ///
    /// Uses ceiling division `(weighted_sum + 999_999) / 1_000_000` so small billed
    /// requests never round down to `0` micro-USD and evade tight cost bounds.
    #[must_use]
    pub fn price_tokens_ceil_micros(
        self,
        uncached_input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_creation_tokens: u64,
    ) -> u64 {
        let weighted: u128 = u128::from(uncached_input_tokens)
            .saturating_mul(u128::from(self.input_micro_usd_per_mtok))
            .saturating_add(
                u128::from(output_tokens)
                    .saturating_mul(u128::from(self.output_micro_usd_per_mtok)),
            )
            .saturating_add(
                u128::from(cache_read_tokens)
                    .saturating_mul(u128::from(self.cache_read_micro_usd_per_mtok)),
            )
            .saturating_add(
                u128::from(cache_creation_tokens)
                    .saturating_mul(u128::from(self.cache_write_micro_usd_per_mtok)),
            );
        if weighted == 0 {
            return 0;
        }
        let micros = weighted.saturating_add(999_999) / 1_000_000;
        u64::try_from(micros).unwrap_or(u64::MAX)
    }

    /// Conservative unknown-model safety floor expressed as integer micro-USD/MTok.
    #[must_use]
    pub fn unknown_model_floor() -> Self {
        Self::from_usd_per_mtok(
            UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK,
            UNKNOWN_MODEL_FALLBACK_OUTPUT_RATE_PER_MTOK,
            1.0,
            1.0,
        )
    }
}

/// Whole months between [`PRICE_TABLE_AS_OF`] and `now`, saturating at 0 for a
/// `now` that precedes the table.
#[must_use]
pub fn price_table_age_months(now: chrono::DateTime<chrono::Utc>) -> u32 {
    months_since(PRICE_TABLE_AS_OF, now)
}

/// Whole months between the `YYYY-MM` `as_of` and `now`.
#[must_use]
pub fn months_since(as_of: &str, now: chrono::DateTime<chrono::Utc>) -> u32 {
    use chrono::Datelike;
    let Some((table_year, table_month)) = parse_year_month(as_of) else {
        return 0;
    };
    let now_months = i64::from(now.year()) * 12 + i64::from(now.month());
    let table_months = i64::from(table_year) * 12 + i64::from(table_month);
    u32::try_from(now_months.saturating_sub(table_months).max(0)).unwrap_or(u32::MAX)
}

/// Split a `YYYY-MM` string. `None` for any other shape.
#[must_use]
pub fn parse_year_month(s: &str) -> Option<(i32, u32)> {
    let (year, month) = s.split_once('-')?;
    Some((year.parse().ok()?, month.parse().ok()?))
}

/// Built-in pricing rows:
/// `(backend, model_name, input_$/M, output_$/M, cache_read_multiplier, cache_write_multiplier, as_of)`.
pub static PRICE_TABLE: &[(BillingBackend, &str, f64, f64, f64, f64, &str)] = &[
    (
        BillingBackend::Anthropic,
        "claude-fable-5-2",
        8.0,
        40.0,
        0.025,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
    (
        BillingBackend::Anthropic,
        "claude-mythos-5-2",
        8.0,
        40.0,
        0.025,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
    (
        BillingBackend::Anthropic,
        "claude-fable-5-1",
        10.0,
        50.0,
        0.025,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
    (
        BillingBackend::Anthropic,
        "claude-mythos-5-1",
        10.0,
        50.0,
        0.025,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
    (
        BillingBackend::Anthropic,
        "claude-opus-5-5",
        4.0,
        20.0,
        0.05,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
    (
        BillingBackend::Anthropic,
        "claude-sonnet-5-5",
        2.0,
        10.0,
        0.05,
        1.25,
        PRICE_TABLE_AS_OF,
    ),
];

#[derive(Clone, Debug, Default, serde::Deserialize)]
struct PricingConfigFile {
    #[serde(default)]
    pricing: PricingConfig,
}

static PRICE_OVERRIDES: OnceLock<Mutex<Arc<Vec<PriceOverride>>>> = OnceLock::new();

/// Install pricing overrides from the exact configuration snapshot already
/// parsed and validated by `ConfigManager`.
pub fn load_overrides_from_snapshot(
    text: &str,
    source_path: impl AsRef<Path>,
    expected_digest: &str,
) -> KataResult<usize> {
    let source_path = source_path.as_ref();
    let actual_digest = blake3::hash(text.as_bytes()).to_hex().to_string();
    if actual_digest != expected_digest {
        return Err(KataError::Config(format!(
            "pricing snapshot digest mismatch for {}: expected {expected_digest}, got {actual_digest}",
            source_path.display()
        )));
    }
    let parsed: PricingConfigFile = toml::from_str(text).map_err(|e| {
        KataError::Config(format!(
            "failed to parse pricing config at {}: {e}",
            source_path.display()
        ))
    })?;
    parsed.pricing.validate()?;
    let count = parsed.pricing.models.len();
    let cell = PRICE_OVERRIDES.get_or_init(|| Mutex::new(Arc::new(Vec::new())));
    let mut guard = cell.lock().expect("pricing overrides lock poisoned");
    *guard = Arc::new(parsed.pricing.models);
    Ok(count)
}

fn current_overrides() -> Arc<Vec<PriceOverride>> {
    match PRICE_OVERRIDES.get() {
        Some(cell) => Arc::clone(&cell.lock().expect("pricing overrides lock poisoned")),
        None => Arc::new(Vec::new()),
    }
}

/// Provenance of a resolved rate row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RateOrigin {
    /// An operator `[[pricing.models]]` row from `kata.toml`.
    OperatorOverride,
    /// A built-in [`PRICE_TABLE`] row, dated by its own `as_of` column.
    BuiltInTable {
        /// The `YYYY-MM` the row's source was read.
        as_of: &'static str,
    },
}

impl RateOrigin {
    /// Convert into durable [`EstimateBasis`] provenance.
    #[must_use]
    pub fn basis(self) -> EstimateBasis {
        match self {
            Self::OperatorOverride => EstimateBasis::OperatorOverride,
            Self::BuiltInTable { as_of } => EstimateBasis::PriceTable {
                rates_as_of: smol_str::SmolStr::new_static(as_of),
            },
        }
    }
}

/// Resolve `(input_rate, output_rate, cache_read_mult, cache_write_mult)` plus
/// its [`RateOrigin`] for `(backend, model)`, consulting operator overrides
/// before the built-in [`PRICE_TABLE`].
#[must_use]
pub fn rate_row_with_origin(
    backend: BillingBackend,
    model: &str,
) -> Option<((f64, f64, f64, f64), RateOrigin)> {
    // Iterate in reverse so the first matching override in `kata.toml` wins,
    // matching `rate_row_with_origin`.
    let overrides = current_overrides();
    for row in overrides.iter().rev() {
        if row.backend == backend && row.model == model {
            return Some((
                (
                    row.input_rate_per_mtok,
                    row.output_rate_per_mtok,
                    row.cache_read_multiplier,
                    row.cache_write_multiplier,
                ),
                RateOrigin::OperatorOverride,
            ));
        }
    }
    for &(bt, name, input_rate, output_rate, cache_read_mult, cache_write_mult, as_of) in
        PRICE_TABLE
    {
        if bt == backend && name == model {
            return Some((
                (input_rate, output_rate, cache_read_mult, cache_write_mult),
                RateOrigin::BuiltInTable { as_of },
            ));
        }
    }
    None
}

/// Resolve the effective integer micro-USD/MTok rate for `(backend, model)`,
/// returning `None` when neither overrides nor `PRICE_TABLE` carry a row.
#[must_use]
pub fn lookup_micro_usd_rates(backend: BillingBackend, model: &str) -> Option<ModelMicroUsdRates> {
    let ((input, output, cache_read_mult, cache_write_mult), _) =
        rate_row_with_origin(backend, model)?;
    Some(ModelMicroUsdRates::from_usd_per_mtok(
        input,
        output,
        cache_read_mult,
        cache_write_mult,
    ))
}

/// Snapshot all effective integer micro-USD/MTok rates for `backend` (built-in
/// table merged with operator overrides taking precedence), suitable for
/// embedding on a Model Gateway `SliceGrantRequest`.
#[must_use]
pub fn effective_micro_usd_rates_for_backend(
    backend: BillingBackend,
) -> BTreeMap<String, ModelMicroUsdRates> {
    let mut out = BTreeMap::new();
    for &(bt, name, input_rate, output_rate, cache_read_mult, cache_write_mult, _as_of) in
        PRICE_TABLE
    {
        if bt == backend {
            out.insert(
                name.to_owned(),
                ModelMicroUsdRates::from_usd_per_mtok(
                    input_rate,
                    output_rate,
                    cache_read_mult,
                    cache_write_mult,
                ),
            );
        }
    }
    // Iterate in reverse so the first matching override in `kata.toml` wins,
    // matching `rate_row_with_origin`.
    let overrides = current_overrides();
    for row in overrides.iter().rev() {
        if row.backend == backend {
            out.insert(
                row.model.clone(),
                ModelMicroUsdRates::from_usd_per_mtok(
                    row.input_rate_per_mtok,
                    row.output_rate_per_mtok,
                    row.cache_read_multiplier,
                    row.cache_write_multiplier,
                ),
            );
        }
    }
    out
}

/// Pure USD estimate + provenance for `(backend, model, usage)` without logging
/// or emitting metrics.
#[must_use]
pub fn estimate_usd_with_basis_pure(
    backend: BillingBackend,
    model: &str,
    usage: TokenUsage,
) -> (f64, EstimateBasis, bool) {
    if let Some(((input_rate, output_rate, cache_read_mult, cache_write_mult), origin)) =
        rate_row_with_origin(backend, model)
    {
        #[allow(clippy::cast_precision_loss)]
        let input_cost = usage.input as f64 * input_rate / 1_000_000.0;
        #[allow(clippy::cast_precision_loss)]
        let output_cost = usage.output as f64 * output_rate / 1_000_000.0;
        #[allow(clippy::cast_precision_loss)]
        let cache_read_cost = usage.cache_read as f64 * input_rate * cache_read_mult / 1_000_000.0;
        #[allow(clippy::cast_precision_loss)]
        let cache_write_cost =
            usage.cache_write as f64 * input_rate * cache_write_mult / 1_000_000.0;
        return (
            input_cost + output_cost + cache_read_cost + cache_write_cost,
            origin.basis(),
            false,
        );
    }
    #[allow(clippy::cast_precision_loss)]
    let input_cost = usage.input as f64 * UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK / 1_000_000.0;
    #[allow(clippy::cast_precision_loss)]
    let output_cost =
        usage.output as f64 * UNKNOWN_MODEL_FALLBACK_OUTPUT_RATE_PER_MTOK / 1_000_000.0;
    #[allow(clippy::cast_precision_loss)]
    let cache_cost = (usage.cache_read.saturating_add(usage.cache_write)) as f64
        * UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK
        / 1_000_000.0;
    (
        input_cost + output_cost + cache_cost,
        EstimateBasis::UnknownModelFloor {
            model: smol_str::SmolStr::new(model),
        },
        true,
    )
}

/// Pure metering trichotomy classifier for control-plane gateway settlement.
#[must_use]
pub fn meter_call_pure(
    backend: BillingBackend,
    model: &str,
    usage: TokenUsage,
    provider: ProviderCost,
    credential: CredentialMode,
) -> MeteredCost {
    if let Some(micro_usd) = provider.reported_micro_usd() {
        return MeteredCost::Authoritative { micro_usd };
    }
    if credential == CredentialMode::Subscription || usage.is_zero() {
        return MeteredCost::Unavailable {
            backend: smol_str::SmolStr::new_static(backend.label()),
            model: smol_str::SmolStr::new(model),
        };
    }
    let (usd, basis, _) = estimate_usd_with_basis_pure(backend, model, usage);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let micro_usd = (usd * 1_000_000.0) as u64;
    MeteredCost::Estimated { micro_usd, basis }
}

/// Estimated USD savings from prompt-cache reads for `(backend, model, usage)`.
#[must_use]
pub fn cache_read_savings_usd(backend: BillingBackend, model: &str, usage: TokenUsage) -> f64 {
    if let Some(((input_rate, _output_rate, cache_read_mult, _cache_write_mult), _)) =
        rate_row_with_origin(backend, model)
    {
        #[allow(clippy::cast_precision_loss)]
        let savings = usage.cache_read as f64 * input_rate * (1.0 - cache_read_mult) / 1_000_000.0;
        return savings.max(0.0);
    }
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceiling_micro_usd_pricing_never_rounds_small_billed_calls_down_to_zero() {
        let rate = ModelMicroUsdRates::from_usd_per_mtok(2.0, 10.0, 0.05, 1.25);
        assert_eq!(rate.input_micro_usd_per_mtok, 2_000_000);
        assert_eq!(rate.output_micro_usd_per_mtok, 10_000_000);
        assert_eq!(rate.cache_read_micro_usd_per_mtok, 100_000);
        assert_eq!(rate.cache_write_micro_usd_per_mtok, 2_500_000);

        // 1 uncached input token at $2/MTok -> ceil(2.0 / 1_000_000 * 1_000_000) = 1 micro-USD?
        // Wait: 1 token * 2_000_000 / 1_000_000 = 2 micro-USD.
        assert_eq!(rate.price_tokens_ceil_micros(1, 0, 0, 0), 2);
        // 1 cache read token at $0.10/MTok -> ceil(100_000 / 1_000_000) = 1 micro-USD (never 0!).
        assert_eq!(rate.price_tokens_ceil_micros(0, 0, 1, 0), 1);
        // Zero tokens -> 0 micro-USD.
        assert_eq!(rate.price_tokens_ceil_micros(0, 0, 0, 0), 0);
        // 1_000_000 input + 500_000 output -> $2.00 + $5.00 = 7_000_000 micro-USD.
        assert_eq!(
            rate.price_tokens_ceil_micros(1_000_000, 500_000, 0, 0),
            7_000_000
        );
        // Snap binary-float noise ($3.00 * 0.1 = 0.30000000000000004) cleanly to 300_000.
        let snapped = ModelMicroUsdRates::from_usd_per_mtok(3.0, 15.0, 0.1, 1.25);
        assert_eq!(snapped.cache_read_micro_usd_per_mtok, 300_000);
        assert_eq!(snapped.cache_write_micro_usd_per_mtok, 3_750_000);
    }

    #[test]
    fn unknown_model_cache_tokens_use_saturating_add() {
        let usage = TokenUsage {
            input: 0,
            output: 0,
            cache_read: u64::MAX,
            cache_write: 10,
        };
        let (usd, _, is_fallback) =
            estimate_usd_with_basis_pure(BillingBackend::Anthropic, "unknown-saturating", usage);
        assert!(is_fallback);
        assert!(usd.is_finite() && usd > 0.0);
    }

    #[test]
    fn effective_rates_for_anthropic_includes_builtin_claude_5_models() {
        let map = effective_micro_usd_rates_for_backend(BillingBackend::Anthropic);
        let sonnet = map
            .get("claude-sonnet-5-5")
            .expect("claude-sonnet-5-5 rate");
        assert_eq!(sonnet.input_micro_usd_per_mtok, 2_000_000);
        assert_eq!(sonnet.output_micro_usd_per_mtok, 10_000_000);
    }
}
