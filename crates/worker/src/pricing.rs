//! Static `(BillingBackend, model) → USD/token` pricing adapter on top of
//! [`kata_types::pricing`] (the single workspace pricing table and override
//! registry shared by `kata-control`, `kata-workflow`, and `kata-worker`).
//!
//! This module preserves the worker's `metrics::counter!` and `tracing::warn!`
//! telemetry hooks while delegating all rate lookups, overrides, and cost math
//! to `kata_types::pricing`.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use kata_types::agent::BillingBackend;
use kata_types::cache::TokenUsage;
use kata_types::metering::{EstimateBasis, MeteredCost, ProviderCost};
pub use kata_types::pricing::{
    ModelMicroUsdRates, PRICE_TABLE, PRICE_TABLE_AS_OF, PRICE_TABLE_STALE_AFTER_MONTHS,
    UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK, UNKNOWN_MODEL_FALLBACK_OUTPUT_RATE_PER_MTOK,
    cache_read_savings_usd, effective_micro_usd_rates_for_backend, load_overrides_from_snapshot,
    lookup_micro_usd_rates, months_since, parse_year_month, price_table_age_months,
};

/// Set of `(BillingBackend, model)` pairs already warned about.
///
/// `#[doc(hidden)] pub` so the `pricing::testing` re-export module can expose
/// it to integration tests in `crates/worker/tests/pricing_tests.rs`.
#[doc(hidden)]
pub static UNKNOWN_WARNED: OnceLock<Mutex<HashSet<(BillingBackend, String)>>> = OnceLock::new();

/// Set of `(BillingBackend, model)` pairs already warned about as UNMETERABLE —
/// the [`MeteredCost::Unavailable`] arm's warn-once ledger.
#[doc(hidden)]
pub static UNMETERED_WARNED: OnceLock<Mutex<HashSet<(BillingBackend, String)>>> = OnceLock::new();

/// The row dates the stale-price-table warning has fired for this process.
static STALE_TABLE_WARNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();

/// Return the estimated USD cost for one agent call, emitting worker warn-once
/// and unknown-model fallback telemetry when falling back to the safety floor.
#[must_use]
pub fn lookup_cost_usd(backend: BillingBackend, model: &str, usage: TokenUsage) -> f64 {
    estimate_usd_with_basis(backend, model, usage).0
}

/// Classify ONE agent call into the metering trichotomy, delegating table lookup
/// and overrides to [`kata_types::pricing`] while recording worker metrics and
/// warn-once diagnostics.
#[must_use]
pub fn meter_call(
    backend: BillingBackend,
    model: &str,
    usage: TokenUsage,
    provider: ProviderCost,
    credential: kata_types::metering::CredentialMode,
) -> MeteredCost {
    if let Some(micro_usd) = provider.reported_micro_usd() {
        return MeteredCost::Authoritative { micro_usd };
    }
    if credential == kata_types::metering::CredentialMode::Subscription {
        metrics::counter!(
            "kata_pricing_unmetered_call_total",
            "backend" => backend.label(),
            "reason" => "subscription",
        )
        .increment(1);
        return MeteredCost::Unavailable {
            backend: smol_str::SmolStr::new_static(backend.label()),
            model: smol_str::SmolStr::new(model),
        };
    }
    if usage.is_zero() {
        warn_unmetered_once(backend, model);
        metrics::counter!(
            "kata_pricing_unmetered_call_total",
            "backend" => backend.label(),
        )
        .increment(1);
        return MeteredCost::Unavailable {
            backend: smol_str::SmolStr::new_static(backend.label()),
            model: smol_str::SmolStr::new(model),
        };
    }
    let (usd, basis) = estimate_usd_with_basis(backend, model, usage);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let micro_usd = (usd * 1_000_000.0) as u64;
    MeteredCost::Estimated { micro_usd, basis }
}

fn estimate_usd_with_basis(
    backend: BillingBackend,
    model: &str,
    usage: TokenUsage,
) -> (f64, EstimateBasis) {
    let (usd, basis, used_unknown_floor) =
        kata_types::pricing::estimate_usd_with_basis_pure(backend, model, usage);
    if used_unknown_floor {
        warn_unknown_once(backend, model);
        metrics::counter!(
            "kata_pricing_unknown_model_fallback_total",
            "backend" => backend.label(),
        )
        .increment(1);
    } else if let EstimateBasis::PriceTable { ref rates_as_of } = basis {
        warn_stale_price_table_once(rates_as_of.as_str());
    }
    (usd, basis)
}

fn warn_unknown_once(backend: BillingBackend, model: &str) {
    let set = UNKNOWN_WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let key = (backend, model.to_string());
    let mut guard = set.lock().expect("pricing warn-once lock poisoned");
    if guard.insert(key) {
        tracing::warn!(
            backend = backend.label(),
            %model,
            fallback_input_rate_per_mtok = UNKNOWN_MODEL_FALLBACK_INPUT_RATE_PER_MTOK,
            fallback_output_rate_per_mtok = UNKNOWN_MODEL_FALLBACK_OUTPUT_RATE_PER_MTOK,
            "pricing: unpriced (backend, model) — NOT metered at 0. This model is \
             charged at the conservative frontier floor ($15.00/MTok input, \
             $75.00/MTok output, cache reads AND writes at the full input rate), \
             so every reported cost for it is an UPPER BOUND, not a measurement, \
             and `cost_bound` / budgets will trip EARLY — possibly by an order of \
             magnitude. To meter it for real, either add an operator override to \
             kata.toml (`[[pricing.models]]` with backend/model/\
             input_rate_per_mtok/output_rate_per_mtok — no restart-free reload, \
             pricing is restart-required) or add a `pricing::PRICE_TABLE` row."
        );
    }
}

fn warn_unmetered_once(backend: BillingBackend, model: &str) {
    let set = UNMETERED_WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let key = (backend, model.to_string());
    let mut guard = set
        .lock()
        .expect("pricing unmetered warn-once lock poisoned");
    if guard.insert(key) {
        tracing::warn!(
            backend = backend.label(),
            %model,
            "pricing: UNMETERABLE call — the provider reported neither a charge nor any \
             token usage, so kata cannot say what this cost. It contributes NOTHING to \
             the run's cost (it is NOT $0), the running total is a LOWER BOUND, and a \
             HARD cost policy (`cost_bound` / `cost_budget(\"halt\", ..)`) on this run \
             HALTS rather than continue against a ceiling it cannot measure. A \
             `[[pricing.models]]` row cannot price a call that reported no usage. \
             Recourse: use a backend that reports token usage."
        );
    }
}

fn warn_stale_price_table_once(as_of: &str) {
    let age = months_since(as_of, chrono::Utc::now());
    if age < PRICE_TABLE_STALE_AFTER_MONTHS {
        return;
    }
    let warned = STALE_TABLE_WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let owned_as_of: &'static str = if as_of == PRICE_TABLE_AS_OF {
        PRICE_TABLE_AS_OF
    } else {
        "custom"
    };
    if !warned
        .lock()
        .expect("pricing stale warn-once lock poisoned")
        .insert(owned_as_of)
    {
        return;
    }
    tracing::warn!(
        price_table_as_of = as_of,
        age_months = age,
        stale_after_months = PRICE_TABLE_STALE_AFTER_MONTHS,
        "pricing: the built-in PRICE_TABLE list prices are {age} months old. Every \
         estimate derived from it reports `rates_as_of` so the staleness is visible on \
         the ExecutionRecord, but a cost bound evaluated against stale rates trips early \
         or late. Recourse: `[[pricing.models]]` overrides in kata.toml (no rebuild), or \
         refresh `pricing::PRICE_TABLE` and bump the rows' date."
    );
}

/// Test-only re-exports of items that are not part of the public `pricing` API
/// needed by integration tests in `crates/worker/tests/pricing_tests.rs`.
#[doc(hidden)]
pub mod testing {
    pub use super::{UNKNOWN_WARNED, UNMETERED_WARNED};
}

#[cfg(test)]
mod as_of_tests {
    use super::{
        PRICE_TABLE_AS_OF, PRICE_TABLE_STALE_AFTER_MONTHS, parse_year_month, price_table_age_months,
    };
    use chrono::TimeZone;

    fn at(year: i32, month: u32) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(year, month, 1, 0, 0, 0)
            .single()
            .expect("valid date")
    }

    #[test]
    fn age_is_whole_months_from_the_table_date() {
        assert_eq!(parse_year_month(PRICE_TABLE_AS_OF), Some((2026, 11)));
        assert_eq!(price_table_age_months(at(2026, 11)), 0);
        assert_eq!(price_table_age_months(at(2027, 2)), 3);
        assert_eq!(price_table_age_months(at(2027, 11)), 12);
    }

    #[test]
    fn a_clock_before_the_table_reads_zero_not_underflow() {
        assert_eq!(price_table_age_months(at(2025, 1)), 0);
        assert_eq!(price_table_age_months(at(2026, 10)), 0);
    }

    #[test]
    fn the_stale_threshold_is_crossable_and_the_boundary_is_exact() {
        assert!(
            (1..=12).contains(&PRICE_TABLE_STALE_AFTER_MONTHS),
            "a price table must be able to go stale within a year of a release; got {PRICE_TABLE_STALE_AFTER_MONTHS}"
        );
        let (year, month) = parse_year_month(PRICE_TABLE_AS_OF).expect("the shipped date parses");
        let months_after = |n: u32| {
            let total = month - 1 + n;
            at(
                year + i32::try_from(total / 12).expect("year fits"),
                total % 12 + 1,
            )
        };
        assert!(
            price_table_age_months(months_after(PRICE_TABLE_STALE_AFTER_MONTHS - 1))
                < PRICE_TABLE_STALE_AFTER_MONTHS,
            "one month before the threshold must NOT be stale"
        );
        assert!(
            price_table_age_months(months_after(PRICE_TABLE_STALE_AFTER_MONTHS))
                >= PRICE_TABLE_STALE_AFTER_MONTHS,
            "exactly at the threshold must be stale"
        );
    }

    #[test]
    fn a_malformed_table_date_does_not_panic() {
        assert_eq!(parse_year_month("not-a-date"), None);
        assert_eq!(parse_year_month("2026"), None);
        assert_eq!(parse_year_month("2026-04"), Some((2026, 4)));
    }
}
