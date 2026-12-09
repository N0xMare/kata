//! Pure sans-IO 5-field UTC cron parser and next-fire-time evaluator.
//!
//! Adapted from `crates/api/src/webhooks/cron.rs` and
//! `crates/program/src/schedule/cron.rs` with zero ambient clock reads, zero
//! `unsafe`, and full `wasm32-wasip1` compatibility. Every evaluation takes an
//! explicit `now_ms: u64` / `after_ms: u64`.
//!
//! # Grammar
//!
//! Standard 5-field UTC expression: `min hour dom month dow`.
//! Each field accepts `*`, `N`, `A-B`, `*/S`, `A-B/S`, or a comma-separated
//! list of those.
//! - `min`: `0..=59`
//! - `hour`: `0..=23`
//! - `dom` (day of month): `1..=31`
//! - `month`: `1..=12`
//! - `dow` (day of week): `0..=7`, where both `0` and `7` denote Sunday
//!   (`1` = Monday .. `6` = Saturday). Ranges such as `5-7` (Fri-Sun) are
//!   accepted and folded into `0..=6`.
//!
//! When BOTH `dom` and `dow` are restricted (neither is bare `*`), a date
//! matches if EITHER matches (Vixie-cron OR semantics). When only one or
//! neither is restricted, both must match (AND semantics).

use thiserror::Error;

/// Milliseconds per UTC minute.
pub const MINUTE_MS: u64 = 60_000;

/// Minutes per UTC day.
const MINUTES_PER_DAY: u64 = 24 * 60;

/// Upper-bound search horizon in UTC days: 8 leap-safe years (`8 * 366 = 2928`
/// days), covering even non-leap century gaps such as `2096-02-29 -> 2104-02-29`.
const MAX_SEARCH_DAYS: u64 = 8 * 366;

/// Typed fail-closed error returned by [`CronSchedule`] parsing and evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CronError {
    /// Expression syntax, range, step, or calendar satisfiability is invalid.
    #[error("invalid cron expression: {0}")]
    InvalidExpression(String),
    /// Expression matches no UTC instant within the search horizon.
    #[error("cron expression matches no instant within {MAX_SEARCH_DAYS} days")]
    NoMatchingInstant,
    /// Input or computed millisecond timestamp overflows `u64` / calendar bounds.
    #[error("cron timestamp out of range")]
    TimestampOverflow,
}

/// A parsed 5-field UTC cron schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronSchedule {
    minute: FieldSet,
    hour: FieldSet,
    day_of_month: FieldSet,
    month: FieldSet,
    day_of_week: FieldSet,
    /// `true` iff BOTH `dom` and `dow` were restricted (Vixie-cron OR rule).
    dom_and_dow_restricted: bool,
}

/// Allowed values of one cron field over `[min, min + allowed.len() - 1]`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FieldSet {
    allowed: Vec<bool>,
    min: u32,
    /// `true` iff the field was authored as bare `*` (unrestricted).
    wildcard: bool,
}

impl FieldSet {
    fn contains(&self, value: u32) -> bool {
        value
            .checked_sub(self.min)
            .and_then(|idx| self.allowed.get(idx as usize).copied())
            .unwrap_or(false)
    }
}

/// Maximum cron expression length accepted before parsing (prevents unbounded splitting).
pub const MAX_CRON_EXPR_BYTES: usize = 256;

impl CronSchedule {
    /// Parse and validate a 5-field UTC cron expression fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`CronError::InvalidExpression`] if the expression exceeds
    /// [`MAX_CRON_EXPR_BYTES`], does not have
    /// exactly 5 whitespace-separated fields, contains any malformed/out-of-range
    /// token, or specifies an impossible calendar date (e.g., February 30).
    pub fn parse(expr: &str) -> Result<Self, CronError> {
        if expr.len() > MAX_CRON_EXPR_BYTES {
            return Err(CronError::InvalidExpression(format!(
                "cron expression exceeds maximum length of {MAX_CRON_EXPR_BYTES} bytes"
            )));
        }
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CronError::InvalidExpression(format!(
                "must have exactly 5 fields (min hour dom month dow); got {} in {expr:?}",
                fields.len()
            )));
        }

        let minute = parse_field(fields[0], 0, 59, 59, "minute")?;
        let hour = parse_field(fields[1], 0, 23, 23, "hour")?;
        let day_of_month = parse_field(fields[2], 1, 31, 31, "day-of-month")?;
        let month = parse_field(fields[3], 1, 12, 12, "month")?;
        let day_of_week = parse_dow(fields[4])?;
        let dom_and_dow_restricted = !day_of_month.wildcard && !day_of_week.wildcard;

        // If `dow` is unrestricted (`*`), `dom` MUST match a real calendar day
        // in at least one selected month (refuses e.g. `0 0 30 2 *`, `0 0 31 4 *`).
        if day_of_week.wildcard && !has_possible_calendar_date(&month, &day_of_month) {
            return Err(CronError::InvalidExpression(format!(
                "impossible calendar date in {expr:?}"
            )));
        }

        Ok(Self {
            minute,
            hour,
            day_of_month,
            month,
            day_of_week,
            dom_and_dow_restricted,
        })
    }

    /// Whether the UTC calendar day of `cal` matches this schedule's `month`,
    /// `dom`, and `dow` constraints.
    fn matches_date(&self, cal: &Civil) -> bool {
        if !self.month.contains(cal.month) {
            return false;
        }
        let day_matches = self.day_of_month.contains(cal.day);
        let weekday_matches = self.day_of_week.contains(cal.weekday);
        if self.dom_and_dow_restricted {
            day_matches || weekday_matches
        } else {
            day_matches && weekday_matches
        }
    }

    /// Whether the UTC minute containing `instant_ms` matches this schedule.
    #[must_use]
    pub fn matches_ms(&self, instant_ms: u64) -> bool {
        let cal = Civil::from_unix_minute(instant_ms / MINUTE_MS);
        self.matches_date(&cal) && self.hour.contains(cal.hour) && self.minute.contains(cal.minute)
    }

    /// The first matching UTC minute start (in Unix ms) STRICTLY after `after_ms`.
    ///
    /// Advances by whole days when date constraints do not match and by whole
    /// hours when hour constraints do not match, keeping even multi-year leap
    /// day searches (`0 0 29 2 *`) fast in native and WASM builds.
    ///
    /// # Errors
    ///
    /// Returns [`CronError::TimestampOverflow`] if `after_ms` is near `u64::MAX`
    /// or [`CronError::NoMatchingInstant`] if no instant matches within
    /// [`MAX_SEARCH_DAYS`].
    pub fn next_after(&self, after_ms: u64) -> Result<u64, CronError> {
        let start_minute = (after_ms / MINUTE_MS)
            .checked_add(1)
            .ok_or(CronError::TimestampOverflow)?;
        let max_minute = start_minute.saturating_add(MAX_SEARCH_DAYS * MINUTES_PER_DAY);

        let mut minute_index = start_minute;
        while minute_index < max_minute {
            let cal = Civil::from_unix_minute(minute_index);
            if !self.matches_date(&cal) {
                let next_day = (minute_index / MINUTES_PER_DAY)
                    .checked_add(1)
                    .and_then(|d| d.checked_mul(MINUTES_PER_DAY))
                    .ok_or(CronError::TimestampOverflow)?;
                minute_index = next_day;
                continue;
            }
            if !self.hour.contains(cal.hour) {
                let next_hour = (minute_index / 60)
                    .checked_add(1)
                    .and_then(|h| h.checked_mul(60))
                    .ok_or(CronError::TimestampOverflow)?;
                minute_index = next_hour;
                continue;
            }
            if !self.minute.contains(cal.minute) {
                minute_index = minute_index
                    .checked_add(1)
                    .ok_or(CronError::TimestampOverflow)?;
                continue;
            }
            return minute_index
                .checked_mul(MINUTE_MS)
                .ok_or(CronError::TimestampOverflow);
        }

        Err(CronError::NoMatchingInstant)
    }

    /// The slot due at `now_ms`: the start of the UTC minute containing
    /// `now_ms`, when that minute matches this schedule.
    #[must_use]
    pub fn due_slot(&self, now_ms: u64) -> Option<u64> {
        let minute_index = now_ms / MINUTE_MS;
        let cal = Civil::from_unix_minute(minute_index);
        (self.matches_date(&cal)
            && self.hour.contains(cal.hour)
            && self.minute.contains(cal.minute))
        .then_some(minute_index * MINUTE_MS)
    }
}

/// Convenience helper: parse `expr` and return the first matching UTC minute
/// strictly after `now_ms`.
///
/// # Errors
///
/// Returns [`CronError`] if `expr` is invalid or has no match in horizon.
pub fn next_fire_after_ms(expr: &str, now_ms: u64) -> Result<u64, CronError> {
    CronSchedule::parse(expr)?.next_after(now_ms)
}

/// The slot due at `now_ms`: start of the UTC minute containing `now_ms` when
/// it matches `schedule`.
#[must_use]
pub fn due_slot(schedule: &CronSchedule, now_ms: u64) -> Option<u64> {
    schedule.due_slot(now_ms)
}

/// Canonical UTC minute label (`YYYY-MM-DDTHH:MMZ`) for `minute_ms`.
#[must_use]
pub fn slot_label(minute_ms: u64) -> String {
    let cal = Civil::from_unix_minute(minute_ms / MINUTE_MS);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}Z",
        cal.year, cal.month, cal.day, cal.hour, cal.minute
    )
}

/// Canonical idempotency ledger key (`cron:<trigger_id>:<YYYY-MM-DDTHH:MMZ>`)
/// claimed in `webhook_deliveries` before admitting a scheduled execution.
#[must_use]
pub fn slot_key(trigger_id: &str, minute_ms: u64) -> String {
    format!("cron:{trigger_id}:{}", slot_label(minute_ms))
}

fn max_days_in_month(month: u32) -> u32 {
    match month {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn has_possible_calendar_date(month: &FieldSet, dom: &FieldSet) -> bool {
    for m in 1..=12 {
        if !month.contains(m) {
            continue;
        }
        let max_day = max_days_in_month(m);
        if (1..=max_day).any(|d| dom.contains(d)) {
            return true;
        }
    }
    false
}

/// Parse one numeric cron field over `[min, max]`, with bare `*` spanning
/// `[min, wildcard_max]`.
fn parse_field(
    field: &str,
    min: u32,
    max: u32,
    wildcard_max: u32,
    label: &str,
) -> Result<FieldSet, CronError> {
    let width = (max - min + 1) as usize;
    let mut allowed = vec![false; width];
    let wildcard = field == "*";

    for part in field.split(',') {
        if part.is_empty() {
            return Err(CronError::InvalidExpression(format!(
                "cron {label} field has empty list element in {field:?}"
            )));
        }

        let (range_spec, step, has_step) = match part.split_once('/') {
            Some((range, raw_step)) => {
                let step = parse_strict_u32(raw_step).ok_or_else(|| {
                    CronError::InvalidExpression(format!(
                        "cron {label} field: bad step in {part:?}"
                    ))
                })?;
                if step == 0 {
                    return Err(CronError::InvalidExpression(format!(
                        "cron {label} field: step must be > 0 in {part:?}"
                    )));
                }
                (range, step, true)
            }
            None => (part, 1, false),
        };

        let (lo, hi) = if range_spec == "*" {
            (min, wildcard_max)
        } else if let Some((raw_a, raw_b)) = range_spec.split_once('-') {
            let a = parse_num(raw_a, min, max, label)?;
            let b = parse_num(raw_b, min, max, label)?;
            if a > b {
                return Err(CronError::InvalidExpression(format!(
                    "cron {label} field: inverted range {range_spec:?}"
                )));
            }
            (a, b)
        } else {
            if has_step {
                return Err(CronError::InvalidExpression(format!(
                    "cron {label} field: step requires '*' or 'A-B' range in {part:?}"
                )));
            }
            let v = parse_num(range_spec, min, max, label)?;
            (v, v)
        };

        let mut value = lo;
        while value <= hi {
            allowed[(value - min) as usize] = true;
            let Some(next) = value.checked_add(step) else {
                break;
            };
            value = next;
        }
    }

    if !allowed.iter().any(|&b| b) {
        return Err(CronError::InvalidExpression(format!(
            "cron {label} field {field:?} selects no values"
        )));
    }

    Ok(FieldSet {
        allowed,
        min,
        wildcard,
    })
}

/// Parse day-of-week (`0..=7`, folding `7` -> `0` Sunday) while keeping bare
/// `*` over `0..=6`.
fn parse_dow(field: &str) -> Result<FieldSet, CronError> {
    let mut set = parse_field(field, 0, 7, 6, "day-of-week")?;
    if set.allowed[7] {
        set.allowed[0] = true;
    }
    set.allowed.truncate(7);
    Ok(set)
}

fn parse_strict_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_num(s: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
    let v = parse_strict_u32(s).ok_or_else(|| {
        CronError::InvalidExpression(format!("cron {label} field: bad number {s:?}"))
    })?;
    if v < min || v > max {
        return Err(CronError::InvalidExpression(format!(
            "cron {label} field: {v} out of range {min}..={max}"
        )));
    }
    Ok(v)
}

/// A UTC calendar instant derived from a Unix-minute count using Howard
/// Hinnant's `civil_from_days` algorithm (zero timezone DB or `chrono` clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Civil {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    /// `0 == Sunday .. 6 == Saturday`.
    weekday: u32,
}

impl Civil {
    fn from_unix_minute(unix_minute: u64) -> Self {
        let total_minutes = i64::try_from(unix_minute).unwrap_or(i64::MAX);
        let minute = total_minutes.rem_euclid(60);
        let total_hours = total_minutes.div_euclid(60);
        let hour = total_hours.rem_euclid(24);
        let days = total_hours.div_euclid(24);

        // 1970-01-01 was a Thursday (== 4 with 0 = Sunday).
        let weekday = (days.rem_euclid(7) + 4).rem_euclid(7);

        // Howard Hinnant's civil_from_days algorithm.
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = y + i64::from(month <= 2);

        let narrow = |v: i64| u32::try_from(v).unwrap_or(0);
        Self {
            year,
            month: narrow(month),
            day: narrow(day),
            hour: narrow(hour),
            minute: narrow(minute),
            weekday: narrow(weekday),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Datelike as _, Timelike as _, Utc};

    use super::*;

    fn ms(rfc3339: &str) -> u64 {
        let dt = DateTime::parse_from_rfc3339(rfc3339)
            .expect("valid RFC3339 test timestamp")
            .with_timezone(&Utc);
        u64::try_from(dt.timestamp_millis()).expect("non-negative ms")
    }

    #[test]
    fn civil_matches_chrono_across_epoch_leap_and_century_dates() {
        for ts in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T23:59:00Z",
            "2024-02-29T12:34:00Z",
            "2026-12-08T02:00:00Z",
            "2099-12-31T23:59:00Z",
            "2100-03-01T00:00:00Z",
            "2104-02-29T00:00:00Z",
        ] {
            let dt = DateTime::parse_from_rfc3339(ts)
                .unwrap()
                .with_timezone(&Utc);
            let unix_min = u64::try_from(dt.timestamp_millis()).unwrap() / MINUTE_MS;
            let c = Civil::from_unix_minute(unix_min);
            assert_eq!(c.year, i64::from(dt.year()), "year mismatch for {ts}");
            assert_eq!(c.month, dt.month(), "month mismatch for {ts}");
            assert_eq!(c.day, dt.day(), "day mismatch for {ts}");
            assert_eq!(c.hour, dt.hour(), "hour mismatch for {ts}");
            assert_eq!(c.minute, dt.minute(), "minute mismatch for {ts}");
            assert_eq!(
                c.weekday,
                dt.weekday().num_days_from_sunday(),
                "weekday mismatch for {ts}"
            );
        }
    }

    #[test]
    fn wildcard_every_minute_is_strictly_after() {
        let sched = CronSchedule::parse("* * * * *").unwrap();
        assert_eq!(
            sched.next_after(ms("2026-12-08T02:00:00Z")).unwrap(),
            ms("2026-12-08T02:01:00Z")
        );
        assert_eq!(
            sched.next_after(ms("2026-12-08T02:00:59.999Z")).unwrap(),
            ms("2026-12-08T02:01:00Z")
        );
        assert_eq!(
            sched.next_after(ms("2026-12-08T01:59:59.999Z")).unwrap(),
            ms("2026-12-08T02:00:00Z")
        );
    }

    #[test]
    fn steps_ranges_and_lists_evaluate_precisely() {
        let every_15 = CronSchedule::parse("*/15 9-17 * * 1-5").unwrap();
        // 2026-12-11 is Friday; 17:50 -> Monday 2026-12-14 09:00 UTC.
        assert_eq!(
            every_15.next_after(ms("2026-12-11T17:50:00Z")).unwrap(),
            ms("2026-12-14T09:00:00Z")
        );
        assert_eq!(
            every_15.next_after(ms("2026-12-14T09:00:00Z")).unwrap(),
            ms("2026-12-14T09:15:00Z")
        );

        let range_step = CronSchedule::parse("5-35/10 8,20 * 1,6,12 *").unwrap();
        assert_eq!(
            range_step.next_after(ms("2026-01-01T08:15:00Z")).unwrap(),
            ms("2026-01-01T08:25:00Z")
        );
        assert_eq!(
            range_step.next_after(ms("2026-01-01T08:35:00Z")).unwrap(),
            ms("2026-01-01T20:05:00Z")
        );
        assert_eq!(
            range_step.next_after(ms("2026-01-31T20:35:00Z")).unwrap(),
            ms("2026-06-01T08:05:00Z")
        );
    }

    #[test]
    fn sunday_seven_alias_and_weekend_ranges() {
        let sun_zero = CronSchedule::parse("0 0 * * 0").unwrap();
        let sun_seven = CronSchedule::parse("0 0 * * 7").unwrap();
        assert_eq!(sun_zero, sun_seven);
        // 2026-12-12 is Saturday -> next Sunday is 2026-12-13.
        assert_eq!(
            sun_seven.next_after(ms("2026-12-12T12:00:00Z")).unwrap(),
            ms("2026-12-13T00:00:00Z")
        );

        let fri_to_sun = CronSchedule::parse("0 12 * * 5-7").unwrap();
        // Thu 2026-12-10 -> Fri 11 -> Sat 12 -> Sun 13 -> Fri 18.
        let t1 = fri_to_sun.next_after(ms("2026-12-10T12:00:00Z")).unwrap();
        assert_eq!(t1, ms("2026-12-11T12:00:00Z"));
        let t2 = fri_to_sun.next_after(t1).unwrap();
        assert_eq!(t2, ms("2026-12-12T12:00:00Z"));
        let t3 = fri_to_sun.next_after(t2).unwrap();
        assert_eq!(t3, ms("2026-12-13T12:00:00Z"));
        let t4 = fri_to_sun.next_after(t3).unwrap();
        assert_eq!(t4, ms("2026-12-18T12:00:00Z"));
    }

    #[test]
    fn dom_and_dow_vixie_or_semantics() {
        // Restricted DOM (15) AND restricted DOW (Monday=1) -> fires on the 15th
        // OR on any Monday (not only Mondays that fall on the 15th).
        let sched = CronSchedule::parse("0 0 15 * 1").unwrap();
        // 2026-12-14 is Monday; 2026-12-15 is Tuesday.
        let first = sched.next_after(ms("2026-12-13T00:00:00Z")).unwrap();
        assert_eq!(first, ms("2026-12-14T00:00:00Z"));
        let second = sched.next_after(first).unwrap();
        assert_eq!(second, ms("2026-12-15T00:00:00Z"));
        let third = sched.next_after(second).unwrap();
        assert_eq!(third, ms("2026-12-21T00:00:00Z"));

        // When only DOM is restricted (`dow == *`), fires ONLY on that DOM.
        let dom_only = CronSchedule::parse("0 0 15 * *").unwrap();
        assert_eq!(
            dom_only.next_after(ms("2026-12-13T00:00:00Z")).unwrap(),
            ms("2026-12-15T00:00:00Z")
        );
        assert_eq!(
            dom_only.next_after(ms("2026-12-15T00:00:00Z")).unwrap(),
            ms("2027-01-15T00:00:00Z")
        );
    }

    #[test]
    fn leap_year_feb_29_handles_4_year_and_century_8_year_gaps() {
        let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
        // Immediate leap year: 2024-02-28 -> 2024-02-29.
        assert_eq!(
            feb29.next_after(ms("2024-02-28T23:59:00Z")).unwrap(),
            ms("2024-02-29T00:00:00Z")
        );
        // Cross 4-year gap: 2024-02-29 -> 2028-02-29.
        assert_eq!(
            feb29.next_after(ms("2024-02-29T00:00:00Z")).unwrap(),
            ms("2028-02-29T00:00:00Z")
        );
        // Cross non-leap century (2100 is NOT a leap year): 2096-02-29 -> 2104-02-29.
        assert_eq!(
            feb29.next_after(ms("2096-02-29T00:00:00Z")).unwrap(),
            ms("2104-02-29T00:00:00Z")
        );
    }

    #[test]
    fn due_slot_and_slot_key_match_utc_minute() {
        let nightly = CronSchedule::parse("0 2 * * *").unwrap();
        assert_eq!(
            due_slot(&nightly, ms("2026-12-08T02:00:41Z")),
            Some(ms("2026-12-08T02:00:00Z"))
        );
        assert_eq!(due_slot(&nightly, ms("2026-12-08T02:01:00Z")), None);
        assert_eq!(due_slot(&nightly, ms("2026-12-08T01:59:59Z")), None);
        assert_eq!(
            slot_key("nightly", ms("2026-12-08T02:00:00Z")),
            "cron:nightly:2026-12-08T02:00Z"
        );
        // Epoch minute 0 works without underflow.
        let every_min = CronSchedule::parse("* * * * *").unwrap();
        assert_eq!(due_slot(&every_min, 12_345), Some(0));
        assert_eq!(slot_label(0), "1970-01-01T00:00Z");

        assert_eq!(
            next_fire_after_ms("0 2 * * *", ms("2026-12-08T02:00:00Z")).unwrap(),
            ms("2026-12-09T02:00:00Z")
        );
    }

    #[test]
    fn invalid_expressions_are_refused_fail_closed() {
        for bad in [
            "",
            "   ",
            "0 2 * *",           // too few fields
            "0 2 * * * *",       // too many fields (6-field)
            "60 * * * *",        // minute out of range
            "* 24 * * *",        // hour out of range
            "* * 0 * *",         // dom below 1
            "* * 32 * *",        // dom above 31
            "* * * 0 *",         // month below 1
            "* * * 13 *",        // month above 12
            "* * * * 8",         // dow above 7
            "*/0 * * * *",       // zero step
            "*/-5 * * * *",      // negative step
            "*/+5 * * * *",      // plus sign in step
            "+1 * * * *",        // plus sign in number
            "10-5 * * * *",      // inverted range
            "5/15 * * * *",      // bare number with step
            "*/5/2 * * * *",     // double slash
            "1,,2 * * * *",      // empty list item
            ",1 * * * *",        // leading comma
            "1, * * * *",        // trailing comma
            "1-2-3 * * * *",     // malformed range
            "0 0 * * MON",       // named weekday unsupported
            "0 0 30 2 *",        // impossible calendar date (Feb 30)
            "0 0 31 2 *",        // impossible calendar date (Feb 31)
            "0 0 31 4,6,9,11 *", // impossible calendar date (31st of 30-day months)
            "@daily",            // macro unsupported
        ] {
            assert!(
                CronSchedule::parse(bad).is_err(),
                "expected invalid cron expression to be refused: {bad:?}"
            );
        }

        // Timestamp overflow refused cleanly.
        let sched = CronSchedule::parse("* * * * *").unwrap();
        assert_eq!(
            sched.next_after(u64::MAX),
            Err(CronError::TimestampOverflow)
        );
    }
}
