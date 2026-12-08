//! The cron bridge: 5-field UTC cron triggers feeding the delivery ledger.
//!
//! The expression grammar and evaluator are the engine's own
//! [`kata_program::schedule::CronSchedule`] (the one `schedule(cron=..)` packs
//! use): `min hour dom month dow` in UTC, each field `*`, `N`, `A-B`, `*/S`,
//! `A-B/S` or a comma list of those.
//!
//! # At most one admission per slot
//!
//! A slot is one matching UTC minute. Its ledger key is
//! `cron:<trigger_id>:<YYYY-MM-DDTHH:MMZ>` ([`slot_key`]), claimed in the SAME
//! `webhook_deliveries` table a GitHub delivery claims in, before admission. A
//! sweep that runs twice in a minute — two ticks, or a control restart — finds
//! the claim and admits nothing. A minute that elapses with no sweep inside it
//! (the main was down) is skipped, never caught up: the missed-fire posture is
//! `MissedPolicy::Skip`'s.

use chrono::{DateTime, TimeZone, Utc};
use kata_program::schedule::CronSchedule;

const MINUTE_MS: u64 = 60_000;

/// The first matching minute strictly after `after`.
///
/// # Errors
///
/// Returns a message when the expression matches no minute within a year.
pub fn next_fire_after(
    schedule: &CronSchedule,
    after: DateTime<Utc>,
) -> Result<DateTime<Utc>, String> {
    let after_ms = u64::try_from(after.timestamp_millis()).unwrap_or(0);
    let next_ms = schedule.next_after(after_ms).map_err(|e| e.to_string())?;
    let next_ms = i64::try_from(next_ms).map_err(|e| e.to_string())?;
    Utc.timestamp_millis_opt(next_ms)
        .single()
        .ok_or_else(|| format!("cron instant {next_ms} is out of range"))
}

/// The slot due at `now_ms`: the start of the minute containing `now_ms`, when
/// that minute matches `schedule`.
#[must_use]
pub fn due_slot(schedule: &CronSchedule, now_ms: u64) -> Option<u64> {
    let minute_start = now_ms - now_ms % MINUTE_MS;
    // `next_after` is strictly-after, so ask from one millisecond before.
    let candidate = schedule.next_after(minute_start.checked_sub(1)?).ok()?;
    (candidate == minute_start).then_some(minute_start)
}

/// The ledger key of `trigger_id`'s slot at `minute_ms`.
#[must_use]
pub fn slot_key(trigger_id: &str, minute_ms: u64) -> String {
    format!("cron:{trigger_id}:{}", slot_label(minute_ms))
}

/// `YYYY-MM-DDTHH:MMZ` for a minute instant.
#[must_use]
pub fn slot_label(minute_ms: u64) -> String {
    i64::try_from(minute_ms)
        .ok()
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
        .map_or_else(
            || minute_ms.to_string(),
            |at| at.format("%Y-%m-%dT%H:%MZ").to_string(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn ms(s: &str) -> u64 {
        u64::try_from(at(s).timestamp_millis()).unwrap()
    }

    #[test]
    fn next_fire_after_is_strict_and_utc() {
        let nightly = CronSchedule::parse("0 2 * * *").unwrap();
        assert_eq!(
            next_fire_after(&nightly, at("2026-12-08T01:59:59Z")).unwrap(),
            at("2026-12-08T02:00:00Z")
        );
        assert_eq!(
            next_fire_after(&nightly, at("2026-12-08T02:00:00Z")).unwrap(),
            at("2026-12-09T02:00:00Z")
        );
        let every_15 = CronSchedule::parse("*/15 9-17 * * 1-5").unwrap();
        // 2026-12-12 is a Saturday: the next fire is Monday 09:00.
        assert_eq!(
            next_fire_after(&every_15, at("2026-12-11T17:50:00Z")).unwrap(),
            at("2026-12-14T09:00:00Z")
        );
        let list = CronSchedule::parse("5,35 * * * *").unwrap();
        assert_eq!(
            next_fire_after(&list, at("2026-12-08T10:06:00Z")).unwrap(),
            at("2026-12-08T10:35:00Z")
        );
    }

    #[test]
    fn due_slot_is_the_matching_minute_containing_now() {
        let nightly = CronSchedule::parse("0 2 * * *").unwrap();
        assert_eq!(
            due_slot(&nightly, ms("2026-12-08T02:00:41Z")),
            Some(ms("2026-12-08T02:00:00Z"))
        );
        assert_eq!(due_slot(&nightly, ms("2026-12-08T02:01:00Z")), None);
        assert_eq!(due_slot(&nightly, ms("2026-12-08T01:59:59Z")), None);
    }

    #[test]
    fn slot_key_names_the_utc_minute() {
        assert_eq!(
            slot_key("nightly", ms("2026-12-08T02:00:00Z")),
            "cron:nightly:2026-12-08T02:00Z"
        );
    }
}
