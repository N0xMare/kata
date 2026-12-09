//! The cron bridge: 5-field UTC cron triggers feeding the delivery ledger.
//!
//! Expression grammar, next-fire evaluation, due-slot matching, and slot keys
//! delegate directly to the shared sans-IO [`kata_control_core::cron`] engine
//! so native `kata-control` and Cloudflare `ControlDO` evaluate identical UTC
//! schedules.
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
pub use kata_control_core::cron::{CronSchedule, due_slot, slot_key, slot_label};

/// The first matching minute strictly after `after`.
///
/// # Errors
///
/// Returns a message when the expression matches no minute within the search horizon.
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
