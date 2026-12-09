//! Review-loop shared helpers.
//!
//! Pure implementation lives in [`kata_program_ir::loops`]; re-exported here so
//! downstream consumer paths (`kata_program::loops::*`) resolve unchanged.

pub use kata_program_ir::loops::*;

#[cfg(test)]
mod bound_tests {
    use kata_types::bound::Bound;

    use super::{LoopSpend, loop_bounds_trip};

    /// **A loop `cost_bound` trips CLOSED on a member of unknown cost**, whatever the
    /// known total — and only a cost bound: a known-cost member over the limit trips it
    /// as before, an unknown-cost member under no cost bound trips nothing.
    ///
    /// **Would red if:** the loop cost bound compared only the sum of known costs (the
    /// unknown member's `None` leaves a 0 total under the limit).
    #[test]
    fn a_loop_cost_bound_trips_closed_on_a_member_of_unknown_cost() {
        let cost = [Bound::Cost { micro_usd: 500 }];
        let spend = |micro_usd, unknown: Option<&str>| LoopSpend {
            micro_usd,
            cost_unknown: unknown.map(str::to_owned),
            ..LoopSpend::default()
        };
        assert_eq!(loop_bounds_trip(&cost, &spend(500, None), None, 0), None);
        assert_eq!(
            loop_bounds_trip(&cost, &spend(501, None), None, 0).as_deref(),
            Some("loop cost bound exceeded: 501 > 500 micro-USD")
        );
        assert_eq!(
            loop_bounds_trip(&cost, &spend(0, Some("w")), None, 0).as_deref(),
            Some(
                "loop cost bound unenforceable: member \"w\" recorded no measurable cost \
                 (metering_unavailable)"
            )
        );
        assert_eq!(
            loop_bounds_trip(
                &[Bound::Tokens { tokens: 100 }],
                &spend(0, Some("w")),
                None,
                0
            ),
            None,
            "a member of unknown COST trips only a cost bound"
        );
    }
}
