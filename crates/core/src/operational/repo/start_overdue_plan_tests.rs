use super::transitions::{START_OVERDUE_SLOT_FREED_SQL, START_OVERDUE_UNFINISHED_SIBLINGS_SQL};

/// Both of the start-overdue guard's reads of a worker's started history go through
/// `idx_attempts_worker_started` — asked of SQLite's planner over the very statements
/// the guard prepares, not over a restatement of them.
#[test]
fn the_start_overdue_guard_reads_the_worker_history_through_its_index() {
    let db = super::super::OperationalDb::open_in_memory().unwrap();
    let conn = db.writer.lock();
    // Each read must SEEK on both key columns: the unfinished range by
    // `finished_at_ms IS NULL`, the freed slot by `finished_at_ms > …` walked
    // backwards under `LIMIT 1`. A plan keyed on `worker_id` alone would walk the
    // worker's whole started history, which is the cost this index removes.
    for (sql, seek) in [
        (
            START_OVERDUE_UNFINISHED_SIBLINGS_SQL,
            "SEARCH a USING INDEX idx_attempts_worker_started (worker_id=? AND finished_at_ms=?)",
        ),
        (
            START_OVERDUE_SLOT_FREED_SQL,
            "SEARCH attempts USING INDEX idx_attempts_worker_started (worker_id=? AND finished_at_ms>?)",
        ),
    ] {
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan = statement
            .query_map(["worker-1"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join(" | ");
        println!("{sql}\n  plans as: {plan}");
        assert!(plan.contains(seek), "{sql}\n  plans as: {plan}");
        assert!(
            !plan.contains("SCAN a ")
                && !plan.contains("SCAN attempts")
                && !plan.contains("TEMP B-TREE"),
            "no full scan of the worker's attempts and no sort: {plan}"
        );
    }
}
