//! The processes this toolhost started, as `/proc` states them: finding every
//! descendant, killing exactly those, and reaping.
//!
//! # Why a `/proc` walk and not each session's process group
//!
//! A session's process group misses a descendant that left it (`setsid`, a
//! daemonizing double fork). A descendant never leaves the process TREE, though:
//! an orphan is re-parented to the nearest child subreaper, which this process
//! is, and as a pid namespace's init every other process in the namespace
//! descends from it. So the set [`kill_descendants`] kills is "every process whose
//! parent chain reaches this one" (optionally excluding one named subtree such
//! as `kata-harness` and its Code Mode children during a harness-originated
//! `KillAll`), read from `/proc/<pid>/stat`. A process forked between the
//! listing and the kill is a descendant the next pass finds; a killed process
//! cannot fork, so the passes converge.
//!
//! Each kill goes through a pidfd opened on the listed pid and is sent only when
//! the process behind that pidfd still has the start time the listing read, so a
//! pid recycled between the two reads is never signalled. Inside the capsule
//! every process is a descendant anyway; outside it (the host-free tests) this is
//! what keeps a walk of the host's `/proc` from touching anything else.

use std::collections::HashMap;

use rustix::process::{Pid, PidfdFlags, Signal, WaitOptions, WaitStatus};

/// One process as its `/proc/<pid>/stat` states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    pid: i32,
    parent: i32,
    /// Field 22, `starttime`: clock ticks after boot. With the pid it names one
    /// process for the life of the system.
    start: u64,
}

/// Refuse a `/proc` that is not this process's own pid namespace's: a `KillAll`
/// reads its victims from it, and a `/proc` of another namespace (or none) would
/// let it answer `Done` with every tool process still running.
pub(crate) fn proc_is_own() -> Result<(), String> {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let link = std::fs::read_link("/proc/self").map_err(|error| {
        format!("/proc/self cannot be read ({error}), so KillAll could not see the capsule")
    })?;
    match link.to_str().and_then(|name| name.parse::<i32>().ok()) {
        Some(pid) if pid == me => Ok(()),
        _ => Err(format!(
            "/proc/self names {} but this process is pid {me}: /proc is not this pid \
             namespace's, so KillAll could not see the capsule",
            link.display()
        )),
    }
}

/// `pid`'s parent and start time, read from `/proc/<pid>/stat`.
///
/// The command name (field 2) is parenthesised and may hold any byte, `)`
/// included, so the fields are counted from the LAST `)`.
fn stat(pid: i32) -> Option<(i32, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    // Field 3 (state) is the first after the name; field 4 is the parent and
    // field 22 the start time.
    let parent = fields.nth(1)?.parse().ok()?;
    let start = fields.nth(17)?.parse().ok()?;
    Some((parent, start))
}

/// `pid`'s start time (field 22 of `/proc/<pid>/stat`), which together with
/// `pid` uniquely names one process instance across PID recycling.
pub(crate) fn start_time(pid: i32) -> Option<u64> {
    stat(pid).map(|(_, start)| start)
}

/// Every process `/proc` lists now. A process that vanishes mid-walk is skipped.
fn scan() -> Vec<Entry> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(|entry| {
        let pid = entry.ok()?.file_name().to_str()?.parse::<i32>().ok()?;
        let (parent, start) = stat(pid)?;
        Some(Entry { pid, parent, start })
    })
    .collect()
}

/// Every process in `entries` whose parent chain reaches `ancestor`, zombies
/// included, excluding `exclude_root` (`(pid, starttime)`) and its entire
/// transitive subtree when `exclude_root` is `Some`. Matching both PID and
/// start time ensures a recycled PID is never excluded.
fn descendants_from_entries(
    ancestor: i32,
    entries: Vec<Entry>,
    exclude_root: Option<(i32, u64)>,
) -> Vec<Entry> {
    let mut children: HashMap<i32, Vec<Entry>> = HashMap::new();
    for entry in entries {
        children.entry(entry.parent).or_default().push(entry);
    }
    let mut found = Vec::new();
    let mut frontier = vec![ancestor];
    while let Some(parent) = frontier.pop() {
        if let Some(below) = children.remove(&parent) {
            for entry in below {
                if exclude_root == Some((entry.pid, entry.start)) {
                    continue;
                }
                frontier.push(entry.pid);
                found.push(entry);
            }
        }
    }
    found
}

/// Every process whose parent chain reaches `ancestor`, zombies included,
/// excluding `exclude_root` (`(pid, starttime)`) and its transitive
/// descendants when set.
fn descendants(ancestor: i32, exclude_root: Option<(i32, u64)>) -> Vec<Entry> {
    descendants_from_entries(ancestor, scan(), exclude_root)
}

/// SIGKILL every descendant of this process (excluding `exclude_root`
/// `(pid, starttime)` and all of its transitive descendants when `Some`), and
/// answer their pids (zombies included, so a caller looping until none is
/// listed also waits for each to be reaped).
pub(crate) fn kill_descendants(exclude_root: Option<(i32, u64)>) -> Vec<i32> {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let found = descendants(me, exclude_root);
    for entry in &found {
        kill_exact(*entry);
    }
    found.iter().map(|entry| entry.pid).collect()
}

/// SIGKILL `entry`'s process, and only if the pid still names it.
fn kill_exact(entry: Entry) {
    let Some(pid) = Pid::from_raw(entry.pid) else {
        return;
    };
    let Ok(pidfd) = rustix::process::pidfd_open(pid, PidfdFlags::empty()) else {
        return;
    };
    if stat(entry.pid).is_some_and(|(_, start)| start == entry.start) {
        // ESRCH (it ended in between) is the outcome a kill wants anyway.
        let _ = rustix::process::pidfd_send_signal(&pidfd, Signal::KILL);
    }
}

/// Reap every child that has ended, without waiting: the reaper's pass.
pub(crate) fn reap_children() -> Vec<(i32, WaitStatus)> {
    let mut reaped = Vec::new();
    loop {
        // `wait`, not `waitpid(None, …)`: rustix spells `waitpid(0)` (this
        // process's own group) as `None`, and every session leads a group of
        // its own, so only `wait` (`waitpid(-1)`) reaps them.
        match rustix::process::wait(WaitOptions::NOHANG) {
            Ok(Some((pid, status))) => reaped.push((pid.as_raw_nonzero().get(), status)),
            Err(rustix::io::Errno::INTR) => {}
            // `None`: no child has ended. ECHILD: no child at all. Anything else
            // would be a defect of this call, and a reaper has nothing better to
            // do than stop the pass.
            Ok(None) | Err(_) => return reaped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, descendants_from_entries};

    fn entry(pid: i32, parent: i32) -> Entry {
        Entry {
            pid,
            parent,
            start: u64::try_from(pid).unwrap_or(0),
        }
    }

    #[test]
    fn exclude_root_omits_harness_and_its_entire_subtree_while_keeping_tool_descendants() {
        // Process tree rooted at toolhost (pid 10):
        //   10 (toolhost)
        //   ├── 20 (kata-harness)
        //   │   ├── 21 (code-mode worker)
        //   │   │   └── 22 (grandchild)
        //   │   └── 23 (code-mode worker 2)
        //   ├── 30 (tool session 1)
        //   │   └── 31 (tool child)
        //   └── 40 (double-forked tool orphan reparented to subreaper 10)
        //   99 (unrelated host process, parent 1)
        let entries = vec![
            entry(10, 1),
            entry(20, 10),
            entry(21, 20),
            entry(22, 21),
            entry(23, 20),
            entry(30, 10),
            entry(31, 30),
            entry(40, 10),
            entry(99, 1),
        ];

        // Harness-originated KillAll excludes pid 20 (with matching start time 20)
        // and its transitive subtree.
        let mut scoped: Vec<i32> = descendants_from_entries(10, entries.clone(), Some((20, 20)))
            .into_iter()
            .map(|e| e.pid)
            .collect();
        scoped.sort_unstable();
        assert_eq!(scoped, vec![30, 31, 40]);

        // A recycled pid 20 with a different start time MUST NOT be excluded.
        let mut recycled: Vec<i32> = descendants_from_entries(10, entries.clone(), Some((20, 999)))
            .into_iter()
            .map(|e| e.pid)
            .collect();
        recycled.sort_unstable();
        assert_eq!(recycled, vec![20, 21, 22, 23, 30, 31, 40]);

        // Worker-originated Shutdown excludes nothing: kills harness + subtree + tools + orphans.
        let mut all: Vec<i32> = descendants_from_entries(10, entries, None)
            .into_iter()
            .map(|e| e.pid)
            .collect();
        all.sort_unstable();
        assert_eq!(all, vec![20, 21, 22, 23, 30, 31, 40]);
    }
}
