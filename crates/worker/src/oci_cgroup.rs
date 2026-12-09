//! The KATA-OWNED cgroup one rootless OCI container's leaf
//! is created beneath, and the attempt-local state root that travels with it.
//!
//! # The defect this module exists to close
//!
//! With `linux.cgroupsPath` unset, **MEASURED on the reference host**, youki
//! 0.7.0 asks the user manager for a
//! transient `youki-<id>.scope` and the container's init lands in
//! `/user.slice/user-1000.slice/user@1000.service/user.slice/youki-<id>.scope` —
//! outside every subtree kata owns. `ProviderSupervisor::contain` sweeps the
//! PROVIDER's cgroup and scores [`TeardownProbe::CgroupPopulation`] over it, so on
//! a stage timeout, a refused handshake or a `SIGKILL`ed provider the container
//! would survive while kata reported `TeardownOutcome::Confirmed` — a verdict over a
//! subtree the stage was never in. The same measurement confirmed the
//! survival directly: `SIGKILL` on the `youki run` client left `youki list`
//! reporting `Running` and the init alive.
//!
//! # What was measured, and the shape it forces
//!
//! All five rows below were taken on the reference host with a throwaway bundle, under
//! `systemd-run --user --scope -p Delegate=yes`, with `linux.resources` asking for
//! `memory.limit == memory.swap == 256 MiB` and `pids.limit == 37`:
//!
//! 1. **`cgroupsPath` unset** — init in `youki-<id>.scope`; `memory.max` and
//!    `pids.max` applied there; a transient scope unit exists.
//! 2. **An ABSOLUTE `cgroupsPath`** (`<delegated scope>/<parent>/leaf`) — the init
//!    lands at EXACTLY that path, no scope unit is created, and `memory.max` and
//!    `pids.max` are applied to the leaf. This is the row this module builds on.
//! 3. **A RELATIVE `cgroupsPath`** (`<parent>/leaf`) — no container at all: youki
//!    routes a non-absolute path to its systemd manager and refuses with
//!    *"failed to destructure cgroups path: cgroups path is malformed"*.
//! 4. **A systemd triple** (`kata-x.slice:kata:leaf`, with `--systemd-cgroup`) —
//!    the init lands under `user@1000.service/kata.slice/…`, outside kata's parent.
//!    `--systemd-cgroup` is a NO-OP for row 2: the manager is chosen by the path's
//!    shape, and an absolute path lands at that path with or without the flag.
//! 5. **A leaf whose ANCESTOR holds a process** — no container: `EOPNOTSUPP`
//!    writing the init's pid to the leaf's `cgroup.procs`. This is cgroup v2's
//!    no-internal-processes rule, and it is why
//!    [`crate::provider_supervisor::outer_cgroup_bounds`] now plans a PROCESS-FREE
//!    sweep root with the provider itself in a child: with the provider a member of
//!    the swept cgroup, no usable leaf can exist beneath it at all.
//!
//! So the shape is three levels, and each one is there because a measurement said
//! so:
//!
//! ```text
//! <delegation usable_parent>/
//!   kata.provider.<name>.<pid>/          sweep root — kata creates it, no processes
//!     provider/                          the provider process (CgroupPlan)
//!     kata.oci.<container_id>/           THIS module: knobs, controllers enabled
//!       container/                       youki's own leaf (linux.cgroupsPath)
//! ```
//!
//! `cgroup.kill` on the sweep root reaches the container's init, and
//! `live_cgroup_members` recurses, so the sweep and the probe need nothing
//! container-specific — the placement is what makes them reach it. Measured on the same host:
//! after `SIGKILL` on the runtime client the init was alive, and one write of `1` to
//! the sweep root's `cgroup.kill` left the whole subtree empty.
//!
//! [`TeardownProbe::CgroupPopulation`]: kata_agent::resource_bounds::TeardownProbe::CgroupPopulation
//! [`TeardownOutcome::Confirmed`]: kata_agent::resource_bounds::TeardownOutcome::Confirmed

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use kata_types::{KataError, KataResult, execution_contract::CapsuleBudgets};
use parking_lot::Mutex;

use crate::sandbox_bounds::{
    CGROUP_ROOT, CgroupController, CgroupDelegation, SWAP_MAX_KNOB, capsule_cgroup_knobs,
    capsule_subtree_controllers,
};

/// The basename of the cgroup youki creates for the container itself.
///
/// Kata names it rather than letting the runtime choose, because the name is half
/// of `linux.cgroupsPath` and a plan whose leaf path kata cannot predict is a plan
/// whose placement kata cannot assert from the host.
pub const CONTAINER_LEAF: &str = "container";

/// The prefix of the per-container parent kata owns. `kata.oci.` distinguishes it
/// from the `provider` sibling and from the per-stage `kata.stage-*` cgroups at a glance
/// in `systemd-cgls`, which is the only place an operator meets all three.
const PARENT_PREFIX: &str = "kata.oci.";

/// Where kata put one container: the parent cgroup kata owns, and the worker-local
/// directory the provider writes the bundle and the runtime state tree beneath.
///
/// **PURE.** It validates and derives; it creates nothing and reads no directory.
/// Establishing the cgroup is [`OciParentCgroup`]'s job, and the split is the one
/// `sandbox_bounds` already draws between measuring a host and describing a plan: a
/// constructor that also created directories could not be called by the golden
/// test, and a golden that could not name a containment would pin a `config.json`
/// with no placement in it.
///
/// # Both fields are PRIVATE and the constructor is the only way in
///
/// Public fields would let a caller name any two absolute paths, and the two this
/// type carries are not free: the cgroup parent must be expressible RELATIVE to the
/// cgroup v2 mount point (that is what `linux.cgroupsPath` is), and the state root
/// must be somewhere the worker owns. A caller that could assign them
/// independently could hand a provider a state root under another attempt's tree,
/// and this type would have no way to tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptContainment {
    cgroup_parent: PathBuf,
    state_root: PathBuf,
}

impl AttemptContainment {
    /// The parent cgroup kata owns plus the attempt-local state root.
    ///
    /// # Refused set
    ///
    /// * `cgroup_parent` that is not ABSOLUTE, or that is not strictly beneath
    ///   [`CGROUP_ROOT`]. `linux.cgroupsPath` is read by a runtime as a path from
    ///   the cgroup v2 mount point, so a parent kata cannot express relative to
    ///   that mount point is a parent kata cannot put in a bundle. The cgroup root
    ///   ITSELF is refused too: the root is not a cgroup kata created, owns or may
    ///   sweep, and a leaf placed directly under it would be outside every subtree
    ///   [`crate::provider_supervisor::ProviderSupervisor`] looks at.
    /// * `state_root` that is not ABSOLUTE. A relative path resolves against
    ///   whatever directory the PROVIDER happens to have been started in, so the
    ///   bundle and the runtime state would land somewhere kata does not know to
    ///   look — and a container whose state kata cannot find can be neither torn
    ///   down nor read back.
    /// * a `..` component in either. `..` can name a directory outside the attempt
    ///   the worker owns and outside the subtree kata sweeps, and it does so
    ///   without any of the text looking wrong.
    ///
    /// A `.` component is NOT refused — it is dropped, because `Path`'s own
    /// normalization already treats `/a/./b` and `/a/b` as the same directory and a
    /// refusal there would be a lint on spelling rather than a bound on reach.
    ///
    /// # Errors
    /// [`KataError::Validation`] naming which clause refused and why.
    pub fn new(cgroup_parent: PathBuf, state_root: PathBuf) -> KataResult<Self> {
        let refuse = |reason: String| {
            Err(KataError::Validation(format!(
                "oci containment refused: {reason}"
            )))
        };
        for (what, path) in [
            ("the kata-owned parent cgroup", &cgroup_parent),
            ("the attempt-local state root", &state_root),
        ] {
            if !path.is_absolute() {
                return refuse(format!(
                    "{what} `{p}` is not absolute. A relative path resolves against whatever \
                     directory the process that reads it happens to be in, so it names a \
                     different place depending on who started what",
                    p = path.display(),
                ));
            }
            if path.components().any(|c| matches!(c, Component::ParentDir)) {
                return refuse(format!(
                    "{what} `{p}` contains a `..` component, which can name a directory outside \
                     the subtree kata owns without any of the text looking wrong",
                    p = path.display(),
                ));
            }
        }
        let root = Path::new(CGROUP_ROOT);
        if !cgroup_parent.starts_with(root) || cgroup_parent == root {
            return refuse(format!(
                "the kata-owned parent cgroup `{p}` is not strictly beneath the cgroup v2 mount \
                 point {CGROUP_ROOT}. `linux.cgroupsPath` is read as a path FROM that mount \
                 point, so a parent kata cannot express relative to it cannot be put in a \
                 bundle — and the mount point itself is not a cgroup kata created, owns, or may \
                 sweep",
                p = cgroup_parent.display(),
            ));
        }
        Ok(Self {
            cgroup_parent,
            state_root,
        })
    }

    /// The kata-owned parent cgroup, as an absolute host path.
    #[must_use]
    pub fn cgroup_parent(&self) -> &Path {
        &self.cgroup_parent
    }

    /// The attempt-local directory the provider writes the bundle and the runtime
    /// state tree beneath.
    #[must_use]
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// `linux.cgroupsPath`: the parent relative to the cgroup v2 mount point, with
    /// [`CONTAINER_LEAF`] appended — ABSOLUTE, because that is the one spelling
    /// youki 0.7.0 honours as a path (row 3 of this module's measurements: a
    /// relative one is refused as malformed by its systemd manager).
    #[must_use]
    pub fn cgroups_path(&self) -> PathBuf {
        let relative = self
            .cgroup_parent
            .strip_prefix(CGROUP_ROOT)
            // UNREACHABLE by construction: `new` refuses a parent that is not
            // strictly beneath the mount point. Written as a fallback rather than
            // an `expect` so a future constructor cannot turn a bad path into a
            // panic inside a plan producer.
            .unwrap_or(&self.cgroup_parent);
        Path::new("/").join(relative).join(CONTAINER_LEAF)
    }
}

/// Why a kata-owned parent cgroup could not be established.
///
/// Three arms, because an operator acts differently on each: the first is a HOST that
/// cannot enforce a bound this route requires (the recourse is the delegation
/// remediation `sandbox_bounds` already prints), and the second is an operation on a
/// hierarchy that should have worked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParentCgroupRefusal {
    /// A knob this route's bounds rest on was not PROVEN writable at the stage
    /// position by `measure_cgroup_delegation`'s round trip.
    UnprovenBound {
        /// The cgroup file that was not proven — `memory.max`, `memory.swap.max` or
        /// `pids.max`.
        knob: &'static str,
        /// What the delegation probe observed, in the observer's own words.
        evidence: String,
    },
    /// An operation on the cgroup hierarchy failed, in the OS's words.
    Os(String),
    /// The supervisor that would own this parent established NO sweep root, so there
    /// is no subtree kata sweeps and nowhere a container can be placed that a
    /// teardown could reach.
    ///
    /// Its own arm rather than an [`Self::Os`] carrying a sentence, because it is not
    /// an operation that failed: nothing was attempted. An operator's recourse is a
    /// DELEGATED cgroup (`systemd-run --user --scope -p Delegate=yes`, what
    /// `just _containment-preconditions` checks), which is a different action from
    /// either of the other two arms.
    NoSweepRoot,
}

impl ParentCgroupRefusal {
    /// Stable snake_case token — the log field and the metric dimension.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            ParentCgroupRefusal::UnprovenBound { .. } => "unproven_bound",
            ParentCgroupRefusal::Os(_) => "cgroup_operation_failed",
            ParentCgroupRefusal::NoSweepRoot => "no_sweep_root",
        }
    }
}

impl std::fmt::Display for ParentCgroupRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParentCgroupRefusal::UnprovenBound { knob, evidence } => write!(
                f,
                "this host did not prove `{knob}` writable at the stage position, so the capsule's \
                 bound on that axis cannot be made to hold. ADR-0001's initial profile has no \
                 weaker-sandbox fallback and containment law reads a capability SKIP as a \
                 FAILURE, so the container is refused rather than started under a bound nobody \
                 applied. What the delegation probe observed: {evidence}"
            ),
            ParentCgroupRefusal::Os(why) => f.write_str(why),
            ParentCgroupRefusal::NoSweepRoot => f.write_str(
                "the provider supervisor established NO outer cgroup, so there is no subtree kata \
                 sweeps and nowhere to place a container that a teardown could reach. On this \
                 route an unplaced container is one nothing can tear down, so it is not started. \
                 A delegated cgroup is the recourse — `systemd-run --user --scope -p \
                 Delegate=yes` is what supplies one at zero privilege, and `just \
                 _containment-preconditions` is what checks it",
            ),
        }
    }
}

impl std::error::Error for ParentCgroupRefusal {}

/// The kata-owned parent cgroup for ONE container: created, populated with this
/// capsule's bounds, and removed when this value is dropped.
///
/// # Why kata creates it and the runtime does not
///
/// The runtime creates its own leaf and applies `linux.resources` there, and that
/// is not enough for two measured reasons. **Placement:** a leaf the runtime chose
/// is a leaf kata cannot sweep (rows 1 and 4). **Enforcement:** youki 0.7.0 does
/// not apply the swap half of `linux.resources.memory` to a cgroupfs leaf (row 2 —
/// the leaf reads `memory.swap.max: max` from a spec carrying `swap == limit`), so
/// a memory ceiling resting on the leaf alone is a throttle that spills into the
/// host's swap rather than a bound. cgroup v2 limits bind at every ancestor, so the
/// knobs written HERE are the enforced mechanism and the leaf's copy is defence in
/// depth.
#[derive(Debug)]
pub struct OciParentCgroup {
    path: PathBuf,
    knobs: Vec<(String, String)>,
}

impl OciParentCgroup {
    /// **PURE** — where [`Self::establish`] would create this container's parent.
    ///
    /// Split out so a caller can render the `config.json` (whose `linux.cgroupsPath`
    /// names a leaf beneath this path) BEFORE any directory exists. That ordering is
    /// what makes a refused PLAN leave no cgroup behind: creating the parent first and
    /// then discovering the capsule has no bundle means an `rmdir` in a `Drop` is the
    /// only thing standing between a refusal and residue, and a destructor's
    /// best-effort removal is a weaker guarantee than never having created it.
    ///
    /// It derives and nothing else — no `mkdir`, no read — so `establish`'s own
    /// refusals are unchanged and a caller cannot use this to skip them. The two are
    /// held to agreement by `establish` returning a value whose [`Self::path`] is this
    /// path.
    #[must_use]
    pub fn path_for(sweep_root: &Path, container_id: &str) -> PathBuf {
        sweep_root.join(format!("{PARENT_PREFIX}{container_id}"))
    }

    /// Create `<sweep_root>/kata.oci.<container_id>`, write every knob this host's
    /// delegation PROVED, and enable the controllers its leaf will need.
    ///
    /// # EVERY axis must be PROVEN, and a missing one is a refusal
    ///
    /// The knobs written here are the ENFORCED mechanism on this route — the runtime
    /// applies `memory.limit` and `pids.limit` to its own leaf and does not apply the
    /// swap half at all — so a parent short of one is a container running under a
    /// bound nobody applied while every layer answers `completed`. ADR-0001's initial
    /// profile has no weaker-sandbox fallback and the containment lane reads a
    /// capability SKIP as a FAILURE, so this refuses unless the memory controller,
    /// the swap denial ([`CgroupDelegation::swap_cap_usable`], because a ceiling a
    /// stage can spill past into swap is a throttle) and [`CgroupController::Pids`]
    /// were all proven by round trip.
    ///
    /// That is what makes `capsule_cgroup_knobs`' per-axis gate unreachable in
    /// production rather than silent: it still emits only proven knobs, and this
    /// refusal is why the emitted set is never short of the three.
    ///
    /// # Errors
    /// [`ParentCgroupRefusal::UnprovenBound`] for an axis this host did not prove,
    /// naming the knob; [`ParentCgroupRefusal::Os`] for the first operation on the
    /// hierarchy that failed, naming the path. A PARTIALLY populated parent is an
    /// error and not a warning: the leaf beneath it is where a stage runs, and a
    /// stage that started with half a bound is exactly the outcome `stage_cgroup`'s
    /// knob loop already refuses one plane over.
    pub fn establish(
        sweep_root: &Path,
        container_id: &str,
        delegation: &CgroupDelegation,
        budgets: &CapsuleBudgets,
    ) -> Result<Self, ParentCgroupRefusal> {
        // The AXES FIRST, before any directory exists: a refusal that had already
        // created a cgroup would leave residue for a container that was never
        // started.
        let unproven = if delegation.has(CgroupController::Memory) {
            if delegation.swap_cap_usable {
                None
            } else {
                Some(SWAP_MAX_KNOB)
            }
        } else {
            Some(CgroupController::Memory.knob())
        }
        .or_else(|| {
            (!delegation.has(CgroupController::Pids)).then(|| CgroupController::Pids.knob())
        });
        if let Some(knob) = unproven {
            return Err(ParentCgroupRefusal::UnprovenBound {
                knob,
                evidence: delegation.evidence.clone(),
            });
        }

        let path = Self::path_for(sweep_root, container_id);
        std::fs::create_dir(&path)
            .map_err(|e| ParentCgroupRefusal::Os(format!("mkdir {}: {e}", path.display())))?;
        let established = Self {
            path,
            knobs: capsule_cgroup_knobs(delegation, budgets),
        };
        for (knob, value) in &established.knobs {
            let file = established.path.join(knob);
            std::fs::write(&file, value).map_err(|e| {
                ParentCgroupRefusal::Os(format!("write {value} to {}: {e}", file.display()))
            })?;
        }
        // The controllers the LEAF needs, after the knobs: `subtree_control` is
        // about children and the knobs are about this cgroup, and a host that
        // refused one would otherwise be indistinguishable from a host that
        // refused the other.
        let subtree = established.path.join("cgroup.subtree_control");
        for controller in capsule_subtree_controllers(delegation) {
            std::fs::write(&subtree, format!("+{}", controller.token())).map_err(|e| {
                ParentCgroupRefusal::Os(format!(
                    "write +{token} to {file}: {e}. Without it the container's own leaf has no \
                     {token} knob, and the runtime's `linux.resources` write fails the container \
                     rather than the bound",
                    token = controller.token(),
                    file = subtree.display(),
                ))
            })?;
        }
        Ok(established)
    }

    /// The kata-owned parent directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The leaf the runtime will create inside it — derived, never read back, so a
    /// caller asserting about it is asserting about what kata PLANNED.
    #[must_use]
    pub fn leaf(&self) -> PathBuf {
        self.path.join(CONTAINER_LEAF)
    }

    /// The knob writes that were applied here, in order. For the posture surface
    /// and for a test that has to say which bound this host actually took.
    #[must_use]
    pub fn knobs(&self) -> &[(String, String)] {
        &self.knobs
    }

    /// Harvest kernel cgroup v2 resource accounting (`cpu.stat`, `memory.peak`,
    /// `memory.current`, `pids.peak`, `io.stat`, and PSI `*.pressure`) from this
    /// capsule's parent cgroup before teardown removes the directory.
    ///
    /// Reading from the parent cgroup aggregates the `container/` leaf's
    /// hierarchical accounting and remains readable even after the container
    /// process exits and before `supervisor.shutdown()` removes the sweep root.
    #[must_use]
    pub fn read_accounting(&self) -> CgroupResourceSnapshot {
        read_cgroup_accounting(&self.path)
    }
}

/// Kernel cgroup v2 `cpu.stat` accounting fields (microseconds / throttle counts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuAccounting {
    /// Total CPU time consumed (`usage_usec`).
    pub usage_usec: u64,
    /// User-space CPU time (`user_usec`).
    pub user_usec: u64,
    /// Kernel-space CPU time (`system_usec`).
    pub system_usec: u64,
    /// Number of CFS throttling periods (`nr_throttled`).
    pub nr_throttled: u64,
    /// Total time spent throttled (`throttled_usec`).
    pub throttled_usec: u64,
}

/// Kernel cgroup v2 `io.stat` aggregate byte counters across all block devices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoAccounting {
    /// Total bytes read across all devices (`rbytes`).
    pub read_bytes: u64,
    /// Total bytes written across all devices (`wbytes`).
    pub write_bytes: u64,
}

/// Kernel Pressure Stall Information (`*.pressure`) snapshot for one resource.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PsiMetric {
    /// 10-second `some` pressure percentage (`some avg10=...`).
    pub some_avg10: f64,
    /// Cumulative `some` stall microseconds (`some ... total=...`).
    pub some_total_usec: u64,
    /// 10-second `full` pressure percentage (`full avg10=...`), when present.
    pub full_avg10: Option<f64>,
    /// Cumulative `full` stall microseconds (`full ... total=...`), when present.
    pub full_total_usec: Option<u64>,
}

/// Point-in-time cgroup v2 resource & PSI accounting snapshot harvested from a
/// capsule cgroup prior to teardown.
///
/// Every field is optional because individual controllers (`io`, `cpu`, PSI)
/// depend on host kernel configuration and delegation; a missing controller file
/// yields `None` without ever failing or delaying teardown.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CgroupResourceSnapshot {
    /// Parsed `cpu.stat`, if readable.
    pub cpu: Option<CpuAccounting>,
    /// Peak memory usage in bytes (`memory.peak`), if readable.
    pub memory_peak_bytes: Option<u64>,
    /// Current memory usage in bytes (`memory.current`), if readable.
    pub memory_current_bytes: Option<u64>,
    /// Peak PID count (`pids.peak`), if readable.
    pub pids_peak: Option<u64>,
    /// Aggregated `io.stat` read/write bytes, if readable.
    pub io: Option<IoAccounting>,
    /// CPU PSI (`cpu.pressure`), if readable.
    pub cpu_psi: Option<PsiMetric>,
    /// Memory PSI (`memory.pressure`), if readable.
    pub memory_psi: Option<PsiMetric>,
    /// I/O PSI (`io.pressure`), if readable.
    pub io_psi: Option<PsiMetric>,
}

/// Read all available cgroup v2 resource accounting and PSI files from `dir`.
#[must_use]
pub fn read_cgroup_accounting(dir: &Path) -> CgroupResourceSnapshot {
    CgroupResourceSnapshot {
        cpu: std::fs::read_to_string(dir.join("cpu.stat"))
            .ok()
            .and_then(|raw| parse_cpu_stat(&raw)),
        memory_peak_bytes: read_u64_knob(&dir.join("memory.peak")),
        memory_current_bytes: read_u64_knob(&dir.join("memory.current")),
        pids_peak: read_u64_knob(&dir.join("pids.peak")),
        io: std::fs::read_to_string(dir.join("io.stat"))
            .ok()
            .map(|raw| parse_io_stat(&raw)),
        cpu_psi: std::fs::read_to_string(dir.join("cpu.pressure"))
            .ok()
            .and_then(|raw| parse_psi(&raw)),
        memory_psi: std::fs::read_to_string(dir.join("memory.pressure"))
            .ok()
            .and_then(|raw| parse_psi(&raw)),
        io_psi: std::fs::read_to_string(dir.join("io.pressure"))
            .ok()
            .and_then(|raw| parse_psi(&raw)),
    }
}

fn read_u64_knob(path: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse().ok()
}

fn parse_cpu_stat(raw: &str) -> Option<CpuAccounting> {
    let mut acc = CpuAccounting::default();
    let mut saw_any = false;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "usage_usec" => {
                acc.usage_usec = val;
                saw_any = true;
            }
            "user_usec" => {
                acc.user_usec = val;
                saw_any = true;
            }
            "system_usec" => {
                acc.system_usec = val;
                saw_any = true;
            }
            "nr_throttled" => {
                acc.nr_throttled = val;
                saw_any = true;
            }
            "throttled_usec" => {
                acc.throttled_usec = val;
                saw_any = true;
            }
            _ => {}
        }
    }
    saw_any.then_some(acc)
}

fn parse_io_stat(raw: &str) -> IoAccounting {
    let mut acc = IoAccounting::default();
    for line in raw.lines() {
        for token in line.split_whitespace().skip(1) {
            if let Some(v) = token
                .strip_prefix("rbytes=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                acc.read_bytes = acc.read_bytes.saturating_add(v);
            } else if let Some(v) = token
                .strip_prefix("wbytes=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                acc.write_bytes = acc.write_bytes.saturating_add(v);
            }
        }
    }
    acc
}

fn parse_psi(raw: &str) -> Option<PsiMetric> {
    let mut some: Option<(f64, u64)> = None;
    let mut full: Option<(f64, u64)> = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let mut avg10: Option<f64> = None;
        let mut total: Option<u64> = None;
        for token in parts {
            if let Some(v) = token
                .strip_prefix("avg10=")
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| v.is_finite())
            {
                avg10 = Some(v);
            } else if let Some(v) = token
                .strip_prefix("total=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                total = Some(v);
            }
        }
        if let (Some(a), Some(t)) = (avg10, total) {
            match kind {
                "some" => some = Some((a, t)),
                "full" => full = Some((a, t)),
                _ => {}
            }
        }
    }
    let (some_avg10, some_total_usec) = some?;
    Some(PsiMetric {
        some_avg10,
        some_total_usec,
        full_avg10: full.map(|(a, _)| a),
        full_total_usec: full.map(|(_, t)| t),
    })
}

impl Drop for OciParentCgroup {
    /// # This usually runs AFTER `contain` has already removed the tree
    ///
    /// The supervisor's `contain` sweeps its whole sweep root and removes it
    /// depth-first once the emptiness is observed, and this value is typically held by
    /// the caller that owned the supervisor — so by the time it drops, both
    /// directories are usually already gone and both `rmdir`s are `NotFound`, which
    /// is tolerated silently. The ordering is deliberately NOT relied on in either
    /// direction: when this drops FIRST (a plan that was never assigned, a refused
    /// assignment) the removal here is the only one there will be, and when it drops
    /// last it is a no-op. What must not happen is dropping it while the container is
    /// alive: the `rmdir` would fail `EBUSY` and the caller would have discarded the
    /// only handle to the cgroup the stage is in.
    fn drop(&mut self) {
        // Leaf first: `rmdir` on a cgroup with a child is `EBUSY`. Both are
        // best-effort and logged rather than propagated, for `StageCgroup`'s
        // reason — a populated cgroup here means the container outlived the value
        // that named it, which is a TEARDOWN fact for `contain` to record and not
        // a cleanup failure to raise from a destructor.
        for path in [self.leaf(), self.path.clone()] {
            if let Err(e) = std::fs::remove_dir(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                // WARN and not DEBUG: every reason this can fail is one an operator
                // needs to see. `EBUSY` means the container outlived the value that
                // named it — residue in a subtree kata owns, with the only handle to
                // it now gone — and `EACCES` or `ENOTDIR` mean the hierarchy is not
                // what kata created. A destructor cannot raise them, so the log line
                // is the whole report, and one at `debug` is a report nobody reads.
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "oci parent cgroup NOT removed; a cgroup left under kata's sweep root is \
                     residue an operator reads as a live stage, and on EBUSY the container \
                     outlived the handle that named it"
                );
            }
        }
    }
}

/// Maximum time [`freeze_cgroup`] / [`thaw_cgroup`] poll `cgroup.events`
/// waiting for the Linux kernel to report the requested `frozen` state.
const CGROUP_FREEZE_POLL_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll cadence while awaiting `cgroup.events` `frozen 1` / `frozen 0`.
const CGROUP_FREEZE_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn verify_non_symlink_cgroup_dir(dir: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing cgroup control on non-directory or symlink path `{}`",
                dir.display()
            ),
        ));
    }
    Ok(())
}

fn open_non_symlink_cgroup_file(
    dir: &Path,
    file_name: &str,
    write: bool,
) -> std::io::Result<std::fs::File> {
    verify_non_symlink_cgroup_dir(dir)?;
    let path = dir.join(file_name);
    let meta = std::fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing cgroup control file `{}`: must be a regular non-symlink file",
                path.display()
            ),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    if write {
        opts.write(true);
    } else {
        opts.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(&path)
}

fn write_cgroup_control_file(dir: &Path, file_name: &str, value: &str) -> std::io::Result<()> {
    let mut file = open_non_symlink_cgroup_file(dir, file_name, true)?;
    file.write_all(value.as_bytes())
}

fn parse_cgroup_events_frozen(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("frozen") {
            return match parts.next() {
                Some("1") => Some(true),
                Some("0") => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Read the `frozen` state (`frozen 1` -> `Some(true)`, `frozen 0` -> `Some(false)`)
/// from `<dir>/cgroup.events`, refusing symlinks fail-closed.
pub fn read_cgroup_frozen_state(dir: &Path) -> std::io::Result<Option<bool>> {
    let mut file = open_non_symlink_cgroup_file(dir, "cgroup.events", false)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    Ok(parse_cgroup_events_frozen(&raw))
}

fn wait_for_cgroup_frozen_state(
    dir: &Path,
    expected_frozen: bool,
    timeout: Duration,
) -> std::io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if read_cgroup_frozen_state(dir)? == Some(expected_frozen) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for `{}` cgroup.events to report `frozen {}`",
                    dir.display(),
                    u8::from(expected_frozen),
                ),
            ));
        }
        std::thread::sleep(CGROUP_FREEZE_POLL_INTERVAL);
    }
}

/// Freeze every task inside cgroup v2 directory `dir` (`cgroup.freeze = 1`) and
/// wait (bounded) for `cgroup.events` to report `frozen 1` (ADR 0008).
///
/// Refuses symlinked directories or control files fail-closed (`O_NOFOLLOW` +
/// `symlink_metadata`).
pub fn freeze_cgroup(dir: &Path) -> std::io::Result<()> {
    write_cgroup_control_file(dir, "cgroup.freeze", "1")?;
    wait_for_cgroup_frozen_state(dir, true, CGROUP_FREEZE_POLL_TIMEOUT)
}

/// Thaw a previously frozen cgroup v2 directory `dir` (`cgroup.freeze = 0`) and
/// wait (bounded) for `cgroup.events` to report `frozen 0` (ADR 0008).
///
/// Refuses symlinked directories or control files fail-closed (`O_NOFOLLOW` +
/// `symlink_metadata`).
pub fn thaw_cgroup(dir: &Path) -> std::io::Result<()> {
    write_cgroup_control_file(dir, "cgroup.freeze", "0")?;
    wait_for_cgroup_frozen_state(dir, false, CGROUP_FREEZE_POLL_TIMEOUT)
}

/// Immediately SIGKILL every task inside cgroup v2 directory `dir` via
/// `cgroup.kill = 1` (killing frozen tasks directly in the kernel without
/// thawing them; ADR 0008).
///
/// Refuses symlinked directories or control files fail-closed (`O_NOFOLLOW` +
/// `symlink_metadata`).
pub fn kill_cgroup(dir: &Path) -> std::io::Result<()> {
    write_cgroup_control_file(dir, "cgroup.kill", "1")
}

#[derive(Debug, Default)]
struct ActiveCapsuleCgroupsState {
    entries: HashMap<String, PathBuf>,
    intermittent_mode: bool,
    frozen_disconnected: bool,
    frozen_tracked: Vec<PathBuf>,
}

/// Live registry mapping active capsule `attempt_tag`s to their kata-owned
/// cgroup v2 directories (`kata.oci.<container_id>/` or `kata-fc-<tag>/`) so an
/// `Intermittent` node can atomically freeze, thaw, or kill held capsules on
/// disconnect without touching sibling `provider/` cgroups (ADR 0008).
#[derive(Clone, Debug, Default)]
pub struct ActiveCapsuleCgroups {
    inner: Arc<Mutex<ActiveCapsuleCgroupsState>>,
}

/// RAII guard unregistering an active capsule cgroup on drop.
#[derive(Debug)]
pub struct ActiveCapsuleCgroupGuard {
    registry: ActiveCapsuleCgroups,
    attempt_tag: String,
    cgroup_dir: PathBuf,
}

impl Drop for ActiveCapsuleCgroupGuard {
    fn drop(&mut self) {
        let mut guard = self.registry.inner.lock();
        if guard.entries.get(&self.attempt_tag) == Some(&self.cgroup_dir) {
            guard.entries.remove(&self.attempt_tag);
        }
    }
}

impl ActiveCapsuleCgroups {
    /// Create a fresh isolated active-cgroup registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record whether this worker process is running in `Intermittent`
    /// availability mode (ADR 0008). Drivers consult [`Self::is_intermittent_mode`]
    /// to fail closed if a capsule cgroup cannot be established.
    pub fn set_intermittent_mode(&self, intermittent: bool) {
        self.inner.lock().intermittent_mode = intermittent;
    }

    /// Whether this registry enforces `Intermittent`-node cgroup freeze requirements.
    #[must_use]
    pub fn is_intermittent_mode(&self) -> bool {
        self.inner.lock().intermittent_mode
    }

    /// Whether the node is currently in an `Intermittent` disconnect-freeze
    /// window (ADR 0008). Pre-assignment gates refuse to journal `Started` or
    /// launch new capsules while `true`.
    #[must_use]
    pub fn is_disconnected_frozen(&self) -> bool {
        self.inner.lock().frozen_disconnected
    }

    /// Atomically enter the disconnect-freeze state, capturing every currently
    /// registered cgroup (including any concurrent registrations for preparing
    /// attempts alongside `attempt_tags`) into the tracked frozen set.
    ///
    /// Any subsequent [`Self::register`] call racing with disconnect also adds
    /// its cgroup to the tracked frozen set and writes `cgroup.freeze = 1`
    /// immediately so no capsule can escape freeze or `cgroup.kill = 1`.
    #[must_use]
    pub fn begin_disconnect_freeze(&self, attempt_tags: &[String]) -> Vec<PathBuf> {
        let mut state = self.inner.lock();
        state.frozen_disconnected = true;
        let mut paths: Vec<PathBuf> = state.entries.values().cloned().collect();
        for tag in attempt_tags {
            if let Some(dir) = state.entries.get(tag) {
                paths.push(dir.clone());
            }
        }
        paths.sort();
        paths.dedup();
        for dir in &paths {
            if !state.frozen_tracked.contains(dir) {
                state.frozen_tracked.push(dir.clone());
            }
        }
        state.frozen_tracked.sort();
        state.frozen_tracked.dedup();
        state.frozen_tracked.clone()
    }

    /// Snapshot all cgroup directories currently tracked as frozen during the
    /// active disconnect window (including any that raced into [`Self::register`]).
    #[must_use]
    pub fn snapshot_frozen_tracked(&self) -> Vec<PathBuf> {
        self.inner.lock().frozen_tracked.clone()
    }

    /// Clear the disconnect-freeze state and tracked frozen list (called ONLY
    /// after every tracked cgroup has been thawed on verified `Welcome`, or when
    /// a fresh `Hello` incarnation starts with an empty subtree).
    pub fn clear_disconnect_freeze(&self) {
        let mut state = self.inner.lock();
        state.frozen_disconnected = false;
        state.frozen_tracked.clear();
    }

    /// Atomically take all tracked frozen cgroup directories and clear the
    /// disconnect-freeze flag (used by `FrozenCgroupGuard::drop` right before
    /// issuing `cgroup.kill = 1` on every tracked directory).
    #[must_use]
    pub fn take_frozen_tracked_and_disarm(&self) -> Vec<PathBuf> {
        let mut state = self.inner.lock();
        state.frozen_disconnected = false;
        std::mem::take(&mut state.frozen_tracked)
    }

    /// Register `cgroup_dir` for `attempt_tag` until the returned RAII guard drops.
    ///
    /// If the node has already entered a disconnect-freeze window
    /// (`frozen_disconnected == true`), atomically records `cgroup_dir` in the
    /// tracked frozen set and immediately writes `cgroup.freeze = 1` so no
    /// concurrently starting capsule can run unfrozen across disconnect.
    #[must_use]
    pub fn register(
        &self,
        attempt_tag: impl Into<String>,
        cgroup_dir: PathBuf,
    ) -> ActiveCapsuleCgroupGuard {
        let attempt_tag = attempt_tag.into();
        let raced_disconnect = {
            let mut state = self.inner.lock();
            state
                .entries
                .insert(attempt_tag.clone(), cgroup_dir.clone());
            if state.frozen_disconnected {
                if !state.frozen_tracked.contains(&cgroup_dir) {
                    state.frozen_tracked.push(cgroup_dir.clone());
                }
                true
            } else {
                false
            }
        };
        if raced_disconnect {
            let _ = write_cgroup_control_file(&cgroup_dir, "cgroup.freeze", "1");
        }
        ActiveCapsuleCgroupGuard {
            registry: self.clone(),
            attempt_tag,
            cgroup_dir,
        }
    }

    /// Snapshot the registered cgroup path for `attempt_tag`, if currently active.
    #[must_use]
    pub fn get(&self, attempt_tag: &str) -> Option<PathBuf> {
        self.inner.lock().entries.get(attempt_tag).cloned()
    }

    /// Snapshot registered cgroup paths for the given `attempt_tags` in sorted order.
    #[must_use]
    pub fn cgroups_for_attempts(&self, attempt_tags: &[String]) -> Vec<PathBuf> {
        let state = self.inner.lock();
        let mut paths: Vec<PathBuf> = attempt_tags
            .iter()
            .filter_map(|tag| state.entries.get(tag).cloned())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }
}

/// Process-wide active capsule cgroup registry shared between stage drivers
/// (`OciStageDriver`, `FirecrackerStageDriver`) and `remote_node`.
#[must_use]
pub fn process_active_capsule_cgroups() -> &'static ActiveCapsuleCgroups {
    static REGISTRY: OnceLock<ActiveCapsuleCgroups> = OnceLock::new();
    REGISTRY.get_or_init(ActiveCapsuleCgroups::new)
}

#[cfg(test)]
mod accounting_tests {
    use super::*;

    #[test]
    fn read_cgroup_accounting_parses_cpu_memory_pids_io_and_psi() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("cpu.stat"),
            "usage_usec 125430\nuser_usec 100000\nsystem_usec 25430\nnr_periods 10\nnr_throttled 2\nthrottled_usec 4500\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("memory.peak"), "67108864\n").unwrap();
        std::fs::write(dir.path().join("memory.current"), "4096\n").unwrap();
        std::fs::write(dir.path().join("pids.peak"), "7\n").unwrap();
        std::fs::write(
            dir.path().join("io.stat"),
            "259:0 rbytes=1024 wbytes=2048 rios=1 wios=2\n8:0 rbytes=512 wbytes=256 rios=1 wios=1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("cpu.pressure"),
            "some avg10=1.25 avg60=0.50 avg300=0.10 total=98765\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.pressure"),
            "some avg10=0.40 avg60=0.10 avg300=0.02 total=1234\nfull avg10=0.05 avg60=0.01 avg300=0.00 total=321\n",
        )
        .unwrap();

        let snap = read_cgroup_accounting(dir.path());
        assert_eq!(
            snap.cpu,
            Some(CpuAccounting {
                usage_usec: 125_430,
                user_usec: 100_000,
                system_usec: 25_430,
                nr_throttled: 2,
                throttled_usec: 4_500,
            })
        );
        assert_eq!(snap.memory_peak_bytes, Some(67_108_864));
        assert_eq!(snap.memory_current_bytes, Some(4096));
        assert_eq!(snap.pids_peak, Some(7));
        assert_eq!(
            snap.io,
            Some(IoAccounting {
                read_bytes: 1536,
                write_bytes: 2304,
            })
        );
        assert_eq!(
            snap.cpu_psi,
            Some(PsiMetric {
                some_avg10: 1.25,
                some_total_usec: 98_765,
                full_avg10: Some(0.0),
                full_total_usec: Some(0),
            })
        );
        assert_eq!(
            snap.memory_psi,
            Some(PsiMetric {
                some_avg10: 0.40,
                some_total_usec: 1234,
                full_avg10: Some(0.05),
                full_total_usec: Some(321),
            })
        );
        assert_eq!(snap.io_psi, None);
    }

    #[test]
    fn read_cgroup_accounting_degrades_gracefully_on_empty_or_max_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("memory.peak"), "max\n").unwrap();
        std::fs::write(dir.path().join("cpu.pressure"), "garbage\n").unwrap();

        let snap = read_cgroup_accounting(dir.path());
        assert_eq!(snap, CgroupResourceSnapshot::default());
    }

    #[test]
    fn freeze_thaw_kill_cgroup_updates_control_files_and_refuses_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let cg = dir.path().join("kata.oci.test");
        std::fs::create_dir(&cg).unwrap();
        std::fs::write(cg.join("cgroup.freeze"), "0\n").unwrap();
        std::fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        std::fs::write(cg.join("cgroup.kill"), "0\n").unwrap();

        freeze_cgroup(&cg).expect("freeze_cgroup observes frozen 1");
        assert_eq!(
            std::fs::read_to_string(cg.join("cgroup.freeze"))
                .unwrap()
                .trim(),
            "1"
        );

        std::fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        thaw_cgroup(&cg).expect("thaw_cgroup observes frozen 0");
        assert_eq!(
            std::fs::read_to_string(cg.join("cgroup.freeze"))
                .unwrap()
                .trim(),
            "0"
        );

        kill_cgroup(&cg).expect("kill_cgroup writes 1");
        assert_eq!(
            std::fs::read_to_string(cg.join("cgroup.kill"))
                .unwrap()
                .trim(),
            "1"
        );

        // Symlinked cgroup directory MUST be refused fail-closed.
        let sym_dir = dir.path().join("sym-cg");
        symlink(&cg, &sym_dir).unwrap();
        assert_eq!(
            freeze_cgroup(&sym_dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            thaw_cgroup(&sym_dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kill_cgroup(&sym_dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );

        // Symlinked control file inside a real directory MUST also be refused fail-closed.
        let target = dir.path().join("victim");
        std::fs::write(&target, "untouched").unwrap();
        let bad_cg = dir.path().join("bad-cg");
        std::fs::create_dir(&bad_cg).unwrap();
        symlink(&target, bad_cg.join("cgroup.kill")).unwrap();
        symlink(&target, bad_cg.join("cgroup.freeze")).unwrap();
        std::fs::write(bad_cg.join("cgroup.events"), "frozen 1\n").unwrap();
        assert_eq!(
            kill_cgroup(&bad_cg).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            freeze_cgroup(&bad_cg).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    }

    #[test]
    fn active_capsule_cgroups_registers_and_cleans_up_via_raii_guard() {
        let reg = ActiveCapsuleCgroups::new();
        let p1 = PathBuf::from("/sys/fs/cgroup/kata.oci.one");
        let p2 = PathBuf::from("/sys/fs/cgroup/kata.oci.two");
        let g1 = reg.register("att-1", p1.clone());
        let g2 = reg.register("att-2", p2.clone());
        assert_eq!(reg.get("att-1"), Some(p1.clone()));
        assert_eq!(
            reg.cgroups_for_attempts(&["att-2".to_owned(), "att-1".to_owned()]),
            vec![p1.clone(), p2.clone()]
        );
        drop(g1);
        assert_eq!(reg.get("att-1"), None);
        assert_eq!(
            reg.cgroups_for_attempts(&["att-1".to_owned(), "att-2".to_owned()]),
            vec![p2]
        );
        drop(g2);
        assert_eq!(reg.get("att-2"), None);
    }

    #[test]
    fn register_racing_with_disconnect_freeze_immediately_freezes_and_tracks_cgroup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let existing = dir.path().join("kata.oci.existing");
        let racing = dir.path().join("kata.oci.racing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::create_dir(&racing).unwrap();
        std::fs::write(existing.join("cgroup.freeze"), "0\n").unwrap();
        std::fs::write(racing.join("cgroup.freeze"), "0\n").unwrap();

        let reg = ActiveCapsuleCgroups::new();
        let _g1 = reg.register("att-existing", existing.clone());
        let snap = reg.begin_disconnect_freeze(&["att-existing".to_owned()]);
        assert!(reg.is_disconnected_frozen());
        assert_eq!(snap, vec![existing.clone()]);

        // Concurrent register() after disconnect MUST immediately freeze and track.
        let _g2 = reg.register("att-racing", racing.clone());
        assert_eq!(
            std::fs::read_to_string(racing.join("cgroup.freeze"))
                .unwrap()
                .trim(),
            "1",
            "cgroup registered concurrently with disconnect must be frozen immediately"
        );
        let tracked = reg.take_frozen_tracked_and_disarm();
        assert!(!reg.is_disconnected_frozen());
        assert!(tracked.contains(&existing));
        assert!(tracked.contains(&racing));
    }
}
