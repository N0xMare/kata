//! Optional Firecracker `jailer` chroot, UID/GID drop, and PID-namespace
//! confinement for `--mode system` KVM nodes (ADR 0006 §1).
//!
//! Prepares `<chroot_base_dir>/<exec_basename>/<vm_id>/root/`, stages read-only
//! kernel/rootfs/env.erofs images via hard-link (falling back to copy only
//! across mount boundaries or protected-hardlink boundaries), translates
//! Firecracker VM config paths to chroot-relative paths (`/vmlinux`,
//! `/rootfs.erofs` or `/rootfs.ext4`, `/env.erofs`, `/run/vsock.sock`), builds
//! deterministic `jailer` argv with `--api-sock /run/firecracker.sock`,
//! connects to `<chroot_root>/run/firecracker.sock` from the host, and
//! deterministically removes `<chroot_base_dir>/<exec_basename>/<vm_id>` on
//! teardown.

use std::fs::{self, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kata_firecracker_protocol::{
    VSOCK_PORT_BUILD_CACHE, VSOCK_PORT_CONTROL, VSOCK_PORT_EGRESS, VSOCK_PORT_TOOLHOST,
};
use serde::{Deserialize, Serialize};

/// Linux capability bit indices required by Firecracker `jailer` under `--mode system`
/// when running as a non-root service user (ADR 0006 §1).
const CAP_CHOWN_BIT: u32 = 0;
const CAP_SETGID_BIT: u32 = 6;
const CAP_SETUID_BIT: u32 = 7;
const CAP_SYS_CHROOT_BIT: u32 = 18;
const CAP_SYS_ADMIN_BIT: u32 = 21;
const CAP_MKNOD_BIT: u32 = 27;

const REQUIRED_JAILER_CAPS: &[(u32, &str)] = &[
    (CAP_CHOWN_BIT, "CAP_CHOWN"),
    (CAP_SETGID_BIT, "CAP_SETGID"),
    (CAP_SETUID_BIT, "CAP_SETUID"),
    (CAP_SYS_CHROOT_BIT, "CAP_SYS_CHROOT"),
    (CAP_SYS_ADMIN_BIT, "CAP_SYS_ADMIN"),
    (CAP_MKNOD_BIT, "CAP_MKNOD"),
];

/// Bitmask of all Linux capabilities required by Firecracker `jailer` when not root.
pub const REQUIRED_JAILER_CAP_MASK: u64 = (1u64 << CAP_CHOWN_BIT)
    | (1u64 << CAP_SETGID_BIT)
    | (1u64 << CAP_SETUID_BIT)
    | (1u64 << CAP_SYS_CHROOT_BIT)
    | (1u64 << CAP_SYS_ADMIN_BIT)
    | (1u64 << CAP_MKNOD_BIT);

/// Maximum host-side `AF_UNIX` `sockaddr_un.sun_path` byte length (Linux `SUN_LEN`
/// is 108 bytes including NUL; leave headroom for socket path safety).
const MAX_HOST_UNIX_SOCKET_BYTES: usize = 104;

/// Wire-compatible Firecracker `jailer` configuration passed via
/// `--jailer-config <json>` (matches `kata_types::config::FirecrackerJailerConfig`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailerConfig {
    /// Absolute path to the Firecracker `jailer` binary.
    pub jailer_bin: PathBuf,
    /// Unprivileged UID `jailer` switches to before execing `firecracker` (must be > 0).
    pub uid: u32,
    /// Unprivileged GID `jailer` switches to before execing `firecracker` (must be > 0).
    pub gid: u32,
    /// Absolute base directory hosting per-VM chroots (`<base>/<exec_basename>/<vm_id>/root/`).
    pub chroot_base_dir: PathBuf,
    /// Optional absolute path to a Linux network namespace file (`--netns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns: Option<PathBuf>,
    /// Launch Firecracker inside a fresh PID namespace (`--new-pid-ns`).
    #[serde(default = "default_new_pid_ns")]
    pub new_pid_ns: bool,
    /// Optional cgroup version passed to `--cgroup-version` (`"1"` or `"2"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_version: Option<String>,
}

const fn default_new_pid_ns() -> bool {
    true
}

/// Chroot-relative paths translated for Firecracker's `vm.json` and argv inside
/// `<chroot_base_dir>/<exec_basename>/<vm_id>/root/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JailedVmPaths {
    pub kernel_image: String,
    pub rootfs: String,
    pub env_erofs: String,
    pub vsock_uds: String,
    pub api_sock: String,
    pub vm_json: String,
    pub vm_log: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub scratch_dir: String,
}

impl JailedVmPaths {
    /// Translate host artifact paths into deterministic chroot-relative paths.
    ///
    /// Preserves `.ext4` vs `.erofs` on the rootfs drive so both Kata's split
    /// EROFS layout (`/rootfs.erofs`) and ext4 fixtures (`/rootfs.ext4`) map
    /// predictably.
    #[must_use]
    pub fn for_rootfs(host_rootfs: &Path) -> Self {
        let rootfs_name = match host_rootfs.extension().and_then(|e| e.to_str()) {
            Some("ext4") => "/rootfs.ext4",
            _ => "/rootfs.erofs",
        };
        Self {
            kernel_image: "/vmlinux".to_owned(),
            rootfs: rootfs_name.to_owned(),
            env_erofs: "/env.erofs".to_owned(),
            vsock_uds: "/run/vsock.sock".to_owned(),
            api_sock: "/run/firecracker.sock".to_owned(),
            vm_json: "/run/vm.json".to_owned(),
            vm_log: "/run/firecracker.log".to_owned(),
            scratch_dir: "/scratch".to_owned(),
        }
    }
}

/// How an individual read-only image was staged into the jailer chroot `root/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StagedFileMode {
    HardLinked,
    CopiedFallback,
}

/// Staging mode summary for each read-only VM artifact placed into `root/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct JailedArtifactModes {
    pub kernel: StagedFileMode,
    pub rootfs: StagedFileMode,
    pub env_erofs: StagedFileMode,
}

/// RAII teardown guard that deterministically removes
/// `<chroot_base_dir>/<exec_basename>/<vm_id>` when dropped.
#[derive(Debug)]
pub struct JailerChrootGuard {
    chroot_base_dir: PathBuf,
    jail_dir: PathBuf,
}

impl JailerChrootGuard {
    /// Explicitly clean up `<chroot_base_dir>/<exec_basename>/<vm_id>` now.
    pub fn cleanup_now(&self) -> io::Result<()> {
        if self.jail_dir == self.chroot_base_dir
            || !self.jail_dir.starts_with(&self.chroot_base_dir)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to remove jail_dir `{}` outside chroot_base_dir `{}`",
                    self.jail_dir.display(),
                    self.chroot_base_dir.display()
                ),
            ));
        }
        // Best-effort reclaim ownership & directory permissions on directories
        // that `jailer` chowned to `(uid, gid)` (such as `root/` and `root/dev`)
        // so non-root `kata-node` (holding `CAP_CHOWN` without `CAP_DAC_OVERRIDE`)
        // can remove the entire jail tree cleanly.
        reclaim_tree_for_cleanup(&self.jail_dir);
        match fs::remove_dir_all(&self.jail_dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl Drop for JailerChrootGuard {
    fn drop(&mut self) {
        let _ = self.cleanup_now();
    }
}

/// Fully prepared per-VM jailer chroot layout on the host.
#[derive(Debug)]
pub struct PreparedJailerChroot {
    #[cfg_attr(not(test), allow(dead_code))]
    pub jail_dir: PathBuf,
    #[cfg_attr(not(test), allow(dead_code))]
    pub chroot_root: PathBuf,
    #[cfg_attr(not(test), allow(dead_code))]
    pub host_run_dir: PathBuf,
    #[cfg_attr(not(test), allow(dead_code))]
    pub host_scratch_dir: PathBuf,
    pub host_api_sock: PathBuf,
    pub host_vsock_base: PathBuf,
    pub host_vm_json: PathBuf,
    pub host_vm_log: PathBuf,
    pub chroot_paths: JailedVmPaths,
    #[cfg_attr(not(test), allow(dead_code))]
    pub staging_modes: JailedArtifactModes,
    pub guard: JailerChrootGuard,
}

/// Validate `JailerConfig` statically (fail-closed on root UID/GID, relative
/// paths, path traversal, or unknown cgroup version).
pub fn validate_jailer_config(cfg: &JailerConfig) -> Result<(), (String, String)> {
    if cfg.uid == 0 {
        return Err((
            "jailer_uid_root_refused".to_owned(),
            "Firecracker jailer uid must be non-zero (uid=0 refused fail-closed)".to_owned(),
        ));
    }
    if cfg.gid == 0 {
        return Err((
            "jailer_gid_root_refused".to_owned(),
            "Firecracker jailer gid must be non-zero (gid=0 refused fail-closed)".to_owned(),
        ));
    }
    validate_abs_clean_path("jailer_bin", "jailer_bin_invalid", &cfg.jailer_bin)?;
    validate_abs_clean_path(
        "chroot_base_dir",
        "jailer_chroot_base_invalid",
        &cfg.chroot_base_dir,
    )?;
    if let Some(ref netns) = cfg.netns {
        validate_abs_clean_path("netns", "jailer_netns_invalid", netns)?;
    }
    if let Some(ref ver) = cfg.cgroup_version
        && ver != "1"
        && ver != "2"
    {
        return Err((
            "jailer_cgroup_version_invalid".to_owned(),
            format!("Firecracker jailer cgroup_version must be \"1\" or \"2\", got `{ver}`"),
        ));
    }
    Ok(())
}

/// Validate a Firecracker `jailer --id` / chroot directory component:
/// non-empty, ASCII `[A-Za-z0-9-]`, max 64 chars (pinned Firecracker `jailer`
/// rejects `_`, `.`, `/`, and any character outside `[A-Za-z0-9-]`).
pub fn validate_jailer_vm_id(vm_id: &str) -> Result<(), (String, String)> {
    if vm_id.is_empty()
        || vm_id.len() > 64
        || !vm_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err((
            "jailer_vm_id_invalid".to_owned(),
            format!(
                "Firecracker jailer vm_id `{vm_id}` must be 1..=64 ASCII [A-Za-z0-9-] characters"
            ),
        ));
    }
    Ok(())
}

/// Extract and validate the single basename component of `--exec-file`.
pub fn validated_exec_basename(exec_file: &Path) -> Result<String, (String, String)> {
    validate_abs_clean_path("exec_file", "jailer_exec_file_invalid", exec_file)?;
    let base = exec_file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            (
                "jailer_exec_file_invalid".to_owned(),
                format!(
                    "exec_file `{}` has no valid UTF-8 basename",
                    exec_file.display()
                ),
            )
        })?;
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains('/')
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err((
            "jailer_exec_file_invalid".to_owned(),
            format!("exec_file basename `{base}` is invalid for jailer chroot layout"),
        ));
    }
    Ok(base.to_owned())
}

/// Fail-closed privilege check: refuse enabling Firecracker `jailer` in
/// `--mode user` without root or the full required capability set
/// (`CAP_CHOWN`, `CAP_MKNOD`, `CAP_SETGID`, `CAP_SETUID`, `CAP_SYS_ADMIN`,
/// `CAP_SYS_CHROOT`).
pub fn validate_jailer_privileges(
    effective_uid: u32,
    cap_eff: u64,
) -> Result<(), (String, String)> {
    if effective_uid == 0 || (cap_eff & REQUIRED_JAILER_CAP_MASK) == REQUIRED_JAILER_CAP_MASK {
        return Ok(());
    }
    let missing: Vec<&str> = REQUIRED_JAILER_CAPS
        .iter()
        .filter_map(|&(bit, name)| ((cap_eff & (1u64 << bit)) == 0).then_some(name))
        .collect();
    Err((
        "firecracker_jailer_requires_system_mode".to_owned(),
        format!(
            "Firecracker jailer requires root or capabilities [CAP_CHOWN, CAP_MKNOD, CAP_SETGID, \
             CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_CHROOT] (current euid={effective_uid}, \
             missing=[{}]); run under `--mode system` (or NixOS \
             `services.kata.node.firecracker.jailer.enable = true`), or omit \
             `--firecracker-jailer-*` for unprivileged `--mode user` execution",
            missing.join(", ")
        ),
    ))
}

/// Read `/proc/self/status` and enforce [`validate_jailer_privileges`] for the
/// current process without `unsafe` code.
pub fn validate_current_process_jailer_privileges() -> Result<(), (String, String)> {
    let status = fs::read_to_string("/proc/self/status").map_err(|err| {
        (
            "firecracker_jailer_requires_system_mode".to_owned(),
            format!("cannot inspect /proc/self/status for jailer capabilities: {err}"),
        )
    })?;
    let (euid, cap_eff) = parse_proc_status_euid_and_cap_eff(&status).ok_or_else(|| {
        (
            "firecracker_jailer_requires_system_mode".to_owned(),
            "failed to parse Uid/CapEff from /proc/self/status".to_owned(),
        )
    })?;
    validate_jailer_privileges(euid, cap_eff)
}

/// Parse `(effective_uid, cap_eff)` from Linux `/proc/self/status` text.
#[must_use]
pub fn parse_proc_status_euid_and_cap_eff(status: &str) -> Option<(u32, u64)> {
    let mut euid = None;
    let mut cap_eff = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: `Uid:\treal\teffective\tsaved\tfs`
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            euid = cols.next()?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            cap_eff = u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    Some((euid?, cap_eff?))
}

/// Prepare `<chroot_base_dir>/<exec_basename>/<vm_id>/root/`, stage read-only
/// kernel/rootfs/env.erofs images via hard-link (copying only across mount or
/// hardlink boundaries), and create writable `run/` and `scratch/` directories.
pub fn prepare_jailer_chroot(
    cfg: &JailerConfig,
    exec_file: &Path,
    vm_id: &str,
    host_kernel: &Path,
    host_rootfs: &Path,
    host_env_erofs: &Path,
) -> Result<PreparedJailerChroot, (String, String)> {
    validate_jailer_config(cfg)?;
    validate_jailer_vm_id(vm_id)?;
    let exec_basename = validated_exec_basename(exec_file)?;

    let jail_dir = cfg.chroot_base_dir.join(&exec_basename).join(vm_id);
    let chroot_root = jail_dir.join("root");
    let host_run_dir = chroot_root.join("run");
    let host_scratch_dir = chroot_root.join("scratch");
    let chroot_paths = JailedVmPaths::for_rootfs(host_rootfs);
    let host_api_sock = chroot_root.join(chroot_paths.api_sock.trim_start_matches('/'));
    let host_vsock_base = chroot_root.join(chroot_paths.vsock_uds.trim_start_matches('/'));
    let host_vm_json = chroot_root.join(chroot_paths.vm_json.trim_start_matches('/'));
    let host_vm_log = chroot_root.join(chroot_paths.vm_log.trim_start_matches('/'));

    // Fail closed before creating directories if the host-side AF_UNIX socket
    // paths would exceed Linux `sockaddr_un.sun_path` (`SUN_LEN = 108`).
    validate_jailed_socket_paths(&host_api_sock, &host_vsock_base)?;

    // Clean any stale leftover directory for this vm_id, then construct fresh dirs.
    if jail_dir.symlink_metadata().is_ok() {
        reclaim_tree_for_cleanup(&jail_dir);
        fs::remove_dir_all(&jail_dir).map_err(|err| {
            (
                "jailer_chroot_io".to_owned(),
                format!("clear stale jail dir `{}`: {err}", jail_dir.display()),
            )
        })?;
    }
    fs::create_dir_all(&host_run_dir).map_err(|err| {
        (
            "jailer_chroot_io".to_owned(),
            format!("create chroot run dir `{}`: {err}", host_run_dir.display()),
        )
    })?;
    fs::create_dir_all(&host_scratch_dir).map_err(|err| {
        let _ = fs::remove_dir_all(&jail_dir);
        (
            "jailer_chroot_io".to_owned(),
            format!(
                "create chroot scratch dir `{}`: {err}",
                host_scratch_dir.display()
            ),
        )
    })?;

    let guard = JailerChrootGuard {
        chroot_base_dir: cfg.chroot_base_dir.clone(),
        jail_dir: jail_dir.clone(),
    };

    let dst_kernel = chroot_root.join(chroot_paths.kernel_image.trim_start_matches('/'));
    let dst_rootfs = chroot_root.join(chroot_paths.rootfs.trim_start_matches('/'));
    let dst_env = chroot_root.join(chroot_paths.env_erofs.trim_start_matches('/'));

    let kernel_mode = stage_readonly_artifact(host_kernel, &dst_kernel, cfg.uid, cfg.gid)
        .map_err(|err| ("jailer_stage_io".to_owned(), format!("stage kernel: {err}")))?;
    let rootfs_mode = stage_readonly_artifact(host_rootfs, &dst_rootfs, cfg.uid, cfg.gid)
        .map_err(|err| ("jailer_stage_io".to_owned(), format!("stage rootfs: {err}")))?;
    let env_mode =
        stage_readonly_artifact(host_env_erofs, &dst_env, cfg.uid, cfg.gid).map_err(|err| {
            (
                "jailer_stage_io".to_owned(),
                format!("stage env.erofs: {err}"),
            )
        })?;

    // Keep `jail_dir`, `chroot_root`, `host_run_dir`, and `host_scratch_dir`
    // owned by the provider UID (`kata-node`) so the provider can bind vsock
    // sockets, write `vm.json`, create `firecracker.log`, and clean up without
    // `CAP_DAC_OVERRIDE`. Grant group `cfg.gid` rwx (`0o770`) on `run/` and
    // `scratch/` so the jailed Firecracker process can bind `/run/firecracker.sock`,
    // dial `/run/vsock.sock_*`, write `/run/firecracker.log`, and use `/scratch`.
    let _ = fs::set_permissions(&jail_dir, Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&chroot_root, Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&host_run_dir, Permissions::from_mode(0o770));
    let _ = fs::set_permissions(&host_scratch_dir, Permissions::from_mode(0o770));
    try_chown_group_for_jail(&host_run_dir, cfg.gid);
    try_chown_group_for_jail(&host_scratch_dir, cfg.gid);

    Ok(PreparedJailerChroot {
        jail_dir,
        chroot_root,
        host_run_dir,
        host_scratch_dir,
        host_api_sock,
        host_vsock_base,
        host_vm_json,
        host_vm_log,
        chroot_paths,
        staging_modes: JailedArtifactModes {
            kernel: kernel_mode,
            rootfs: rootfs_mode,
            env_erofs: env_mode,
        },
        guard,
    })
}

/// Build the deterministic `jailer` argv launching Firecracker inside the chroot
/// with `--api-sock /run/firecracker.sock` and `--config-file /run/vm.json`.
///
/// Never emits `--no-seccomp`.
pub fn build_jailer_argv(
    cfg: &JailerConfig,
    exec_file: &Path,
    vm_id: &str,
    chroot_paths: &JailedVmPaths,
) -> Result<Vec<String>, (String, String)> {
    validate_jailer_config(cfg)?;
    validate_jailer_vm_id(vm_id)?;
    let _ = validated_exec_basename(exec_file)?;

    let exec_str = exec_file.to_str().ok_or_else(|| {
        (
            "jailer_exec_file_invalid".to_owned(),
            format!("exec_file `{}` is not valid UTF-8", exec_file.display()),
        )
    })?;
    let chroot_base_str = cfg.chroot_base_dir.to_str().ok_or_else(|| {
        (
            "jailer_chroot_base_invalid".to_owned(),
            format!(
                "chroot_base_dir `{}` is not valid UTF-8",
                cfg.chroot_base_dir.display()
            ),
        )
    })?;

    let mut argv = vec![
        "--id".to_owned(),
        vm_id.to_owned(),
        "--exec-file".to_owned(),
        exec_str.to_owned(),
        "--uid".to_owned(),
        cfg.uid.to_string(),
        "--gid".to_owned(),
        cfg.gid.to_string(),
        "--chroot-base-dir".to_owned(),
        chroot_base_str.to_owned(),
    ];
    if let Some(ref netns) = cfg.netns {
        let netns_str = netns.to_str().ok_or_else(|| {
            (
                "jailer_netns_invalid".to_owned(),
                format!("netns `{}` is not valid UTF-8", netns.display()),
            )
        })?;
        argv.push("--netns".to_owned());
        argv.push(netns_str.to_owned());
    }
    if cfg.new_pid_ns {
        argv.push("--new-pid-ns".to_owned());
    }
    if let Some(ref cg_ver) = cfg.cgroup_version {
        argv.push("--cgroup-version".to_owned());
        argv.push(cg_ver.clone());
    }
    argv.extend([
        "--".to_owned(),
        "--api-sock".to_owned(),
        chroot_paths.api_sock.clone(),
        "--config-file".to_owned(),
        chroot_paths.vm_json.clone(),
        "--log-path".to_owned(),
        chroot_paths.vm_log.clone(),
        "--level".to_owned(),
        "Warning".to_owned(),
    ]);
    Ok(argv)
}

/// Decide whether a source regular file may safely be hard-linked into the
/// jailer chroot as a read-only artifact for `(jail_uid, jail_gid)`.
///
/// Hard-linking is allowed ONLY when ALL of the following hold:
/// 1. The source inode is neither owned by `jail_uid` nor group-owned by
///    `jail_gid` (so the jailed VMM cannot `chmod` or mutate a shared host inode).
/// 2. No write bits are set (`(src_mode & 0o222) == 0`).
/// 3. World-read is set (`(src_mode & 0o004) != 0`), so the jailed UID/GID can
///    read the file inside the chroot (excluding `0600`/`0640` cache files).
#[must_use]
pub const fn can_safely_hardlink_readonly(
    source_user: u32,
    source_group: u32,
    source_mode: u32,
    target_user: u32,
    target_group: u32,
) -> bool {
    source_user != target_user
        && source_group != target_group
        && (source_mode & 0o222) == 0
        && (source_mode & 0o004) != 0
}

/// Stage a read-only artifact into `dst` safely for `(target_user, target_group)`.
///
/// Hard-links ONLY when `src` is a real non-symlink regular file satisfying
/// [`can_safely_hardlink_readonly`] (e.g., `/nix/store` `0:0 0444` images);
/// otherwise — or on `EXDEV`/`EPERM`/`EACCES` — copies to an isolated new inode
/// with mode `0o444`.
pub fn stage_readonly_artifact(
    src: &Path,
    dst: &Path,
    target_user: u32,
    target_group: u32,
) -> io::Result<StagedFileMode> {
    stage_readonly_artifact_with_linker(src, dst, target_user, target_group, |s, d| {
        fs::hard_link(s, d)
    })
}

fn stage_readonly_artifact_with_linker(
    src: &Path,
    dst: &Path,
    target_user: u32,
    target_group: u32,
    hard_link_fn: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<StagedFileMode> {
    let lmeta = fs::symlink_metadata(src)?;
    let allow_hardlink = !lmeta.file_type().is_symlink()
        && lmeta.file_type().is_file()
        && can_safely_hardlink_readonly(
            lmeta.uid(),
            lmeta.gid(),
            lmeta.mode(),
            target_user,
            target_group,
        );
    if !allow_hardlink {
        return copy_readonly_artifact(src, dst);
    }
    match hard_link_fn(src, dst) {
        Ok(()) => Ok(StagedFileMode::HardLinked),
        Err(err) if is_copy_fallback_hardlink_error(&err) => copy_readonly_artifact(src, dst),
        Err(err) => Err(err),
    }
}

fn copy_readonly_artifact(src: &Path, dst: &Path) -> io::Result<StagedFileMode> {
    fs::copy(src, dst)?;
    fs::set_permissions(dst, Permissions::from_mode(0o444))?;
    Ok(StagedFileMode::CopiedFallback)
}

fn is_copy_fallback_hardlink_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::CrossesDevices | io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    // Linux EXDEV = 18, EPERM = 1, EACCES = 13.
    matches!(err.raw_os_error(), Some(18 | 1 | 13))
}

/// Best-effort safe `chown(2)` (via `rustix::fs::chown`) updating ONLY the
/// group ownership to `gid` while keeping the provider UID as owner, so
/// non-root `kata-node` keeps full owner access without `CAP_DAC_OVERRIDE`
/// and the jailed Firecracker process gets group access (`0o770`/`0o660`/`0o440`).
/// Best-effort `fchownat(..., AT_SYMLINK_NOFOLLOW)` group ownership update so
/// a jailed VMM process running under `jail_gid` can connect to host vsock
/// sockets without ever following symlinks.
pub fn try_chown_group_for_jail(path: &Path, gid: u32) {
    let gid = rustix::process::Gid::from_raw(gid);
    let _ = rustix::fs::chownat(
        rustix::fs::CWD,
        path,
        None,
        Some(gid),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    );
}

/// Best-effort reclaim of owner UID + directory `0o700` permissions inside
/// `jail_dir` before `remove_dir_all` (never follows symlinks).
fn reclaim_tree_for_cleanup(root: &Path) {
    let euid = rustix::process::geteuid();
    reclaim_tree_recursive(root, euid);
}

fn reclaim_tree_recursive(path: &Path, euid: rustix::process::Uid) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let _ = rustix::fs::chownat(
        rustix::fs::CWD,
        path,
        Some(euid),
        None,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    );
    if meta.is_dir() {
        let _ = fs::set_permissions(path, Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                reclaim_tree_recursive(&entry.path(), euid);
            }
        }
    }
}

fn validate_jailed_socket_paths(
    host_api_sock: &Path,
    host_vsock_base: &Path,
) -> Result<(), (String, String)> {
    let api_len = host_api_sock.as_os_str().as_encoded_bytes().len();
    if api_len >= MAX_HOST_UNIX_SOCKET_BYTES {
        return Err((
            "jailer_vsock_path_too_long".to_owned(),
            format!(
                "jailed Firecracker API socket path `{}` is {api_len} bytes (limit < {MAX_HOST_UNIX_SOCKET_BYTES} for Linux SUN_LEN); use a shorter --firecracker-jailer-chroot-base",
                host_api_sock.display()
            ),
        ));
    }
    for port in [
        VSOCK_PORT_CONTROL,
        VSOCK_PORT_TOOLHOST,
        VSOCK_PORT_EGRESS,
        VSOCK_PORT_BUILD_CACHE,
    ] {
        let listener_path = format!("{}_{port}", host_vsock_base.display());
        if listener_path.len() >= MAX_HOST_UNIX_SOCKET_BYTES {
            return Err((
                "jailer_vsock_path_too_long".to_owned(),
                format!(
                    "jailed Firecracker vsock listener path `{listener_path}` is {} bytes (limit < {MAX_HOST_UNIX_SOCKET_BYTES} for Linux SUN_LEN); use a shorter --firecracker-jailer-chroot-base",
                    listener_path.len()
                ),
            ));
        }
    }
    Ok(())
}

/// Connect from the host to Firecracker's jailed API socket
/// (`<chroot_root>/run/firecracker.sock`), polling until it appears, `timeout`
/// elapses, `cancel` is raised, or `check_exited` reports the child exited.
pub fn connect_jailed_api_socket(
    host_api_sock: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
    mut check_exited: impl FnMut() -> Option<String>,
) -> Result<UnixStream, String> {
    let deadline = Instant::now() + timeout;
    let mut reclaimed_owner = false;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled while waiting for jailed Firecracker API socket".to_owned());
        }
        if let Some(exit_diag) = check_exited() {
            return Err(format!(
                "jailed Firecracker exited before API socket `{}` became ready ({exit_diag})",
                host_api_sock.display()
            ));
        }
        match UnixStream::connect(host_api_sock) {
            Ok(stream) => return Ok(stream),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied && !reclaimed_owner => {
                // Under non-root `--mode system` (`User=kata-node` with `CAP_CHOWN`
                // and zero `CAP_DAC_OVERRIDE`), Firecracker binds `/run/firecracker.sock`
                // owned by `cfg.uid:cfg.gid` (`0755`), so `connect(2)` returns EACCES.
                // Reclaiming owner UID via `CAP_CHOWN` (without following symlinks)
                // lets the host connect without disturbing Firecracker's bound listener fd.
                reclaimed_owner = true;
                if fs::symlink_metadata(host_api_sock).is_ok_and(|m| !m.file_type().is_symlink()) {
                    let euid = rustix::process::geteuid();
                    let _ = rustix::fs::chownat(
                        rustix::fs::CWD,
                        host_api_sock,
                        Some(euid),
                        None,
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    );
                    continue;
                }
                return Err(format!(
                    "connect jailed Firecracker API socket `{}`: {err}",
                    host_api_sock.display()
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                if let Some(exit_diag) = check_exited() {
                    return Err(format!(
                        "jailed Firecracker exited before API socket `{}` became ready ({exit_diag})",
                        host_api_sock.display()
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out connecting to jailed Firecracker API socket `{}`: {err}",
                        host_api_sock.display()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                return Err(format!(
                    "connect jailed Firecracker API socket `{}`: {err}",
                    host_api_sock.display()
                ));
            }
        }
    }
}

/// Probe Firecracker's jailed API socket (`GET / HTTP/1.1`) from the host to
/// verify the jailed VMM control socket is live and responsive.
#[cfg_attr(not(test), allow(dead_code))]
pub fn probe_jailed_api_socket(
    host_api_sock: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let mut stream = connect_jailed_api_socket(host_api_sock, timeout, cancel, || None)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|err| format!("write GET / to jailed API socket: {err}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|err| format!("read GET / response from jailed API socket: {err}"))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn validate_abs_clean_path(label: &str, code: &str, path: &Path) -> Result<(), (String, String)> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err((
            code.to_owned(),
            format!(
                "Firecracker jailer {label} must be an absolute path, got `{}`",
                path.display()
            ),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err((
            code.to_owned(),
            format!(
                "Firecracker jailer {label} must not contain `..`: `{}`",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    fn sample_cfg(chroot_base: &Path) -> JailerConfig {
        JailerConfig {
            jailer_bin: PathBuf::from("/usr/bin/jailer"),
            uid: 10001,
            gid: 10001,
            chroot_base_dir: chroot_base.to_path_buf(),
            netns: None,
            new_pid_ns: true,
            cgroup_version: Some("2".to_owned()),
        }
    }

    #[test]
    fn validates_and_refuses_root_uid_gid_relative_paths_and_traversal() {
        let base = Path::new("/srv/jailer");
        let valid = sample_cfg(base);
        validate_jailer_config(&valid).unwrap();

        let mut uid0 = valid.clone();
        uid0.uid = 0;
        assert_eq!(
            validate_jailer_config(&uid0).unwrap_err().0,
            "jailer_uid_root_refused"
        );

        let mut gid0 = valid.clone();
        gid0.gid = 0;
        assert_eq!(
            validate_jailer_config(&gid0).unwrap_err().0,
            "jailer_gid_root_refused"
        );

        let mut rel_bin = valid.clone();
        rel_bin.jailer_bin = PathBuf::from("jailer");
        assert_eq!(
            validate_jailer_config(&rel_bin).unwrap_err().0,
            "jailer_bin_invalid"
        );

        let mut trav_base = valid.clone();
        trav_base.chroot_base_dir = PathBuf::from("/srv/../etc");
        assert_eq!(
            validate_jailer_config(&trav_base).unwrap_err().0,
            "jailer_chroot_base_invalid"
        );

        let mut bad_netns = valid.clone();
        bad_netns.netns = Some(PathBuf::from("relative/netns"));
        assert_eq!(
            validate_jailer_config(&bad_netns).unwrap_err().0,
            "jailer_netns_invalid"
        );

        let mut bad_cg = valid;
        bad_cg.cgroup_version = Some("3".to_owned());
        assert_eq!(
            validate_jailer_config(&bad_cg).unwrap_err().0,
            "jailer_cgroup_version_invalid"
        );

        let overlong = "a".repeat(65);
        for bad_id in [
            "",
            "../escape",
            "a/b",
            "vm.id",
            "has space",
            "fc-attempt_01",
            overlong.as_str(),
        ] {
            assert_eq!(
                validate_jailer_vm_id(bad_id).unwrap_err().0,
                "jailer_vm_id_invalid",
                "must refuse vm_id `{bad_id}`"
            );
        }
        validate_jailer_vm_id("fc-attempt-01").unwrap();
    }

    #[test]
    fn privilege_check_refuses_user_mode_and_partial_caps_and_admits_root_or_full_caps() {
        let err = validate_jailer_privileges(1000, 0).unwrap_err();
        assert_eq!(err.0, "firecracker_jailer_requires_system_mode");
        assert!(err.1.contains("--mode system"), "{}", err.1);
        assert!(err.1.contains("CAP_CHOWN"), "{}", err.1);
        assert!(err.1.contains("CAP_SYS_CHROOT"), "{}", err.1);

        // CAP_SYS_ADMIN alone without CAP_CHOWN / CAP_SYS_CHROOT / CAP_MKNOD / SET*ID must refuse.
        let partial = validate_jailer_privileges(1000, 1u64 << CAP_SYS_ADMIN_BIT).unwrap_err();
        assert_eq!(partial.0, "firecracker_jailer_requires_system_mode");
        assert!(partial.1.contains("CAP_CHOWN"), "{}", partial.1);
        assert!(partial.1.contains("CAP_SYS_CHROOT"), "{}", partial.1);

        validate_jailer_privileges(0, 0).unwrap();
        validate_jailer_privileges(1000, REQUIRED_JAILER_CAP_MASK).unwrap();

        let status_unpriv =
            "Name:\tkata-provider\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n";
        assert_eq!(
            parse_proc_status_euid_and_cap_eff(status_unpriv),
            Some((1000, 0))
        );
        let status_full_caps = format!(
            "Name:\tkata-provider\nUid:\t998\t998\t998\t998\nCapEff:\t{REQUIRED_JAILER_CAP_MASK:016x}\n"
        );
        assert_eq!(
            parse_proc_status_euid_and_cap_eff(&status_full_caps),
            Some((998, REQUIRED_JAILER_CAP_MASK))
        );
    }

    #[test]
    fn deterministic_jailer_argv_and_chroot_path_translation() {
        let mut cfg = sample_cfg(Path::new("/srv/jailer"));
        cfg.netns = Some(PathBuf::from("/var/run/netns/kata0"));
        let exec = Path::new("/nix/store/abc-firecracker/bin/firecracker");
        let paths = JailedVmPaths::for_rootfs(Path::new("/cache/rootfs.ext4"));
        assert_eq!(paths.kernel_image, "/vmlinux");
        assert_eq!(paths.rootfs, "/rootfs.ext4");
        assert_eq!(paths.env_erofs, "/env.erofs");
        assert_eq!(paths.vsock_uds, "/run/vsock.sock");
        assert_eq!(paths.api_sock, "/run/firecracker.sock");

        let argv = build_jailer_argv(&cfg, exec, "fc-test-1", &paths).unwrap();
        assert_eq!(
            argv,
            vec![
                "--id",
                "fc-test-1",
                "--exec-file",
                "/nix/store/abc-firecracker/bin/firecracker",
                "--uid",
                "10001",
                "--gid",
                "10001",
                "--chroot-base-dir",
                "/srv/jailer",
                "--netns",
                "/var/run/netns/kata0",
                "--new-pid-ns",
                "--cgroup-version",
                "2",
                "--",
                "--api-sock",
                "/run/firecracker.sock",
                "--config-file",
                "/run/vm.json",
                "--log-path",
                "/run/firecracker.log",
                "--level",
                "Warning",
            ]
        );
        assert!(
            !argv.iter().any(|a| a == "--no-seccomp"),
            "jailer argv must never disable seccomp"
        );
    }

    #[test]
    fn chroot_staging_hardlinks_falls_back_on_exdev_probes_api_sock_and_cleans_up() {
        // Use a short base under /tmp so `TMPDIR` (e.g. `/run/user/1000/kata-test-1000/...`)
        // cannot push `<chroot_root>/run/firecracker.sock` past Linux's 104-byte SUN_LEN.
        let tmp = tempfile::Builder::new()
            .prefix("kj")
            .tempdir_in("/tmp")
            .unwrap();
        let chroot_base = tmp.path().join("jb");
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("runtime.erofs");
        let env_img = tmp.path().join("env.erofs");
        fs::write(&kernel, b"kernel-bytes").unwrap();
        fs::write(&rootfs, b"rootfs-bytes").unwrap();
        fs::write(&env_img, b"env-bytes").unwrap();
        // Set 0o444 (immutable world-readable, matching /nix/store artifacts)
        // on kernel & rootfs, and keep env_img at 0o600 (simulating UMask=0077
        // cached image) to exercise BOTH safe hard-link AND forced isolated copy.
        fs::set_permissions(&kernel, Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&rootfs, Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&env_img, Permissions::from_mode(0o600)).unwrap();

        let current_user = rustix::process::geteuid().as_raw();
        let current_group = rustix::process::getegid().as_raw();
        let mut cfg = sample_cfg(&chroot_base);
        cfg.uid = if current_user == 10001 { 10002 } else { 10001 };
        cfg.gid = if current_group == 10001 { 10002 } else { 10001 };
        let exec = Path::new("/nix/store/abc-firecracker/bin/firecracker");

        let jail_dir_copy;
        {
            let prepared =
                prepare_jailer_chroot(&cfg, exec, "fc-stage-1", &kernel, &rootfs, &env_img)
                    .unwrap();
            jail_dir_copy = prepared.jail_dir.clone();
            assert_eq!(
                prepared.chroot_root,
                chroot_base.join("firecracker/fc-stage-1/root")
            );
            assert_eq!(prepared.staging_modes.kernel, StagedFileMode::HardLinked);
            assert_eq!(prepared.staging_modes.rootfs, StagedFileMode::HardLinked);
            assert_eq!(
                prepared.staging_modes.env_erofs,
                StagedFileMode::CopiedFallback,
                "0600 cached artifact must be copied to an isolated 0444 inode"
            );
            assert_eq!(
                fs::metadata(prepared.chroot_root.join("vmlinux"))
                    .unwrap()
                    .ino(),
                fs::metadata(&kernel).unwrap().ino(),
                "0444 non-jail-owned artifact on same mount must use hard link"
            );
            let staged_env_meta = fs::metadata(prepared.chroot_root.join("env.erofs")).unwrap();
            assert_ne!(
                staged_env_meta.ino(),
                fs::metadata(&env_img).unwrap().ino(),
                "0600 artifact must NOT share inode with host cache"
            );
            assert_eq!(staged_env_meta.mode() & 0o777, 0o444);
            assert!(prepared.host_run_dir.is_dir());
            assert!(prepared.host_scratch_dir.is_dir());
            assert_eq!(
                fs::metadata(&prepared.chroot_root).unwrap().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&prepared.host_run_dir).unwrap().mode() & 0o777,
                0o770
            );
            assert_eq!(
                fs::metadata(&prepared.host_scratch_dir).unwrap().mode() & 0o777,
                0o770
            );
            assert_eq!(
                fs::metadata(&prepared.host_run_dir).unwrap().uid(),
                current_user,
                "host_run_dir must stay owned by provider UID (no CAP_DAC_OVERRIDE required)"
            );

            // Create a read-only subdir inside chroot_root to prove cleanup_now
            // reclaims directory permissions before removing jail_dir.
            let ro_dir = prepared.chroot_root.join("dev");
            fs::create_dir(&ro_dir).unwrap();
            fs::write(ro_dir.join("placeholder"), b"x").unwrap();
            fs::set_permissions(&ro_dir, Permissions::from_mode(0o500)).unwrap();

            // Simulate Firecracker listening on `<chroot_root>/run/firecracker.sock`.
            let listener = UnixListener::bind(&prepared.host_api_sock).unwrap();
            let server = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut req = [0u8; 256];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            });
            let cancel = AtomicBool::new(false);
            let resp =
                probe_jailed_api_socket(&prepared.host_api_sock, Duration::from_secs(2), &cancel)
                    .unwrap();
            assert!(resp.contains("200 OK"), "{resp}");
            server.join().unwrap();
        }

        // Guard drop must deterministically remove `<chroot_base>/firecracker/fc-stage-1`.
        assert!(
            !jail_dir_copy.exists(),
            "jailer chroot guard must clean up jail_dir on teardown"
        );

        // Verify EXDEV fallback copies bytes cleanly with 0444 permissions.
        let copy_dst = tmp.path().join("copied-kernel");
        let mode = stage_readonly_artifact_with_linker(
            &kernel,
            &copy_dst,
            cfg.uid,
            cfg.gid,
            |_, _| Err(io::Error::from_raw_os_error(18)), // EXDEV
        )
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        assert_eq!(fs::read(&copy_dst).unwrap(), b"kernel-bytes");
        assert_eq!(fs::metadata(&copy_dst).unwrap().mode() & 0o777, 0o444);
        assert_ne!(
            fs::metadata(&copy_dst).unwrap().ino(),
            fs::metadata(&kernel).unwrap().ino()
        );
    }

    #[test]
    fn stage_readonly_artifact_never_hardlinks_writable_unreadable_jail_owned_or_symlink_sources() {
        // Pure predicate checks for jail UID/GID and mode bits.
        assert!(can_safely_hardlink_readonly(0, 0, 0o100_444, 10001, 10001));
        assert!(can_safely_hardlink_readonly(0, 0, 0o100_555, 10001, 10001));
        assert!(!can_safely_hardlink_readonly(0, 0, 0o100_644, 10001, 10001));
        assert!(!can_safely_hardlink_readonly(0, 0, 0o100_600, 10001, 10001));
        assert!(!can_safely_hardlink_readonly(0, 0, 0o100_440, 10001, 10001));
        assert!(!can_safely_hardlink_readonly(
            10001, 0, 0o100_444, 10001, 10001
        ));
        assert!(!can_safely_hardlink_readonly(
            0, 10001, 0o100_444, 10001, 10001
        ));

        let tmp = tempfile::tempdir().unwrap();
        let current_user = rustix::process::geteuid().as_raw();
        let current_group = rustix::process::getegid().as_raw();
        let other_user = if current_user == 10001 { 10002 } else { 10001 };
        let other_group = if current_group == 10001 { 10002 } else { 10001 };

        // 1. Writable 0644 file -> must copy (never invoke hard_link).
        let writable = tmp.path().join("writable.erofs");
        fs::write(&writable, b"writable").unwrap();
        fs::set_permissions(&writable, Permissions::from_mode(0o644)).unwrap();
        let dst_w = tmp.path().join("dst-writable");
        let mode = stage_readonly_artifact_with_linker(
            &writable,
            &dst_w,
            other_user,
            other_group,
            |_, _| panic!("hard_link must not be invoked for writable source"),
        )
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        assert_eq!(fs::metadata(&dst_w).unwrap().mode() & 0o777, 0o444);
        assert_ne!(
            fs::metadata(&dst_w).unwrap().ino(),
            fs::metadata(&writable).unwrap().ino()
        );

        // 2. Unreadable 0600 (UMask=0077) file -> must copy (never invoke hard_link).
        let private = tmp.path().join("private.erofs");
        fs::write(&private, b"private").unwrap();
        fs::set_permissions(&private, Permissions::from_mode(0o600)).unwrap();
        let dst_p = tmp.path().join("dst-private");
        let mode = stage_readonly_artifact_with_linker(
            &private,
            &dst_p,
            other_user,
            other_group,
            |_, _| panic!("hard_link must not be invoked for 0600 source"),
        )
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        assert_eq!(fs::metadata(&dst_p).unwrap().mode() & 0o777, 0o444);

        // 3. 0444 file owned by jail_uid (or jail_gid) -> must copy (never invoke hard_link).
        let jail_owned = tmp.path().join("jail-owned.erofs");
        fs::write(&jail_owned, b"owned").unwrap();
        fs::set_permissions(&jail_owned, Permissions::from_mode(0o444)).unwrap();
        let dst_u = tmp.path().join("dst-jail-uid");
        let mode = stage_readonly_artifact_with_linker(
            &jail_owned,
            &dst_u,
            current_user,
            other_group,
            |_, _| panic!("hard_link must not be invoked when src_uid == jail_uid"),
        )
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        let dst_g = tmp.path().join("dst-jail-gid");
        let mode = stage_readonly_artifact_with_linker(
            &jail_owned,
            &dst_g,
            other_user,
            current_group,
            |_, _| panic!("hard_link must not be invoked when src_gid == jail_gid"),
        )
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);

        // 4. Symlink source -> must copy into real file inside chroot (never hard_link symlink).
        let link = tmp.path().join("link.erofs");
        std::os::unix::fs::symlink(&jail_owned, &link).unwrap();
        let dst_l = tmp.path().join("dst-link");
        let mode =
            stage_readonly_artifact_with_linker(&link, &dst_l, other_user, other_group, |_, _| {
                panic!("hard_link must not be invoked for symlink source")
            })
            .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        assert!(
            !fs::symlink_metadata(&dst_l)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&dst_l).unwrap(), b"owned");
    }

    #[test]
    fn prepare_jailer_chroot_refuses_sun_len_overflow_and_connect_fails_fast_on_child_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let long_base = tmp.path().join("x".repeat(80));
        let cfg = sample_cfg(&long_base);
        let exec = Path::new("/nix/store/abc-firecracker/bin/firecracker");
        let dummy = tmp.path().join("dummy");
        fs::write(&dummy, b"ok").unwrap();
        let err =
            prepare_jailer_chroot(&cfg, exec, "fc-long-1", &dummy, &dummy, &dummy).unwrap_err();
        assert_eq!(err.0, "jailer_vsock_path_too_long");
        assert!(err.1.contains("SUN_LEN"), "{}", err.1);

        // Fast-fail when jailed Firecracker exits before API socket appears.
        let missing_sock = tmp.path().join("never-created.sock");
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let err = connect_jailed_api_socket(&missing_sock, Duration::from_secs(5), &cancel, || {
            Some("exit status 1".to_owned())
        })
        .unwrap_err();
        assert!(err.contains("exited before API socket"), "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "connect_jailed_api_socket must fail fast on child exit, took {:?}",
            start.elapsed()
        );
    }
}
