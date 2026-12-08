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
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Linux `CAP_SYS_ADMIN` capability bit index (`21`).
const CAP_SYS_ADMIN_BIT: u32 = 21;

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

/// Validate a Firecracker `--id` / chroot directory component: non-empty,
/// ASCII `[A-Za-z0-9_-]`, max 64 chars, no `/` or `..`.
pub fn validate_jailer_vm_id(vm_id: &str) -> Result<(), (String, String)> {
    if vm_id.is_empty()
        || vm_id.len() > 64
        || vm_id.contains("..")
        || vm_id.contains('/')
        || vm_id.contains('\\')
        || !vm_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err((
            "jailer_vm_id_invalid".to_owned(),
            format!(
                "Firecracker jailer vm_id `{vm_id}` must be 1..=64 ASCII [A-Za-z0-9_-] characters"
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
/// `--mode user` without root or `CAP_SYS_ADMIN`.
pub fn validate_jailer_privileges(
    effective_uid: u32,
    has_cap_sys_admin: bool,
) -> Result<(), (String, String)> {
    if effective_uid == 0 || has_cap_sys_admin {
        return Ok(());
    }
    Err((
        "firecracker_jailer_requires_system_mode".to_owned(),
        format!(
            "Firecracker jailer requires root or CAP_SYS_ADMIN (current euid={effective_uid}, \
             CAP_SYS_ADMIN=false); run under `--mode system` (or NixOS \
             `services.kata.node.firecracker.jailer.enable = true`), or omit \
             `--firecracker-jailer-*` for unprivileged `--mode user` execution"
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
    let (euid, has_cap_sys_admin) =
        parse_proc_status_euid_and_cap_sys_admin(&status).ok_or_else(|| {
            (
                "firecracker_jailer_requires_system_mode".to_owned(),
                "failed to parse Uid/CapEff from /proc/self/status".to_owned(),
            )
        })?;
    validate_jailer_privileges(euid, has_cap_sys_admin)
}

/// Parse `(effective_uid, has_cap_sys_admin)` from Linux `/proc/self/status` text.
#[must_use]
pub fn parse_proc_status_euid_and_cap_sys_admin(status: &str) -> Option<(u32, bool)> {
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
    let euid = euid?;
    let cap_eff = cap_eff?;
    let has_sys_admin = (cap_eff & (1u64 << CAP_SYS_ADMIN_BIT)) != 0;
    Some((euid, has_sys_admin))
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

    // Clean any stale leftover directory for this vm_id, then construct fresh dirs.
    if jail_dir.symlink_metadata().is_ok() {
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

    let chroot_paths = JailedVmPaths::for_rootfs(host_rootfs);
    let dst_kernel = chroot_root.join(chroot_paths.kernel_image.trim_start_matches('/'));
    let dst_rootfs = chroot_root.join(chroot_paths.rootfs.trim_start_matches('/'));
    let dst_env = chroot_root.join(chroot_paths.env_erofs.trim_start_matches('/'));

    let kernel_mode = stage_readonly_artifact(host_kernel, &dst_kernel)
        .map_err(|err| ("jailer_stage_io".to_owned(), format!("stage kernel: {err}")))?;
    let rootfs_mode = stage_readonly_artifact(host_rootfs, &dst_rootfs)
        .map_err(|err| ("jailer_stage_io".to_owned(), format!("stage rootfs: {err}")))?;
    let env_mode = stage_readonly_artifact(host_env_erofs, &dst_env).map_err(|err| {
        (
            "jailer_stage_io".to_owned(),
            format!("stage env.erofs: {err}"),
        )
    })?;

    // Ensure the jailed UID/GID can traverse `root/` and write inside `run/` and `scratch/`.
    let _ = fs::set_permissions(&chroot_root, Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&host_run_dir, Permissions::from_mode(0o770));
    let _ = fs::set_permissions(&host_scratch_dir, Permissions::from_mode(0o770));
    try_chown_for_jail(&host_run_dir, cfg.uid, cfg.gid);
    try_chown_for_jail(&host_scratch_dir, cfg.uid, cfg.gid);

    let host_api_sock = chroot_root.join(chroot_paths.api_sock.trim_start_matches('/'));
    let host_vsock_base = chroot_root.join(chroot_paths.vsock_uds.trim_start_matches('/'));
    let host_vm_json = chroot_root.join(chroot_paths.vm_json.trim_start_matches('/'));
    let host_vm_log = chroot_root.join(chroot_paths.vm_log.trim_start_matches('/'));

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

/// Stage a read-only artifact into `dst` via `hard_link`, falling back to
/// `fs::copy` ONLY across mount boundaries (`EXDEV`) or kernel
/// `fs.protected_hardlinks` ownership boundaries (`EPERM`/`EACCES`).
pub fn stage_readonly_artifact(src: &Path, dst: &Path) -> io::Result<StagedFileMode> {
    stage_readonly_artifact_with_linker(src, dst, |s, d| fs::hard_link(s, d))
}

fn stage_readonly_artifact_with_linker(
    src: &Path,
    dst: &Path,
    hard_link_fn: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<StagedFileMode> {
    match hard_link_fn(src, dst) {
        Ok(()) => Ok(StagedFileMode::HardLinked),
        Err(err) if is_copy_fallback_hardlink_error(&err) => {
            fs::copy(src, dst)?;
            let _ = fs::set_permissions(dst, Permissions::from_mode(0o444));
            Ok(StagedFileMode::CopiedFallback)
        }
        Err(err) => Err(err),
    }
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

/// Best-effort safe `chown(2)` (via `rustix::fs::chown`) so the jailed UID/GID
/// owns writable chroot dirs/sockets when running under `--mode system`.
pub fn try_chown_for_jail(path: &Path, uid: u32, gid: u32) {
    let uid = rustix::process::Uid::from_raw(uid);
    let gid = rustix::process::Gid::from_raw(gid);
    let _ = rustix::fs::chown(path, Some(uid), Some(gid));
}

/// Connect from the host to Firecracker's jailed API socket
/// (`<chroot_root>/run/firecracker.sock`), polling until it appears or `timeout`
/// elapses.
pub fn connect_jailed_api_socket(
    host_api_sock: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<UnixStream, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled while waiting for jailed Firecracker API socket".to_owned());
        }
        match UnixStream::connect(host_api_sock) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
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
    let mut stream = connect_jailed_api_socket(host_api_sock, timeout, cancel)?;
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
    use std::os::unix::fs::MetadataExt as _;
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

        for bad_id in ["", "../escape", "a/b", "vm.id", "has space"] {
            assert_eq!(
                validate_jailer_vm_id(bad_id).unwrap_err().0,
                "jailer_vm_id_invalid",
                "must refuse vm_id `{bad_id}`"
            );
        }
        validate_jailer_vm_id("fc-attempt_01").unwrap();
    }

    #[test]
    fn privilege_check_refuses_user_mode_and_admits_root_or_cap_sys_admin() {
        let err = validate_jailer_privileges(1000, false).unwrap_err();
        assert_eq!(err.0, "firecracker_jailer_requires_system_mode");
        assert!(err.1.contains("--mode system"), "{}", err.1);

        validate_jailer_privileges(0, false).unwrap();
        validate_jailer_privileges(1000, true).unwrap();

        let status_unpriv =
            "Name:\tkata-provider\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n";
        assert_eq!(
            parse_proc_status_euid_and_cap_sys_admin(status_unpriv),
            Some((1000, false))
        );
        let status_cap =
            "Name:\tkata-provider\nUid:\t998\t998\t998\t998\nCapEff:\t0000000000200000\n";
        assert_eq!(
            parse_proc_status_euid_and_cap_sys_admin(status_cap),
            Some((998, true))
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
        let tmp = tempfile::tempdir().unwrap();
        let chroot_base = tmp.path().join("jailer-base");
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("runtime.erofs");
        let env_img = tmp.path().join("env.erofs");
        fs::write(&kernel, b"kernel-bytes").unwrap();
        fs::write(&rootfs, b"rootfs-bytes").unwrap();
        fs::write(&env_img, b"env-bytes").unwrap();

        let cfg = sample_cfg(&chroot_base);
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
            assert_eq!(prepared.staging_modes.env_erofs, StagedFileMode::HardLinked);
            assert_eq!(
                fs::metadata(prepared.chroot_root.join("vmlinux"))
                    .unwrap()
                    .ino(),
                fs::metadata(&kernel).unwrap().ino(),
                "same-mount staging must use hard link"
            );
            assert!(prepared.host_run_dir.is_dir());
            assert!(prepared.host_scratch_dir.is_dir());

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

        // Verify EXDEV fallback copies bytes cleanly with read-only permissions.
        let copy_dst = tmp.path().join("copied-kernel");
        let mode = stage_readonly_artifact_with_linker(&kernel, &copy_dst, |_, _| {
            Err(io::Error::from_raw_os_error(18)) // EXDEV
        })
        .unwrap();
        assert_eq!(mode, StagedFileMode::CopiedFallback);
        assert_eq!(fs::read(&copy_dst).unwrap(), b"kernel-bytes");
        assert_ne!(
            fs::metadata(&copy_dst).unwrap().ino(),
            fs::metadata(&kernel).unwrap().ino()
        );
    }
}
