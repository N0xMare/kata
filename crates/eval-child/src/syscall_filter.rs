//! Seccomp allow-list for the confined evaluation child (Linux x86_64).
//!
//! Compiled by kata's own [`kata_types::sandbox_seccomp::allow_list_program`]
//! and installed on every thread (`SECCOMP_FILTER_FLAG_TSYNC`) under
//! `PR_SET_NO_NEW_PRIVS` before any untrusted Starlark bundle or template
//! bytes are read from the parent.
//!
//! # Refused set
//!
//! Every syscall outside the explicit allowlist — including `socket`,
//! `connect`, `execve`, `fork`/`vfork`, `ptrace`, `process_vm_readv`, and any
//! `openat` other than `O_RDONLY | O_CLOEXEC` (which returns `EACCES`) — ends
//! the child immediately with `SIGSYS` (`SECCOMP_RET_KILL_PROCESS`).

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use kata_types::sandbox_seccomp::{Admit, AllowedSyscall, SockFilter, allow_list_program};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const HELD_FDS: [u32; 3] = [0, 1, 2];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const CLONE_NEW: libc::c_int = libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn errno(code: libc::c_int) -> u32 {
    u32::try_from(code).expect("an errno")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn flags(bits: libc::c_int) -> u32 {
    u32::try_from(bits).expect("clone flags below bit 31")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn clocks() -> Admit {
    let values = [
        libc::CLOCK_REALTIME,
        libc::CLOCK_MONOTONIC,
        libc::CLOCK_PROCESS_CPUTIME_ID,
        libc::CLOCK_THREAD_CPUTIME_ID,
        libc::CLOCK_MONOTONIC_RAW,
        libc::CLOCK_REALTIME_COARSE,
        libc::CLOCK_MONOTONIC_COARSE,
        libc::CLOCK_BOOTTIME,
        libc::CLOCK_REALTIME_ALARM,
        libc::CLOCK_BOOTTIME_ALARM,
        libc::CLOCK_TAI,
    ]
    .into_iter()
    .map(|clock| u32::try_from(clock).expect("a clock id"))
    .collect();
    Admit::LowWordIn { arg: 0, values }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn allowed(pid: u32) -> Vec<AllowedSyscall> {
    let entry = |name, call: libc::c_long, admit| AllowedSyscall {
        name,
        nr: u32::try_from(call).expect("x86_64 syscall number"),
        admit,
    };
    let held = || Admit::LowWordIn {
        arg: 0,
        values: HELD_FDS.to_vec(),
    };
    vec![
        entry("read", libc::SYS_read, held()),
        entry("write", libc::SYS_write, held()),
        entry("close", libc::SYS_close, held()),
        entry(
            "writev",
            libc::SYS_writev,
            Admit::LowWordIn {
                arg: 0,
                values: vec![2],
            },
        ),
        entry("mmap", libc::SYS_mmap, Admit::Always),
        entry("mprotect", libc::SYS_mprotect, Admit::Always),
        entry("munmap", libc::SYS_munmap, Admit::Always),
        entry("brk", libc::SYS_brk, Admit::Always),
        entry("mremap", libc::SYS_mremap, Admit::Always),
        entry("madvise", libc::SYS_madvise, Admit::Always),
        entry("futex", libc::SYS_futex, Admit::Always),
        entry(
            "clone",
            libc::SYS_clone,
            Admit::LowWordMasked {
                arg: 0,
                mask: flags(libc::CLONE_THREAD | CLONE_NEW),
                value: flags(libc::CLONE_THREAD),
            },
        ),
        entry(
            "clone3",
            libc::SYS_clone3,
            Admit::Errno(errno(libc::ENOSYS)),
        ),
        entry("rseq", libc::SYS_rseq, Admit::Always),
        entry("set_robust_list", libc::SYS_set_robust_list, Admit::Always),
        entry(
            "prctl",
            libc::SYS_prctl,
            Admit::LowWordIn {
                arg: 0,
                values: vec![u32::try_from(libc::PR_SET_NAME).expect("PR_SET_NAME")],
            },
        ),
        entry(
            "sched_getaffinity",
            libc::SYS_sched_getaffinity,
            Admit::Always,
        ),
        entry("sched_yield", libc::SYS_sched_yield, Admit::Always),
        entry("gettid", libc::SYS_gettid, Admit::Always),
        entry("sigaltstack", libc::SYS_sigaltstack, Admit::Always),
        entry("getrandom", libc::SYS_getrandom, Admit::Always),
        entry("exit", libc::SYS_exit, Admit::Always),
        entry("exit_group", libc::SYS_exit_group, Admit::Always),
        entry("rt_sigaction", libc::SYS_rt_sigaction, Admit::Always),
        entry("rt_sigprocmask", libc::SYS_rt_sigprocmask, Admit::Always),
        entry("rt_sigreturn", libc::SYS_rt_sigreturn, Admit::Always),
        entry("restart_syscall", libc::SYS_restart_syscall, Admit::Always),
        entry("getpid", libc::SYS_getpid, Admit::Always),
        entry(
            "tgkill",
            libc::SYS_tgkill,
            Admit::LowWordIn {
                arg: 0,
                values: vec![pid],
            },
        ),
        entry("clock_gettime", libc::SYS_clock_gettime, clocks()),
        entry("clock_getres", libc::SYS_clock_getres, clocks()),
        entry("gettimeofday", libc::SYS_gettimeofday, Admit::Always),
        entry("time", libc::SYS_time, Admit::Always),
        entry(
            "openat",
            libc::SYS_openat,
            Admit::ErrnoWhenLowWordIs {
                arg: 2,
                value: u32::try_from(libc::O_RDONLY | libc::O_CLOEXEC).expect("open flags"),
                errno: errno(libc::EACCES),
            },
        ),
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn install() -> Result<(), String> {
    let program = allow_list_program(&allowed(std::process::id()))
        .map_err(|refusal| format!("eval-child seccomp filter failed to compile ({refusal})"))?;
    load(&program)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn load(program: &[SockFilter]) -> Result<(), String> {
    let filters: Vec<libc::sock_filter> = program
        .iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    let len = u16::try_from(filters.len()).map_err(|_| {
        format!(
            "eval-child seccomp filter length {} exceeds u16",
            filters.len()
        )
    })?;
    rustix::thread::set_no_new_privs(true)
        .map_err(|error| format!("PR_SET_NO_NEW_PRIVS failed ({error})"))?;
    let prog = libc::sock_fprog {
        len,
        filter: filters.as_ptr().cast_mut(),
    };
    // SAFETY: `filters` holds `len` valid `sock_filter` instructions and
    // outlives the synchronous `seccomp(2)` syscall, as does `prog`.
    #[allow(unsafe_code)]
    let loaded = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &raw const prog,
        )
    };
    match loaded {
        0 => Ok(()),
        -1 => Err(format!(
            "seccomp(2) refused eval-child filter ({})",
            std::io::Error::last_os_error()
        )),
        tid => Err(format!(
            "seccomp(2) TSYNC could not synchronize thread {tid}"
        )),
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn install() -> Result<(), String> {
    Err("eval-child seccomp confinement is only supported on Linux x86_64".to_owned())
}
