//! `kata-oci-hook` — the `hooks.createContainer` binary every rootless-OCI
//! capsule's bundle carries ([`kata_worker::oci_bundle`]'s `hooks` render).
//!
//! # Where this process runs
//!
//! OCI `createContainer` hooks execute on the HOST's mount and user namespaces
//! but INSIDE the container's network namespace, in the create phase — after
//! the runtime has built the namespaces and before it starts the container's
//! init. Measured on pinned youki 0.7.0:
//! the hook sees the host rootfs and runs with the runtime's own capabilities,
//! while the container's init keeps `CapEff=0`. That is why the file kata
//! renders into the spec is THIS binary and not a helper of the runtime's:
//! its two jobs are the two pieces of guest-network truth only a process
//! standing in the guest's namespace can produce.
//!
//! # The two subcommands
//!
//! * `kata-oci-hook loopback-up` — runs for EVERY capsule (`Offline` and
//!   `Egress` alike). Resolves `lo`'s interface index inside the container's
//!   network namespace via `SIOCGIFINDEX` (`rustix::net::netdevice::name_to_index`
//!   — never `/sys/class/net/lo/ifindex`, which belongs to the host's mount
//!   namespace), then speaks pure-Rust `NETLINK_ROUTE` (`RTM_NEWLINK` `IFF_UP`,
//!   `RTM_NEWADDR` `127.0.0.1/8`, `RTM_NEWADDR` `::1/128`) directly to the
//!   kernel. Takes zero arguments and spawns zero subprocesses.
//! * `kata-oci-hook hand-listener --port <P> --to <absolute host unix socket>` —
//!   runs ONLY for `Egress` capsules (strictly refused by `kata-provider-youki`
//!   when the plan's `OciHookMode` is `LoopbackOnly`). Binds `127.0.0.1:<P>`
//!   (requiring `P != 0`) inside this namespace, passes the LISTENING
//!   descriptor to the worker over `SCM_RIGHTS` on the host-side socket, and
//!   waits for the worker's one-byte acknowledgement before exiting. The wait
//!   is BOUNDED ([`ACK_BUDGET`]): a worker that never answers fails this hook,
//!   which fails the create — a guest whose proxy is absent is refused rather
//!   than started. The descriptor, not a port number, is what travels: the
//!   guest's whole network namespace owns `127.0.0.1:<P>` only while this
//!   listener is open, and the worker inheriting the fd is the claim that the
//!   proxy's accept queue is the same queue the guest will connect to.
//!
//! A non-zero exit is the refusal: youki treats any failed `createContainer`
//! hook as a failed create, which the worker's drive then reports as a refused
//! stage (a `kata_worker::oci_driver::OciDriveRefusal`) — never as a stage that
//! ran with broken loopback or without its declared egress.

#![forbid(unsafe_code)]

use std::io::IoSlice;
use std::io::Read;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddrV4;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::prelude::AsFd;
use std::path::{Component, Path};
use std::process::ExitCode;
use std::time::Duration;

use rustix::cmsg_space;
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
    SocketType, netdevice, recvfrom, sendmsg, sendto, socket_with,
};

/// The one payload byte the fd travels on. A receiver that reads the byte and
/// finds no ancillary message knows the handoff lied.
const FD_MARKER: u8 = b'F';

/// The one byte the worker sends back once the listener fd is ITS fd — the
/// handshake's second half, so a create cannot complete while the descriptor
/// still lives only in a process about to die.
const ACK_BYTE: u8 = b'A';

/// How long `hand-listener` waits for the worker's ack before failing the
/// create. Longer than the worker's own handoff gate
/// (`kata_worker::oci_driver::EGRESS_HANDOFF_BUDGET`), so the worker is the
/// clock that decides first; this bound exists for the case where the worker
/// is dead rather than slow.
const ACK_BUDGET: Duration = Duration::from_secs(45);

/// Exit code for every refusal this binary produces itself. Distinct from `1`
/// so a runtime log that reports `exit status 2` reads as "the hook refused"
/// rather than an unclassified failure.
const EXIT_REFUSED: u8 = 2;

// Linux rtnetlink constants (uapi/linux/netlink.h, rtnetlink.h, if.h, if_addr.h).
const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const IFF_UP: u32 = 0x1;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RT_SCOPE_HOST: u8 = 254;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

// Negated Linux errnos returned in `nlmsgerr.error`.
const NEG_EACCES: i32 = -13;
const NEG_EEXIST: i32 = -17;
const NEG_EOPNOTSUPP: i32 = -95;
const NEG_EAFNOSUPPORT: i32 = -97;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("kata-oci-hook: {reason}");
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [subcommand] if subcommand == "loopback-up" => loopback_up(),
        [subcommand, port_flag, port, to_flag, to]
            if subcommand == "hand-listener" && port_flag == "--port" && to_flag == "--to" =>
        {
            let port = port.parse::<u16>().map_err(|e| {
                format!(
                    "--port `{port}` is not a u16 ({e}); the bundle's render is the only caller"
                )
            })?;
            if port == 0 {
                return Err(
                    "--port 0 is refused; `hand-listener` binds a fixed guest loopback port \
                     rendered by `oci_bundle::spec_for`, never an ephemeral port"
                        .to_owned(),
                );
            }
            hand_listener(port, Path::new(to))
        }
        _ => Err(format!(
            "usage: `kata-oci-hook loopback-up` or \
             `kata-oci-hook hand-listener --port <1..=65535> --to <absolute unix socket>` — \
             got {args:?}. A `hooks.createContainer` entry is rendered by \
             `oci_bundle::spec_for` and is the only caller; anything else is a mistake."
        )),
    }
}

/// Resolve `lo`'s interface index inside the current network namespace via
/// `SIOCGIFINDEX` (never `/sys/class/net/lo/ifindex`, which belongs to the
/// host's mount namespace when this hook runs).
fn resolve_loopback_ifindex() -> Result<u32, String> {
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("open AF_UNIX socket for SIOCGIFINDEX on `lo`: {e}"))?;
    netdevice::name_to_index(&sock, "lo").map_err(|e| {
        format!(
            "resolve `lo` interface index in the container's network namespace: {e}. \
             Every Linux network namespace carries a loopback device; its absence means the \
             namespace is unusable."
        )
    })
}

/// Build an `RTM_NEWLINK` message that sets `IFF_UP` on `ifindex`.
///
/// Layout: 16-byte `nlmsghdr` + 16-byte `ifinfomsg` = 32 bytes.
fn build_rtm_newlink_up(ifindex: u32, seq: u32) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[0..4].copy_from_slice(&32u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    // ifinfomsg: ifi_family=0, pad=0, ifi_type=0, ifi_index, ifi_flags, ifi_change
    msg[20..24].copy_from_slice(&ifindex.cast_signed().to_ne_bytes());
    msg[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
    msg[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());
    msg
}

/// Build an `RTM_NEWADDR` message binding `127.0.0.1/8` (`RT_SCOPE_HOST`) on `ifindex`.
///
/// Layout: 16-byte `nlmsghdr` + 8-byte `ifaddrmsg` + 2 * (4-byte `rtattr` + 4-byte IPv4) = 40 bytes.
fn build_rtm_newaddr_v4_loopback(ifindex: u32, seq: u32) -> [u8; 40] {
    let mut msg = [0u8; 40];
    msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg[6..8]
        .copy_from_slice(&(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    // ifaddrmsg: family, prefixlen, flags, scope, index
    msg[16] = AF_INET;
    msg[17] = 8;
    msg[18] = 0;
    msg[19] = RT_SCOPE_HOST;
    msg[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    let octets = Ipv4Addr::LOCALHOST.octets();
    // RTA 1: IFA_LOCAL = 127.0.0.1
    msg[24..26].copy_from_slice(&8u16.to_ne_bytes());
    msg[26..28].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
    msg[28..32].copy_from_slice(&octets);
    // RTA 2: IFA_ADDRESS = 127.0.0.1
    msg[32..34].copy_from_slice(&8u16.to_ne_bytes());
    msg[34..36].copy_from_slice(&IFA_ADDRESS.to_ne_bytes());
    msg[36..40].copy_from_slice(&octets);
    msg
}

/// Build an `RTM_NEWADDR` message binding `::1/128` (`RT_SCOPE_HOST`) on `ifindex`.
///
/// Layout: 16-byte `nlmsghdr` + 8-byte `ifaddrmsg` + 2 * (4-byte `rtattr` + 16-byte IPv6) = 64 bytes.
fn build_rtm_newaddr_v6_loopback(ifindex: u32, seq: u32) -> [u8; 64] {
    let mut msg = [0u8; 64];
    msg[0..4].copy_from_slice(&64u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg[6..8]
        .copy_from_slice(&(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    // ifaddrmsg: family, prefixlen, flags, scope, index
    msg[16] = AF_INET6;
    msg[17] = 128;
    msg[18] = 0;
    msg[19] = RT_SCOPE_HOST;
    msg[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    let octets = Ipv6Addr::LOCALHOST.octets();
    // RTA 1: IFA_LOCAL = ::1
    msg[24..26].copy_from_slice(&20u16.to_ne_bytes());
    msg[26..28].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
    msg[28..44].copy_from_slice(&octets);
    // RTA 2: IFA_ADDRESS = ::1
    msg[44..46].copy_from_slice(&20u16.to_ne_bytes());
    msg[46..48].copy_from_slice(&IFA_ADDRESS.to_ne_bytes());
    msg[48..64].copy_from_slice(&octets);
    msg
}

/// Parse an `NLMSG_ERROR` acknowledgement and return its signed `nlmsgerr.error`
/// code (`0` on success, `-errno` on kernel failure).
fn parse_netlink_ack(reply: &[u8], expected_seq: u32) -> Result<i32, String> {
    if reply.len() < 20 {
        return Err(format!("truncated netlink reply ({} bytes)", reply.len()));
    }
    let nl_len = u32::from_ne_bytes([reply[0], reply[1], reply[2], reply[3]]) as usize;
    if nl_len < 20 || nl_len > reply.len() {
        return Err(format!(
            "malformed netlink nlmsg_len {nl_len} for {} received bytes",
            reply.len()
        ));
    }
    let nl_type = u16::from_ne_bytes([reply[4], reply[5]]);
    if nl_type != NLMSG_ERROR {
        return Err(format!(
            "expected NLMSG_ERROR ({NLMSG_ERROR}) ack, got message type {nl_type}"
        ));
    }
    let nl_seq = u32::from_ne_bytes([reply[8], reply[9], reply[10], reply[11]]);
    if nl_seq != expected_seq {
        return Err(format!(
            "netlink ack seq mismatch: expected {expected_seq}, got {nl_seq}"
        ));
    }
    Ok(i32::from_ne_bytes([
        reply[16], reply[17], reply[18], reply[19],
    ]))
}

/// Bring `lo` UP with `127.0.0.1/8` and (when IPv6 is enabled in the kernel)
/// `::1/128` inside this network namespace using pure-Rust `NETLINK_ROUTE`.
fn loopback_up() -> Result<(), String> {
    let lo_ifindex = resolve_loopback_ifindex()?;

    // Protocol `None` (0) on AF_NETLINK is NETLINK_ROUTE (netlink(7)).
    let sock = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("open NETLINK_ROUTE socket: {e}"))?;
    let kernel_addr = SocketAddrNetlink::new(0, 0);

    let send_and_check = |msg: &[u8],
                          expected_seq: u32,
                          allowed_errors: &[i32],
                          label: &str|
     -> Result<(), String> {
        loop {
            match sendto(&sock, msg, SendFlags::empty(), &kernel_addr) {
                Ok(sent) if sent == msg.len() => break,
                Ok(sent) => {
                    return Err(format!(
                        "netlink short send {label}: wrote {sent} of {} bytes",
                        msg.len()
                    ));
                }
                Err(Errno::INTR) => {}
                Err(e) => return Err(format!("netlink send {label}: {e}")),
            }
        }
        let mut reply = [0u8; 1024];
        let (n, sender) = loop {
            match recvfrom(&sock, &mut reply, RecvFlags::empty()) {
                Ok((_, n, sender)) => break (n, sender),
                Err(Errno::INTR) => {}
                Err(e) => return Err(format!("netlink recv {label}: {e}")),
            }
        };
        match sender.and_then(|addr| SocketAddrNetlink::try_from(addr).ok()) {
            Some(nl) if nl.pid() == 0 => {}
            other => {
                return Err(format!(
                    "netlink {label}: reply did not originate from kernel pid 0 (got {other:?})"
                ));
            }
        }
        let err_code = parse_netlink_ack(&reply[..n], expected_seq)
            .map_err(|e| format!("netlink {label}: {e}"))?;
        if err_code == 0 || allowed_errors.contains(&err_code) {
            return Ok(());
        }
        Err(format!(
            "netlink {label} failed with errno {}",
            err_code.saturating_neg()
        ))
    };

    let link_msg = build_rtm_newlink_up(lo_ifindex, 1);
    send_and_check(&link_msg, 1, &[], "RTM_NEWLINK lo up")?;

    let v4_msg = build_rtm_newaddr_v4_loopback(lo_ifindex, 2);
    send_and_check(&v4_msg, 2, &[NEG_EEXIST], "RTM_NEWADDR 127.0.0.1/8")?;

    // Tolerate kernels booted with ipv6.disable=1 or disable_ipv6=1 (never -EPERM).
    let v6_msg = build_rtm_newaddr_v6_loopback(lo_ifindex, 3);
    send_and_check(
        &v6_msg,
        3,
        &[NEG_EEXIST, NEG_EAFNOSUPPORT, NEG_EOPNOTSUPP, NEG_EACCES],
        "RTM_NEWADDR ::1/128",
    )?;

    Ok(())
}

/// Connect the handoff socket at `to` without handing the kernel `to` itself.
///
/// `to` lies under the worker's data directory and attempt root, so its length is
/// the operator's to choose, while `sun_path` holds 108 bytes. The address the
/// kernel sees is `/proc/self/fd/<fd>/<name>`, `<fd>` an `O_PATH` descriptor on
/// `to`'s parent held across the connect — the addressing the worker's bind
/// performs (`kata_transport::unix_socket`), spelled here because this binary
/// links `rustix` alone (see its `Cargo.toml`). The name is the worker's fixed
/// `handoff.sock`, so the short address always fits.
fn connect_through_parent(to: &Path) -> std::io::Result<UnixStream> {
    let (Some(parent), Some(name)) = (to.parent(), to.file_name()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the handoff socket path has no parent directory and file name",
        ));
    };
    let directory = rustix::fs::open(
        parent,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let address = Path::new(&format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
    UnixStream::connect(address)
}

/// Bind `127.0.0.1:{port}` in this namespace, hand the descriptor to the
/// worker over `SCM_RIGHTS`, and hold it until acknowledged.
fn hand_listener(port: u16, to: &Path) -> Result<(), String> {
    if !to.is_absolute()
        || to
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "--to `{path}` is not an absolute `..`-free path; the handoff socket lives under the \
             attempt's egress directory and is named by path, not relative to a working directory",
            path = to.display(),
        ));
    }
    let listener =
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).map_err(|e| {
            format!(
                "bind 127.0.0.1:{port} inside the container's network namespace: {e}. \
             A refused bind fails the create rather than starting a guest whose proxy address \
             answers to someone else."
            )
        })?;
    let mut channel = connect_through_parent(to).map_err(|e| {
        format!(
            "connect the handoff socket `{path}`: {e}. The worker binds it before the assignment \
             is accepted; an absent listener means the proxy side is gone and this create is \
             refused.",
            path = to.display(),
        )
    })?;
    // Both directions bounded: a peer that wedges mid-handoff must not hang
    // the create phase forever — the runtime would wait on this hook's exit.
    channel.set_read_timeout(Some(ACK_BUDGET)).map_err(|e| {
        format!(
            "set the ack read timeout on `{path}`: {e}",
            path = to.display()
        )
    })?;
    channel.set_write_timeout(Some(ACK_BUDGET)).map_err(|e| {
        format!(
            "set the write timeout on `{path}`: {e}",
            path = to.display()
        )
    })?;

    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let descriptors = [listener.as_fd()];
    let pushed = ancillary.push(SendAncillaryMessage::ScmRights(&descriptors));
    if !pushed {
        return Err(
            "the SCM_RIGHTS ancillary buffer refused one fd — a layout bug, not a runtime \
             condition"
                .to_owned(),
        );
    }
    loop {
        match sendmsg(
            &channel,
            &[IoSlice::new(&[FD_MARKER])],
            &mut ancillary,
            SendFlags::empty(),
        ) {
            Ok(_) => break,
            Err(Errno::INTR) => {}
            Err(e) => {
                return Err(format!(
                    "sendmsg the listener fd over `{path}`: {e}",
                    path = to.display()
                ));
            }
        }
    }

    let mut ack = [0_u8; 1];
    channel.read_exact(&mut ack).map_err(|e| {
        format!(
            "wait {ACK_BUDGET:?} for the worker's ack on `{path}`: {e}. The listener fd stays in \
             THIS process until the worker owns a copy; a create that proceeded without the ack \
             would leave the guest connecting to a queue nobody drains.",
            path = to.display(),
        )
    })?;
    if ack[0] != ACK_BYTE {
        return Err(format!(
            "the worker's ack byte {:#04x} is not {ACK_BYTE:#04x}; the handshake speaks one byte \
             and anything else means the peer is not the worker this hook was rendered for",
            ack[0],
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtm_newlink_up_encodes_expected_abi_fields() {
        let msg = build_rtm_newlink_up(7, 1);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 32);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            RTM_NEWLINK
        );
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 1);
        assert_eq!(i32::from_ne_bytes(msg[20..24].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(msg[24..28].try_into().unwrap()), IFF_UP);
        assert_eq!(u32::from_ne_bytes(msg[28..32].try_into().unwrap()), IFF_UP);
    }

    #[test]
    fn rtm_newaddr_v4_loopback_encodes_127_0_0_1_slash_8() {
        let msg = build_rtm_newaddr_v4_loopback(1, 2);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 40);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            RTM_NEWADDR
        );
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 2);
        assert_eq!(msg[16], AF_INET);
        assert_eq!(msg[17], 8);
        assert_eq!(msg[19], RT_SCOPE_HOST);
        assert_eq!(u32::from_ne_bytes(msg[20..24].try_into().unwrap()), 1);
        assert_eq!(u16::from_ne_bytes(msg[24..26].try_into().unwrap()), 8);
        assert_eq!(
            u16::from_ne_bytes(msg[26..28].try_into().unwrap()),
            IFA_LOCAL
        );
        assert_eq!(&msg[28..32], &[127, 0, 0, 1]);
        assert_eq!(u16::from_ne_bytes(msg[32..34].try_into().unwrap()), 8);
        assert_eq!(
            u16::from_ne_bytes(msg[34..36].try_into().unwrap()),
            IFA_ADDRESS
        );
        assert_eq!(&msg[36..40], &[127, 0, 0, 1]);
    }

    #[test]
    fn rtm_newaddr_v6_loopback_encodes_colon_colon_1_slash_128() {
        let msg = build_rtm_newaddr_v6_loopback(1, 3);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 64);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            RTM_NEWADDR
        );
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 3);
        assert_eq!(msg[16], AF_INET6);
        assert_eq!(msg[17], 128);
        assert_eq!(msg[19], RT_SCOPE_HOST);
        assert_eq!(u32::from_ne_bytes(msg[20..24].try_into().unwrap()), 1);
        assert_eq!(u16::from_ne_bytes(msg[24..26].try_into().unwrap()), 20);
        assert_eq!(
            u16::from_ne_bytes(msg[26..28].try_into().unwrap()),
            IFA_LOCAL
        );
        assert_eq!(&msg[28..44], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(u16::from_ne_bytes(msg[44..46].try_into().unwrap()), 20);
        assert_eq!(
            u16::from_ne_bytes(msg[46..48].try_into().unwrap()),
            IFA_ADDRESS
        );
        assert_eq!(&msg[48..64], &Ipv6Addr::LOCALHOST.octets());
    }

    #[test]
    fn parse_netlink_ack_checks_length_type_and_seq() {
        let mut ack = [0u8; 20];
        ack[0..4].copy_from_slice(&20u32.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack[8..12].copy_from_slice(&2u32.to_ne_bytes());
        ack[16..20].copy_from_slice(&NEG_EEXIST.to_ne_bytes());
        assert_eq!(parse_netlink_ack(&ack, 2).expect("valid ack"), NEG_EEXIST);
        assert!(parse_netlink_ack(&ack, 1).is_err(), "seq mismatch refused");
        assert!(
            parse_netlink_ack(&ack[..19], 2).is_err(),
            "truncated refused"
        );

        let mut wrong_type = ack;
        wrong_type[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        assert!(
            parse_netlink_ack(&wrong_type, 2).is_err(),
            "non-NLMSG_ERROR refused"
        );
    }

    #[test]
    fn cli_refuses_legacy_ip_flag_zero_port_and_bad_to_paths() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(run(&s(&["loopback-up", "--ip", "/usr/bin/ip"])).is_err());
        assert!(run(&s(&["loopback-up", "extra"])).is_err());
        assert!(run(&s(&["hand-listener", "--port", "0", "--to", "/tmp/h.sock"])).is_err());
        assert!(
            run(&s(&[
                "hand-listener",
                "--port",
                "19200",
                "--to",
                "rel.sock"
            ]))
            .is_err()
        );
        assert!(
            run(&s(&[
                "hand-listener",
                "--port",
                "19200",
                "--to",
                "/tmp/../etc/h.sock"
            ]))
            .is_err()
        );
    }

    #[test]
    fn resolve_loopback_ifindex_finds_lo_without_sysfs() {
        let idx = resolve_loopback_ifindex().expect("host netns has lo");
        assert!(idx >= 1, "lo ifindex must be non-zero, got {idx}");
    }
}
