//! Mirror of the baseline `common/net/find_process_darwin.go`
//! (`darwin && !ios`): find the process owning a local socket by
//! scanning every process's socket descriptors through libproc and
//! ranking `socket_fdinfo` matches (exact > local > remote > port).
//!
//! The matching logic is platform-independent and unit-tested on
//! Linux; only the descriptor enumeration is macOS-only, delegated to
//! the `xray-rs-darwin-libproc` helper crate because this crate
//! forbids `unsafe`. The Go assembly trampolines counterpart is
//! `find_process_darwin.s` in this directory.

use crate::common::errors::{Error, Result};
use std::net::IpAddr;

pub(crate) const DARWIN_PROC_FD_TYPE_SOCKET: u32 = 2;
pub(crate) const DARWIN_PROC_FD_INFO_SIZE: usize = 8;
pub(crate) const DARWIN_SOCKET_FD_INFO_SIZE: usize = 792;
const DARWIN_SOCKET_FD_INFO_PSI_OFF: usize = 24;
pub(crate) const DARWIN_SOCKET_INFO_PROTO_OFF: usize = DARWIN_SOCKET_FD_INFO_PSI_OFF + 156;
pub(crate) const DARWIN_SOCKET_INFO_FAMILY_OFF: usize = DARWIN_SOCKET_FD_INFO_PSI_OFF + 160;
pub(crate) const DARWIN_SOCKET_INFO_KIND_OFF: usize = DARWIN_SOCKET_FD_INFO_PSI_OFF + 232;
const DARWIN_SOCKET_INFO_IN_SOCK_OFF: usize = DARWIN_SOCKET_FD_INFO_PSI_OFF + 240;
pub(crate) const DARWIN_IN_SOCK_INFO_F_PORT_OFF: usize = DARWIN_SOCKET_INFO_IN_SOCK_OFF;
pub(crate) const DARWIN_IN_SOCK_INFO_L_PORT_OFF: usize = DARWIN_SOCKET_INFO_IN_SOCK_OFF + 4;
pub(crate) const DARWIN_IN_SOCK_INFO_V_FLAG_OFF: usize = DARWIN_SOCKET_INFO_IN_SOCK_OFF + 24;
pub(crate) const DARWIN_IN_SOCK_INFO_F_ADDR_OFF: usize = DARWIN_SOCKET_INFO_IN_SOCK_OFF + 32;
pub(crate) const DARWIN_IN_SOCK_INFO_L_ADDR_OFF: usize = DARWIN_SOCKET_INFO_IN_SOCK_OFF + 48;
pub(crate) const DARWIN_IN_SOCK_INFO_SIZE: usize = 80;
pub(crate) const DARWIN_IN_SOCK_INFO_IPV4: u8 = 0x1;
pub(crate) const DARWIN_IN_SOCK_INFO_IPV6: u8 = 0x2;
pub(crate) const DARWIN_SOCK_INFO_IN: u32 = 1;
pub(crate) const DARWIN_SOCK_INFO_TCP: u32 = 2;

// Darwin values of the unix constants the baseline compares against.
const AF_INET: u32 = 2;
const AF_INET6: u32 = 30;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SocketMatchLevel {
    NoMatch,
    PortMatch,
    RemoteMatch,
    LocalMatch,
    ExactMatch,
}

fn read_native_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes[..4].try_into().expect("4-byte field"))
}

/// Baseline `darwinSocketInfoMatchLevel`. `info` must hold at least
/// the in-sock section; shorter buffers never match (the baseline
/// checks the length before calling).
pub(crate) fn socket_info_match_level(
    info: &[u8],
    network: &str,
    src_addr: IpAddr,
    src_port: u16,
    dst: Option<(IpAddr, u16)>,
) -> SocketMatchLevel {
    if info.len() < DARWIN_SOCKET_INFO_IN_SOCK_OFF + DARWIN_IN_SOCK_INFO_SIZE {
        return SocketMatchLevel::NoMatch;
    }
    let protocol = read_native_u32(&info[DARWIN_SOCKET_INFO_PROTO_OFF..]);
    let family = read_native_u32(&info[DARWIN_SOCKET_INFO_FAMILY_OFF..]);
    let kind = read_native_u32(&info[DARWIN_SOCKET_INFO_KIND_OFF..]);

    match network {
        "tcp" => {
            if protocol != IPPROTO_TCP || kind != DARWIN_SOCK_INFO_TCP {
                return SocketMatchLevel::NoMatch;
            }
        }
        "udp" => {
            if protocol != IPPROTO_UDP || kind != DARWIN_SOCK_INFO_IN {
                return SocketMatchLevel::NoMatch;
            }
        }
        _ => return SocketMatchLevel::NoMatch,
    }

    let vflag = info[DARWIN_IN_SOCK_INFO_V_FLAG_OFF];
    if src_addr.is_ipv4() {
        // Dual-stack sockets expose IPv4-mapped connections as AF_INET6
        // while marking the endpoint as IPv4 in ini_vflag.
        if (family != AF_INET && family != AF_INET6) || vflag & DARWIN_IN_SOCK_INFO_IPV4 == 0 {
            return SocketMatchLevel::NoMatch;
        }
    } else if family != AF_INET6 || vflag & DARWIN_IN_SOCK_INFO_IPV6 == 0 {
        return SocketMatchLevel::NoMatch;
    }

    let local_port = read_native_u32(&info[DARWIN_IN_SOCK_INFO_L_PORT_OFF..]) as i32;
    if !port_matches(local_port, src_port) {
        return SocketMatchLevel::NoMatch;
    }
    let local_raw = &info[DARWIN_IN_SOCK_INFO_L_ADDR_OFF..DARWIN_IN_SOCK_INFO_L_ADDR_OFF + 16];
    let local_addr_matches = addr_matches_or_unspecified(local_raw, src_addr);

    let foreign_raw = &info[DARWIN_IN_SOCK_INFO_F_ADDR_OFF..DARWIN_IN_SOCK_INFO_F_ADDR_OFF + 16];
    let foreign_port = read_native_u32(&info[DARWIN_IN_SOCK_INFO_F_PORT_OFF..]) as i32;

    let Some((dst_addr, dst_port)) = dst else {
        if local_addr_matches {
            return SocketMatchLevel::ExactMatch;
        }
        return SocketMatchLevel::NoMatch;
    };

    let remote_matches =
        port_matches(foreign_port, dst_port) && addr_matches(foreign_raw, dst_addr);
    if network == "udp" && endpoint_is_zero(foreign_raw, foreign_port) && local_addr_matches {
        return SocketMatchLevel::ExactMatch;
    }
    match (local_addr_matches, remote_matches) {
        (true, true) => SocketMatchLevel::ExactMatch,
        (true, false) => SocketMatchLevel::LocalMatch,
        (false, true) => SocketMatchLevel::RemoteMatch,
        (false, false) => SocketMatchLevel::PortMatch,
    }
}

fn port_matches(value: i32, port: u16) -> bool {
    let raw = value as u16;
    raw == port || raw.swap_bytes() == port
}

fn addr_matches(raw: &[u8], addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => raw[12..16] == v4.octets(),
        IpAddr::V6(v6) => raw == v6.octets(),
    }
}

fn addr_matches_or_unspecified(raw: &[u8], addr: IpAddr) -> bool {
    if addr_matches(raw, addr) {
        return true;
    }
    match addr {
        IpAddr::V4(_) => raw[12..16].iter().all(|&b| b == 0),
        IpAddr::V6(_) => raw.iter().all(|&b| b == 0),
    }
}

fn endpoint_is_zero(raw_addr: &[u8], port: i32) -> bool {
    port == 0 && raw_addr.iter().all(|&b| b == 0)
}

/// The baseline's best-candidate scan: an exact match wins immediately,
/// a strictly better level replaces the best, and a tie at the best
/// level makes the result ambiguous.
pub(crate) fn select_best_process(
    candidates: impl IntoIterator<Item = (i32, SocketMatchLevel)>,
) -> std::result::Result<i32, SelectError> {
    let mut best_pid = 0i32;
    let mut best_level = SocketMatchLevel::NoMatch;
    let mut ambiguous_best = false;
    for (pid, level) in candidates {
        if pid <= 0 || level == SocketMatchLevel::NoMatch {
            continue;
        }
        if level == SocketMatchLevel::ExactMatch {
            return Ok(pid);
        }
        if level > best_level {
            best_pid = pid;
            best_level = level;
            ambiguous_best = false;
            continue;
        }
        if level == best_level {
            ambiguous_best = true;
        }
    }
    if best_level == SocketMatchLevel::NoMatch {
        return Err(SelectError::NotFound);
    }
    if ambiguous_best {
        return Err(SelectError::Ambiguous);
    }
    Ok(best_pid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectError {
    NotFound,
    Ambiguous,
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Baseline `FindProcess` for `darwin && !ios`, with the same
/// validation order and error texts. On non-macOS hosts this returns
/// `Unsupported`; the entry point in `find_process.rs` only routes
/// macOS here, like the Go build tags.
pub fn find_process(
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<(u32, String, String)> {
    // The baseline passes net.ParseIP(srcIP) to IsLocal first; an
    // unparsable source is therefore reported as not local, before
    // the network check.
    let parsed_src: Option<IpAddr> = src_ip.parse().ok();
    let is_local = match parsed_src {
        Some(ip) => super::net::is_local(ip).map_err(|err| {
            Error::Message(format!("failed to determine if address is local: {err}"))
        })?,
        None => false,
    };
    if !is_local {
        return Err(Error::Message(super::net::ERR_NOT_LOCAL.into()));
    }
    if network != "tcp" && network != "udp" {
        panic!("Unsupported network type for process lookup.");
    }
    let src_addr = unmap(parsed_src.expect("local source parsed above"));

    let dst = if !dest_ip.is_empty() && dest_port != 0 {
        let dst_addr: IpAddr = dest_ip
            .parse()
            .map_err(|_| Error::Message(format!("invalid destination IP address: {dest_ip}")))?;
        Some((unmap(dst_addr), dest_port))
    } else {
        None
    };

    backend::find_process(network, src_addr, src_port, dst).map_err(|err| match err {
        BackendError::ListProcesses(err) => {
            Error::Message(format!("failed to list processes: {err}"))
        }
        BackendError::NotFound => Error::Message(format!(
            "process not found for {network} connection from {src_ip}:{src_port} to {dest_ip}:{dest_port}"
        )),
        BackendError::Ambiguous => Error::Message(format!(
            "ambiguous process match for {network} connection from {src_ip}:{src_port} to {dest_ip}:{dest_port}"
        )),
        BackendError::ProcessPath(pid, err) => {
            Error::Message(format!("could not get process path for PID {pid}: {err}"))
        }
        #[cfg(not(target_os = "macos"))]
        BackendError::Unsupported => Error::Message(
            "process lookup is not supported on this platform".into(),
        ),
    })
}

enum BackendError {
    ListProcesses(std::io::Error),
    NotFound,
    Ambiguous,
    ProcessPath(i32, String),
    #[cfg(not(target_os = "macos"))]
    Unsupported,
}

#[cfg(not(target_os = "macos"))]
mod backend {
    use super::BackendError;
    use std::net::IpAddr;

    pub fn find_process(
        _network: &str,
        _src_addr: IpAddr,
        _src_port: u16,
        _dst: Option<(IpAddr, u16)>,
    ) -> std::result::Result<(u32, String, String), BackendError> {
        Err(BackendError::Unsupported)
    }
}

#[cfg(target_os = "macos")]
mod backend {
    use super::{
        BackendError, DARWIN_IN_SOCK_INFO_SIZE, DARWIN_PROC_FD_INFO_SIZE,
        DARWIN_PROC_FD_TYPE_SOCKET, DARWIN_SOCKET_FD_INFO_SIZE, DARWIN_SOCKET_INFO_IN_SOCK_OFF,
        SelectError, SocketMatchLevel, read_native_u32, select_best_process,
        socket_info_match_level,
    };
    use std::net::IpAddr;

    fn process_socket_match_level(
        pid: i32,
        network: &str,
        src_addr: IpAddr,
        src_port: u16,
        dst: Option<(IpAddr, u16)>,
    ) -> std::io::Result<SocketMatchLevel> {
        let fds = xray_rs_darwin_libproc::process_fds(pid)?;
        let mut best_level = SocketMatchLevel::NoMatch;
        let mut offset = 0;
        while offset + DARWIN_PROC_FD_INFO_SIZE <= fds.len() {
            let fd_number = read_native_u32(&fds[offset..]) as i32;
            let fd_type = read_native_u32(&fds[offset + 4..]);
            offset += DARWIN_PROC_FD_INFO_SIZE;
            if fd_type != DARWIN_PROC_FD_TYPE_SOCKET {
                continue;
            }
            let Ok(info) =
                xray_rs_darwin_libproc::fd_socket_info(pid, fd_number, DARWIN_SOCKET_FD_INFO_SIZE)
            else {
                continue;
            };
            if info.len() < DARWIN_SOCKET_INFO_IN_SOCK_OFF + DARWIN_IN_SOCK_INFO_SIZE {
                continue;
            }
            let level = socket_info_match_level(&info, network, src_addr, src_port, dst);
            if level == SocketMatchLevel::ExactMatch {
                return Ok(level);
            }
            if level > best_level {
                best_level = level;
            }
        }
        Ok(best_level)
    }

    pub fn find_process(
        network: &str,
        src_addr: IpAddr,
        src_port: u16,
        dst: Option<(IpAddr, u16)>,
    ) -> Result<(u32, String, String), BackendError> {
        let processes =
            xray_rs_darwin_libproc::list_all_pids().map_err(BackendError::ListProcesses)?;
        // The baseline stops scanning at the first exact match;
        // select_best_process preserves that over the candidate stream.
        let candidates = processes.into_iter().filter_map(|pid| {
            if pid <= 0 {
                return None;
            }
            match process_socket_match_level(pid, network, src_addr, src_port, dst) {
                Ok(level) if level != SocketMatchLevel::NoMatch => Some((pid, level)),
                _ => None,
            }
        });
        let best_pid = select_best_process(candidates).map_err(|err| match err {
            SelectError::NotFound => BackendError::NotFound,
            SelectError::Ambiguous => BackendError::Ambiguous,
        })?;
        let abs_path = xray_rs_darwin_libproc::process_path(best_pid)
            .map_err(|err| BackendError::ProcessPath(best_pid, err.to_string()))?;
        if abs_path.is_empty() {
            return Err(BackendError::ProcessPath(
                best_pid,
                "empty process path".into(),
            ));
        }
        let abs_path = abs_path.replace('\\', "/");
        let name = abs_path.rsplit('/').next().unwrap_or(&abs_path).to_owned();
        Ok((best_pid as u32, name, abs_path))
    }
}
