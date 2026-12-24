use super::Destination;
#[cfg(target_os = "windows")]
use crate::common::errors::Error;
use crate::common::errors::Result;
use std::net::SocketAddr;

/// Mirror of the baseline `common/net.FindProcess` entry point, used by the
/// routing Lua `FindProcess` binding. Dispatch follows the baseline
/// build tags: linux (!android), android, windows, darwin (!ios),
/// ios, and the unsupported others fallback.
pub fn find_process(
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<(u32, String, String)> {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        super::find_process_linux::linux_impl::find_process(
            network, src_ip, src_port, dest_ip, dest_port,
        )
    }
    #[cfg(target_os = "android")]
    {
        let (pid, name, path) = super::find_process_android::find_android_process(
            network, src_ip, src_port, dest_ip, dest_port,
        )?;
        return Ok((pid.max(0) as u32, name, path));
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (dest_ip, dest_port);
        let ip: std::net::IpAddr = src_ip
            .parse()
            .map_err(|_| Error::Message(format!("invalid source IP address: {src_ip}")))?;
        let is_tcp = match network {
            "tcp" => true,
            "udp" => false,
            _ => panic!("Unsupported network type for process lookup."),
        };
        return windows_impl::find_process(is_tcp, SocketAddr::new(ip, src_port))
            .map(|info| (info.pid, info.name, info.path))
            .ok_or_else(|| {
                Error::Message(format!("connection for {src_ip}:{src_port} not found"))
            });
    }
    #[cfg(target_os = "macos")]
    {
        return super::find_process_darwin::find_process(
            network, src_ip, src_port, dest_ip, dest_port,
        );
    }
    #[cfg(target_os = "ios")]
    {
        return super::find_process_ios::find_process(
            network, src_ip, src_port, dest_ip, dest_port,
        );
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        return super::find_process_others::find_process(
            network, src_ip, src_port, dest_ip, dest_port,
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

pub struct ProcessFinder;

impl ProcessFinder {
    pub fn find_process(dest: &Destination) -> Result<Option<ProcessInfo>> {
        #[cfg(target_os = "windows")]
        {
            if let Some(addr) = dest.to_socket_addr() {
                let is_tcp = dest.network == crate::common::net::Network::Tcp;
                return Ok(windows_impl::find_process(is_tcp, addr));
            }
            Ok(None)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = dest;
            Ok(None)
        }
    }
    pub fn find_process_by_socket(src: SocketAddr, is_tcp: bool) -> Result<Option<ProcessInfo>> {
        Self::find_process_by_socket_dst(src, is_tcp, None)
    }
    pub fn find_process_by_socket_dst(
        src: SocketAddr,
        is_tcp: bool,
        dst: Option<SocketAddr>,
    ) -> Result<Option<ProcessInfo>> {
        #[cfg(target_os = "windows")]
        let res = {
            let _ = dst;
            Ok(windows_impl::find_process(is_tcp, src))
        };
        #[cfg(any(
            all(target_os = "linux", not(target_os = "android")),
            target_os = "macos"
        ))]
        let res = Ok(find_process(
            if is_tcp { "tcp" } else { "udp" },
            &src.ip().to_string(),
            src.port(),
            &dst.map(|d| d.ip().to_string()).unwrap_or_default(),
            dst.map(|d| d.port()).unwrap_or(0),
        )
        .ok()
        .map(|(pid, name, path)| ProcessInfo { pid, name, path }));
        #[cfg(not(any(
            target_os = "windows",
            all(target_os = "linux", not(target_os = "android")),
            target_os = "macos"
        )))]
        let res = {
            let _ = (src, is_tcp);
            Ok(None)
        };
        res
    }
}

#[cfg(target_os = "windows")]
pub mod windows_impl {
    use super::ProcessInfo;
    use std::net::{IpAddr, SocketAddr};
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    pub fn find_process(is_tcp: bool, src: SocketAddr) -> Option<ProcessInfo> {
        let port = src.port();
        let ip = src.ip();
        let family = match ip {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let pid = if is_tcp {
            search_tcp(family, ip, port)?
        } else {
            search_udp(family, ip, port)?
        };
        Some(get_process_info_from_pid(pid))
    }
    fn search_tcp(family: u32, ip: IpAddr, port: u16) -> Option<u32> {
        let buf = xray_rs_window::get_extended_tcp_table(family)?;
        let num_entries = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let (item_size, port_offset, ip_offset, ip_len, pid_offset, state_offset) =
            if family == AF_INET {
                (24, 8, 4, 4, 20, 0)
            } else {
                (56, 20, 0, 16, 52, 48)
            };
        for i in 0..num_entries {
            let start = 4 + i * item_size;
            let end = start + item_size;
            if end > buf.len() {
                break;
            }
            let row = &buf[start..end];
            let tcp_state =
                u32::from_ne_bytes(row[state_offset..state_offset + 4].try_into().ok()?);
            if tcp_state != 5 {
                continue;
            }
            let row_port = u16::from_be_bytes([row[port_offset], row[port_offset + 1]]);
            if row_port != port {
                continue;
            }
            let row_ip = &row[ip_offset..ip_offset + ip_len];
            let is_unspecified = row_ip.iter().all(|&b| b == 0);
            if !is_unspecified {
                match ip {
                    IpAddr::V4(v4) => {
                        if row_ip != v4.octets() {
                            continue;
                        }
                    }
                    IpAddr::V6(v6) => {
                        if row_ip != v6.octets() {
                            continue;
                        }
                    }
                }
            }
            let pid = u32::from_ne_bytes(row[pid_offset..pid_offset + 4].try_into().ok()?);
            return Some(pid);
        }
        None
    }
    fn search_udp(family: u32, ip: IpAddr, port: u16) -> Option<u32> {
        let buf = xray_rs_window::get_extended_udp_table(family)?;
        let num_entries = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let (item_size, port_off, ip_len, pid_off) = if family == AF_INET {
            (12, 4, 4, 8)
        } else {
            (28, 20, 16, 24)
        };
        for row in buf[4..].chunks_exact(item_size).take(num_entries) {
            if u16::from_be_bytes([row[port_off], row[port_off + 1]]) != port {
                continue;
            }
            let row_ip = &row[..ip_len];
            if row_ip.iter().any(|&b| b != 0) {
                let ip_match = match ip {
                    IpAddr::V4(v4) => row_ip == v4.octets(),
                    IpAddr::V6(v6) => row_ip == v6.octets(),
                };
                if !ip_match {
                    continue;
                }
            }
            return Some(u32::from_ne_bytes(
                row[pid_off..pid_off + 4].try_into().ok()?,
            ));
        }
        None
    }
    pub fn get_process_info_from_pid(pid: u32) -> ProcessInfo {
        let from_path = |raw: String| {
            let path = raw.replace('\\', "/");
            let name = path
                .split('/')
                .next_back()
                .unwrap_or(&path)
                .trim_end_matches(".exe")
                .to_string();
            ProcessInfo { pid, name, path }
        };
        match pid {
            0 => {
                return ProcessInfo {
                    pid: 0,
                    name: ":System Idle Process".into(),
                    path: ":System Idle Process".into(),
                };
            }
            4 => {
                return ProcessInfo {
                    pid: 4,
                    name: ":System".into(),
                    path: ":System".into(),
                };
            }
            p if p == std::process::id() => {
                let exe = std::env::current_exe()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| "xray.exe".into());
                return from_path(exe);
            }
            _ => {}
        }
        if let Some(raw) = xray_rs_window::query_process_image_path(pid) {
            return from_path(raw);
        }
        ProcessInfo {
            pid,
            name: format!("pid-{}", pid),
            path: String::new(),
        }
    }
}
