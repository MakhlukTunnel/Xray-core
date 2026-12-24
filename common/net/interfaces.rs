//! Direct system network-interface listing (replaces the
//! `network-interface` crate; only the surface the callers used is
//! implemented, with the same semantics):
//!
//! * Unix: `getifaddrs` via the already-present `nix` crate,
//!   grouped by interface name in first-seen order (the old crate
//!   grouped through a `HashMap`, so its order was unspecified),
//!   MAC from the packet/link-layer entry, index from
//!   `if_nametoindex`, broadcast/destination from the `ifa_ifu`
//!   entry, and an IPv6 netmask starting with `fe80` reported as
//!   `None` (the old crate's quirk, kept).
//! * Windows: `GetAdaptersAddresses` through the
//!   `xray-rs-windows-dns` helper crate (the main crate forbids
//!   `unsafe`), friendly name, LUID-derived index, uppercase MAC,
//!   IPv4 netmask from the on-link prefix length, broadcast from
//!   the prefix list, IPv6 netmask always `None`.

use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct V4IfAddr {
    pub ip: Ipv4Addr,
    pub broadcast: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct V6IfAddr {
    pub ip: Ipv6Addr,
    pub broadcast: Option<Ipv6Addr>,
    pub netmask: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addr {
    V4(V4IfAddr),
    V6(V6IfAddr),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkInterface {
    pub name: String,
    pub addr: Vec<Addr>,
    pub mac_addr: Option<String>,
    pub index: u32,
    /// Loopback or similar, not remotely accessible.
    pub internal: bool,
}

/// List the system's network interfaces. The error message matches
/// the old crate's `Error` display.
pub fn show() -> Result<Vec<NetworkInterface>, String> {
    #[cfg(windows)]
    {
        show_windows()
    }
    #[cfg(unix)]
    {
        show_unix()
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err("Failed to execute `getifaddrs`. Received error code `-1`".to_string())
    }
}

#[cfg(unix)]
fn show_unix() -> Result<Vec<NetworkInterface>, String> {
    use nix::net::if_::{InterfaceFlags, if_nametoindex};

    // The old crate reported the -1 return value, not errno.
    let entries = nix::ifaddrs::getifaddrs()
        .map_err(|_| "Failed to execute `getifaddrs`. Received error code `-1`".to_string())?;
    let mut interfaces: Vec<NetworkInterface> = Vec::new();
    for entry in entries {
        let Some(address) = entry.address else {
            continue;
        };
        let internal = entry.flags.contains(InterfaceFlags::IFF_LOOPBACK);
        // Broadcast and point-to-point destination share the
        // `ifa_ifu` slot; the old crate reported either as the
        // broadcast address.
        let ifu = entry.broadcast.or(entry.destination);
        let mut mac_addr = None;
        let addr = if let Some(v4) = address.as_sockaddr_in() {
            Some(Addr::V4(V4IfAddr {
                ip: v4.ip(),
                broadcast: ifu.and_then(|a| a.as_sockaddr_in().map(|a| a.ip())),
                netmask: entry
                    .netmask
                    .and_then(|a| a.as_sockaddr_in().map(|a| a.ip())),
            }))
        } else if let Some(v6) = address.as_sockaddr_in6() {
            Some(Addr::V6(V6IfAddr {
                ip: v6.ip(),
                broadcast: ifu.and_then(|a| a.as_sockaddr_in6().map(|a| a.ip())),
                netmask: entry.netmask.and_then(|a| {
                    a.as_sockaddr_in6().and_then(|a| {
                        let ip = a.ip();
                        // Old crate quirk: a netmask starting with
                        // fe80 is reported as absent.
                        if ip.octets()[0] == 0xfe && ip.octets()[1] == 0x80 {
                            None
                        } else {
                            Some(ip)
                        }
                    })
                }),
            }))
        } else if let Some(link) = address.as_link_addr() {
            mac_addr = link.addr().map(|mac| {
                mac.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            });
            None
        } else {
            continue;
        };
        let name = entry.interface_name;
        match interfaces.iter_mut().find(|iface| iface.name == name) {
            Some(existing) => {
                if existing.mac_addr.is_none() {
                    existing.mac_addr = mac_addr;
                }
                if let Some(addr) = addr {
                    existing.addr.push(addr);
                }
            }
            None => {
                let index = if_nametoindex(name.as_str()).unwrap_or(0);
                interfaces.push(NetworkInterface {
                    name,
                    addr: addr.into_iter().collect(),
                    mac_addr,
                    index,
                    internal,
                });
            }
        }
    }
    Ok(interfaces)
}

#[cfg(windows)]
fn show_windows() -> Result<Vec<NetworkInterface>, String> {
    let adapters = xray_rs_windows_dns::interfaces()?;
    Ok(adapters
        .into_iter()
        .map(|adapter| NetworkInterface {
            name: adapter.name,
            addr: adapter
                .addr
                .into_iter()
                .map(|addr| match addr {
                    xray_rs_windows_dns::InterfaceAddr::V4 {
                        ip,
                        broadcast,
                        netmask,
                    } => Addr::V4(V4IfAddr {
                        ip,
                        broadcast,
                        netmask,
                    }),
                    xray_rs_windows_dns::InterfaceAddr::V6 { ip } => Addr::V6(V6IfAddr {
                        ip,
                        broadcast: None,
                        netmask: None,
                    }),
                })
                .collect(),
            mac_addr: adapter.mac_addr,
            index: adapter.index,
            internal: adapter.internal,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_lists_loopback() {
        let interfaces = show().unwrap();
        assert!(
            interfaces.iter().any(|iface| iface
                .addr
                .iter()
                .any(|addr| matches!(addr, Addr::V4(v4) if v4.ip.is_loopback()))),
            "loopback IPv4 missing from {interfaces:?}"
        );
        for iface in &interfaces {
            assert!(!iface.name.is_empty());
        }
    }
}
