//! Mirror of the baseline `common/net/net.go`: idle/keep-alive periods,
//! `ErrNotLocal`, and `IsLocal` over the interface address list with a
//! one-minute cache.

use crate::common::errors::{Error, Result};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// The maximum time an idle TCP session can survive in the tunnel; it
// should be consistent across HTTP versions and with other transports.
pub const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

// Consistent with quic-go.
pub const QUICGO_H3_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(10);

// Consistent with chrome.
pub const CHROME_H2_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(45);

/// Baseline `ErrNotLocal`, returned by `FindProcess` when the source
/// address does not belong to a local interface. Callers compare the
/// message to stay quiet for remote sources, like the Go router does.
pub const ERR_NOT_LOCAL: &str = "the source address is not from local machine.";

struct LocalIpCacheEntry {
    addrs: Vec<IpAddr>,
    last_update: Instant,
}

static LOCAL_IP_CACHE: Mutex<Option<LocalIpCacheEntry>> = Mutex::new(None);

fn interface_addrs() -> Result<Vec<IpAddr>> {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    let interfaces = NetworkInterface::show()
        .map_err(|err| Error::Message(format!("failed to list interface addresses: {err}")))?;
    let mut addrs = Vec::new();
    for interface in interfaces {
        for addr in interface.addr {
            addrs.push(match addr {
                network_interface::Addr::V4(v4) => IpAddr::V4(v4.ip),
                network_interface::Addr::V6(v6) => IpAddr::V6(v6.ip),
            });
        }
    }
    Ok(addrs)
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Baseline `IsLocal`: true only when `ip` exactly equals an address
/// assigned to a local interface (Go `net.IP.Equal`, so an IPv4-mapped
/// IPv6 form matches its IPv4 interface address). The interface list
/// is cached for one minute, like the baseline.
pub fn is_local(ip: IpAddr) -> Result<bool> {
    let addrs = {
        let mut cache = LOCAL_IP_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fresh = cache
            .as_ref()
            .is_some_and(|entry| entry.last_update.elapsed() <= Duration::from_secs(60));
        if !fresh {
            *cache = Some(LocalIpCacheEntry {
                addrs: interface_addrs()?,
                last_update: Instant::now(),
            });
        }
        cache.as_ref().expect("cache just filled").addrs.clone()
    };
    let ip = normalize(ip);
    Ok(addrs.iter().any(|addr| normalize(*addr) == ip))
}
