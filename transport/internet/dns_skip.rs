use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;

static SKIPPED: RwLock<Vec<IpAddr>> = RwLock::new(Vec::new());

/// Replace the set of DNS servers reserved for traffic entering through a TUN.
/// An empty slice restores the system resolver's full server list.
pub fn skip_dns_servers(servers: &[IpAddr]) {
    let addresses = servers.iter().map(IpAddr::to_canonical).collect();
    *SKIPPED.write().unwrap() = addresses;
}

pub fn is_skipped_dns_server(address: &str) -> bool {
    address.parse::<SocketAddr>().is_ok_and(is_skipped)
}

pub(crate) fn is_skipped(server: SocketAddr) -> bool {
    // Go compares the zone as part of a native IPv6 address. The configured
    // IpAddr values are unscoped. Unmapping an IPv4 address drops its zone.
    if matches!(server, SocketAddr::V6(v6) if v6.scope_id() != 0 && v6.ip().to_ipv4_mapped().is_none())
    {
        return false;
    }
    SKIPPED
        .read()
        .unwrap()
        .contains(&server.ip().to_canonical())
}

#[cfg(test)]
pub(crate) static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
