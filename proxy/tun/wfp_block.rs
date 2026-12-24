//! Values of `autoSystemWfpBlockLeak`, following `proxy/tun/wfp_block.go`
//! in official Xray-core. The parsing and expansion are platform
//! independent; only installing the filters (`tun_windows_wfp`) is
//! Windows-only.

use crate::common::errors::{Error, Result};
use crate::common::ipnet::IpNet;

/// What "dns" stands for: DNS over TCP and UDP, DNS over TLS and QUIC,
/// and Windows' DNS Client service.
pub(crate) const DNS_LEAKS: [&str; 3] = ["53", "853", "windnsclient"];

/// A value of `autoSystemWfpBlockLeak`: "dns", "windnsclient",
/// "misconfigtun", "all", "allexceptlan", "icmp", or "tcp"/"udp" with an
/// optional "/<port>" or "/<low>-<high>", or such ports alone for TCP and
/// UDP. A CIDR in front limits any of them to its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leak {
    /// `None` means all addresses of both IP versions.
    pub prefix: Option<IpNet>,
    /// Empty for TCP and UDP to some ports.
    pub name: String,
    /// The ports of TCP and UDP; `None` for all of them.
    pub ports: Option<(u16, u16)>,
}

impl std::fmt::Display for Leak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = self.name.clone();
        if let Some((low, high)) = self.ports {
            if !s.is_empty() {
                s.push('/');
            }
            s.push_str(&low.to_string());
            if high != low {
                s.push_str(&format!("-{high}"));
            }
        }
        match self.prefix {
            None => write!(f, "{s}"),
            Some(IpNet::V6(net)) => write!(f, "[{net}]:{s}"),
            Some(net) => write!(f, "{net}:{s}"),
        }
    }
}

impl Leak {
    /// Whether this includes connections of `protocol` ("tcp" or "udp")
    /// to `port`, to at least some addresses (Go `covers`).
    pub fn covers(&self, protocol: &str, port: u16) -> bool {
        match self.name.as_str() {
            "all" => true,
            "" => self
                .ports
                .is_none_or(|(low, high)| low <= port && port <= high),
            name if name == protocol => self
                .ports
                .is_none_or(|(low, high)| low <= port && port <= high),
            _ => false,
        }
    }

    /// Whether this keeps the system's DNS inside the TUN, to at least
    /// some addresses (Go `blocksDNS`).
    pub fn blocks_dns(&self) -> bool {
        self.name == "windnsclient" || self.covers("udp", 53) || self.covers("tcp", 53)
    }

    /// The CIDR of this leak over an IP version, all its addresses for a
    /// leak without one, or `None` for the other IP version only
    /// (Go `over`).
    pub fn over(&self, ipv6: bool) -> Option<IpNet> {
        match self.prefix {
            None => Some(all_addresses(ipv6)),
            Some(net) if matches!(net, IpNet::V6(_)) == ipv6 => Some(net),
            Some(_) => None,
        }
    }
}

/// The CIDR of all addresses of an IP version (Go `allAddresses`).
pub(crate) fn all_addresses(ipv6: bool) -> IpNet {
    if ipv6 {
        "::/0".parse().unwrap()
    } else {
        "0.0.0.0/0".parse().unwrap()
    }
}

/// Parses a lower-case value of `autoSystemWfpBlockLeak` (Go
/// `parseLeak`). Ports go from 1 to 65535, low not above high, and
/// "tcp/1-65535" stands for all of them, as does "tcp".
pub(crate) fn parse_leak(value: &str) -> Option<Leak> {
    let mut leak = Leak {
        prefix: None,
        name: String::new(),
        ports: None,
    };
    let mut rest = value;
    let ipv6 = value.starts_with('[');
    let cidr = if ipv6 {
        value[1..].split_once("]:")
    } else {
        value.split_once(':')
    };
    if let Some((cidr, after)) = cidr {
        // IPv4-mapped IPv6 ones would not match: Windows checks such
        // connections as IPv4.
        let net: IpNet = cidr.parse().ok()?;
        if matches!(net, IpNet::V6(_)) != ipv6 {
            return None;
        }
        if let IpNet::V6(v6) = net
            && v6.addr().to_ipv4_mapped().is_some()
        {
            return None;
        }
        leak.prefix = Some(net.trunc());
        rest = after;
    }
    let (name, ports) = match rest.split_once('/') {
        Some((name, ports)) => (name, Some(ports)),
        None => (rest, None),
    };
    let ports = match name {
        "tcp" | "udp" => {
            leak.name = name.to_owned();
            match ports {
                None => return Some(leak),
                Some(ports) => ports,
            }
        }
        "dns" | "windnsclient" | "misconfigtun" | "all" | "allexceptlan" | "icmp" => {
            leak.name = name.to_owned();
            return ports.is_none().then_some(leak);
        }
        _ => {
            if ports.is_some() {
                return None;
            }
            name // ports for TCP and UDP
        }
    };
    let number = |s: &str| -> Option<u16> {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse::<u16>().ok().filter(|n| *n != 0)
    };
    let (low, high) = match ports.split_once('-') {
        Some((low, high)) => (number(low)?, number(high)?),
        None => {
            let low = number(ports)?;
            (low, low)
        }
    };
    if high < low {
        return None;
    }
    if leak.name.is_empty() || (low, high) != (1, 65535) {
        leak.ports = Some((low, high));
    }
    Some(leak)
}

/// Checks the values of `autoSystemWfpBlockLeak` and returns them in
/// lower case, in order and each once, with "dns" replaced by what it
/// stands for, "allexceptlan" followed by that, CIDRs masked, and ports
/// written the same way (Go `ExpandWfpBlockLeak`).
pub fn expand_wfp_block_leak(values: &[String]) -> Result<Vec<String>> {
    let mut expanded: Vec<String> = Vec::new();
    let mut add = |leak: &Leak| {
        let value = leak.to_string();
        if !expanded.contains(&value) {
            expanded.push(value);
        }
    };
    for value in values {
        let leak = parse_leak(&value.to_ascii_lowercase()).ok_or_else(|| {
            Error::Config(format!("unknown autoSystemWfpBlockLeak value: {value}"))
        })?;
        if leak.name != "dns" {
            add(&leak);
        }
        // The local network is no way out for DNS with "allexceptlan", as
        // a resolver there, like the router, would forward outside the TUN.
        if matches!(leak.name.as_str(), "dns" | "allexceptlan") {
            for dns_leak in DNS_LEAKS {
                let mut dns = parse_leak(dns_leak).unwrap();
                dns.prefix = leak.prefix;
                add(&dns);
            }
        }
    }
    Ok(expanded)
}

/// Whether expanded `autoSystemWfpBlockLeak` values keep the system's
/// DNS inside the TUN, to at least some addresses, which then needs DNS
/// servers of its own (Go `BlocksSystemDNS`).
pub fn blocks_system_dns(expanded: &[String]) -> bool {
    expanded
        .iter()
        .filter_map(|value| parse_leak(value))
        .any(|leak| leak.blocks_dns())
}
