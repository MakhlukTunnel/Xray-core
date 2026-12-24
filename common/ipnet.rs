//! Direct IP network types replacing the `ipnet` crate: CIDR parse
//! (address/prefix-length only), network/broadcast/netmask, contains,
//! trunc, and aggregate (merge overlapping and adjacent networks).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrParseError(());

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid IP address syntax")
    }
}

impl std::error::Error for AddrParseError {}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix_len: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv6Net {
    addr: Ipv6Addr,
    prefix_len: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpNet {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

fn mask4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn mask6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, AddrParseError> {
        if prefix_len > 32 {
            return Err(AddrParseError(()));
        }
        Ok(Self { addr, prefix_len })
    }

    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & mask4(self.prefix_len))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) | !mask4(self.prefix_len))
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask4(self.prefix_len))
    }

    pub fn hostmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(!mask4(self.prefix_len))
    }

    pub fn trunc(&self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    pub fn contains(&self, other: &Ipv4Addr) -> bool {
        u32::from(*other) & mask4(self.prefix_len) == u32::from(self.network())
    }
}

impl Ipv6Net {
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, AddrParseError> {
        if prefix_len > 128 {
            return Err(AddrParseError(()));
        }
        Ok(Self { addr, prefix_len })
    }

    pub const fn addr(&self) -> Ipv6Addr {
        self.addr
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.addr) & mask6(self.prefix_len))
    }

    pub fn broadcast(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.network()) | !mask6(self.prefix_len))
    }

    pub fn netmask(&self) -> Ipv6Addr {
        Ipv6Addr::from(mask6(self.prefix_len))
    }

    pub fn hostmask(&self) -> Ipv6Addr {
        Ipv6Addr::from(!mask6(self.prefix_len))
    }

    pub fn trunc(&self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    pub fn contains(&self, other: &Ipv6Addr) -> bool {
        u128::from(*other) & mask6(self.prefix_len) == u128::from(self.network())
    }
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, AddrParseError> {
        match addr {
            IpAddr::V4(addr) => Ok(IpNet::V4(Ipv4Net::new(addr, prefix_len)?)),
            IpAddr::V6(addr) => Ok(IpNet::V6(Ipv6Net::new(addr, prefix_len)?)),
        }
    }

    pub fn addr(&self) -> IpAddr {
        match self {
            IpNet::V4(net) => IpAddr::V4(net.addr()),
            IpNet::V6(net) => IpAddr::V6(net.addr()),
        }
    }

    pub fn network(&self) -> IpAddr {
        match self {
            IpNet::V4(net) => IpAddr::V4(net.network()),
            IpNet::V6(net) => IpAddr::V6(net.network()),
        }
    }

    pub fn broadcast(&self) -> IpAddr {
        match self {
            IpNet::V4(net) => IpAddr::V4(net.broadcast()),
            IpNet::V6(net) => IpAddr::V6(net.broadcast()),
        }
    }

    pub fn netmask(&self) -> IpAddr {
        match self {
            IpNet::V4(net) => IpAddr::V4(net.netmask()),
            IpNet::V6(net) => IpAddr::V6(net.netmask()),
        }
    }

    pub fn hostmask(&self) -> IpAddr {
        match self {
            IpNet::V4(net) => IpAddr::V4(net.hostmask()),
            IpNet::V6(net) => IpAddr::V6(net.hostmask()),
        }
    }

    pub const fn prefix_len(&self) -> u8 {
        match self {
            IpNet::V4(net) => net.prefix_len(),
            IpNet::V6(net) => net.prefix_len(),
        }
    }

    pub const fn max_prefix_len(&self) -> u8 {
        match self {
            IpNet::V4(_) => 32,
            IpNet::V6(_) => 128,
        }
    }

    pub fn trunc(&self) -> Self {
        match self {
            IpNet::V4(net) => IpNet::V4(net.trunc()),
            IpNet::V6(net) => IpNet::V6(net.trunc()),
        }
    }

    pub fn contains(&self, other: &IpAddr) -> bool {
        match (self, other) {
            (IpNet::V4(net), IpAddr::V4(addr)) => net.contains(addr),
            (IpNet::V6(net), IpAddr::V6(addr)) => net.contains(addr),
            _ => false,
        }
    }

    /// Merge overlapping and adjacent networks, as the crate does:
    /// result sorted with IPv4 networks before IPv6.
    pub fn aggregate(networks: &Vec<IpNet>) -> Vec<IpNet> {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for net in networks {
            match net {
                IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            }
        }
        let mut out: Vec<IpNet> = merge_ranges(v4)
            .into_iter()
            .flat_map(|(start, end)| {
                range_to_nets(u128::from(start), u128::from(end), 32)
                    .into_iter()
                    .map(|(addr, prefix_len)| {
                        IpNet::V4(Ipv4Net {
                            addr: Ipv4Addr::from(addr as u32),
                            prefix_len,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        out.extend(merge_ranges(v6).into_iter().flat_map(|(start, end)| {
            range_to_nets(start, end, 128)
                .into_iter()
                .map(|(addr, prefix_len)| {
                    IpNet::V6(Ipv6Net {
                        addr: Ipv6Addr::from(addr),
                        prefix_len,
                    })
                })
                .collect::<Vec<_>>()
        }));
        out
    }
}

fn merge_ranges<T: Copy + Ord + std::ops::Add<Output = T> + From<u8>>(
    mut ranges: Vec<(T, T)>,
) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            // Overlap or adjacency (end + 1 == start) merges. The
            // checked form avoids overflow at the top of the space:
            // a range ending at MAX absorbs everything after it.
            Some((_, last_end)) if start <= *last_end || start == *last_end + T::from(1) => {
                if end > *last_end {
                    *last_end = end;
                }
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Split an inclusive [start, end] range into the minimal CIDR list.
fn range_to_nets(start: u128, end: u128, bits: u8) -> Vec<(u128, u8)> {
    let mut out = Vec::new();
    let mut start = start;
    loop {
        // Largest block aligned at start that fits in the range.
        let align = if start == 0 {
            bits
        } else {
            (start.trailing_zeros() as u8).min(bits)
        };
        let remaining = end - start;
        let fit = if remaining == u128::MAX {
            128
        } else {
            127 - (remaining + 1).leading_zeros() as u8
        };
        let host_bits = align.min(fit).min(bits);
        out.push((start, bits - host_bits));
        let size = 1u128 << host_bits.min(127);
        if host_bits >= 128 || start + size > end {
            break;
        }
        start += size;
    }
    out
}

impl From<Ipv4Net> for IpNet {
    fn from(net: Ipv4Net) -> Self {
        IpNet::V4(net)
    }
}

impl From<Ipv6Net> for IpNet {
    fn from(net: Ipv6Net) -> Self {
        IpNet::V6(net)
    }
}

fn parse_cidr(text: &str) -> Result<(&str, u8), AddrParseError> {
    let (addr, prefix) = text.split_once('/').ok_or(AddrParseError(()))?;
    // The crate accepts only a plain decimal prefix length.
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AddrParseError(()));
    }
    let prefix_len: u8 = prefix.parse().map_err(|_| AddrParseError(()))?;
    Ok((addr, prefix_len))
}

impl FromStr for Ipv4Net {
    type Err = AddrParseError;

    fn from_str(text: &str) -> Result<Self, AddrParseError> {
        let (addr, prefix_len) = parse_cidr(text)?;
        Ipv4Net::new(addr.parse().map_err(|_| AddrParseError(()))?, prefix_len)
    }
}

impl FromStr for Ipv6Net {
    type Err = AddrParseError;

    fn from_str(text: &str) -> Result<Self, AddrParseError> {
        let (addr, prefix_len) = parse_cidr(text)?;
        Ipv6Net::new(addr.parse().map_err(|_| AddrParseError(()))?, prefix_len)
    }
}

impl FromStr for IpNet {
    type Err = AddrParseError;

    fn from_str(text: &str) -> Result<Self, AddrParseError> {
        let (addr, prefix_len) = parse_cidr(text)?;
        IpNet::new(addr.parse().map_err(|_| AddrParseError(()))?, prefix_len)
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Display for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

// The crate's Debug prints the CIDR form, like Display.
impl fmt::Debug for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl fmt::Debug for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl fmt::Debug for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpNet::V4(net) => write!(f, "{net}"),
            IpNet::V6(net) => write!(f, "{net}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_aggregate() {
        let net: IpNet = "10.0.0.1/8".parse().unwrap();
        assert_eq!(net.network().to_string(), "10.0.0.0");
        assert_eq!(net.broadcast().to_string(), "10.255.255.255");
        assert_eq!(net.netmask().to_string(), "255.0.0.0");
        assert!(net.contains(&"10.9.9.9".parse().unwrap()));
        assert!(!net.contains(&"11.0.0.1".parse().unwrap()));
        assert!("10.0.0.1".parse::<IpNet>().is_err());
        assert!("10.0.0.1/33".parse::<IpNet>().is_err());
        assert!("10.0.0.1/255.0.0.0".parse::<IpNet>().is_err());
        let agg = IpNet::aggregate(&vec![
            "10.0.0.128/25".parse().unwrap(),
            "10.0.0.0/25".parse().unwrap(),
            "10.0.1.0/24".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]);
        assert_eq!(
            agg.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["10.0.0.0/23", "::1/128"]
        );
        let agg = IpNet::aggregate(&vec![
            "10.0.0.1/32".parse().unwrap(),
            "10.0.0.0/32".parse().unwrap(),
            "10.0.0.3/32".parse().unwrap(),
        ]);
        assert_eq!(
            agg.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["10.0.0.0/31", "10.0.0.3/32"]
        );
    }
}
