//! Server address pool, mirroring Go `proxy/masque/pool.go`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Mutex;

use crate::common::errors::{Error, Result};

/// Go `addressPool`: hands out host addresses from one prefix,
/// round-robin from `next`, skipping the server address itself.
pub struct AddressPool {
    pub prefix: crate::common::ipnet::IpNet,
    server: IpAddr,
    first: IpAddr,
    last: IpAddr,
    inner: Mutex<PoolInner>,
}

struct PoolInner {
    next: IpAddr,
    used: HashSet<IpAddr>,
}

fn addr_to_u128(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn u128_to_addr(value: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4((value as u32).into())
    } else {
        IpAddr::V6(value.into())
    }
}

fn next_addr(addr: IpAddr) -> IpAddr {
    u128_to_addr(addr_to_u128(addr).wrapping_add(1), addr.is_ipv4())
}

fn prev_addr(addr: IpAddr) -> IpAddr {
    u128_to_addr(addr_to_u128(addr).wrapping_sub(1), addr.is_ipv4())
}

/// Go `lastAddr`.
fn last_addr(prefix: &crate::common::ipnet::IpNet) -> IpAddr {
    let host_bits = prefix.max_prefix_len() - prefix.prefix_len();
    let network = addr_to_u128(prefix.network());
    let mask = if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    u128_to_addr(network | mask, prefix.addr().is_ipv4())
}

impl AddressPool {
    /// Go `newAddressPool`. `address` is the server host address
    /// with its prefix, e.g. `10.13.0.1/24`.
    pub fn new(address: crate::common::ipnet::IpNet) -> Result<Self> {
        let server = address.addr();
        if matches!(server, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(Error::Message(format!("invalid address {address}")));
        }
        let prefix = address.trunc();
        let mut last = last_addr(&prefix);
        if server == prefix.network() || (server.is_ipv4() && server == last) {
            return Err(Error::Message(format!(
                "address {address} is not a host address"
            )));
        }
        if server.is_ipv4() {
            last = prev_addr(last);
        }
        let first = next_addr(prefix.network());
        if first == last {
            return Err(Error::Message(format!(
                "address {address} leaves no addresses to assign"
            )));
        }
        Ok(Self {
            prefix,
            server,
            first,
            last,
            inner: Mutex::new(PoolInner {
                next: first,
                used: HashSet::new(),
            }),
        })
    }

    pub fn allocate(&self) -> Option<IpAddr> {
        let mut inner = self.inner.lock().unwrap();
        let start = inner.next;
        let mut addr = start;
        loop {
            let next = if addr == self.last {
                self.first
            } else {
                next_addr(addr)
            };
            if !inner.used.contains(&addr) && addr != self.server {
                inner.used.insert(addr);
                inner.next = next;
                return Some(addr);
            }
            if next == start {
                return None;
            }
            addr = next;
        }
    }

    pub fn release(&self, addr: IpAddr) {
        self.inner.lock().unwrap().used.remove(&addr);
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        self.prefix.contains(&addr)
    }
}
