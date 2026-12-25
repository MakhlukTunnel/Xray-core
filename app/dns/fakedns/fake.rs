use crate::common::errors::{Error, Result, log_info_fmt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

struct State {
    next_ip: u32,
    seq: u64,
    domain_to_ip: HashMap<Arc<str>, (Ipv4Addr, u64)>,
    ip_to_domain: HashMap<Ipv4Addr, Arc<str>>,
}

pub struct FakeDnsHolder {
    pool_start: u32,
    pool_end: u32,
    /// Max remembered domains (config poolSize, capped by the
    /// CIDR range). Least-recently-used domains are evicted.
    capacity: usize,
    state: Mutex<State>,
}

impl FakeDnsHolder {
    pub fn new(cidr: &str) -> Result<Self> {
        Self::with_pool_size(cidr, 65535)
    }
    pub fn with_pool_size(cidr: &str, pool_size: usize) -> Result<Self> {
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .filter(|(_, r)| !r.contains('/'))
            .ok_or_else(|| Error::Config("Invalid FakeDNS CIDR format".into()))?;
        let base_ip: Ipv4Addr = ip_s
            .parse()
            .map_err(|e| Error::Config(format!("Invalid FakeDNS IP: {e}")))?;
        let prefix_len: u32 = pfx_s
            .parse()
            .map_err(|e| Error::Config(format!("Invalid FakeDNS prefix len: {e}")))?;
        if prefix_len > 32 {
            return Err(Error::Config("Prefix length cannot exceed 32".into()));
        }
        let base_u32 = u32::from(base_ip);
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len)
        };
        let pool_start = (base_u32 & mask) + 1;
        let pool_end = (base_u32 | !mask).saturating_sub(1);
        let range = (pool_end as u64).saturating_sub(pool_start as u64) + 1;
        let capacity = (pool_size.max(1) as u64).min(range) as usize;
        Ok(Self {
            pool_start,
            pool_end,
            capacity,
            state: Mutex::new(State {
                next_ip: pool_start,
                seq: 0,
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
            }),
        })
    }
    pub fn is_fake_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let num = u32::from(*v4);
                num >= self.pool_start && num <= self.pool_end
            }
            IpAddr::V6(_) => false,
        }
    }
    pub fn get_fake_ip_for_domain(&self, domain: &str) -> Ipv4Addr {
        let lower: Arc<str> = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            domain.to_lowercase().into()
        } else {
            domain.into()
        };
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        let seq = state.seq;
        if let Some((ip, used)) = state.domain_to_ip.get_mut(&lower) {
            *used = seq;
            return *ip;
        }
        let ip = if state.domain_to_ip.len() >= self.capacity {
            // Evict least-recently-used and reuse its address.
            let (old_domain, (old_ip, _)) = state
                .domain_to_ip
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(d, v)| (d.clone(), *v))
                .expect("capacity >= 1 and map full");
            state.domain_to_ip.remove(&old_domain);
            state.ip_to_domain.remove(&old_ip);
            old_ip
        } else {
            let ip = Ipv4Addr::from(state.next_ip);
            state.next_ip = if state.next_ip < self.pool_end {
                state.next_ip + 1
            } else {
                self.pool_start
            };
            if let Some(old_domain) = state.ip_to_domain.remove(&ip) {
                state.domain_to_ip.remove(&old_domain);
            }
            ip
        };
        state.domain_to_ip.insert(lower.clone(), (ip, seq));
        state.ip_to_domain.insert(ip, lower);
        ip
    }
    pub fn get_domain_for_fake_ip(&self, ip: &Ipv4Addr) -> Option<String> {
        let domain = self
            .state
            .lock()
            .unwrap()
            .ip_to_domain
            .get(ip)
            .map(|d| d.to_string());
        if domain.is_none() && self.is_fake_ip(&IpAddr::V4(*ip)) {
            log_info_fmt(format_args!(
                "A fake ip request to {ip}, however there is no matching domain name in fake DNS"
            ));
        }
        domain
    }
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.state.lock().unwrap().domain_to_ip.len()
    }
}
