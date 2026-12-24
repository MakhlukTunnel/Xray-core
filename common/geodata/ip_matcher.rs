//! Primary common/geodata/ip_matcher.go (MPL-2.0). Positive and negative
//! custom and asset rules each form one independent union, in that order.
use crate::common::ipnet::IpNet;
use crate::common::utils::weak_cache::WeakCacheMap;
use crate::{
    common::errors::{Error, Result},
    core::wire::common::geodata::{Cidr, GeoIpRule, IpRule, ip_rule::Value},
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
    sync::Arc,
};

#[derive(Debug)]
struct IpSet {
    nets: [Vec<IpNet>; 2],
    max: [u8; 2],
}
fn family(ip: IpAddr) -> usize {
    usize::from(ip.is_ipv6())
}
impl IpSet {
    fn new(entries: Vec<IpNet>) -> Self {
        let mut nets: [Vec<IpNet>; 2] = Default::default();
        for net in IpNet::aggregate(&entries) {
            nets[family(net.network())].push(net);
        }
        for list in &mut nets {
            list.sort_unstable_by_key(IpNet::network);
        }
        let max = nets
            .each_ref()
            .map(|list| match list.iter().map(IpNet::prefix_len).max() {
                None => 255,
                Some(0) => 254,
                Some(n) => n,
            });
        Self { nets, max }
    }
    fn heuristic(&self, f: usize) -> bool {
        self.max[f] <= [24, 64][f]
    }
    fn contains(&self, ip: IpAddr, reverse: bool) -> bool {
        let nets = &self.nets[family(ip)];
        if nets.is_empty() {
            return false;
        }
        let i = nets.partition_point(|n| n.network() <= ip);
        (i > 0 && nets[i - 1].contains(&ip)) != reverse
    }
}
#[derive(Default)]
pub(super) struct IpSetFactory {
    shared: WeakCacheMap<Vec<(String, String)>, IpSet>,
}
impl IpSetFactory {
    fn geo_set(&mut self, rules: &[&GeoIpRule], dir: Option<&Path>) -> Result<Arc<IpSet>> {
        let mut key: Vec<_> = rules
            .iter()
            .map(|r| (r.file.clone(), r.code.clone()))
            .collect();
        key.sort_unstable();
        key.dedup();
        if let Some(set) = self.shared.load(&key) {
            return Ok(set);
        }
        let mut nets = Vec::new();
        for r in rules {
            let entry = super::geodat_loader::load_ip(&r.file, &r.code, dir)?;
            nets.extend(entry.cidr.iter().filter_map(|c| cidr(c).ok()));
        }
        let set = Arc::new(IpSet::new(nets));
        self.shared.store(key, &set);
        Ok(set)
    }
    pub(super) fn build(&mut self, rules: &[IpRule], dir: Option<&Path>) -> Result<IpMatcher> {
        let mut custom: [Vec<_>; 2] = Default::default();
        let mut geo: [Vec<_>; 2] = Default::default();
        for rule in rules {
            match &rule.value {
                Some(Value::Custom(r)) => {
                    custom[usize::from(r.reverse_match)].push(r.cidr.as_ref())
                }
                Some(Value::Geoip(r)) => geo[usize::from(r.reverse_match)].push(r),
                None => return Err(Error::Config("missing IP rule value".into())),
            }
        }
        let mut groups = Vec::new();
        for (i, rules) in custom.into_iter().enumerate() {
            if !rules.is_empty() {
                let nets = rules
                    .into_iter()
                    .flatten()
                    .filter_map(|c| cidr(c).ok())
                    .collect();
                groups.push((Arc::new(IpSet::new(nets)), i == 1));
            }
        }
        for (i, rules) in geo.iter().enumerate() {
            if !rules.is_empty() {
                groups.push((self.geo_set(rules, dir)?, i == 1));
            }
        }
        if groups.is_empty() {
            return Err(Error::Config("no valid ip matcher".into()));
        }
        Ok(IpMatcher { groups })
    }
}
fn bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & 0xffffff00).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
    }
}
#[derive(Debug, Clone)]
pub struct IpMatcher {
    groups: Vec<(Arc<IpSet>, bool)>,
}
impl IpMatcher {
    pub fn build(rules: &[IpRule], dir: Option<&Path>) -> Result<Self> {
        IpSetFactory::default().build(rules, dir)
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.groups
            .iter()
            .any(|(set, reverse)| set.contains(ip, *reverse))
    }
    pub fn any_match(&self, ips: &[IpAddr]) -> bool {
        if let [ip] = ips {
            return self.matches(*ip);
        }
        let mut seen = HashSet::new();
        ips.iter().any(|ip| {
            let ip = ip.to_canonical();
            let mut first = None;
            self.groups.iter().any(|(set, reverse)| {
                (!set.heuristic(family(ip))
                    || *first.get_or_insert_with(|| seen.insert(bucket(ip))))
                    && set.contains(ip, *reverse)
            })
        })
    }
    // Matches in Go requires one union to cover the entire list.
    pub fn matches_all(&self, ips: &[IpAddr]) -> bool {
        if ips.is_empty() {
            return false;
        }
        if let [ip] = ips {
            return self.matches(*ip);
        }
        let mut views: [Option<Vec<IpAddr>>; 4] = Default::default();
        self.groups.iter().any(|(set, reverse)| {
            (0..2).all(|f| {
                let grouped = set.heuristic(f);
                let view = views[f * 2 + usize::from(grouped)].get_or_insert_with(|| {
                    let mut seen = HashSet::new();
                    ips.iter()
                        .map(IpAddr::to_canonical)
                        .filter(|&ip| family(ip) == f && (!grouped || seen.insert(bucket(ip))))
                        .collect()
                });
                view.iter().all(|&ip| set.contains(ip, *reverse))
            })
        })
    }

    pub fn toggle_reverse(&mut self) {
        for (_, reverse) in &mut self.groups {
            *reverse = !*reverse;
        }
    }
    pub fn set_reverse(&mut self, value: bool) {
        for (_, reverse) in &mut self.groups {
            *reverse = value;
        }
    }

    pub fn filter_ips(&self, ips: &[IpAddr]) -> Result<(Vec<IpAddr>, Vec<IpAddr>)> {
        if ips.len() <= 1 {
            return Ok(ips.iter().copied().partition(|ip| self.matches(*ip)));
        }
        if let [(set, reverse)] = self.groups.as_slice() {
            let mut buckets: Buckets = HashMap::new();
            let mut precise = Vec::new();
            for &raw in ips {
                let ip = raw.to_canonical();
                if set.heuristic(family(ip)) {
                    buckets.entry(bucket(ip)).or_default().push(raw);
                } else {
                    precise.push(raw);
                }
            }
            let mut matched = Vec::new();
            let mut unmatched = Vec::new();
            for (key, values) in buckets {
                if set.contains(key, *reverse) {
                    matched.extend(values);
                } else {
                    unmatched.extend(values);
                }
            }
            for ip in precise {
                if set.contains(ip.to_canonical(), *reverse) {
                    matched.push(ip);
                } else {
                    unmatched.push(ip);
                }
            }
            return Ok((matched, unmatched));
        }
        // Each view is populated independently from the original answers. A
        // precise view keeps the last copy, a prefix bucket keeps every copy.
        let mut views: [Option<Buckets>; 4] = Default::default();
        let mut matched = Vec::with_capacity(ips.len());
        for (set, reverse) in &self.groups {
            for f in 0..2 {
                let grouped = set.heuristic(f);
                let view = views[f * 2 + usize::from(grouped)].get_or_insert_with(|| {
                    let mut map = Buckets::new();
                    for &raw in ips {
                        let ip = raw.to_canonical();
                        if family(ip) != f {
                            continue;
                        }
                        if grouped {
                            map.entry(bucket(ip)).or_default().push(raw);
                        } else {
                            map.insert(ip, vec![raw]);
                        }
                    }
                    map
                });
                view.retain(|&key, values| {
                    if set.contains(key, *reverse) {
                        matched.append(values);
                        false
                    } else {
                        true
                    }
                });
            }
        }
        // Go panics allocating n-len(matched) when both views matched too many answers.
        let capacity = ips
            .len()
            .checked_sub(matched.len())
            .ok_or_else(|| Error::Config("overlapping GeoIP views exceed input count".into()))?;
        let mut unmatched = Vec::with_capacity(capacity);
        for i in [1, 0, 3, 2] {
            if let Some(view) = views[i].take() {
                unmatched.extend(view.into_values().flatten());
            }
        }
        Ok((matched, unmatched))
    }
}
type Buckets = HashMap<IpAddr, Vec<IpAddr>>;

fn cidr(value: &Cidr) -> Result<crate::common::ipnet::IpNet> {
    let ip: IpAddr = match value.ip.as_slice() {
        [a, b, c, d] => IpAddr::V4([*a, *b, *c, *d].into()),
        bytes if bytes.len() == 16 => IpAddr::V6(<[u8; 16]>::try_from(bytes).unwrap().into()),
        _ => return Err(Error::Config("invalid CIDR address".into())),
    };
    let prefix =
        u8::try_from(value.prefix).map_err(|_| Error::Config("invalid CIDR prefix".into()))?;
    crate::common::ipnet::IpNet::new(ip, prefix).map_err(|e| Error::Config(e.to_string()))
}
