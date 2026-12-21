//! Rule construction and ordered selection from the primary Freedom baseline.
use crate::{
    common::{
        errors::{Error, Result},
        geodata::{
            consts::is_private,
            ip_registry::{DynamicIpMatcher, IP_REG, IpRegistry},
        },
        net::Address,
    },
    core::wire::proxy::freedom::FirewallConfig,
};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Firewall {
    pub action: i32,
    networks: [bool; 8],
    ports: Vec<(u16, u16)>,
    ip: Option<std::sync::Arc<DynamicIpMatcher>>,
    pub delay: Option<(u64, u64)>,
    pub log_level: Option<i32>,
    pub reply: Vec<u8>,
}
impl Firewall {
    pub fn default_block() -> Self {
        Self {
            action: 1,
            networks: [true; 8],
            ports: Vec::new(),
            ip: None,
            delay: None,
            log_level: Some(2),
            reply: Vec::new(),
        }
    }
    pub fn blocks_all(&self) -> bool {
        self.action == 1 && self.networks == [true; 8] && self.ports.is_empty() && self.ip.is_none()
    }
    pub fn block_duration(&self) -> std::time::Duration {
        use rand::Rng;
        let (min, max) = self.delay.unwrap_or((30, 90));
        let seconds = min.wrapping_add(rand::thread_rng().gen_range(0..=min.abs_diff(max)));
        // Go converts to signed Duration and multiplies with wrapping overflow.
        let nanos = (seconds as i64).wrapping_mul(1_000_000_000);
        std::time::Duration::from_nanos(nanos.max(0) as u64)
    }
    pub fn build(config: &FirewallConfig, asset_dir: Option<&Path>) -> Result<Self> {
        let mut networks = [config.networks.is_empty(); 8];
        for &network in &config.networks {
            let entry = networks
                .get_mut(network as usize)
                .ok_or_else(|| Error::Config("firewall network outside baseline table".into()))?;
            *entry = true;
        }
        let reply = match config.reply.as_ref() {
            None => Vec::new(),
            Some(reply) => match reply.r#type.as_str() {
                ""|"none" => Vec::new(),
                "custom" => reply.custom_response_data.clone(),
                "http" => b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec(),
                other => return Err(Error::Config(format!("unknown firewall reply: {other}"))),
            },
        };
        Ok(Self {
            action: config.action,
            networks,
            ports: config
                .port_list
                .as_ref()
                .map(|p| {
                    p.range
                        .iter()
                        .map(|r| (r.from as u16, r.to as u16))
                        .collect()
                })
                .unwrap_or_default(),
            ip: if config.ip.is_empty() {
                None
            } else {
                Some(match asset_dir {
                    None => IP_REG.build_ip_matcher(&config.ip)?,
                    Some(dir) => {
                        IpRegistry::new(Some(dir.to_owned())).build_ip_matcher(&config.ip)?
                    }
                })
            },
            delay: config.delay.map(|d| (d.min, d.max)),
            log_level: config.log_level,
            reply,
        })
    }
    pub fn applies(&self, network: i32, address: &Address, port: u16) -> bool {
        self.networks
            .get(network as usize)
            .copied()
            .unwrap_or(false)
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|&(from, to)| from <= port && port <= to))
            && self.ip.as_ref().is_none_or(|m| match address {
                Address::Ipv4(ip) => m.matches((*ip).into()),
                Address::Ipv6(ip) => m.matches((*ip).into()),
                Address::Domain(_) => false,
            })
    }
    // The Go algorithm uses min + random(abs(max-min)), even if max < min.
    pub fn delay_bounds(&self) -> (u64, u64) {
        let (min, max) = self.delay.unwrap_or((30, 90));
        (min, min.wrapping_add(min.abs_diff(max)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultRule {
    Private,
    All,
}
pub fn default_rule(inbound_name: Option<&str>) -> Option<DefaultRule> {
    match inbound_name? {
        "vless-reverse" => Some(DefaultRule::All),
        "vless" | "vmess" | "trojan" | "hysteria" | "wireguard" | "masque" => {
            Some(DefaultRule::Private)
        }
        name if name.starts_with("shadowsocks") => Some(DefaultRule::Private),
        _ => None,
    }
}
// Explicit allow terminates lookup before defaults, just like explicit block.
pub fn match_rule<'a>(
    rules: &'a [Firewall],
    network: i32,
    address: &Address,
    port: u16,
) -> Option<&'a Firewall> {
    rules
        .iter()
        .find(|rule| rule.applies(network, address, port))
}
pub fn default_blocks(rule: Option<DefaultRule>, address: &Address) -> bool {
    match rule {
        Some(DefaultRule::All) => true,
        Some(DefaultRule::Private) => match address {
            Address::Ipv4(ip) => is_private((*ip).into()),
            Address::Ipv6(ip) => is_private((*ip).into()),
            Address::Domain(_) => false,
        },
        None => false,
    }
}

pub fn blocking_rule(
    rules: &[Firewall],
    default: Option<DefaultRule>,
    network: i32,
    address: &Address,
    port: u16,
) -> Option<Firewall> {
    if let Some(rule) = match_rule(rules, network, address, port) {
        return (rule.action == 1).then(|| rule.clone());
    }
    default_blocks(default, address).then(Firewall::default_block)
}
