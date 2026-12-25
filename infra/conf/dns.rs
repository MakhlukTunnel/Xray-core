use super::common::address;
use crate::{
    app::dns::{
        QueryStrategy,
        config_pb::{Config, NameServer, config::HostMapping},
    },
    common::{
        errors::{Error, Result},
        geodata::{
            rule_parser::{parse_domain_rules, parse_host_rule, parse_ip_rules},
            strmatcher::lowercase,
        },
        net::{Address, address::ip_address_from_bytes},
    },
    core::wire::common::net::{Endpoint, Network, ip_or_domain},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::{io::BufRead, net::IpAddr};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsConfig {
    pub script: String,
    pub tag: String,
    pub disable_cache: bool,
    pub serve_stale: bool,
    #[serde(rename = "serveExpiredTTL")]
    pub serve_expired_ttl: u32,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub enable_parallel_query: bool,
    pub use_system_hosts: bool,
    #[serde(default)]
    pub servers: Vec<serde_json::Value>,
    #[serde(default)]
    pub hosts: HashMap<String, serde_json::Value>,
    #[serde(default)]
    #[serde(alias = "client_ip")]
    pub client_ip: Option<String>,
    #[serde(default)]
    #[serde(alias = "query_strategy")]
    pub query_strategy: Option<String>,
}

// In the JSON format, a literal star requests a preference instead of a hard filter.
#[derive(Default, Deserialize)]
#[serde(default)]
struct NameServerConfig {
    id: String,
    address: Option<String>,
    port: u16,
    #[serde(rename = "disableCache")]
    disable_cache: Option<bool>,
    #[serde(rename = "serveStale")]
    serve_stale: Option<bool>,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: Option<u32>,
    #[serde(rename = "finalQuery")]
    final_query: bool,
    #[serde(deserialize_with = "super::router::string_list")]
    domains: Vec<String>,
    #[serde(rename = "timeoutMs")]
    timeout_ms: u64,
    #[serde(rename = "queryStrategy")]
    strategy: String,
    #[serde(rename = "skipFallback")]
    skip: bool,
    tag: String,
    #[serde(rename = "clientIp")]
    client: Option<String>,
    #[serde(
        rename = "expectedIPs",
        deserialize_with = "super::router::string_list"
    )]
    expected: Vec<String>,
    #[serde(rename = "expectIPs", deserialize_with = "super::router::string_list")]
    legacy: Vec<String>,
    #[serde(
        rename = "unexpectedIPs",
        deserialize_with = "super::router::string_list"
    )]
    unexpected: Vec<String>,
}
impl NameServerConfig {
    // The primary assigns IDs before default client IP and tag inheritance.
    fn policy_id(&self, client: Option<IpAddr>, policies: &mut HashMap<String, u32>) -> u32 {
        use crate::common::geodata::strmatcher::lowercase;
        use std::fmt::Write;
        let mut key = format!(
            "client={}|skip={}|qs={}|tag={}|",
            client
                .map(|v| v.to_canonical().to_string())
                .unwrap_or_else(|| "none".into()),
            u8::from(self.skip),
            lowercase(self.strategy.trim()),
            lowercase(self.tag.trim())
        );
        let expected = if self.expected.is_empty() {
            &self.legacy
        } else {
            &self.expected
        };
        for (name, rules) in [
            ("domains", &self.domains),
            ("expected", expected),
            ("expect", &self.legacy),
            ("unexpected", &self.unexpected),
        ] {
            let mut items: Vec<_> = rules.iter().map(|s| lowercase(s.trim())).collect();
            items.sort_unstable();
            let value = if items.is_empty() {
                "[]".to_string()
            } else {
                items.join(",")
            };
            write!(key, "{name}={value}|").unwrap();
        }
        let next = policies.len() as u32 + 1;
        *policies.entry(key).or_insert(next)
    }

    fn build(self, policies: &mut HashMap<String, u32>) -> Result<NameServer> {
        let addr = self
            .address
            .as_deref()
            .ok_or_else(|| Error::Config("nameserver address is not specified".into()))?;
        let client_ip = client_bytes(self.client.as_deref())?;
        let policy_id = self.policy_id(
            ip_address_from_bytes(&client_ip).and_then(|a| a.as_ip()),
            policies,
        );
        fn extract(mut values: Vec<String>) -> (Vec<String>, bool) {
            let len = values.len();
            values.retain(|v| v != "*");
            let prefer = len != values.len();
            (values, prefer)
        }
        let (expected, act_prior) = extract(if self.expected.is_empty() {
            self.legacy
        } else {
            self.expected
        });
        let (unexpected, act_unprior) = extract(self.unexpected);
        Ok(NameServer {
            address: Some(Endpoint {
                network: Network::Udp as i32,
                address: Some(address(addr)),
                port: self.port.into(),
            }),
            id: self.id,
            client_ip,
            skip_fallback: self.skip,
            domain: parse_domain_rules(&self.domains, None)?,
            expected_ip: parse_ip_rules(&expected, None)?,
            unexpected_ip: parse_ip_rules(&unexpected, None)?,
            act_prior,
            act_unprior,
            query_strategy: QueryStrategy::from_str(&self.strategy) as i32,
            tag: self.tag,
            timeout_ms: self.timeout_ms,
            disable_cache: self.disable_cache,
            serve_stale: self.serve_stale,
            serve_expired_ttl: self.serve_expired_ttl,
            final_query: self.final_query,
            policy_id,
        })
    }
}
fn client_bytes(raw: Option<&str>) -> Result<Vec<u8>> {
    let Some(raw) = raw else { return Ok(vec![]) };
    match address(raw).address {
        Some(ip_or_domain::Address::Ip(ip)) => Ok(ip),
        _ => Err(Error::Config("DNS clientIp must be an IP address".into())),
    }
}
fn host_mapping(name: &str, value: serde_json::Value) -> Result<HostMapping> {
    let items: Vec<String> = match value {
        serde_json::Value::String(item) => vec![item],
        _ => serde_json::from_value(value)
            .map_err(|_| Error::Config("invalid DNS host address".into()))?,
    };
    let mut mapping = HostMapping {
        domain: Some(parse_host_rule(name)?),
        ..Default::default()
    };
    for item in items {
        match address(&item).address.unwrap() {
            ip_or_domain::Address::Ip(ip) => mapping.ip.push(ip),
            ip_or_domain::Address::Domain(alias) => {
                mapping.ip.clear();
                mapping.proxied_domain = alias;
                break;
            }
        }
    }
    Ok(mapping)
}
pub(super) fn read_system_hosts(reader: impl BufRead) -> Result<Vec<HostMapping>> {
    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in reader.lines() {
        let line = line?;
        if line.len() >= 65536 {
            return Err(Error::Config("hosts line too long".into()));
        }
        let mut fields = line.split('#').next().unwrap().split_whitespace();
        let Some(ip) = fields
            .next()
            .and_then(|s| crate::common::net::parse_address(s).as_ip())
        else {
            continue;
        };
        for field in fields {
            hosts
                .entry(lowercase(field.strip_suffix('.').unwrap_or(field)))
                .or_default()
                .push(ip.to_canonical());
        }
    }
    hosts
        .into_iter()
        .map(|(name, ips)| {
            Ok(HostMapping {
                domain: Some(parse_host_rule(&name)?),
                ip: ips
                    .into_iter()
                    .map(|ip| Address::ip(ip).ip_bytes().unwrap())
                    .collect(),
                ..Default::default()
            })
        })
        .collect()
}

pub fn build(value: &serde_json::Value) -> Result<Config> {
    let cfg: DnsConfig = serde::Deserialize::deserialize(value)
        .map_err(|e| Error::Config(format!("invalid DNS config: {e}")))?;
    cfg.build()
}
impl DnsConfig {
    pub fn build(self) -> Result<Config> {
        if !self.script.is_empty()
            && (self.disable_fallback
                || self.disable_fallback_if_match
                || self.enable_parallel_query)
        {
            return Err(Error::Config("DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery".into()));
        }
        let mut config = Config {
            tag: self.tag,
            client_ip: client_bytes(self.client_ip.as_deref())?,
            disable_cache: self.disable_cache,
            serve_stale: self.serve_stale,
            serve_expired_ttl: self.serve_expired_ttl,
            disable_fallback: self.disable_fallback,
            disable_fallback_if_match: self.disable_fallback_if_match,
            enable_parallel_query: self.enable_parallel_query,
            query_strategy: QueryStrategy::from_str(
                self.query_strategy.as_deref().unwrap_or_default(),
            ) as i32,
            script: self.script,
            ..Default::default()
        };
        let mut policies = HashMap::new();
        for (index, raw) in self.servers.into_iter().enumerate() {
            let server = match raw {
                serde_json::Value::String(addr) => NameServerConfig {
                    address: Some(addr),
                    ..Default::default()
                },
                _ => serde_json::from_value(raw)
                    .map_err(|e| Error::Config(format!("invalid DNS server {index}: {e}")))?,
            };
            if !config.script.is_empty()
                && (!server.domains.is_empty() || server.skip || server.final_query)
            {
                return Err(Error::Config(format!(
                    "DNS script cannot be used with domains, skipFallback or finalQuery in server {index}"
                )));
            }
            config.name_server.push(server.build(&mut policies)?);
        }
        for (name, value) in self.hosts {
            config.static_hosts.push(host_mapping(&name, value)?);
        }
        if self.use_system_hosts {
            #[cfg(windows)]
            let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default())
                .join("System32/drivers/etc/hosts");
            #[cfg(not(windows))]
            let path = "/etc/hosts";
            config
                .static_hosts
                .extend(read_system_hosts(std::io::BufReader::new(
                    std::fs::File::open(path)?,
                ))?);
        }

        Ok(config)
    }
}
