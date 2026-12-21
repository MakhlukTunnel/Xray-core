use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum QueryStrategy {
    #[default]
    UseIP = super::config_pb::QueryStrategy::UseIp as i32,
    UseIPv4 = super::config_pb::QueryStrategy::UseIp4 as i32,
    UseIPv6 = super::config_pb::QueryStrategy::UseIp6 as i32,
    UseSys = super::config_pb::QueryStrategy::UseSys as i32,
}

impl From<super::config_pb::QueryStrategy> for QueryStrategy {
    fn from(strategy: super::config_pb::QueryStrategy) -> Self {
        use super::config_pb::QueryStrategy as Pb;
        match strategy {
            Pb::UseIp => Self::UseIP,
            Pb::UseIp4 => Self::UseIPv4,
            Pb::UseIp6 => Self::UseIPv6,
            Pb::UseSys => Self::UseSys,
        }
    }
}
impl QueryStrategy {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "use_ip4" | "useip4" | "useipv4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => QueryStrategy::UseIPv4,
            "use_ip6" | "useip6" | "useipv6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => QueryStrategy::UseIPv6,
            "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => {
                QueryStrategy::UseSys
            }
            _ => QueryStrategy::UseIP,
        }
    }
}

const LOCAL_DOMAINS: [&str; 8] = [
    "local",
    "localdomain",
    "localhost",
    "lan",
    "home.arpa",
    "example",
    "invalid",
    "test",
];

pub(super) fn local_rules() -> Vec<crate::core::wire::common::geodata::DomainRule> {
    use crate::core::wire::common::geodata::{Domain, DomainRule, domain_rule::Value};
    std::iter::once((1, "^[^.]+$"))
        .chain(LOCAL_DOMAINS.map(|name| (2, name)))
        .map(|(kind, name)| DomainRule {
            value: Some(Value::Custom(Domain {
                r#type: kind,
                value: name.into(),
                attribute: vec![],
            })),
        })
        .collect()
}
pub fn is_local_tld_or_dotless(domain: &str) -> bool {
    if !domain.contains('.') {
        return !domain.is_empty();
    }
    let lower = domain.to_lowercase();
    LOCAL_DOMAINS.iter().any(|tld| {
        lower
            .strip_suffix(tld)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    })
}

#[derive(Debug, Clone, Default)]
pub struct DnsConfig {
    pub query_strategy: QueryStrategy,
    pub client_ip: Option<IpAddr>,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub servers: Vec<String>,
}
