use crate::core::wire::common::net::{IpOrDomain, ip_or_domain};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringList(pub Vec<String>);

impl StringList {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    pub fn push(&mut self, val: impl Into<String>) {
        self.0.push(val.into());
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(super) fn expand_env(value: &str) -> String {
    value.strip_prefix("env:").map_or_else(
        || value.into(),
        |name| crate::common::platform::platform::EnvFlag::new(name).get_value_str(""),
    )
}
pub(super) fn address(value: &str) -> IpOrDomain {
    let value = expand_env(value);
    let value = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(&value)
        .trim();
    let address = match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
        Ok(std::net::IpAddr::V6(ip)) => ip_or_domain::Address::Ip(
            ip.to_ipv4_mapped()
                .map_or_else(|| ip.octets().to_vec(), |ip| ip.octets().to_vec()),
        ),
        Err(_) => ip_or_domain::Address::Domain(value.to_owned()),
    };
    IpOrDomain {
        address: Some(address),
    }
}
