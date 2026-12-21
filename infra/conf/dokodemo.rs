use crate::{
    common::{
        errors::{Error, Result},
        net::Address,
    },
    core::wire::common::net::{IpOrDomain, ip_or_domain},
    proxy::dokodemo::config_pb::Config,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DokodemoDoorConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub network: Option<serde_json::Value>,
    #[serde(default, rename = "rewriteAddress")]
    pub rewrite_address: Option<String>,
    #[serde(default, rename = "rewritePort")]
    pub rewrite_port: Option<u16>,
    #[serde(default, rename = "allowedNetwork")]
    pub allowed_network: Option<serde_json::Value>,
    #[serde(default, rename = "portMap")]
    pub port_map: Option<HashMap<String, String>>,
    // The primary ignores timeout; retained as a legacy JSON input only.
    #[serde(default)]
    pub timeout: Option<u32>,
    #[serde(default, rename = "followRedirect", alias = "follow_redirect")]
    pub follow_redirect: Option<bool>,
    #[serde(default, rename = "userLevel", alias = "user_level")]
    pub user_level: Option<u32>,
}

impl DokodemoDoorConfig {
    pub fn build(&self) -> Result<Config> {
        let input = self.network.as_ref().or(self.allowed_network.as_ref());
        let networks: Vec<String> = match input {
            None | Some(serde_json::Value::Null) => vec!["tcp".into()],
            Some(serde_json::Value::String(s)) => s.split(',').map(str::to_owned).collect(),
            Some(serde_json::Value::Array(values)) => values
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        Error::Config("dokodemo network must contain strings".into())
                    })
                })
                .collect::<Result<_>>()?,
            _ => {
                return Err(Error::Config(
                    "dokodemo network must be a string or array".into(),
                ));
            }
        };
        let rewrite_address = self
            .address
            .as_ref()
            .or(self.rewrite_address.as_ref())
            .map(|s| -> Result<IpOrDomain> {
                let address = s.parse::<Address>()?;
                Ok(IpOrDomain {
                    address: Some(match address {
                        Address::Ipv4(ip) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
                        Address::Ipv6(ip) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
                        Address::Domain(domain) => ip_or_domain::Address::Domain(domain),
                    }),
                })
            })
            .transpose()?;
        let port_map = self.port_map.clone().unwrap_or_default();
        for value in port_map.values() {
            split_host_port(value)?;
        }
        Ok(Config {
            rewrite_address,
            rewrite_port: self
                .port
                .filter(|p| *p != 0)
                .or(self.rewrite_port)
                .unwrap_or(0)
                .into(),
            allowed_networks: networks
                .iter()
                .map(|n| match n.to_ascii_lowercase().as_str() {
                    "tcp" => 2,
                    "udp" => 3,
                    "unix" => 4,
                    _ => 0,
                })
                .collect(),
            port_map,
            follow_redirect: self.follow_redirect.unwrap_or(false),
            user_level: self.user_level.unwrap_or(0),
        })
    }
}

pub(crate) fn split_host_port(value: &str) -> Result<(&str, &str)> {
    let (host, port) = if let Some(s) = value.strip_prefix('[') {
        s.split_once("]:").filter(|(h, _)| !h.contains(['[', ']']))
    } else {
        value
            .rsplit_once(':')
            .filter(|(h, _)| !h.contains([':', '[', ']']))
    }
    .ok_or_else(|| Error::Config(format!("invalid portMap: {value}")))?;
    if port.contains([':', '[', ']']) {
        return Err(Error::Config(format!("invalid portMap: {value}")));
    }
    Ok((host, port))
}
