//! MASQUE JSON configuration, mirroring Go `infra/conf/masque.go`.

use std::net::IpAddr;

use prost::Message;
use serde::{Deserialize, Serialize};

use super::common::address;
use crate::common::errors::{Error, Result};
use crate::common::protocol::user_pb::User;
use crate::common::serial::TypedMessage;
use crate::core::wire::common::protocol::ServerEndpoint;
use crate::proxy::masque::config_pb::{Account, ClientConfig, ServerConfig};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasqueClientConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default, rename = "remoteDNS")]
    pub remote_dns: Vec<String>,
}

impl MasqueClientConfig {
    pub fn build(&self) -> Result<ClientConfig> {
        let Some(address_value) = &self.address else {
            return Err(Error::Config("MASQUE: \"address\" is not set".into()));
        };
        if self.port == 0 {
            return Err(Error::Config("MASQUE: \"port\" is not set".into()));
        }
        for s in &self.remote_dns {
            if s.parse::<IpAddr>().is_err() {
                return Err(Error::Config(format!("MASQUE: invalid \"remoteDNS\" {s}")));
            }
        }
        Ok(ClientConfig {
            server: Some(ServerEndpoint {
                address: Some(address(address_value)),
                port: u32::from(self.port),
                user: None,
            }),
            remote_dns: self.remote_dns.clone(),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasqueUserConfig {
    #[serde(default)]
    pub pass: String,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasqueServerConfig {
    #[serde(default)]
    pub users: Option<Vec<MasqueUserConfig>>,
    #[serde(default)]
    pub clients: Option<Vec<MasqueUserConfig>>,
    #[serde(default)]
    pub address: Vec<String>,
    #[serde(default)]
    pub mtu: u32,
}

impl MasqueServerConfig {
    pub fn build(&self) -> Result<ServerConfig> {
        let users = self
            .clients
            .as_ref()
            .or(self.users.as_ref())
            .cloned()
            .unwrap_or_default();
        let mut config = ServerConfig {
            users: Vec::new(),
            address: self.address.clone(),
            mtu: self.mtu,
        };
        let mut emails = std::collections::HashSet::new();
        for user in &users {
            if user.email.is_empty() {
                return Err(Error::Config("MASQUE: \"email\" is empty".into()));
            }
            if user.email.contains(':') {
                return Err(Error::Config(format!(
                    "MASQUE: invalid \"email\" {}",
                    user.email
                )));
            }
            if user.pass.is_empty() {
                return Err(Error::Config(format!(
                    "MASQUE: \"pass\" of {} is empty",
                    user.email
                )));
            }
            if !emails.insert(user.email.to_lowercase()) {
                return Err(Error::Config(format!(
                    "MASQUE: duplicate \"email\" {}",
                    user.email
                )));
            }
            config.users.push(User {
                level: user.level,
                email: user.email.clone(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.masque.Account".into(),
                    value: Account {
                        password: user.pass.clone(),
                    }
                    .encode_to_vec(),
                }),
            });
        }
        if self.address.is_empty() {
            return Err(Error::Config("MASQUE: \"address\" is not set".into()));
        }
        let (mut v4, mut v6) = (false, false);
        for s in &self.address {
            let prefix: crate::common::ipnet::IpNet = s
                .parse()
                .map_err(|_| Error::Config(format!("MASQUE: invalid \"address\" {s}")))?;
            if (prefix.addr().is_ipv4() && v4) || (prefix.addr().is_ipv6() && v6) {
                return Err(Error::Config(
                    "MASQUE: \"address\" takes at most one IPv4 and one IPv6 prefix".into(),
                ));
            }
            v4 |= prefix.addr().is_ipv4();
            v6 |= prefix.addr().is_ipv6();
        }
        if self.mtu != 0 && !(1280..=65535).contains(&self.mtu) {
            return Err(Error::Config(
                "MASQUE: \"mtu\" must be between 1280 and 65535".into(),
            ));
        }
        Ok(config)
    }
}
