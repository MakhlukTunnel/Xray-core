use crate::common::errors::{Error, Result};
use crate::common::serial::TypedMessage;
use crate::core::wire::{
    common::{
        net::{IpOrDomain, ip_or_domain::Address},
        protocol::{ServerEndpoint, User},
    },
    proxy::socks::{Account, ClientConfig},
};
use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksServerConfig {
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default, deserialize_with = "de_accounts")]
    pub accounts: HashMap<String, String>,
    #[serde(default, deserialize_with = "de_accounts")]
    pub users: HashMap<String, String>,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_level: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksAccountConfig {
    #[serde(default, rename = "user")]
    pub username: String,
    #[serde(default, rename = "pass")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksRemoteUser {
    #[serde(flatten)]
    pub credentials: SocksAccountConfig,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksRemoteConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<SocksRemoteUser>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksClientConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
    #[serde(default, rename = "user")]
    pub username: String,
    #[serde(default, rename = "pass")]
    pub password: String,
    #[serde(default)]
    pub servers: Vec<SocksRemoteConfig>,
}

fn socks_address(value: &str) -> Result<IpOrDomain> {
    let expanded = value
        .strip_prefix("env:")
        .map(|key| crate::common::platform::EnvFlag::new(key).get_value_str(""));
    let host: crate::common::net::Address = expanded.as_deref().unwrap_or(value).parse()?;
    let address = match host.ip_bytes() {
        Some(bytes) => Address::Ip(bytes),
        None => Address::Domain(host.to_string()),
    };
    Ok(IpOrDomain {
        address: Some(address),
    })
}

impl SocksClientConfig {
    /// Build the canonical Xray endpoint, honoring flat settings before the servers field.
    pub fn build(&self) -> Result<ClientConfig> {
        let flat = self.address.as_ref().map(|address| SocksRemoteConfig {
            address: Some(address.clone()),
            port: self.port,
            users: if self.username.is_empty() {
                Vec::new()
            } else {
                vec![SocksRemoteUser {
                    credentials: SocksAccountConfig {
                        username: self.username.clone(),
                        password: self.password.clone(),
                    },
                    level: self.level,
                    email: self.email.clone(),
                }]
            },
        });
        let server = flat.as_ref().or_else(|| self.servers.first());
        if flat.is_none() && self.servers.len() != 1 {
            return Err(Error::Config(
                "SOCKS settings: servers should have one and only one member".into(),
            ));
        }
        let server = server.ok_or_else(|| Error::Config("SOCKS server is missing".into()))?;
        if server.users.len() > 1 {
            return Err(Error::Config(
                "SOCKS servers: users should have one member at most".into(),
            ));
        }
        let address = server
            .address
            .as_deref()
            .ok_or_else(|| Error::Config("SOCKS server address is not set".into()))?;
        let user = server.users.first().map(|user| User {
            level: user.level,
            email: user.email.clone(),
            account: Some(TypedMessage::new(
                "xray.proxy.socks.Account",
                Account {
                    username: user.credentials.username.clone(),
                    password: user.credentials.password.clone(),
                }
                .encode_to_vec(),
            )),
        });
        Ok(ClientConfig {
            server: Some(ServerEndpoint {
                address: Some(socks_address(address)?),
                port: server.port.into(),
                user,
            }),
        })
    }
}

/// Go `SocksServerConfig.accounts`/`users` are account lists
/// (`[{"user": ..., "pass": ...}]`); the map form is also
/// accepted (runtime Settings shape). Both merge into a map.
fn de_accounts<'de, D>(deserializer: D) -> std::result::Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Accounts {
        Map(HashMap<String, String>),
        List(Vec<SocksAccountConfig>),
    }
    Ok(match Option::<Accounts>::deserialize(deserializer)? {
        None => HashMap::new(),
        Some(Accounts::Map(map)) => map,
        Some(Accounts::List(list)) => list
            .into_iter()
            .map(|account| (account.username, account.password))
            .collect(),
    })
}

impl SocksServerConfig {
    /// Accounts merged with the `users` alias (Go Build:
    /// accounts wins when set, users otherwise).
    pub fn build_accounts(&self) -> HashMap<String, String> {
        if self.accounts.is_empty() {
            self.users.clone()
        } else {
            self.accounts.clone()
        }
    }
}
