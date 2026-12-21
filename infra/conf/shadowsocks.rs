//! JSON builders corresponding to Xray-core infra/conf/shadowsocks.go.
use crate::{
    common::{
        errors::{Error, Result},
        protocol::user_pb::User,
        serial::TypedMessage,
    },
    core::wire::common::{
        net::{IpOrDomain, ip_or_domain},
        protocol::ServerEndpoint,
    },
    proxy::shadowsocks::{config::CipherType, config_pb},
};
use prost::Message;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksUserConfig {
    #[serde(default, deserialize_with = "null_default")]
    pub method: String,
    #[serde(default, deserialize_with = "null_default")]
    pub password: String,
    #[serde(default, deserialize_with = "null_default")]
    pub level: u8,
    #[serde(default, deserialize_with = "null_default")]
    pub email: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub port: u16,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksServerConfig {
    #[serde(default, deserialize_with = "null_default")]
    pub method: String,
    #[serde(default, deserialize_with = "null_default")]
    pub password: String,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub users: Option<Vec<ShadowsocksUserConfig>>,
    #[serde(default)]
    pub clients: Option<Vec<ShadowsocksUserConfig>>,
    #[serde(default, deserialize_with = "network_list")]
    pub network: Option<Vec<String>>,
    // Kept for JSON compatibility; the pinned Go builder ignores this field.
    #[serde(default, skip_deserializing)]
    pub iv_check: Option<bool>,
}
pub type ShadowsocksInboundConfig = ShadowsocksServerConfig;

fn null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
#[derive(Deserialize)]
#[serde(untagged)]
enum NetworkInput {
    List(Vec<String>),
    Text(String),
}
fn network_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    Ok(
        Option::<NetworkInput>::deserialize(deserializer)?.map(|v| match v {
            NetworkInput::List(v) => v,
            NetworkInput::Text(v) => v.split(',').map(str::to_owned).collect(),
        }),
    )
}
pub fn cipher_from_string(method: &str) -> config_pb::CipherType {
    CipherType::parse(method).map_or(config_pb::CipherType::Unknown, |cipher| cipher.to_proto())
}
fn account(method: &str, password: &str) -> Result<TypedMessage> {
    if method.to_ascii_lowercase().starts_with("2022-") {
        return Err(Error::Unsupported(
            "Shadowsocks 2022 is excluded from xray-rs".into(),
        ));
    }
    if password.is_empty() {
        return Err(Error::Config(
            "Shadowsocks password is not specified.".into(),
        ));
    }
    let cipher_type = cipher_from_string(method);
    if cipher_type == config_pb::CipherType::Unknown {
        return Err(Error::Config(format!("unknown cipher method: {method}")));
    }
    Ok(TypedMessage::new(
        "xray.proxy.shadowsocks.Account",
        config_pb::Account {
            password: password.into(),
            cipher_type: cipher_type as i32,
            iv_check: false,
        }
        .encode_to_vec(),
    ))
}
impl ShadowsocksServerConfig {
    pub fn build(&self) -> Result<config_pb::ServerConfig> {
        // Top-level method can select SS-2022 even when clients are present.
        if self.method.to_ascii_lowercase().starts_with("2022-") {
            return Err(Error::Unsupported(
                "Shadowsocks 2022 is excluded from xray-rs".into(),
            ));
        }
        let users = if let Some(users) = self.clients.as_ref().or(self.users.as_ref()) {
            // Go processes users with task.ParallelForN into indexed
            // config.Users slots.
            let slots: Vec<std::sync::Mutex<Option<User>>> = (0..users.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            crate::common::task::parallel_for_n(users.len(), |index| {
                let user = &users[index];
                *slots[index].lock().unwrap() = Some(User {
                    level: user.level.into(),
                    email: user.email.clone(),
                    account: Some(account(&user.method, &user.password)?),
                });
                Ok(())
            })?;
            slots
                .into_iter()
                .map(|slot| slot.into_inner().unwrap().expect("every user processed"))
                .collect()
        } else {
            vec![User {
                level: self.level.unwrap_or_default().into(),
                email: self.email.clone().unwrap_or_default(),
                account: Some(account(&self.method, &self.password)?),
            }]
        };
        let network = self.network.as_ref().map_or_else(
            || vec![2],
            |list| {
                list.iter()
                    .map(|n| match n.to_ascii_lowercase().as_str() {
                        "tcp" => 2,
                        "udp" => 3,
                        "unix" => 4,
                        _ => 0,
                    })
                    .collect()
            },
        );
        Ok(config_pb::ServerConfig { users, network })
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksServerTarget {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, skip_deserializing)]
    pub uot: Option<bool>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksOutboundConfig {
    #[serde(default)]
    pub servers: Vec<ShadowsocksServerTarget>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, skip_deserializing)]
    pub uot: Option<bool>,
}
pub type ShadowsocksClientConfig = ShadowsocksOutboundConfig;
impl ShadowsocksOutboundConfig {
    pub fn build(&self) -> Result<config_pb::ClientConfig> {
        let flat = self
            .address
            .as_ref()
            .map(|address| ShadowsocksServerTarget {
                address: Some(address.clone()),
                port: self.port,
                method: self.method.clone(),
                password: self.password.clone(),
                level: self.level,
                email: self.email.clone(),
                uot: self.uot,
            });
        let server = if let Some(ref flat) = flat {
            flat
        } else {
            if self.servers.len() != 1 {
                return Err(Error::Config(
                    "Shadowsocks settings: servers should have one and only one member".into(),
                ));
            }
            &self.servers[0]
        };
        let host = server
            .address
            .as_ref()
            .ok_or_else(|| Error::Config("Shadowsocks server address is not set.".into()))?;
        let port = server.port.unwrap_or_default();
        if port == 0 {
            return Err(Error::Config("Invalid Shadowsocks port.".into()));
        }
        let user_account = account(
            server.method.as_deref().unwrap_or_default(),
            server.password.as_deref().unwrap_or_default(),
        )?;
        let host = host.strip_prefix("env:").map_or_else(
            || host.clone(),
            |name| std::env::var(name).unwrap_or_default(),
        );
        // Follow common/net.ParseAddress, including brackets, whitespace,
        // and IPv4-mapped IPv6 normalization.
        let host = if host.starts_with('[') && host.ends_with(']') {
            &host[1..host.len() - 1]
        } else {
            &host
        };
        let host = host.trim();
        let address = match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
            Ok(std::net::IpAddr::V6(ip)) => ip_or_domain::Address::Ip(
                ip.to_ipv4_mapped()
                    .map_or_else(|| ip.octets().to_vec(), |v| v.octets().to_vec()),
            ),
            Err(_) => ip_or_domain::Address::Domain(host.into()),
        };
        Ok(config_pb::ClientConfig {
            server: Some(ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(address),
                }),
                port: port.into(),
                user: Some(User {
                    level: server.level.unwrap_or_default().into(),
                    email: server.email.clone().unwrap_or_default(),
                    account: Some(user_account),
                }),
            }),
        })
    }
}
