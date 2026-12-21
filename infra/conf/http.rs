use crate::{
    common::{
        errors::{Error, Result},
        protocol::user_pb::User,
        serial::TypedMessage,
    },
    core::wire::{
        common::net::{IpOrDomain, ip_or_domain},
        proxy::http::{Account, ClientConfig},
    },
};
use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpServerConfig {
    #[serde(default)]
    pub accounts: Option<HttpAccounts>,
    #[serde(default)]
    pub users: Option<Vec<HttpAccountConfig>>,
    #[serde(default, rename = "allowTransparent", alias = "allow_transparent")]
    pub allow_transparent: bool,
    #[serde(default, rename = "userLevel", alias = "user_level")]
    pub user_level: Option<u32>,
}

impl HttpServerConfig {
    pub fn build_accounts(&self) -> HashMap<String, String> {
        match self.accounts.as_ref() {
            Some(HttpAccounts::Map(accounts)) => accounts.clone(),
            Some(HttpAccounts::List(accounts)) => accounts
                .iter()
                .map(|account| (account.username.clone(), account.password.clone()))
                .collect(),
            None => self
                .users
                .as_ref()
                .into_iter()
                .flatten()
                .map(|account| (account.username.clone(), account.password.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HttpAccounts {
    Map(HashMap<String, String>),
    List(Vec<HttpAccountConfig>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpAccountConfig {
    #[serde(default, rename = "user")]
    pub username: String,
    #[serde(default, rename = "pass")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRemoteUser {
    #[serde(flatten)]
    pub credentials: HttpAccountConfig,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRemoteConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<HttpRemoteUser>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpClientConfig {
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
    pub servers: Vec<HttpRemoteConfig>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

fn ip_or_domain(value: &str) -> ip_or_domain::Address {
    let host = value.trim().trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
        Ok(std::net::IpAddr::V6(ip)) => ip_or_domain::Address::Ip(ip.octets().to_vec()),
        Err(_) => ip_or_domain::Address::Domain(host.to_owned()),
    }
}

impl HttpClientConfig {
    pub fn build(&self) -> Result<ClientConfig> {
        let flat = self.address.as_ref().map(|address| HttpRemoteConfig {
            address: Some(address.clone()),
            port: self.port,
            users: if self.username.is_empty() {
                Vec::new()
            } else {
                vec![HttpRemoteUser {
                    credentials: HttpAccountConfig {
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
                "HTTP settings: servers should have one and only one member".into(),
            ));
        }
        let server = server.ok_or_else(|| Error::Config("HTTP server is missing".into()))?;
        if server.users.len() > 1 {
            return Err(Error::Config(
                "HTTP servers: users should have one member at most".into(),
            ));
        }
        let address = server
            .address
            .as_deref()
            .filter(|address| !address.trim().is_empty())
            .ok_or_else(|| Error::Config("HTTP server address is not set".into()))?;
        if server.port == 0 {
            return Err(Error::Config("Invalid HTTP port".into()));
        }
        let user = server.users.first().map(|user| User {
            level: user.level,
            email: user.email.clone(),
            account: Some(TypedMessage::new(
                "xray.proxy.http.Account",
                Account {
                    username: user.credentials.username.clone(),
                    password: user.credentials.password.clone(),
                }
                .encode_to_vec(),
            )),
        });
        Ok(ClientConfig {
            server: Some(crate::core::wire::common::protocol::ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain(address)),
                }),
                port: server.port.into(),
                user,
            }),
            header: self
                .headers
                .iter()
                .map(|(key, value)| crate::core::wire::proxy::http::Header {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect(),
        })
    }
}
