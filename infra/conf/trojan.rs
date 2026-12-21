use crate::common::errors::{Error, Result};
use crate::common::protocol::user_pb::User;
use crate::proxy::trojan::config_pb::{Account, ClientConfig, Fallback, ServerConfig};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanClient {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanServerConfig {
    #[serde(default)]
    pub clients: Option<Vec<TrojanClient>>,
    #[serde(default)]
    pub users: Option<Vec<TrojanClient>>,
    #[serde(default)]
    pub fallbacks: Option<Vec<TrojanInboundFallback>>,
}

pub type TrojanInboundConfig = TrojanServerConfig;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrojanInboundFallback {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub r#type: String,
    pub dest: Option<serde_json::Value>,
    pub xver: u64,
}

impl TrojanInboundFallback {
    fn build(self) -> Result<Fallback> {
        if !self.path.is_empty() && !self.path.starts_with('/') {
            return Err(Error::Config(
                "Trojan fallbacks require an empty path or a leading /".into(),
            ));
        }
        let mut dest = match self.dest {
            Some(serde_json::Value::String(s)) => s,
            Some(serde_json::Value::Number(n)) => n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .map(|p| p.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let mut network = self.r#type;
        if network.is_empty() && !dest.is_empty() {
            if dest == "serve-ws-none" {
                network = "serve".into();
            } else if dest.starts_with('/')
                || std::path::Path::new(&dest).is_absolute()
                || dest.starts_with('@')
            {
                network = "unix".into();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if dest.starts_with("@@") {
                    // Go pads this form to the full sockaddr_un.sun_path length.
                    let mut bytes = dest.into_bytes();
                    bytes.remove(0);
                    bytes.resize(108, 0);
                    dest = String::from_utf8(bytes)
                        .map_err(|_| Error::Config("invalid Unix fallback address".into()))?;
                }
            } else {
                if dest.parse::<isize>().is_ok() {
                    dest = format!("localhost:{dest}");
                }
                if super::dokodemo::split_host_port(&dest).is_ok() {
                    network = "tcp".into();
                }
            }
        }
        if network.is_empty() {
            return Err(Error::Config(
                "Trojan fallbacks require a valid dest".into(),
            ));
        }
        if self.xver > 2 {
            return Err(Error::Config(
                "Trojan fallback xver must be 0, 1 or 2".into(),
            ));
        }
        Ok(Fallback {
            name: self.name,
            alpn: self.alpn,
            path: self.path,
            r#type: network,
            dest,
            xver: self.xver,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanServerTarget {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanOutboundConfig {
    #[serde(default)]
    pub servers: Vec<TrojanServerTarget>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

impl TrojanOutboundConfig {
    pub fn into_target(self) -> Result<TrojanServerTarget> {
        let target = if self.address.is_some() {
            TrojanServerTarget {
                address: self.address,
                port: self.port,
                password: self.password,
                level: self.level,
                flow: self.flow,
                email: self.email,
            }
        } else {
            let [target] = self
                .servers
                .try_into()
                .map_err(|_| Error::Config("Trojan settings require exactly one server".into()))?;
            target
        };
        if target.address.is_none() || target.port.unwrap_or_default() == 0 {
            return Err(Error::Config(
                "Missing Trojan address or invalid port".into(),
            ));
        }
        if target.password.as_deref().unwrap_or_default().is_empty() {
            return Err(Error::Config("Trojan password is not specified".into()));
        }
        reject_flow(target.flow.as_deref())?;
        Ok(target)
    }
}

fn reject_flow(flow: Option<&str>) -> Result<()> {
    if flow.is_some_and(|s| !s.is_empty()) {
        return Err(Error::Config("Flow for Trojan has been removed".into()));
    }
    Ok(())
}

fn user(password: String, email: Option<String>, level: Option<u8>) -> User {
    User {
        level: level.unwrap_or_default().into(),
        email: email.unwrap_or_default(),
        account: Some(Account { password }.typed()),
    }
}

impl TrojanServerConfig {
    pub fn build(self) -> Result<ServerConfig> {
        crate::common::errors::print_non_removal_deprecated_feature_warning(
            "Trojan (with no Flow, etc.)",
            "VLESS with Flow & Seed",
        );
        // Go processes clients with task.ParallelForN into indexed
        // config.Users slots.
        let accounts = self.clients.or(self.users).unwrap_or_default();
        let slots: Vec<std::sync::Mutex<Option<User>>> = (0..accounts.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        crate::common::task::parallel_for_n(accounts.len(), |index| {
            let account = &accounts[index];
            reject_flow(account.flow.as_deref())?;
            *slots[index].lock().unwrap() = Some(user(
                account.password.clone(),
                account.email.clone(),
                account.level,
            ));
            Ok(())
        })?;
        let users = slots
            .into_iter()
            .map(|slot| slot.into_inner().unwrap().expect("every client processed"))
            .collect();
        Ok(ServerConfig {
            users,
            fallbacks: self
                .fallbacks
                .unwrap_or_default()
                .into_iter()
                .map(TrojanInboundFallback::build)
                .collect::<Result<_>>()?,
        })
    }
}

impl TrojanOutboundConfig {
    pub fn build(self) -> Result<ClientConfig> {
        crate::common::errors::print_non_removal_deprecated_feature_warning(
            "Trojan (with no Flow, etc.)",
            "VLESS with Flow & Seed",
        );
        use crate::core::wire::common::{
            net::{IpOrDomain, ip_or_domain::Address},
            protocol::ServerEndpoint,
        };
        let target = self.into_target()?;
        let host = target.address.unwrap_or_default();
        let host = match host.strip_prefix("env:") {
            Some(key) => std::env::var(key).unwrap_or_default(),
            None => host,
        };
        let addr: crate::common::net::Address = host.parse()?;
        let address = match addr.ip_bytes() {
            Some(ip) => Address::Ip(ip),
            None => Address::Domain(addr.to_string()),
        };
        Ok(ClientConfig {
            server: Some(ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(address),
                }),
                port: target.port.unwrap_or_default().into(),
                user: Some(user(
                    target.password.unwrap_or_default(),
                    target.email,
                    target.level,
                )),
            }),
        })
    }
}
