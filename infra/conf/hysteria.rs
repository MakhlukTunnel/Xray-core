//! Port of Go `infra/conf/hysteria.go`.

use prost::Message;
use serde::{Deserialize, Serialize};

use crate::common::errors::{Error, Result};
use crate::common::net::{Destination, Network, parse_address};
use crate::common::protocol::user_pb::User;
use crate::common::serial::TypedMessage;
use crate::proxy::hysteria::account::config_pb::Account;
use crate::proxy::hysteria::config::{ClientConfig, ServerConfig};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteriaClientConfig {
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: u16,
}

impl HysteriaClientConfig {
    pub fn build(&self) -> Result<ClientConfig> {
        if self.version != 2 {
            return Err(Error::Message("version != 2".into()));
        }
        let address = self.address.clone().unwrap_or_default();
        let destination = Destination {
            network: Network::Udp,
            address: parse_address(&address),
            port: self.port,
        };
        Ok(ClientConfig {
            server: Some(destination),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteriaUserConfig {
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteriaServerConfig {
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub users: Option<Vec<HysteriaUserConfig>>,
    #[serde(default)]
    pub clients: Option<Vec<HysteriaUserConfig>>,
}

impl HysteriaServerConfig {
    pub fn build(&self) -> Result<ServerConfig> {
        if self.version != 2 {
            return Err(Error::Message("version != 2".into()));
        }
        // Go: clients, when present, replaces users entirely.
        let accounts = self
            .clients
            .clone()
            .or_else(|| self.users.clone())
            .unwrap_or_default();
        let slots: Vec<std::sync::Mutex<Option<User>>> = (0..accounts.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        crate::common::task::parallel_for_n(accounts.len(), |index| {
            let account = &accounts[index];
            let proto = Account {
                auth: account.auth.clone(),
            };
            *slots[index].lock().unwrap() = Some(User {
                level: account.level,
                email: account.email.clone(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.hysteria.account.Account".into(),
                    value: proto.encode_to_vec(),
                }),
            });
            Ok(())
        })?;
        Ok(ServerConfig {
            users: slots
                .into_iter()
                .map(|slot| slot.into_inner().unwrap().expect("every user processed"))
                .collect(),
        })
    }
}

/// Legacy shape kept for old settings JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteriaConfig {
    pub version: u32,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub down_mbps: Option<u64>,
}
