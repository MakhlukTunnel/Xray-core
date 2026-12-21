//! Xray-style extension schema; not part of the primary Go baseline.
//! UDPGW has no Go proto, so this mirrors the JSON settings shape
//! the same way the SSH extension schema mirrors its JSON settings:
//! optional fields, absent takes the JSON default.

use super::server::Settings;
use crate::common::errors::{Error, Result};

pub const TYPE_NAME: &str = "xray.proxy.udpgw.ServerConfig";

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(uint32, optional, tag = "1")]
    pub max_clients: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub max_flows: Option<u32>,
    #[prost(uint64, optional, tag = "3")]
    pub idle_timeout: Option<u64>,
}

impl ServerConfig {
    pub fn from_settings(settings: &Settings) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            max_clients: Some(u32::try_from(settings.max_clients).map_err(|_| {
                Error::Config("UDPGW protobuf maxClients is outside uint32".into())
            })?),
            max_flows: Some(
                u32::try_from(settings.max_flows).map_err(|_| {
                    Error::Config("UDPGW protobuf maxFlows is outside uint32".into())
                })?,
            ),
            idle_timeout: Some(settings.idle_timeout),
        })
    }

    pub fn into_settings(self) -> Result<Settings> {
        let defaults = Settings::default();
        let settings = Settings {
            max_clients: self
                .max_clients
                .map(|value| {
                    usize::try_from(value).map_err(|_| {
                        Error::Config("UDPGW protobuf maxClients is outside usize".into())
                    })
                })
                .transpose()?
                .unwrap_or(defaults.max_clients),
            max_flows: self
                .max_flows
                .map(|value| {
                    usize::try_from(value).map_err(|_| {
                        Error::Config("UDPGW protobuf maxFlows is outside usize".into())
                    })
                })
                .transpose()?
                .unwrap_or(defaults.max_flows),
            idle_timeout: self.idle_timeout.unwrap_or(defaults.idle_timeout),
        };
        settings.validate()?;
        Ok(settings)
    }
}
