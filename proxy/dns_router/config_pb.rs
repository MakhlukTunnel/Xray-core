//! Xray-style extension schema; not part of the Go baseline.
//! dns-router has no Go proto, so this mirrors the JSON settings
//! shape like the SSH/UDPGW extension schemas.

use super::{RouteSettings, Settings};
use crate::common::errors::{Error, Result};

pub const TYPE_NAME: &str = "xray.proxy.dns_router.ServerConfig";

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Route {
    #[prost(string, tag = "1")]
    pub domain: String,
    #[prost(string, tag = "2")]
    pub address: String,
    #[prost(uint32, tag = "3")]
    pub port: u32,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(message, repeated, tag = "1")]
    pub routes: Vec<Route>,
    #[prost(uint64, optional, tag = "2")]
    pub timeout_ms: Option<u64>,
    #[prost(uint32, optional, tag = "3")]
    pub max_inflight: Option<u32>,
    #[prost(uint32, optional, tag = "4")]
    pub upstream_sockets: Option<u32>,
    #[prost(uint32, optional, tag = "5")]
    pub max_packet: Option<u32>,
    #[prost(uint64, optional, tag = "6")]
    pub stats_seconds: Option<u64>,
}

impl ServerConfig {
    pub fn from_settings(settings: &Settings) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            routes: settings
                .routes
                .iter()
                .map(|r| Route {
                    domain: r.domain.clone(),
                    address: r.address.clone(),
                    port: u32::from(r.port),
                })
                .collect(),
            timeout_ms: Some(settings.timeout_ms),
            max_inflight: Some(settings.max_inflight as u32),
            upstream_sockets: Some(settings.upstream_sockets as u32),
            max_packet: Some(settings.max_packet as u32),
            stats_seconds: Some(settings.stats_seconds),
        })
    }
    pub fn into_settings(self) -> Result<Settings> {
        let settings = Settings {
            routes: self
                .routes
                .into_iter()
                .map(|r| {
                    Ok(RouteSettings {
                        domain: r.domain,
                        address: r.address,
                        port: u16::try_from(r.port).map_err(|_| {
                            Error::Config("dns-router protobuf route port outside u16".into())
                        })?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            timeout_ms: self.timeout_ms.unwrap_or(5000),
            max_inflight: self.max_inflight.unwrap_or(8192) as usize,
            upstream_sockets: self.upstream_sockets.unwrap_or(1) as usize,
            max_packet: self.max_packet.unwrap_or(4096) as usize,
            stats_seconds: self.stats_seconds.unwrap_or(30),
        };
        settings.validate()?;
        Ok(settings)
    }
}
