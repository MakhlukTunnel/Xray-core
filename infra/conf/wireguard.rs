//! Go infra/conf/wireguard.go.

use crate::common::errors::{Error, Result};
use crate::proxy::wireguard::config::{DeviceConfig, PeerConfig};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeerConfig {
    #[serde(alias = "publicKey", alias = "public_key")]
    pub public_key: String,
    #[serde(default, alias = "preSharedKey", alias = "preshared_key")]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default, alias = "keepAlive", alias = "keepalive")]
    pub keepalive: Option<u32>,
    #[serde(default, alias = "allowedIPs", alias = "allowed_ips")]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    #[serde(default, alias = "secretKey", alias = "secret_key")]
    pub secret_key: String,
    #[serde(default)]
    pub address: Option<Vec<String>>,
    #[serde(default)]
    pub peers: Vec<WireGuardPeerConfig>,
    #[serde(default, alias = "MTU")]
    pub mtu: Option<i32>,
    #[serde(default, alias = "workers", alias = "num_workers")]
    pub workers: Option<u32>,
    #[serde(default)]
    pub reserved: Option<Vec<u8>>,
    #[serde(default, alias = "noKernelTun")]
    pub no_kernel_tun: Option<bool>,
    #[serde(default, alias = "remoteDNS")]
    pub remote_dns: Option<Vec<String>>,
}

/// Go ParseWireGuardKey: hex (64 chars) or base64 (std/url, padded
/// or raw) normalized to the raw 32-byte key. Go returns hex; the
/// length check happens here so bad keys fail at build like the
/// device ParseKey in Go.
pub fn parse_wireguard_key(key: &str) -> Result<[u8; 32]> {
    if key.is_empty() {
        return Err(Error::Config("key must not be empty".into()));
    }
    let bytes = if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        crate::common::hex::decode(key)
            .map_err(|_| Error::Config("failed to deserialize key".into()))?
    } else {
        let trimmed = key.strip_suffix('=').unwrap_or(key);
        let mut normalized: String = trimmed
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                other => other,
            })
            .collect();
        while !normalized.len().is_multiple_of(4) {
            normalized.push('=');
        }
        crate::common::base64::decode(normalized.as_bytes())
            .map_err(|_| Error::Config("failed to deserialize key".into()))?
    };
    bytes
        .try_into()
        .map_err(|_| Error::Config("failed to deserialize key".into()))
}

impl WireGuardPeerConfig {
    pub fn build(&self) -> Result<PeerConfig> {
        Ok(PeerConfig {
            public_key: parse_wireguard_key(&self.public_key)?,
            preshared_key: match &self.preshared_key {
                Some(key) if !key.is_empty() => parse_wireguard_key(key)?,
                _ => [0; 32],
            },
            endpoint: self.endpoint.clone(),
            endpoint_addr: self.endpoint.parse().ok(),
            keep_alive: self.keepalive.unwrap_or(0),
            allowed_ips: match &self.allowed_ips {
                Some(ips) => ips.clone(),
                None => vec!["0.0.0.0/0".into(), "::0/0".into()],
            },
            email: self.email.clone(),
            level: self.level,
        })
    }
}

impl WireGuardConfig {
    /// Go WireGuardConfig.Build(isClient).
    pub fn build(&self, is_client: bool) -> Result<DeviceConfig> {
        let secret_key = parse_wireguard_key(&self.secret_key)?;
        let address_text: Vec<String> = match &self.address {
            Some(address) => address.clone(),
            None => vec![
                "10.0.0.1".into(),
                "fd59:7153:2388:b5fd:0000:0000:0000:0001".into(),
            ],
        };
        let mut address = Vec::new();
        for text in &address_text {
            let ip_text = text.split('/').next().unwrap_or(text);
            let ip: IpAddr = ip_text
                .parse()
                .map_err(|_| Error::Config(format!("invalid WireGuard address {text}")))?;
            address.push(ip);
        }
        let peers = self
            .peers
            .iter()
            .map(|peer| peer.build())
            .collect::<Result<Vec<_>>>()?;
        let reserved = self.reserved.clone().unwrap_or_default();
        if !reserved.is_empty() && reserved.len() != 3 {
            return Err(Error::Config(
                "WireGuard: \"reserved\" must be empty or 3 bytes".into(),
            ));
        }
        let mut dns = Vec::new();
        for server in self.remote_dns.as_deref().unwrap_or_default() {
            let ip: IpAddr = server.parse().map_err(|_| {
                Error::Config(format!("WireGuard: invalid \"remoteDNS\" address {server}"))
            })?;
            dns.push(ip);
        }
        Ok(DeviceConfig {
            secret_key,
            address,
            peers,
            mtu: match self.mtu {
                Some(mtu) if mtu != 0 => mtu,
                _ => 1420,
            },
            reserved,
            is_client,
            no_kernel_tun: self.no_kernel_tun.unwrap_or(false),
            dns,
        })
    }
}
