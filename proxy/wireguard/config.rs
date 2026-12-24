//! Runtime WireGuard device config (Go proxy/wireguard
//! DeviceConfig/PeerConfig after infra/conf build).

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub endpoint: String,
    pub endpoint_addr: Option<SocketAddr>,
    pub keep_alive: u32,
    pub allowed_ips: Vec<String>,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    pub secret_key: [u8; 32],
    /// Local interface addresses (Go DeviceConfig.endpoint).
    pub address: Vec<IpAddr>,
    pub peers: Vec<PeerConfig>,
    pub mtu: i32,
    pub reserved: Vec<u8>,
    pub is_client: bool,
    pub no_kernel_tun: bool,
    pub dns: Vec<IpAddr>,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            secret_key: [0; 32],
            address: Vec::new(),
            peers: Vec::new(),
            mtu: 1420,
            reserved: Vec::new(),
            is_client: true,
            no_kernel_tun: false,
            dns: Vec::new(),
        }
    }
}

pub type WireGuardConfig = DeviceConfig;
pub type WireGuardPeer = PeerConfig;
