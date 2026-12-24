pub mod browser_dialer;
pub mod carrier;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod dialer;
pub mod dialer_proxy;
pub mod dns_skip;
#[cfg(test)]
mod dns_skip_test;
pub use dns_skip::{is_skipped_dns_server, skip_dns_servers};
pub mod filelocker;
pub mod finalmask;
pub mod grpc;
pub mod happy_eyeballs;
pub mod header;
pub mod headers;
pub mod httpcustom;
pub mod httpupgrade;
pub mod hysteria;
pub mod internet;
pub mod kcp;
pub mod masque;
pub mod memory_settings;
pub mod reality;
pub mod slowdns;
pub mod sockopt;
pub mod sockopt_freebsd;
pub mod sockopt_linux;
pub mod sockopt_openbsd;
pub mod sockopt_other;
pub mod splithttp;
pub mod stat;
pub mod system_dialer;
pub use system_dialer::{protect_outbound_socket, register_dialer_controller};
pub mod system_listener;
pub mod tagged;
pub mod tcp;
pub mod tcp_hub;
pub mod tls;
pub mod udp;
pub mod websocket;
#[cfg(not(feature = "client-only"))]
pub mod xdrive;

#[cfg(test)]
pub mod dialer_test;
#[cfg(test)]
pub mod sockopt_linux_test;
#[cfg(test)]
pub mod sockopt_test;
#[cfg(test)]
mod system_dialer_windows_test;
#[cfg(test)]
pub mod system_listener_test;

pub use carrier::ByteStreamCarrier;
pub use finalmask::{FragmentConfig, Fragmenter, NoiseConfig, SalamanderObfuscator};
pub use grpc::GrpcStream;
pub use happy_eyeballs::{HappyEyeballsConfig, sort_ips};
pub use httpupgrade::HttpUpgradeStream;
pub use kcp::{AckSegment, DataSegment, KcpConnection};
pub use memory_settings::{MemorySettings, MemoryStreamConfig};
pub use reality::{RealityClient, RealityConfig, RealityServer};
pub use sockopt::{SocketConfig, SocketOptions};
pub use splithttp::{SplitHttpClient, SplitHttpConfig};
pub use stat::StatStream;
pub use tagged::TaggedDialer;
pub use tcp::{TcpDialer, TcpHub};
pub use tls::{TlsClient, TlsServer, generate_cert_hash, generate_cert_hash_hex};
pub use udp::{UdpHub, UdpPacket};
pub use websocket::WebSocketStream;

#[derive(Debug, Clone, Default)]
pub struct StreamSettings {
    pub network: String,
    pub security: String,
    pub reality_settings: Option<RealityConfig>,
    pub splithttp_settings: Option<SplitHttpConfig>,
}
#[cfg(test)]
mod config_test;
#[cfg(test)]
mod happy_eyeballs_test;
#[cfg(test)]
mod transport_advanced_test;
