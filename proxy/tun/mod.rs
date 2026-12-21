pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod handler;
pub mod ipstack;
pub mod net;
pub mod packet;
pub mod platform;
pub mod routes;
pub mod runner;
pub mod socket_helpers;
pub mod stack;
pub mod stack_gvisor;
pub mod stack_gvisor_endpoint;
pub mod tcp_lightweight;
pub mod tun;
pub mod tun_android;
pub mod tun_darwin;
pub mod tun_default;
#[cfg(target_os = "linux")]
pub mod tun_fd;
pub mod tun_freebsd;
pub mod tun_linux;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) mod tun_system_dns;
pub mod tun_windows;
pub mod tun_windows_wfp;
pub mod udp_fullcone;
pub mod wfp_block;

pub use config::TunConfig;
pub use handler::{TunHandler, TunInboundHandler};
pub use net::{
    DEFAULT_OUTBOUND_INTERFACE, OutboundInterface, get_outbound_interface, init_net_config,
};
pub use runner::TunRunner;
pub use runner::TunRunner as WindowsTunDevice;
pub use stack::TunStack;
pub use stack_gvisor::GVisorStack;
pub use stack_gvisor_endpoint::GVisorEndpoint;
pub use tun::{DEFAULT_TUN_MTU, PROTOCOL_NAME};
pub use udp_fullcone::UdpNatTable;
#[cfg(test)]
mod handler_test;
#[cfg(test)]
mod stack_test;
#[cfg(test)]
mod tun_darwin_test;
#[cfg(all(test, target_os = "linux"))]
mod tun_fd_test;
#[cfg(test)]
mod tun_freebsd_test;
#[cfg(all(test, target_os = "linux"))]
mod tun_linux_test;
#[cfg(test)]
mod tun_windows_test;
#[cfg(test)]
mod udp_fullcone_test;
#[cfg(test)]
mod udp_tun_test;
#[cfg(test)]
mod wfp_block_test;
#[cfg(test)]
mod wintun_test;
