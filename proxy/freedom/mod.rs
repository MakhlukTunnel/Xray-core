pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod firewall;
mod firewall_io;
#[cfg(all(test, not(feature = "client-only")))]
mod firewall_runtime_test;
#[cfg(test)]
mod firewall_test;
pub mod freedom;

#[cfg(test)]
pub mod freedom_test;

pub use freedom::{Client, DomainStrategy, FreedomClient, FreedomConfig, Handler, NoiseConfig};
#[cfg(test)]
mod freedom_loopback_test;

#[cfg(all(test, not(feature = "client-only")))]
mod dialer_proxy_test;
