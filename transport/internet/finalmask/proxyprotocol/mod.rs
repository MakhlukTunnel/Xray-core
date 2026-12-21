pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;

#[cfg(test)]
mod config_test;

pub use config::{Addr, Command, Header, ProxyConn, Transport};
pub use config_pb::Config;
