pub mod client;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod inbound;
pub mod outbound;
pub mod protocol;
pub mod server;
pub mod validator;

pub use client::{Client, TrojanClient};
pub use inbound::Server as InboundServer;
pub use outbound::Client as OutboundClient;
pub use protocol::{RequestHeader, TrojanRequestHeader, TrojanUdpPacket, hash_password};
pub use server::{Server, TrojanFallback, TrojanServer};
pub use validator::PasswordValidator;
#[cfg(test)]
mod trojan_protocol_test;
#[cfg(test)]
mod trojan_test;
