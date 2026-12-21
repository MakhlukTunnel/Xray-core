//! UDPGW wire protocol and carrier-independent client/server components.
pub mod client;
pub mod codec;
pub mod config_pb;
pub mod server;

#[cfg(test)]
mod tests;
