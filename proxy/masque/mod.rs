//! MASQUE proxy (CONNECT-IP), mirroring Go `proxy/masque`:
//! account validation, address pools, client outbound with xmux
//! tunnel pooling, and server inbound dispatching IP flows.

pub mod account;
pub mod client;
#[allow(non_snake_case)]
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod pool;
pub mod server;

#[cfg(test)]
mod account_test;
#[cfg(test)]
mod client_test;
#[cfg(test)]
mod pool_test;
#[cfg(test)]
mod server_test;
