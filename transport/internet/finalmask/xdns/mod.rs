pub mod client;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod dns;
pub mod domain;
pub mod frag;
pub mod resolver;
pub mod resolver_doh;
pub mod resolver_tcp;
pub mod resolver_udp;
pub mod resp;
pub mod server;

#[cfg(test)]
pub mod dns_test;
#[cfg(test)]
pub mod xdns_test;

pub use client::{ClientId, XdnsClient};
pub use config_pb::{Config, DomainProto, ResolverProto};
pub use domain::Domain;
pub use server::XdnsServer;
