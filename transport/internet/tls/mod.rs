pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub(crate) const CONFIG_TYPE: &str = "xray.transport.internet.tls.Config";
pub mod config_other;
pub mod config_windows;
pub mod ech;
pub mod fingerprint;
pub mod grpc;
pub mod onering;
pub mod pin;
pub mod tls;
pub mod r#unsafe;
pub(crate) mod x509;

#[cfg(test)]
pub mod config_test;
#[cfg(test)]
pub mod ech_test;
#[cfg(test)]
pub mod pin_test;

pub use config::TlsConfig;
pub use ech::EchSettings;
pub use onering::parse_one_ring_server_name;
pub(crate) use pin::PeerPolicy;
pub use pin::{generate_cert_hash, generate_cert_hash_hex};
pub use tls::{NoCertificateVerification, TlsClient, TlsServer, inspect_leaf_sha256};
pub(crate) use tls::{TrustRoots, client_versions, versions};
#[cfg(test)]
mod tls_test;
