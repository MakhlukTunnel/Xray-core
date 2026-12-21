//! MASQUE transport (CONNECT-IP over HTTP/3 or HTTP/2), mirroring
//! `transport/internet/masque` in Xray-core.
//!
//! Increment 168 landed the foundation: configuration (proto +
//! JSON build) and the CONNECT-IP protocol layer in `connectip`.
//! Increment 169 vendored h3/h3-quinn, 170 added the connectip
//! runtime bindings, and 171 adds the transport itself: `conn`
//! (tunnel + server conn), `dialer` (QUIC/H3 or H2, WARP),
//! `hub` (H3+H2 listener), `http2`/`http2_server` (settings and
//! keepalive over the vendored h2 crate) and `warp` (client
//! certificate + SPKI pinning). The proxy that consumes the tunnel
//! (`proxy/masque`) follows in a later increment; until then
//! selecting `network: "masque"` in JSON config is reported
//! honestly instead of silently falling back, exactly because Go
//! only allows it on the masque inbound/outbound.

pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod conn;
pub mod connectip;
pub mod dialer;
pub mod http2;
pub mod http2_server;
pub mod hub;
pub mod warp;

#[cfg(test)]
mod config_test;
#[cfg(test)]
mod dialer_test;
#[cfg(test)]
mod http2_server_test;
#[cfg(test)]
mod http2_test;
#[cfg(test)]
mod hub_test;
#[cfg(test)]
mod warp_test;

/// Vendored HTTP/3 stack (see `vendor/h3/XRAY-PATCH.md` and
/// `vendor/h3-quinn/XRAY-PATCH.md`).
pub use h3;
pub use h3_quinn;

pub use config::{DEFAULT_PATH, MasqueSettings, PROTOCOL_NAME};
pub use config_pb::Config;
pub use conn::{Conn, PacketTooBigError, ServerConn, ServerRequest};
pub use dialer::{DialSettings, MIN_PACKET_SIZE, dial};
pub use hub::{ConnHandler, ListenSettings, Listener, listen};
