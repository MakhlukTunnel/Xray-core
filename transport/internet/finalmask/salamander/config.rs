//! Port of Go `transport/internet/finalmask/salamander/config.go`:
//! plain Salamander is a header conn (the manager owns the socket),
//! Gecko wraps a real packet conn.
use super::config_pb::{Config, GeckoConfig};
use super::conn::{
    GeckoConn, PacketSink, SalamanderConn, new_gecko_conn_client, new_gecko_conn_client_with_sink,
    new_gecko_conn_server, new_salamander_conn_client, new_salamander_conn_server,
};
use crate::common::errors::Result;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// Legacy alias: the config type now lives in `config_pb` like Go.
pub type SalamanderConfig = Config;

impl Config {
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
        }
    }
    /// Go `(*Config).HeaderConn`: marks plain Salamander as an
    /// in-place header mask for the finalmask manager.
    pub fn header_conn(&self) {}
    /// Go `WrapPacketConnClient`: the passed conn is ignored by the
    /// header manager, which owns the socket.
    pub fn wrap_packet_conn_client(&self) -> Result<SalamanderConn> {
        new_salamander_conn_client(self)
    }
    /// Go `WrapPacketConnServer`.
    pub fn wrap_packet_conn_server(&self) -> Result<SalamanderConn> {
        new_salamander_conn_server(self)
    }
}

impl GeckoConfig {
    pub fn new(password: impl Into<String>, min_packet_size: i32, max_packet_size: i32) -> Self {
        Self {
            password: password.into(),
            min_packet_size,
            max_packet_size,
        }
    }
    /// Go `WrapPacketConnClient`.
    pub fn wrap_packet_conn_client(&self, conn: Arc<UdpSocket>) -> Result<GeckoConn> {
        new_gecko_conn_client(self, conn)
    }
    /// Go `WrapPacketConnServer` (same conn as client).
    pub fn wrap_packet_conn_server(&self, conn: Arc<UdpSocket>) -> Result<GeckoConn> {
        new_gecko_conn_server(self, conn)
    }
    pub fn wrap_packet_sink_client(&self, sink: Arc<dyn PacketSink>) -> Result<GeckoConn> {
        new_gecko_conn_client_with_sink(self, sink)
    }
}
