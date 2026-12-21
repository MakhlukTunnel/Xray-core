// Mirrors transport/internet/finalmask/mkcp/header/config.go.
use super::conn::{HeaderConn, new_conn_client, new_conn_server};
use crate::common::errors::Result;

pub use super::config_pb::Config;

impl Config {
    // Marker matching Go's HeaderConn() interface method: finalmask
    // treats these masks as in-place header writers managed by the
    // headerManager instead of standalone PacketConns.
    pub fn header_conn(&self) {}

    pub fn wrap_packet_conn_client(&self) -> Result<HeaderConn> {
        new_conn_client(self)
    }

    pub fn wrap_packet_conn_server(&self) -> Result<HeaderConn> {
        new_conn_server(self)
    }
}
