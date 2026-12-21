//! Port of Go `transport/internet/finalmask/noise/config.go`: Config
//! wraps a raw packet conn as noise client or server. The Arc keeps
//! the config identity the shared script engine is keyed by, like
//! Go's *Config pointer.
use super::config_pb::Config;
use super::conn::{NoiseConn, new_conn_client, new_conn_server};
use crate::common::errors::Result;
use std::sync::Arc;
use tokio::net::UdpSocket;

impl Config {
    pub fn wrap_packet_conn_client(self: &Arc<Self>, conn: Arc<UdpSocket>) -> Result<NoiseConn> {
        new_conn_client(self.clone(), conn)
    }

    pub fn wrap_packet_conn_server(self: &Arc<Self>, conn: Arc<UdpSocket>) -> Result<NoiseConn> {
        new_conn_server(self.clone(), conn)
    }
}
