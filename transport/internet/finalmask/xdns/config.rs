//! Port of Go `xdns/config.go`.

use super::client::{XdnsClient, new_client};
use super::config_pb::Config;
use super::server::{XdnsServer, new_server};
use crate::common::errors::Result;
use std::sync::Arc;
use tokio::net::UdpSocket;

impl Config {
    pub async fn wrap_packet_conn_client(&self) -> Result<Arc<XdnsClient>> {
        new_client(self).await
    }

    pub async fn wrap_packet_conn_server(&self, conn: Arc<UdpSocket>) -> Result<Arc<XdnsServer>> {
        new_server(self, conn).await
    }
}
