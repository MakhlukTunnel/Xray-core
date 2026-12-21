//! Port of Go `realm/config.go`: Config wraps a raw packet conn as
//! realm client or server.

use super::client::{RealmConnClient, new_conn_client};
use super::config_pb::Config;
use super::server::{RealmConnServer, new_conn_server};
use crate::common::errors::Result;
use std::sync::Arc;
use tokio::net::UdpSocket;

impl Config {
    pub async fn wrap_packet_conn_client(&self, conn: Arc<UdpSocket>) -> Result<RealmConnClient> {
        new_conn_client(self, conn).await
    }

    pub async fn wrap_packet_conn_server(&self, conn: Arc<UdpSocket>) -> Result<RealmConnServer> {
        new_conn_server(self, conn).await
    }
}
