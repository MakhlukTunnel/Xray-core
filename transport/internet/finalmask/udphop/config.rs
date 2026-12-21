//! Port of Go `transport/internet/finalmask/udphop/config.go`:
//! client-only mask; the dial itself is owned by the hop conn,
//! which redials through the finalmask dialer on every local hop.
use super::config_pb::Config;
use super::conn::{UdpDialer, UdpHopConn, new_udp_hop_conn};
use crate::common::errors::{Error, Result};
use std::net::SocketAddr;
use std::sync::Arc;

impl Config {
    /// Go `(*Config).HandleDial`: no-op.
    pub fn handle_dial(&self) {}

    /// Go `WrapPacketConnClient`: the passed conn is ignored;
    /// `dest` is mutated by the one-time remote draw.
    pub async fn wrap_packet_conn_client(
        &self,
        dest: &mut SocketAddr,
        dialer: Arc<dyn UdpDialer>,
    ) -> Result<Arc<UdpHopConn>> {
        new_udp_hop_conn(self, dest, dialer).await
    }

    /// Go `WrapPacketConnServer`.
    pub fn wrap_packet_conn_server(&self) -> Result<()> {
        Err(Error::Message("udphop: client only".into()))
    }
}
