// Mirrors config.go: the proto types carry the wrap entry points.
// TCP wrapping is the handshake in tcp.rs (client writes first,
// server reads first); UDP wrapping is the header mask in udp.rs,
// plus the standalone handshake variants.
use serde::{Deserialize, Serialize};

pub use super::config_pb::{
    Expr, ExprArg, TCPConfig, TCPItem, TCPSequence, UDPConfig, UDPItem, UDPStandaloneConfig,
    expr_arg,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHeaderConfig {
    #[serde(default)]
    pub header: Vec<u8>,
}

impl TCPConfig {
    /// Go WrapConnClient: handshake runs on first write.
    pub fn wrap_conn_client<S>(&self, conn: S) -> super::tcp::TcpCustomClientConn<S> {
        super::tcp::TcpCustomClientConn::new(self.clone(), conn)
    }

    /// Go WrapConnServer: handshake runs on first read.
    pub fn wrap_conn_server<S>(&self, conn: S) -> super::tcp::TcpCustomServerConn<S> {
        super::tcp::TcpCustomServerConn::new(self.clone(), conn)
    }
}

impl UDPConfig {
    /// Go WrapPacketConnClient.
    pub fn wrap_packet_conn_client(
        &self,
    ) -> crate::common::errors::Result<super::udp::UdpCustomClient> {
        super::udp::UdpCustomClient::try_new(self)
    }

    /// Go WrapPacketConnServer.
    pub fn wrap_packet_conn_server(
        &self,
    ) -> crate::common::errors::Result<super::udp::UdpCustomServer> {
        super::udp::UdpCustomServer::try_new(self)
    }
}

impl UDPStandaloneConfig {
    /// Go WrapPacketConnClient (standalone handshake mode).
    pub fn wrap_packet_conn_client(
        &self,
    ) -> crate::common::errors::Result<super::udp::UdpCustomStandaloneClient> {
        super::udp::UdpCustomStandaloneClient::try_new(self)
    }

    /// Go WrapPacketConnServer (standalone handshake mode).
    pub fn wrap_packet_conn_server(
        &self,
    ) -> crate::common::errors::Result<super::udp::UdpCustomStandaloneServer> {
        super::udp::UdpCustomStandaloneServer::try_new(self)
    }
}
