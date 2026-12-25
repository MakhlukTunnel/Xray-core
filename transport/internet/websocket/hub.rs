use super::ws::WebSocketStream;
use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::transport::internet::tcp::TcpHub;
use std::net::SocketAddr;

pub struct WebSocketHub {
    tcp_hub: TcpHub,
    heartbeat: u32,
}

impl WebSocketHub {
    pub async fn listen(addr: SocketAddr) -> Result<Self> {
        Self::listen_with_config(addr, None, None).await
    }
    pub async fn listen_with_config(
        addr: SocketAddr,
        _path: Option<String>,
        _host: Option<String>,
    ) -> Result<Self> {
        let tcp_hub = TcpHub::listen_quiet(addr).await?;
        crate::common::errors::log_info_fmt(format_args!(
            "listening tcp(for WS) on {}:{}",
            addr.ip(),
            addr.port()
        ));
        Ok(Self {
            tcp_hub,
            heartbeat: 0,
        })
    }
    pub fn with_heartbeat(mut self, seconds: u32) -> Self {
        self.heartbeat = seconds;
        self
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.tcp_hub.local_addr()
    }
    pub async fn accept(&self) -> Result<(BoxStream, SocketAddr)> {
        let (raw_stream, remote_addr) = self.tcp_hub.accept().await?;
        match WebSocketStream::server_handshake_with_metadata(
            raw_stream,
            remote_addr,
            self.heartbeat,
        )
        .await
        {
            Ok(pair) => Ok(pair),
            Err(e) => {
                crate::common::errors::log_info_inner(
                    &e,
                    "failed to convert to WebSocket connection",
                );
                Err(e)
            }
        }
    }
}
