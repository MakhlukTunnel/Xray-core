use super::config::{BlackholeConfig, ResponseType};
use crate::common::errors::Result;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub struct BlackholeHandler {
    config: BlackholeConfig,
}

impl BlackholeHandler {
    pub fn new(config: BlackholeConfig) -> Self {
        Self { config }
    }
    pub async fn handle<W: AsyncWrite + Unpin>(&self, mut writer: W) -> Result<()> {
        let msg: Option<&[u8]> = match self.config.response {
            ResponseType::None => None,
            ResponseType::Http403 => Some(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"),
            ResponseType::Http500 => {
                Some(b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n")
            }
        };
        if let Some(b) = msg {
            writer.write_all(b).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}

use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use async_trait::async_trait;

pub struct Handler {
    tag: String,
    response: ResponseType,
}

impl Handler {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            response: ResponseType::None,
        }
    }
    pub fn with_response(tag: impl Into<String>, response: ResponseType) -> Self {
        Self {
            tag: tag.into(),
            response,
        }
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn connect(&self, _session: &SessionContext) -> Result<BoxStream> {
        let (mut client_stream, server_stream) = tokio::io::duplex(1024);
        let msg: Option<&'static [u8]> = match self.response {
            ResponseType::Http403 => Some(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"),
            ResponseType::Http500 => {
                Some(b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n")
            }
            ResponseType::None => None,
        };
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Some(bytes) = msg {
                let _ = client_stream.write_all(bytes).await;
                let _ = client_stream.flush().await;
            }
            // Discard uplink instead of stalling once the duplex
            // buffer fills; UDP datagrams are dropped the same way.
            let mut sink = [0u8; 8192];
            while matches!(client_stream.read(&mut sink).await, Ok(n) if n > 0) {}
        });
        Ok(Box::pin(server_stream))
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if session.destination.network != crate::common::net::Network::Udp {
            return Err(crate::common::errors::Error::Config(
                "Blackhole packet connector requires UDP".into(),
            ));
        }
        Ok(std::sync::Arc::new(DropPacket {
            closed: tokio_util::sync::CancellationToken::new(),
        }))
    }
}

/// UDP blackhole: accept every datagram, never reply, until closed.
struct DropPacket {
    closed: tokio_util::sync::CancellationToken,
}

#[async_trait]
impl crate::common::net::PacketConn for DropPacket {
    async fn send(&self, _payload: &[u8]) -> Result<()> {
        if self.closed.is_cancelled() {
            Err(crate::common::errors::Error::Closed)
        } else {
            Ok(())
        }
    }
    async fn send_to(
        &self,
        payload: &[u8],
        _destination: &crate::common::net::Destination,
    ) -> Result<()> {
        self.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        self.closed.cancelled().await;
        Err(crate::common::errors::Error::Closed)
    }
    fn close(&self) {
        self.closed.cancel();
    }
}
