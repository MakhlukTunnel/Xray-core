use crate::common::errors::{Error, Result};
use crate::common::net::Destination;
use crate::transport::internet::MemoryStreamConfig;
use std::sync::Arc;
use tokio::net::UdpSocket;

pub struct UdpDialer;

impl UdpDialer {
    pub async fn dial(
        dest: &Destination,
        stream_settings: Option<&MemoryStreamConfig>,
    ) -> Result<Arc<UdpSocket>> {
        Ok(Arc::new(
            Self::connected_socket(dest, stream_settings).await?,
        ))
    }

    pub(crate) async fn connected_socket(
        dest: &Destination,
        _stream_settings: Option<&MemoryStreamConfig>,
    ) -> Result<UdpSocket> {
        let target = match dest.to_socket_addr() {
            Some(addr) => addr,
            None => tokio::net::lookup_host(dest.net_addr())
                .await?
                .next()
                .ok_or_else(|| Error::NotFound("No UDP relay address".into()))?,
        };
        let socket = UdpSocket::bind(if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        socket.connect(target).await?;
        Ok(socket)
    }
}
