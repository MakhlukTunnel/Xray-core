//! KCP, Noise NK, and smux composition shared by SlowDNS client and server.
//!
//! Callers provide the DNS-backed KCP stream. This keeps resolver selection
//! and DNS packet I/O out of the carrier multiplexer, while every protocol
//! uses the same authenticated stream session.

use crate::common::errors::{Error, Result};
use kcp_tokio::{KcpConfig, config::NodeDelayConfig, stream::KcpStream, transport::Transport};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};

/// One authenticated and multiplexed SlowDNS carrier session.
pub struct Session {
    smux: smux::Session,
}

impl Session {
    /// Finish the client side of a DNS-backed KCP connection.
    pub async fn connect_client<T>(
        transport: std::sync::Arc<T>,
        peer: T::Addr,
        mtu: u32,
        handshake_timeout: Duration,
        server_public_key: Option<&[u8; 32]>,
        kcp_window: u32,
    ) -> io::Result<Self>
    where
        T: Transport + Send + Sync + 'static,
        T::Addr: Send + Sync + 'static,
    {
        if mtu < 80 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SlowDNS KCP MTU must be at least 80",
            ));
        }
        if handshake_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SlowDNS handshake timeout must be nonzero",
            ));
        }
        tokio::time::timeout(
            handshake_timeout,
            Self::connect_client_inner(
                transport,
                peer,
                mtu,
                handshake_timeout,
                server_public_key,
                kcp_window,
            ),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "SlowDNS carrier handshake timed out",
            )
        })?
    }

    async fn connect_client_inner<T>(
        transport: std::sync::Arc<T>,
        peer: T::Addr,
        mtu: u32,
        handshake_timeout: Duration,
        server_public_key: Option<&[u8; 32]>,
        kcp_window: u32,
    ) -> io::Result<Self>
    where
        T: Transport + Send + Sync + 'static,
        T::Addr: Send + Sync + 'static,
    {
        let kcp = KcpStream::connect_with_transport(
            transport,
            peer,
            kcp_config(mtu, handshake_timeout, kcp_window),
        )
        .await
        .map_err(|error| io::Error::other(format!("SlowDNS KCP: {error}")))?;
        let noise = super::noise::client(kcp, server_public_key).await?;
        let smux = smux::Session::client(noise, smux_config())
            .await
            .map_err(|error| io::Error::other(format!("SlowDNS smux: {error}")))?;
        Ok(Self { smux })
    }

    /// Finish the server side after its DNS/KCP demultiplexer accepted a KCP
    /// stream. The resulting stream still needs an explicit inbound adapter.
    pub async fn accept_server<S>(
        kcp: S,
        server_private_key: Option<&[u8; 32]>,
        handshake_timeout: Duration,
    ) -> io::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if handshake_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SlowDNS handshake timeout must be nonzero",
            ));
        }
        let noise = tokio::time::timeout(
            handshake_timeout,
            super::noise::server(kcp, server_private_key),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "SlowDNS Noise handshake timed out")
        })??;
        let smux = tokio::time::timeout(
            handshake_timeout,
            smux::Session::server(noise, smux_config()),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SlowDNS smux setup timed out"))?
        .map_err(|error| io::Error::other(format!("SlowDNS smux: {error}")))?;
        Ok(Self { smux })
    }

    /// Open one stream for an outbound protocol connection.
    pub async fn open_stream(&self) -> Result<smux::Stream> {
        self.smux
            .open_stream()
            .await
            .map_err(|error| Error::Protocol(format!("SlowDNS smux stream: {error}")))
    }

    /// Accept one stream for dispatch to the configured inbound protocol.
    pub async fn accept_stream(&self) -> Result<smux::Stream> {
        self.smux
            .accept_stream()
            .await
            .map_err(|error| Error::Protocol(format!("SlowDNS smux stream: {error}")))
    }

    pub fn is_closed(&self) -> bool {
        self.smux.is_closed()
    }

    pub async fn close(&self) -> Result<()> {
        self.smux
            .close()
            .await
            .map_err(|error| Error::Protocol(format!("SlowDNS smux close: {error}")))
    }
}

fn kcp_config(mtu: u32, timeout: Duration, window: u32) -> KcpConfig {
    KcpConfig::new()
        .mtu(mtu)
        .stream_mode(true)
        .window_size(window, window)
        .nodelay_config(NodeDelayConfig::custom(true, 10, 2, true))
        .keep_alive(None)
        .connect_timeout(timeout)
}

fn smux_config() -> smux::Config {
    smux::Config {
        version: 2,
        keep_alive_interval: Duration::from_secs(10),
        keep_alive_timeout: Duration::from_secs(120),
        max_frame_size: 32 * 1024,
        max_receive_buffer: 4 * 1024 * 1024,
        max_send_buffer: 256 * 1024,
        max_stream_buffer: 1024 * 1024,
        enable_keep_alive: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::x25519::{PublicKey, StaticSecret};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const PRIVATE: [u8; 32] = [31; 32];

    #[tokio::test]
    async fn client_and_server_multiplex_concurrent_streams() {
        let public = PublicKey::from(&StaticSecret::from(PRIVATE)).to_bytes();
        let (left, right) = duplex(256 * 1024);
        let (client, server) = tokio::join!(
            async {
                let noise = super::super::noise::client(left, Some(&public))
                    .await
                    .unwrap();
                smux::Session::client(noise, smux_config()).await.unwrap()
            },
            async {
                let noise = super::super::noise::server(right, Some(&PRIVATE))
                    .await
                    .unwrap();
                smux::Session::server(noise, smux_config()).await.unwrap()
            }
        );
        let mut accepted = Vec::new();
        for value in [b"first".as_slice(), b"second", b"third"] {
            let mut stream = client.open_stream().await.unwrap();
            stream.write_all(value).await.unwrap();
            accepted.push((stream, value.to_vec()));
        }
        let mut reads = Vec::new();
        for (_, expected) in &accepted {
            let mut stream = server.accept_stream().await.unwrap();
            let expected = expected.clone();
            reads.push(tokio::spawn(async move {
                let mut got = vec![0; expected.len()];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expected);
                stream.write_all(&got).await.unwrap();
            }));
        }
        for task in reads {
            task.await.unwrap();
        }
        for (mut stream, expected) in accepted {
            let mut reply = vec![0; expected.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, expected);
        }
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}
