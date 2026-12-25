use super::config::KcpConfig;
use super::connection::{KcpConnection, KcpStream};
use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::transport::internet::finalmask::MaskPacketConn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

/// Go dialer: `globalConv = uint32(dice.RollUint16())`, then each dial
/// takes `uint16(atomic.AddUint32(&globalConv, 1))`. The seed is not
/// derived from the config `seed` (that belongs to the mkcp header mask).
fn next_conv() -> u16 {
    static GLOBAL_CONV: std::sync::OnceLock<AtomicU32> = std::sync::OnceLock::new();
    let counter = GLOBAL_CONV.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u32;
        AtomicU32::new(nanos ^ (std::process::id() << 16))
    });
    counter.fetch_add(1, Ordering::SeqCst) as u16
}

/// Client carrier entry point: one KCP session over an already-masked
/// packet conn (parent owns finalmask dial). Spawns the packet receive
/// loop (Go `fetchInput`) and the tti update loop; dropping the returned
/// stream terminates the session.
pub fn client_stream(
    conn: Arc<dyn MaskPacketConn>,
    remote: SocketAddr,
    config: &KcpConfig,
) -> BoxStream {
    let session = KcpConnection::with_packet_conn(next_conv(), conn.clone(), Some(remote), config);
    session.spawn_update_loop();
    let recv_session = session.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            if recv_session.is_terminated() {
                break;
            }
            match conn.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    if src != remote {
                        continue;
                    }
                    let _ = recv_session.input_packet(&buf[..n]).await;
                }
                Err(_) => {
                    let _ = recv_session.close().await;
                    break;
                }
            }
        }
    });
    Box::pin(KcpStream::new(session))
}

pub struct KcpDialer;

impl KcpDialer {
    pub async fn dial(addr: SocketAddr, conv: u16) -> Result<KcpConnection> {
        crate::common::errors::log_info_fmt(format_args!("dialing mKCP to udp:{addr}"));
        let socket =
            UdpSocket::bind(crate::transport::internet::system_dialer::gateway_bind_addr(addr))
                .await?;
        socket.connect(addr).await?;
        Ok(KcpConnection::new(conv, Arc::new(socket)))
    }
}
