use super::config::KcpConfig;
use super::connection::{KcpConnection, KcpStream};
use super::segment::{COMMAND_TERMINATE, read_segment};
use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::transport::internet::finalmask::MaskPacketConn;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, mpsc};

/// Server carrier entry point: demultiplex one masked packet conn into
/// KCP sessions keyed by (remote, conv) — Go `Listener.OnReceive` with
/// `ConnectionID{Remote, Port, Conv}`. Packets arrive already unmasked
/// by the parent's finalmask layer. Each new session is delivered once
/// on the returned channel; dropping the receiver stops the demux loop.
/// Sessions are removed when terminated (Go `Writer.Close` -> Remove).
pub fn server_sessions(
    conn: Arc<dyn MaskPacketConn>,
    config: KcpConfig,
) -> mpsc::Receiver<(BoxStream, SocketAddr)> {
    let (tx, rx) = mpsc::channel(128);
    tokio::spawn(async move {
        let sessions: Arc<Mutex<HashMap<(SocketAddr, u16), KcpConnection>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, src) = match conn.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let packet = &buf[..n];
            // Go: discard invalid payloads; conv/cmd from first segment.
            let Some((first, _)) = read_segment(packet) else {
                crate::common::errors::log_info_fmt(format_args!(
                    "discarding invalid payload from udp:{src}"
                ));
                continue;
            };
            let (conv, cmd) = (first.conversation(), first.command());
            let key = (src, conv);
            let session = {
                let mut map = sessions.lock().await;
                match map.get(&key) {
                    Some(existing) if !existing.is_terminated() => existing.clone(),
                    _ => {
                        // Go: never create a session for a terminate.
                        if cmd == COMMAND_TERMINATE {
                            map.remove(&key);
                            continue;
                        }
                        let session =
                            KcpConnection::with_packet_conn(conv, conn.clone(), Some(src), &config);
                        map.insert(key, session.clone());
                        session.spawn_update_loop();
                        // Cleanup watcher (Go Writer.Close -> Remove).
                        let watcher_sessions = sessions.clone();
                        let watcher = session.clone();
                        tokio::spawn(async move {
                            watcher.terminated().await;
                            let mut map = watcher_sessions.lock().await;
                            if map.get(&key).is_some_and(|s| s.same_session(&watcher)) {
                                map.remove(&key);
                            }
                        });
                        let stream: BoxStream = Box::pin(KcpStream::new(session.clone()));
                        if tx.send((stream, src)).await.is_err() {
                            // Receiver gone: stop accepting, terminate
                            // every live session.
                            let live: Vec<_> = map.values().cloned().collect();
                            drop(map);
                            for s in live {
                                let _ = s.close().await;
                            }
                            return;
                        }
                        session
                    }
                }
            };
            let _ = session.input_packet(packet).await;
        }
        let live: Vec<_> = sessions.lock().await.values().cloned().collect();
        for s in live {
            let _ = s.close().await;
        }
    });
    rx
}

pub struct KcpListener {
    _socket: Arc<UdpSocket>,
    sessions: Arc<RwLock<HashMap<u16, KcpConnection>>>,
}

impl KcpListener {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let socket = Arc::new(
            super::super::system_listener::SystemListener::listen_packet(addr, None).await?,
        );
        crate::common::errors::log_info_fmt(format_args!(
            "listening on {}:{}",
            addr.ip(),
            addr.port()
        ));
        Ok(Self {
            _socket: socket,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        })
    }
    pub async fn get_session(&self, conv: u16) -> Option<KcpConnection> {
        let guard = self.sessions.read().await;
        guard.get(&conv).cloned()
    }
}
