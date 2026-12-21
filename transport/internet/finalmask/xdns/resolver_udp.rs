//! Port of Go `xdns/resolver_udp.go`.

use super::config_pb::ResolverProto;
use super::resolver::{Resolver, resolve_addr};
use crate::common::errors::{Error, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

struct State {
    dest: SocketAddr,
    conn: Mutex<Option<Arc<UdpSocket>>>,
    closed: AtomicBool,
    read_tx: mpsc::Sender<Vec<u8>>,
}

impl State {
    async fn dial(self: &Arc<Self>) -> Result<Arc<UdpSocket>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Message("closed".into()));
        }
        if let Some(conn) = self.conn.lock().unwrap().clone() {
            return Ok(conn);
        }
        let bind: SocketAddr = if self.dest.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        socket
            .connect(self.dest)
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        let conn = Arc::new(socket);
        *self.conn.lock().unwrap() = Some(conn.clone());
        let state = self.clone();
        let recv_conn = conn.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match recv_conn.recv(&mut buf).await {
                    Ok(n) => {
                        if state.read_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let mut slot = state.conn.lock().unwrap();
            if slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, &recv_conn)) {
                *slot = None;
            }
        });
        Ok(conn)
    }
}

pub async fn new_udp_resolver(config: &ResolverProto) -> Result<Resolver> {
    let dest = resolve_addr(&config.addr).await?;
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(128);
    let state = Arc::new(State {
        dest,
        conn: Mutex::new(None),
        closed: AtomicBool::new(false),
        read_tx,
    });
    if let Err(e) = state.dial().await {
        state.closed.store(true, Ordering::SeqCst);
        return Err(e);
    }
    let addr = Arc::new(Mutex::new(Some(dest)));
    let send_state = state.clone();
    let close_state = state.clone();
    Ok(Resolver::new(
        addr,
        read_rx,
        Box::new(move |p: &[u8]| {
            let state = send_state.clone();
            let p = p.to_vec();
            tokio::spawn(async move {
                if let Ok(conn) = state.dial().await {
                    let _ = conn.send(&p).await;
                }
            });
        }),
        Box::new(move || {
            close_state.closed.store(true, Ordering::SeqCst);
            // Dropping the socket handle ends recv on next packet;
            // abort by replacing with a dead socket is not possible,
            // so just release our reference.
            *close_state.conn.lock().unwrap() = None;
        }),
    ))
}
