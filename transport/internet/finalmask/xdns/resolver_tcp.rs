//! Port of Go `xdns/resolver_tcp.go`: length-prefixed DNS over TCP,
//! `worker` connections pulling from a shared send queue.

use super::config_pb::ResolverProto;
use super::resolver::{Resolver, resolve_addr};
use crate::common::errors::{Error, Result};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

async fn do_one(
    conn: &mut Option<TcpStream>,
    dest: std::net::SocketAddr,
    addr: &Arc<Mutex<Option<std::net::SocketAddr>>>,
    p: &[u8],
) -> Result<Vec<u8>> {
    if conn.is_none() {
        let stream = TcpStream::connect(dest)
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        if let Ok(peer) = stream.peer_addr() {
            *addr.lock().unwrap() = Some(peer);
        }
        *conn = Some(stream);
    }
    let stream = conn.as_mut().unwrap();
    let mut buf = Vec::with_capacity(2 + p.len());
    buf.extend_from_slice(&(p.len() as u16).to_be_bytes());
    buf.extend_from_slice(p);
    if let Err(e) = stream.write_all(&buf).await {
        *conn = None;
        return Err(Error::Message(e.to_string()));
    }
    let mut len_buf = [0u8; 2];
    if let Err(e) = stream.read_exact(&mut len_buf).await {
        *conn = None;
        return Err(Error::Message(e.to_string()));
    }
    let l = u16::from_be_bytes(len_buf) as usize;
    if l == 0 || l > 4096 {
        *conn = None;
        return Err(Error::Message(format!("err resp len {l}")));
    }
    let mut resp = vec![0u8; l];
    if let Err(e) = stream.read_exact(&mut resp).await {
        *conn = None;
        return Err(Error::Message(e.to_string()));
    }
    Ok(resp)
}

pub async fn new_tcp_resolver(config: &ResolverProto) -> Result<Resolver> {
    let dest = resolve_addr(&config.addr).await?;
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(128);
    let (send_tx, send_rx) = mpsc::channel::<Vec<u8>>(128);
    let send_rx = Arc::new(tokio::sync::Mutex::new(send_rx));
    let addr = Arc::new(Mutex::new(None));
    let mut handles = Vec::new();
    for _ in 0..config.worker.max(0) {
        let send_rx = send_rx.clone();
        let read_tx = read_tx.clone();
        let addr = addr.clone();
        handles.push(tokio::spawn(async move {
            let mut conn: Option<TcpStream> = None;
            loop {
                let p = {
                    let mut rx = send_rx.lock().await;
                    match rx.recv().await {
                        Some(p) => p,
                        None => return,
                    }
                };
                match do_one(&mut conn, dest, &addr, &p).await {
                    Ok(resp) => {
                        if read_tx.send(resp).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        crate::common::errors::log_error_inner(&e, "do err");
                    }
                }
            }
        }));
    }
    Ok(Resolver::new(
        addr,
        read_rx,
        Box::new(move |p: &[u8]| {
            let _ = send_tx.try_send(p.to_vec());
        }),
        Box::new(move || {
            for h in handles {
                h.abort();
            }
        }),
    ))
}
