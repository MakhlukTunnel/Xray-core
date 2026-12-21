//! Port of Go `xdns/resolver.go`: resolver interface + dispatch.
//! Go resolvers dial through finalmask.Dialer (mask layers below);
//! the Rust finalmask manager is not wired from streamSettings yet
//! (cross-group gap since increment 176), so resolvers dial
//! directly, like realm signaling does.

use super::config_pb::ResolverProto;
use crate::common::errors::{Error, Result};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct Resolver {
    addr: Arc<Mutex<Option<SocketAddr>>>,
    read_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    sender: Box<dyn Fn(&[u8]) + Send + Sync>,
    closer: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Resolver {
    pub fn new(
        addr: Arc<Mutex<Option<SocketAddr>>>,
        read_rx: mpsc::Receiver<Vec<u8>>,
        sender: Box<dyn Fn(&[u8]) + Send + Sync>,
        closer: Box<dyn FnOnce() + Send>,
    ) -> Self {
        Self {
            addr,
            read_rx: tokio::sync::Mutex::new(read_rx),
            sender,
            closer: Mutex::new(Some(closer)),
        }
    }

    pub fn addr(&self) -> Option<SocketAddr> {
        *self.addr.lock().unwrap()
    }

    pub async fn read(&self) -> Result<Vec<u8>> {
        let mut rx = self.read_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| Error::Message("io: read/write on closed pipe".into()))
    }

    pub fn send(&self, p: &[u8]) {
        (self.sender)(p);
    }

    pub fn close(&self) {
        if let Some(close) = self.closer.lock().unwrap().take() {
            close();
        }
    }
}

pub async fn new_resolver(config: &ResolverProto) -> Result<Resolver> {
    match config.r#type.as_str() {
        "tcp" => super::resolver_tcp::new_tcp_resolver(config).await,
        "udp" => super::resolver_udp::new_udp_resolver(config).await,
        "https" => super::resolver_doh::new_doh_resolver(config).await,
        _ => Err(Error::Message("unknown type".into())),
    }
}

/// Resolve "host:port" (Go net.ParseDestination + dial).
pub async fn resolve_addr(addr: &str) -> Result<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    tokio::net::lookup_host(addr)
        .await
        .map_err(|e| Error::Message(e.to_string()))?
        .next()
        .ok_or_else(|| Error::Message(format!("no address for {addr}")))
}
