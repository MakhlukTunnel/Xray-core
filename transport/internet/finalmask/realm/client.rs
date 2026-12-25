//! Port of Go `realm/client.go`: STUN discovery, realm connect,
//! hole punching; writes always go to the punched peer.

use super::config_pb::{Config, Family};
use super::http::{Client, ConnectRequest, PunchMetadata, new_punch_metadata};
use super::portmap::{PortMapConfig, PortMapper, port_map_loop};
use super::punch::{PUNCH_MAX_WIRE_LEN, PunchPacketType, decode_punch_packet, encode_punch_packet};
use super::stun::{
    DEFAULT_PUNCH_INTERVAL, DEFAULT_PUNCH_TIMEOUT, DEFAULT_STUN_TIMEOUT, addr_port_strings,
    candidate_punch_addrs, expand_symmetric_nat_candidates, insert_addr, parse_addr_ports,
    parse_stun_binding_response, resolve_stun_servers, sort_addr_strings,
};
use crate::common::errors::{Error, Result};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub struct RealmConnClient {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    cancel: watch::Sender<bool>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl RealmConnClient {
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(io_err)
    }

    pub fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }

    /// Go `WriteTo`: destination is ignored, always the peer.
    pub async fn write_to(&self, buf: &[u8], _addr: SocketAddr) -> Result<usize> {
        self.socket.send_to(buf, self.peer).await.map_err(io_err)
    }

    pub async fn read_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await.map_err(io_err)
    }

    /// Go `Close`: cancels the port-map loop and waits; the raw
    /// socket itself is not closed.
    pub async fn close(mut self) {
        let _ = self.cancel.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Message(e.to_string())
}

pub fn family_of(config: &Config) -> Family {
    match config.ip_mode.as_str() {
        "v4" => Family::V4,
        "v6" => Family::V6,
        _ => Family::Dual,
    }
}

pub async fn new_port_mapper(config: &Config, raw: &UdpSocket) -> Option<Arc<PortMapper>> {
    let pm = config.port_mapping.as_ref()?;
    if !pm.enabled {
        return None;
    }
    let port = raw.local_addr().ok()?.port();
    let start = std::time::Instant::now();
    match PortMapper::new(
        port,
        PortMapConfig {
            timeout: Duration::from_secs(pm.timeout.max(0) as u64),
            lifetime: Duration::from_secs(pm.lifetime.max(0) as u64),
        },
    )
    .await
    {
        Ok(mapper) => {
            crate::common::errors::log_debug_fmt(format_args!(
                "[realm] [port mapping] [{}] gateway {}, external {:?}",
                mapper.internal_port(),
                mapper.gateway_type(),
                mapper.external_addr()
            ));
            crate::common::errors::log_debug_fmt(format_args!(
                "[realm] [port mapping] [{}] init success with {:?}",
                mapper.internal_port(),
                start.elapsed()
            ));
            Some(Arc::new(mapper))
        }
        Err(e) => {
            crate::common::errors::log_error_inner(
                &e,
                format!(
                    "[realm] [port mapping] [{port}] init failed after {:?}",
                    start.elapsed()
                ),
            );
            None
        }
    }
}

pub async fn new_conn_client(config: &Config, raw: Arc<UdpSocket>) -> Result<RealmConnClient> {
    let family = family_of(config);
    let mapper = new_port_mapper(config, &raw).await;
    let realm_client = Client::new(
        &config.scheme,
        &config.host,
        &config.port,
        &config.token,
        config.tls_config.clone(),
    );

    let local_ip = raw.local_addr().map_err(io_err)?.ip();
    let start = std::time::Instant::now();
    let servers = resolve_stun_servers(local_ip, &config.stun_servers, family).await;
    crate::common::errors::log_debug_fmt(format_args!(
        "[realm] update stun servers {servers:?} with {:?}",
        start.elapsed()
    ));
    if servers.is_empty() {
        return Err(Error::Message("empty locals".into()));
    }

    let start = std::time::Instant::now();
    let locals = discover(&raw, &servers, mapper.as_deref()).await;
    crate::common::errors::log_debug_fmt(format_args!(
        "[realm] update stun locals {locals:?} with {:?}",
        start.elapsed()
    ));
    if locals.is_empty() {
        return Err(Error::Message("empty locals".into()));
    }

    let meta = new_punch_metadata()?;
    let start = std::time::Instant::now();
    let resp = realm_client
        .connect(
            &config.id,
            ConnectRequest {
                addresses: addr_port_strings(&locals),
                punch_metadata: meta.clone(),
            },
        )
        .await?;
    crate::common::errors::log_debug_fmt(format_args!(
        "[realm] {} {} connect {:?} with {:?}",
        config.id,
        meta.nonce,
        resp.addresses,
        start.elapsed()
    ));

    let peers = parse_addr_ports(&resp.addresses).unwrap_or_default();
    crate::common::errors::log_debug_fmt(format_args!("[realm] update peers {peers:?}"));
    let (filtered, mut seen) = candidate_punch_addrs(&locals, &peers, family);
    crate::common::errors::log_debug_fmt(format_args!("[realm] filtered peers {filtered:?}"));
    let expanded = expand_symmetric_nat_candidates(filtered, &mut seen);
    crate::common::errors::log_debug_fmt(format_args!("[realm] expanded peers {expanded:?}"));
    if expanded.is_empty() {
        return Err(Error::Message("empty peers".into()));
    }

    let start = std::time::Instant::now();
    let peer = punch(&raw, &meta, &expanded)
        .await
        .map_err(|e| Error::Message(format!("punch fail > {e}")))?;
    crate::common::errors::log_debug_fmt(format_args!(
        "[realm] punch peer {peer} with {:?}",
        start.elapsed()
    ));

    let (cancel, cancel_rx) = watch::channel(false);
    let join = mapper.map(|m| tokio::spawn(port_map_loop(cancel_rx, m)));
    Ok(RealmConnClient {
        socket: raw,
        peer,
        cancel,
        join,
    })
}

async fn discover(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    mapper: Option<&PortMapper>,
) -> Vec<SocketAddr> {
    let mut transaction_ids: HashSet<[u8; 12]> = HashSet::new();
    for server in servers {
        let (id, raw) = super::stun::build_binding_request();
        transaction_ids.insert(id);
        let _ = socket.send_to(&raw, server).await;
    }
    let mut results = Vec::new();
    let deadline = tokio::time::Instant::now() + DEFAULT_STUN_TIMEOUT;
    let mut buf = [0u8; 1500];
    while !transaction_ids.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok((id, addr)) = parse_stun_binding_response(&buf[..n])
                    && transaction_ids.remove(&id)
                {
                    results.push(addr);
                }
            }
            _ => break,
        }
    }
    if let Some(mapper) = mapper
        && let Some(external) = mapper.external_addr()
    {
        results = insert_addr(results, external);
    }
    sort_addr_strings(&mut results);
    results
}

async fn punch(
    socket: &UdpSocket,
    meta: &PunchMetadata,
    peers: &[SocketAddr],
) -> Result<SocketAddr> {
    let mut next_send = tokio::time::Instant::now();
    let deadline = next_send + DEFAULT_PUNCH_TIMEOUT;
    let mut buf = [0u8; PUNCH_MAX_WIRE_LEN];
    loop {
        let now = tokio::time::Instant::now();
        if now > deadline {
            return Err(Error::Message("timeout".into()));
        }
        if now >= next_send {
            for peer in peers {
                if let Ok(packet) = encode_punch_packet(PunchPacketType::Hello, meta) {
                    let _ = socket.send_to(&packet, peer).await;
                }
            }
            next_send = now + DEFAULT_PUNCH_INTERVAL;
        }
        let read_deadline = next_send.min(deadline);
        let wait = read_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, addr))) => {
                let Ok(packet) = decode_punch_packet(&buf[..n], meta) else {
                    continue;
                };
                if packet.packet_type == PunchPacketType::Hello
                    && let Ok(ack) = encode_punch_packet(PunchPacketType::Ack, meta)
                {
                    let _ = socket.send_to(&ack, addr).await;
                }
                return Ok(addr);
            }
            Ok(Err(e)) => return Err(io_err(e)),
            Err(_) => continue,
        }
    }
}
