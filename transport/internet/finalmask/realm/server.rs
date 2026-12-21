//! Port of Go `realm/server.go`: register/heartbeat/events loops,
//! STUN locals cache, punch events; ReadFrom filters STUN and
//! punch packets out of the data path.

use super::client::{family_of, new_port_mapper};
use super::config_pb::{Config, Family};
use super::http::{Client, HeartbeatRequest, PunchEvent, PunchMetadata, status_code_of};
use super::portmap::{PortMapper, port_map_loop};
use super::punch::{PunchPacket, PunchPacketType, decode_punch_packet, encode_punch_packet};
use super::stun::{
    DEFAULT_PUNCH_INTERVAL, DEFAULT_PUNCH_TIMEOUT, DEFAULT_STUN_TIMEOUT, addr_port_strings,
    candidate_punch_addrs, expand_symmetric_nat_candidates, insert_addr, is_stun_message,
    parse_addr_ports, parse_stun_binding_response, resolve_stun_servers, sort_addr_strings,
};
use crate::common::errors::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

const DEFAULT_EVENT_BUFFER: usize = 16;
const DEFAULT_STUN_CACHE_TTL: Duration = Duration::from_secs(10);
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

pub struct PunchPacketEvent {
    pub addr: SocketAddr,
    pub packet: PunchPacket,
}

pub struct StunPacketEvent {
    pub transaction_id: [u8; 12],
    pub addr: SocketAddr,
}

struct ServerInner {
    socket: Arc<UdpSocket>,
    realm_client: Client,
    realm_id: String,
    stun_servers: Vec<String>,
    family: Family,
    mapper: Option<Arc<PortMapper>>,
    events: Mutex<HashMap<PunchMetadata, mpsc::Sender<PunchPacketEvent>>>,
    stun_tx: mpsc::Sender<StunPacketEvent>,
    stun_rx: tokio::sync::Mutex<mpsc::Receiver<StunPacketEvent>>,
    locals: Mutex<(Vec<SocketAddr>, Option<Instant>)>,
}

pub struct RealmConnServer {
    inner: Arc<ServerInner>,
    cancel: watch::Sender<bool>,
    joins: Vec<tokio::task::JoinHandle<()>>,
}

impl RealmConnServer {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.socket.local_addr().map_err(io_err)
    }

    pub fn socket(&self) -> Arc<UdpSocket> {
        self.inner.socket.clone()
    }

    pub async fn write_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        self.inner.socket.send_to(buf, addr).await.map_err(io_err)
    }

    /// Go `ReadFrom`: STUN responses and punch packets are consumed
    /// internally; everything else is data.
    pub async fn read_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = self.inner.socket.recv_from(buf).await.map_err(io_err)?;
            if self.inner.add_stun(&buf[..n]) {
                continue;
            }
            if self.inner.add_punch(&buf[..n], addr) {
                continue;
            }
            return Ok((n, addr));
        }
    }

    /// Go `Close`: cancel, wait for loops, close the raw socket
    /// (dropping our Arc; other holders keep it alive in Rust).
    pub async fn close(mut self) {
        let _ = self.cancel.send(true);
        for join in self.joins.drain(..) {
            let _ = join.await;
        }
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Message(e.to_string())
}

pub async fn new_conn_server(config: &Config, raw: Arc<UdpSocket>) -> Result<RealmConnServer> {
    let family = family_of(config);
    let mapper = new_port_mapper(config, &raw).await;
    let (stun_tx, stun_rx) = mpsc::channel(DEFAULT_EVENT_BUFFER);
    let inner = Arc::new(ServerInner {
        socket: raw,
        realm_client: Client::new(
            &config.scheme,
            &config.host,
            &config.port,
            &config.token,
            config.tls_config.clone(),
        ),
        realm_id: config.id.clone(),
        stun_servers: config.stun_servers.clone(),
        family,
        mapper: mapper.clone(),
        events: Mutex::new(HashMap::new()),
        stun_tx,
        stun_rx: tokio::sync::Mutex::new(stun_rx),
        locals: Mutex::new((Vec::new(), None)),
    });
    let (cancel, cancel_rx) = watch::channel(false);
    let mut joins = Vec::new();
    if let Some(mapper) = mapper {
        joins.push(tokio::spawn(port_map_loop(cancel_rx.clone(), mapper)));
    }
    joins.push(tokio::spawn(inner.clone().run(cancel_rx)));
    Ok(RealmConnServer {
        inner,
        cancel,
        joins,
    })
}

impl ServerInner {
    fn add_stun(&self, packet: &[u8]) -> bool {
        if !is_stun_message(packet) {
            return false;
        }
        let Ok((transaction_id, addr)) = parse_stun_binding_response(packet) else {
            return false;
        };
        let _ = self.stun_tx.try_send(StunPacketEvent {
            transaction_id,
            addr,
        });
        true
    }

    fn add_punch(&self, packet: &[u8], addr: SocketAddr) -> bool {
        let events = self.events.lock().unwrap();
        for (meta, ch) in events.iter() {
            if let Ok(punch_packet) = decode_punch_packet(packet, meta) {
                let _ = ch.try_send(PunchPacketEvent {
                    addr,
                    packet: punch_packet,
                });
                return true;
            }
        }
        false
    }

    async fn discover(&self, servers: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut transaction_ids: HashSet<[u8; 12]> = HashSet::new();
        for server in servers {
            let (id, raw) = super::stun::build_binding_request();
            transaction_ids.insert(id);
            let _ = self.socket.send_to(&raw, server).await;
        }
        let mut results = Vec::new();
        let deadline = tokio::time::Instant::now() + DEFAULT_STUN_TIMEOUT;
        let mut rx = self.stun_rx.lock().await;
        while !transaction_ids.is_empty() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(ev)) => {
                    if transaction_ids.remove(&ev.transaction_id) {
                        results.push(ev.addr);
                    }
                }
                _ => break,
            }
        }
        drop(rx);
        if let Some(mapper) = &self.mapper {
            if let Some(external) = mapper.external_addr() {
                results = insert_addr(results, external);
            }
        }
        sort_addr_strings(&mut results);
        results
    }

    async fn get_locals(&self, force: bool) -> Vec<SocketAddr> {
        let stale = {
            let locals = self.locals.lock().unwrap();
            force
                || locals
                    .1
                    .map(|t| t.elapsed() > DEFAULT_STUN_CACHE_TTL)
                    .unwrap_or(true)
        };
        if stale {
            if let Ok(local) = self.socket.local_addr() {
                let start = Instant::now();
                let servers =
                    resolve_stun_servers(local.ip(), &self.stun_servers, self.family).await;
                crate::common::errors::log_debug(format!(
                    "[realm] update stun servers {servers:?} with {:?}",
                    start.elapsed()
                ));
                if !servers.is_empty() {
                    let start = Instant::now();
                    let locals = self.discover(&servers).await;
                    crate::common::errors::log_debug(format!(
                        "[realm] update stun locals {locals:?} with {:?}",
                        start.elapsed()
                    ));
                    if !locals.is_empty() {
                        *self.locals.lock().unwrap() = (locals, Some(Instant::now()));
                    }
                }
            }
        }
        self.locals.lock().unwrap().0.clone()
    }

    async fn punch(
        self: &Arc<Self>,
        mut cancel: watch::Receiver<bool>,
        meta: PunchMetadata,
        peers: Vec<SocketAddr>,
    ) {
        let (tx, mut rx) = mpsc::channel(DEFAULT_EVENT_BUFFER);
        {
            let mut events = self.events.lock().unwrap();
            if events.contains_key(&meta) {
                return;
            }
            events.insert(meta.clone(), tx);
        }
        let start = Instant::now();
        for peer in &peers {
            if let Ok(packet) = encode_punch_packet(PunchPacketType::Hello, &meta) {
                let _ = self.socket.send_to(&packet, peer).await;
            }
        }
        let deadline = tokio::time::Instant::now() + DEFAULT_PUNCH_TIMEOUT;
        let mut ticker = tokio::time::interval(DEFAULT_PUNCH_INTERVAL);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = cancel.changed() => {
                    crate::common::errors::log_debug(format!("[realm] punch {} FAIL > session end", meta.nonce));
                    break;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    crate::common::errors::log_debug(format!("[realm] punch {} FAIL > timeout", meta.nonce));
                    break;
                }
                _ = ticker.tick() => {
                    for peer in &peers {
                        if let Ok(packet) = encode_punch_packet(PunchPacketType::Hello, &meta) {
                            let _ = self.socket.send_to(&packet, peer).await;
                        }
                    }
                }
                event = rx.recv() => {
                    let Some(event) = event else { break };
                    if event.packet.packet_type == PunchPacketType::Hello {
                        if let Ok(ack) = encode_punch_packet(PunchPacketType::Ack, &meta) {
                            let _ = self.socket.send_to(&ack, event.addr).await;
                        }
                    }
                    crate::common::errors::log_debug(format!(
                        "[realm] punch {} SUCCESS {} with {:?}",
                        meta.nonce,
                        event.addr,
                        start.elapsed()
                    ));
                    break;
                }
            }
        }
        self.events.lock().unwrap().remove(&meta);
    }

    async fn run(self: Arc<Self>, mut cancel: watch::Receiver<bool>) {
        let mut backoff = Duration::from_secs(1);
        'retry: loop {
            let resp = match self
                .realm_client
                .register(
                    &self.realm_id,
                    addr_port_strings(&self.get_locals(false).await),
                )
                .await
            {
                Ok(resp) => resp,
                Err(e) => {
                    crate::common::errors::log_error_inner(
                        &e,
                        format!(
                            "[realm] {} register session err retry in {:?}",
                            self.realm_id, backoff
                        ),
                    );
                    if wait_cancel(&mut cancel, backoff).await {
                        return;
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue 'retry;
                }
            };
            backoff = Duration::from_secs(1);
            crate::common::errors::log_debug(format!(
                "[realm] {} sesssion {} {} registered",
                self.realm_id, resp.session_id, resp.ttl
            ));

            let (session_cancel, session_rx) = watch::channel(false);
            let (err_tx, mut err_rx) = mpsc::channel::<Option<Error>>(2);
            let heartbeat = tokio::spawn(self.clone().heartbeat_loop(
                session_rx.clone(),
                resp.session_id.clone(),
                resp.ttl,
                err_tx.clone(),
            ));
            let events = tokio::spawn(self.clone().events_loop(
                session_rx,
                resp.session_id.clone(),
                resp.ttl,
                err_tx,
            ));
            let err = tokio::select! {
                _ = cancel.changed() => None,
                e = err_rx.recv() => e.flatten(),
            };
            let _ = session_cancel.send(true);
            heartbeat.abort();
            events.abort();
            match &err {
                Some(e) => crate::common::errors::log_debug_inner(
                    e,
                    format!("[realm] session {} end", resp.session_id),
                ),
                None => crate::common::errors::log_debug(format!(
                    "[realm] session {} end",
                    resp.session_id
                )),
            }

            if *cancel.borrow() {
                let _ = self
                    .realm_client
                    .deregister(&self.realm_id, &resp.session_id)
                    .await;
                crate::common::errors::log_debug(format!(
                    "[realm] {} {} deregistered",
                    self.realm_id, resp.session_id
                ));
                return;
            }
        }
    }

    async fn heartbeat_loop(
        self: Arc<Self>,
        mut cancel: watch::Receiver<bool>,
        sid: String,
        mut ttl: i64,
        err_tx: mpsc::Sender<Option<Error>>,
    ) {
        let mut interval = if ttl > 0 {
            Duration::from_secs(ttl as u64) / 2
        } else {
            DEFAULT_HEARTBEAT_INTERVAL
        };
        let mut last = Instant::now();
        let mut cur = self.get_locals(false).await;
        loop {
            if wait_cancel(&mut cancel, interval).await {
                let _ = err_tx.send(None).await;
                return;
            }
            let mut req = HeartbeatRequest::default();
            let new = self.get_locals(false).await;
            if cur != new {
                cur = new;
                req.addresses = addr_port_strings(&cur);
            }
            let start = Instant::now();
            match self.realm_client.heartbeat(&self.realm_id, &sid, req).await {
                Ok(resp) => {
                    last = start;
                    crate::common::errors::log_debug(format!(
                        "[realm] heartbeat {} with {:?}",
                        resp.ttl,
                        start.elapsed()
                    ));
                    if resp.ttl > 0 && resp.ttl != ttl {
                        ttl = resp.ttl;
                        interval = Duration::from_secs(ttl as u64) / 2;
                    }
                }
                Err(e) => {
                    if matches!(status_code_of(&e), Some(401) | Some(404)) {
                        let _ = err_tx
                            .send(Some(Error::Message("session invalid".into())))
                            .await;
                        return;
                    }
                    if ttl > 0 && last.elapsed() > Duration::from_secs(ttl as u64) {
                        let _ = err_tx
                            .send(Some(Error::Message("session lost".into())))
                            .await;
                        return;
                    }
                }
            }
        }
    }

    async fn events_loop(
        self: Arc<Self>,
        mut cancel: watch::Receiver<bool>,
        sid: String,
        ttl: i64,
        err_tx: mpsc::Sender<Option<Error>>,
    ) {
        let mut backoff = Duration::from_secs(1);
        let mut last = Instant::now();
        loop {
            let start = Instant::now();
            match self.realm_client.events(&self.realm_id, &sid).await {
                Ok(mut stream) => {
                    backoff = Duration::from_secs(1);
                    last = start;
                    crate::common::errors::log_debug(format!(
                        "[realm] open stream with {:?}",
                        start.elapsed()
                    ));
                    loop {
                        match stream.next().await {
                            Ok(Some(ev)) => {
                                last = Instant::now();
                                let inner = self.clone();
                                let sid = sid.clone();
                                let cancel = cancel.clone();
                                tokio::spawn(async move {
                                    inner.punch_event(cancel, &sid, ev).await;
                                });
                            }
                            _ => break,
                        }
                        if *cancel.borrow() {
                            let _ = err_tx.send(None).await;
                            return;
                        }
                    }
                }
                Err(e) => {
                    if matches!(status_code_of(&e), Some(401) | Some(404)) {
                        let _ = err_tx
                            .send(Some(Error::Message("session invalid".into())))
                            .await;
                        return;
                    }
                    if ttl > 0 && last.elapsed() > Duration::from_secs(ttl as u64) {
                        let _ = err_tx
                            .send(Some(Error::Message("session lost".into())))
                            .await;
                        return;
                    }
                    crate::common::errors::log_debug_inner(
                        &e,
                        format!("[realm] {sid} open stream err retry in {backoff:?}"),
                    );
                    if wait_cancel(&mut cancel, backoff).await {
                        let _ = err_tx.send(None).await;
                        return;
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    async fn punch_event(
        self: &Arc<Self>,
        cancel: watch::Receiver<bool>,
        sid: &str,
        ev: PunchEvent,
    ) {
        crate::common::errors::log_debug(format!(
            "[realm] start punch event {} {:?}",
            ev.punch_metadata.nonce, ev.addresses
        ));
        let locals = self.get_locals(false).await;
        let peers = parse_addr_ports(&ev.addresses).unwrap_or_default();
        crate::common::errors::log_debug(format!(
            "[realm] {} update peers {peers:?}",
            ev.punch_metadata.nonce
        ));
        let (filtered, mut seen) = candidate_punch_addrs(&locals, &peers, self.family);
        crate::common::errors::log_debug(format!(
            "[realm] {} filtered peers {filtered:?}",
            ev.punch_metadata.nonce
        ));
        let expanded = expand_symmetric_nat_candidates(filtered, &mut seen);
        crate::common::errors::log_debug(format!(
            "[realm] {} expanded peers {expanded:?}",
            ev.punch_metadata.nonce
        ));
        if expanded.is_empty() {
            crate::common::errors::log_debug(format!(
                "[realm] punch {} FAIL > empty peers",
                ev.punch_metadata.nonce
            ));
            return;
        }
        let start = Instant::now();
        if let Err(e) = self
            .realm_client
            .connect_response(
                &self.realm_id,
                sid,
                &ev.punch_metadata.nonce,
                addr_port_strings(&locals),
            )
            .await
        {
            crate::common::errors::log_debug_inner(
                &e,
                format!("[realm] {} connect response err", ev.punch_metadata.nonce),
            );
        }
        crate::common::errors::log_debug(format!(
            "[realm] {} connect response {locals:?} with {:?}",
            ev.punch_metadata.nonce,
            start.elapsed()
        ));
        self.punch(cancel, ev.punch_metadata, expanded).await;
    }
}

/// Returns true if cancelled while waiting.
async fn wait_cancel(cancel: &mut watch::Receiver<bool>, t: Duration) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        _ = cancel.changed() => true,
        _ = tokio::time::sleep(t) => *cancel.borrow(),
    }
}
