//! TURN finalmask (client only), ported from Go
//! `transport/internet/finalmask/turn` at v26.12.22: long-term
//! credential Allocate, CreatePermission, Send/Data indications,
//! ChannelBind after 4 sends, refresh/permission/channel renewal,
//! shared allocation per config with idle deallocation.

use crate::common::crypto::hash::Sha1;
use crate::common::{
    crypto::md5::{Digest as _, Md5},
    errors::{Error, Result},
    hex::crc32,
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc};

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Server {
    #[prost(string, tag = "1")]
    pub server: String,
    #[prost(string, tag = "2")]
    pub username: String,
    #[prost(string, tag = "3")]
    pub password: String,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub servers: Vec<Server>,
    /// Milliseconds (Go `timeout`).
    #[prost(int64, tag = "2")]
    pub timeout: i64,
    /// Seconds.
    #[prost(int64, tag = "3")]
    pub lifetime: i64,
    /// Seconds.
    #[prost(int64, tag = "4")]
    pub idle: i64,
    #[prost(bool, tag = "5")]
    pub disable_channel_bind: bool,
}
impl Config {
    fn dial_timeout(&self) -> Duration {
        if self.timeout <= 0 {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(self.timeout as u64)
                .clamp(Duration::from_millis(500), Duration::from_secs(30))
        }
    }
    fn requested_lifetime(&self) -> Duration {
        if self.lifetime <= 0 {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(self.lifetime as u64)
                .clamp(Duration::from_secs(60), Duration::from_secs(3600))
        }
    }
    fn idle_time(&self) -> Duration {
        if self.idle <= 0 {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(self.idle as u64)
                .clamp(Duration::from_secs(1), Duration::from_secs(3600))
        }
    }
}

/// Go `ParseServer`: strip turn: scheme, default port 3478.
pub fn parse_server(s: &str) -> Result<String> {
    let v = s.trim();
    if v.is_empty() {
        return Err(Error::Config("empty server".into()));
    }
    let low = v.to_ascii_lowercase();
    let mut v = v.to_string();
    if low.starts_with("turns:") {
        return Err(Error::Config("TURN over TLS is not supported".into()));
    } else if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err(Error::Config(
            "a STUN server cannot allocate a relay".into(),
        ));
    } else if low.starts_with("turn://") {
        v = v[7..].to_string();
    } else if low.starts_with("turn:") {
        v = v[5..].to_string();
    } else if low.contains("://") {
        return Err(Error::Config("unsupported scheme".into()));
    }
    if let Some(i) = v.find('?') {
        for kv in v[i + 1..].split('&') {
            if let Some((k, val)) = kv.split_once('=')
                && k == "transport"
                && !val.eq_ignore_ascii_case("udp")
            {
                return Err(Error::Config("only \"transport=udp\" is supported".into()));
            }
        }
        v.truncate(i);
    }
    if v.contains(['/', '@']) {
        return Err(Error::Config("unexpected server address".into()));
    }
    let (host, port) = match v.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() =>
        {
            (host.to_string(), port.to_string())
        }
        _ => (v.clone(), "3478".to_string()),
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err(Error::Config("empty server host".into()));
    }
    if host.parse::<IpAddr>().is_err() && host.contains(':') {
        return Err(Error::Config(format!("invalid server address: {host}")));
    }
    let p: u32 = port
        .parse()
        .map_err(|_| Error::Config(format!("invalid server port: {port}")))?;
    if p == 0 || p > 65535 {
        return Err(Error::Config(format!("invalid server port: {port}")));
    }
    if host.contains(':') {
        Ok(format!("[{host}]:{p}"))
    } else {
        Ok(format!("{host}:{p}"))
    }
}

// ---- STUN ----

const MAGIC: u32 = 0x2112_A442;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
const ATTR_LIFETIME: u16 = 0x000d;
const ATTR_XOR_PEER: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_FINGERPRINT: u16 = 0x8028;

const METHOD_ALLOCATE: u16 = 0x003;
const METHOD_REFRESH: u16 = 0x004;
const METHOD_SEND: u16 = 0x006;
const METHOD_DATA: u16 = 0x007;
const METHOD_CREATE_PERMISSION: u16 = 0x008;
const METHOD_CHANNEL_BIND: u16 = 0x009;

#[derive(Clone)]
struct Message {
    typ: u16,
    txid: [u8; 12],
    attrs: Vec<(u16, Vec<u8>)>,
}
impl Message {
    fn class(&self) -> u16 {
        // class bits: 0x0100 and 0x0010
        ((self.typ >> 7) & 0x2) | ((self.typ >> 4) & 0x1)
    }
    fn method(&self) -> u16 {
        (self.typ & 0x000f) | ((self.typ >> 1) & 0x0070) | ((self.typ >> 2) & 0x0f80)
    }
    fn get(&self, attr: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == attr)
            .map(|(_, v)| v.as_slice())
    }
    fn error_code(&self) -> (u16, String) {
        match self.get(ATTR_ERROR_CODE) {
            Some(v) if v.len() >= 4 => (
                (v[2] as u16 & 0x7) * 100 + v[3] as u16,
                String::from_utf8_lossy(&v[4..]).into_owned(),
            ),
            _ => (0, format!("type {:#x}", self.typ)),
        }
    }
}

fn type_of(method: u16, class: u16) -> u16 {
    (method & 0x000f)
        | ((method & 0x0070) << 1)
        | ((method & 0x0f80) << 2)
        | ((class & 0x1) << 4)
        | ((class & 0x2) << 7)
}

fn xor_address(value: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC >> 16) as u16;
    match value[1] {
        1 if value.len() >= 8 => {
            let mut ip = [0u8; 4];
            for i in 0..4 {
                ip[i] = value[4 + i] ^ MAGIC.to_be_bytes()[i];
            }
            Some(SocketAddr::from((ip, port)))
        }
        2 if value.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
            mask[4..].copy_from_slice(txid);
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = value[4 + i] ^ mask[i];
            }
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

fn encode_xor_address(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend(((addr.port()) ^ (MAGIC >> 16) as u16).to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => {
            out[0] = 0;
            out.insert(1, 1);
            for (i, b) in v4.octets().iter().enumerate() {
                out.push(b ^ MAGIC.to_be_bytes()[i]);
            }
        }
        IpAddr::V6(v6) => {
            out.insert(1, 2);
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
            mask[4..].copy_from_slice(txid);
            for (i, b) in v6.octets().iter().enumerate() {
                out.push(b ^ mask[i]);
            }
        }
    }
    out
}

fn parse_message(data: &[u8]) -> Option<Message> {
    if data.len() < 20 || data[0] & 0xc0 != 0 {
        return None;
    }
    let typ = u16::from_be_bytes([data[0], data[1]]);
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if u32::from_be_bytes(data[4..8].try_into().unwrap()) != MAGIC || data.len() < 20 + len {
        return None;
    }
    let txid: [u8; 12] = data[8..20].try_into().unwrap();
    let mut attrs = Vec::new();
    let mut offset = 20;
    while offset + 4 <= 20 + len {
        let attr = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let vlen = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        if offset + 4 + vlen > 20 + len {
            break;
        }
        attrs.push((attr, data[offset + 4..offset + 4 + vlen].to_vec()));
        offset += 4 + ((vlen + 3) & !3);
    }
    Some(Message { typ, txid, attrs })
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha1::digest(key);
        block[..20].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_digest);
    outer.finalize()
}

struct Auth {
    realm: String,
    nonce: String,
    integrity_key: Vec<u8>,
}

/// Build a STUN message; attrs are (type, value) with XOR-PEER values
/// pre-encoded by the caller (needs txid: use `build_with_txid`).
fn build_message(
    method: u16,
    class: u16,
    attrs: &[(u16, Vec<u8>)],
    auth: Option<(&str, &Auth)>,
) -> ([u8; 12], Vec<u8>) {
    let mut txid = [0u8; 12];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut txid);
    let raw = build_message_with_txid(method, class, txid, attrs, auth);
    (txid, raw)
}

fn build_message_with_txid(
    method: u16,
    class: u16,
    txid: [u8; 12],
    attrs: &[(u16, Vec<u8>)],
    auth: Option<(&str, &Auth)>,
) -> Vec<u8> {
    let mut body = Vec::new();
    let push_attr = |body: &mut Vec<u8>, attr: u16, value: &[u8]| {
        body.extend(attr.to_be_bytes());
        body.extend((value.len() as u16).to_be_bytes());
        body.extend_from_slice(value);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
    };
    for (attr, value) in attrs {
        push_attr(&mut body, *attr, value);
    }
    if let Some((username, auth)) = auth {
        push_attr(&mut body, ATTR_USERNAME, username.as_bytes());
        push_attr(&mut body, ATTR_REALM, auth.realm.as_bytes());
        push_attr(&mut body, ATTR_NONCE, auth.nonce.as_bytes());
        // MESSAGE-INTEGRITY: length adjusted to include the attr.
        let mut header = Vec::new();
        header.extend(type_of(method, class).to_be_bytes());
        header.extend(((body.len() + 24) as u16).to_be_bytes());
        header.extend(MAGIC.to_be_bytes());
        header.extend(txid);
        let mut mac_input = header;
        mac_input.extend_from_slice(&body);
        let mac = hmac_sha1(&auth.integrity_key, &mac_input);
        push_attr(&mut body, ATTR_MESSAGE_INTEGRITY, &mac);
    }
    let mut raw = Vec::new();
    raw.extend(type_of(method, class).to_be_bytes());
    raw.extend(((body.len() + 8) as u16).to_be_bytes());
    raw.extend(MAGIC.to_be_bytes());
    raw.extend(txid);
    raw.extend_from_slice(&body);
    let fingerprint = crc32(&raw) ^ 0x5354_554e;
    raw.extend(ATTR_FINGERPRINT.to_be_bytes());
    raw.extend(4u16.to_be_bytes());
    raw.extend(fingerprint.to_be_bytes());
    raw
}

// ---- allocation ----

struct Peer {
    addr: SocketAddr,
    conns: Vec<mpsc::Sender<Vec<u8>>>,
    perm_until: Option<Instant>,
    channel: u16,
    channel_until: Option<Instant>,
    binding: bool,
    sent: u64,
    bind_next: Option<Instant>,
    last_used: Instant,
}

pub struct Allocation {
    cfg: Config,
    socket: Arc<UdpSocket>,
    server: SocketAddr,
    username: String,
    password: String,
    relayed: Mutex<Option<SocketAddr>>,
    auth: Mutex<Option<Auth>>,
    txs: Mutex<HashMap<[u8; 12], mpsc::Sender<Message>>>,
    peers: Mutex<HashMap<SocketAddr, Arc<Mutex<Peer>>>>,
    by_channel: Mutex<HashMap<u16, SocketAddr>>,
    next_channel: Mutex<u16>,
    free_channels: Mutex<Vec<u16>>,
    refs: Mutex<i32>,
    idle_at: Mutex<Option<Instant>>,
    lifetime: Mutex<Duration>,
    next_refresh: Mutex<Instant>,
    closed: Mutex<bool>,
    done: tokio::sync::Notify,
}

type EntryMap = Mutex<HashMap<String, Arc<Mutex<Option<Arc<Allocation>>>>>>;
fn entries() -> &'static EntryMap {
    static ENTRIES: OnceLock<EntryMap> = OnceLock::new();
    ENTRIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn config_key(cfg: &Config) -> String {
    format!("{cfg:?}")
}

/// Acquire the shared allocation for `cfg` (Go `entry.acquire`),
/// building it through `dial` (raw UDP socket to the TURN server).
pub async fn acquire<F, Fut>(cfg: &Config, dial: F) -> Result<Arc<Allocation>>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<UdpSocket>>>,
{
    let slot = {
        let mut map = entries().lock().unwrap();
        map.entry(config_key(cfg))
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    };
    {
        let guard = slot.lock().unwrap();
        if let Some(alloc) = guard.as_ref()
            && !alloc.is_closed()
        {
            alloc.retain();
            return Ok(alloc.clone());
        }
    }
    let mut last_err = Error::Message("turn: no server configured".into());
    for server in &cfg.servers {
        let addr = match parse_server(&server.server) {
            Ok(addr) => addr,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let resolved = match tokio::net::lookup_host(&addr).await {
            Ok(mut iter) => iter.next(),
            Err(e) => {
                last_err = Error::Message(format!("turn: connect {addr}: {e}"));
                continue;
            }
        };
        let Some(server_addr) = resolved else {
            last_err = Error::Message(format!("turn: connect {addr}: no address"));
            continue;
        };
        let socket = match dial(server_addr).await {
            Ok(socket) => socket,
            Err(e) => {
                last_err = Error::Message(format!("turn: connect {addr}: {e}"));
                continue;
            }
        };
        let alloc = Arc::new(Allocation {
            cfg: cfg.clone(),
            socket,
            server: server_addr,
            username: server.username.clone(),
            password: server.password.clone(),
            relayed: Mutex::new(None),
            auth: Mutex::new(None),
            txs: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            by_channel: Mutex::new(HashMap::new()),
            next_channel: Mutex::new(0x4000),
            free_channels: Mutex::new(Vec::new()),
            refs: Mutex::new(0),
            idle_at: Mutex::new(None),
            lifetime: Mutex::new(Duration::from_secs(600)),
            next_refresh: Mutex::new(Instant::now() + Duration::from_secs(400)),
            closed: Mutex::new(false),
            done: tokio::sync::Notify::new(),
        });
        let read_alloc = alloc.clone();
        tokio::spawn(async move { read_alloc.read_loop().await });
        match alloc.allocate().await {
            Ok(()) => {
                alloc.retain();
                *slot.lock().unwrap() = Some(alloc.clone());
                let refresh_alloc = alloc.clone();
                tokio::spawn(async move { refresh_alloc.refresh_loop().await });
                return Ok(alloc);
            }
            Err(e) => {
                alloc.stop();
                last_err = Error::Message(format!("turn: {addr}: {e}"));
            }
        }
    }
    Err(last_err)
}

impl Allocation {
    fn is_closed(&self) -> bool {
        *self.closed.lock().unwrap()
    }
    fn retain(&self) {
        *self.refs.lock().unwrap() += 1;
        *self.idle_at.lock().unwrap() = None;
    }
    fn release(&self) {
        let mut refs = self.refs.lock().unwrap();
        *refs -= 1;
        if *refs <= 0 {
            *self.idle_at.lock().unwrap() = Some(Instant::now() + self.cfg.idle_time());
        }
    }
    fn stop(&self) {
        let mut closed = self.closed.lock().unwrap();
        if *closed {
            return;
        }
        *closed = true;
        drop(closed);
        self.done.notify_waiters();
        // Forget the shared entry so the next acquire rebuilds.
        let map = entries().lock().unwrap();
        if let Some(slot) = map.get(&config_key(&self.cfg)) {
            let mut guard = slot.lock().unwrap();
            if guard
                .as_ref()
                .is_some_and(|a| std::ptr::eq(Arc::as_ptr(a), self))
            {
                *guard = None;
            }
        }
    }

    async fn read_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; 65536];
        loop {
            if self.is_closed() {
                return;
            }
            let (n, _) = match self.socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => {
                    self.stop();
                    return;
                }
            };
            if n == 0 {
                continue;
            }
            let pkt = &buf[..n];
            if pkt[0] & 0xc0 == 0x40 {
                // ChannelData
                if n >= 4 {
                    let channel = u16::from_be_bytes([pkt[0], pkt[1]]);
                    let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                    if (0x4000..=0x7fff).contains(&channel) && 4 + len <= n {
                        let peer_addr = self.by_channel.lock().unwrap().get(&channel).copied();
                        if let Some(addr) = peer_addr {
                            self.deliver(addr, &pkt[4..4 + len]);
                        }
                    }
                }
                continue;
            }
            let Some(msg) = parse_message(pkt) else {
                continue;
            };
            match msg.class() {
                2 | 3 => {
                    let sender = self.txs.lock().unwrap().get(&msg.txid).cloned();
                    if let Some(sender) = sender {
                        let _ = sender.try_send(msg);
                    }
                }
                1 if msg.method() == METHOD_DATA => {
                    if let (Some(peer), Some(data)) = (
                        msg.get(ATTR_XOR_PEER)
                            .and_then(|v| xor_address(v, &msg.txid)),
                        msg.get(ATTR_DATA),
                    ) {
                        let data = data.to_vec();
                        self.deliver(peer, &data);
                    }
                }
                _ => {}
            }
        }
    }

    fn deliver(&self, addr: SocketAddr, payload: &[u8]) {
        let peer = self.peers.lock().unwrap().get(&addr).cloned();
        let Some(peer) = peer else { return };
        let mut peer = peer.lock().unwrap();
        peer.last_used = Instant::now();
        peer.conns
            .retain(|tx| tx.try_send(payload.to_vec()).is_ok() || !tx.is_closed());
    }

    async fn round_trip(&self, txid: [u8; 12], raw: &[u8], timeout: Duration) -> Result<Message> {
        let (tx, mut rx) = mpsc::channel(1);
        self.txs.lock().unwrap().insert(txid, tx);
        let result = async {
            let end = Instant::now() + timeout;
            let mut rto = Duration::from_millis(400);
            loop {
                self.socket.send_to(raw, self.server).await?;
                match tokio::time::timeout(rto, rx.recv()).await {
                    Ok(Some(msg)) => return Ok(msg),
                    Ok(None) => return Err(Error::Message("turn: allocation closed".into())),
                    Err(_) => {
                        if Instant::now() >= end {
                            return Err(Error::Message("turn: request timeout".into()));
                        }
                        if self.is_closed() {
                            return Err(Error::Message("turn: allocation closed".into()));
                        }
                        if rto < Duration::from_secs(2) {
                            rto *= 2;
                        }
                    }
                }
            }
        }
        .await;
        self.txs.lock().unwrap().remove(&txid);
        result
    }

    async fn call(
        &self,
        method: u16,
        timeout: Duration,
        attrs: Vec<(u16, Vec<u8>)>,
    ) -> Result<Message> {
        // XOR-PEER attrs carry a placeholder txid; rebuild with the
        // real txid by encoding peer addrs here via marker values.
        let mut txid = [0u8; 12];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut txid);
        let attrs: Vec<(u16, Vec<u8>)> = attrs
            .into_iter()
            .map(|(attr, value)| {
                if attr == ATTR_XOR_PEER && value.len() == 18 {
                    // value holds the peer SocketAddr encoded below.
                    let ip_len = value[0] as usize;
                    let port = u16::from_be_bytes([value[16], value[17]]);
                    let addr = if ip_len == 4 {
                        SocketAddr::from(([value[1], value[2], value[3], value[4]], port))
                    } else {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(&value[..16]);
                        SocketAddr::from((ip, port))
                    };
                    (attr, encode_xor_address(addr, &txid))
                } else {
                    (attr, value)
                }
            })
            .collect();
        let raw = {
            let auth = self.auth.lock().unwrap();
            build_message_with_txid(
                method,
                0,
                txid,
                &attrs,
                auth.as_ref().map(|a| (self.username.as_str(), a)),
            )
        };
        self.round_trip(txid, &raw, timeout).await
    }

    fn authorize(&self, msg: &Message) -> Result<()> {
        let realm = msg
            .get(ATTR_REALM)
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let nonce = msg
            .get(ATTR_NONCE)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .ok_or_else(|| Error::Message("turn: nonce missing".into()))?;
        let mut auth = self.auth.lock().unwrap();
        let realm = match (realm, auth.as_ref()) {
            (Some(r), _) if !r.is_empty() => r,
            (_, Some(a)) => a.realm.clone(),
            _ => return Err(Error::Message("turn: realm missing".into())),
        };
        let key_material = format!("{}:{}:{}", self.username, realm, self.password);
        let integrity_key = Md5::digest(key_material.as_bytes()).to_vec();
        *auth = Some(Auth {
            realm,
            nonce,
            integrity_key,
        });
        Ok(())
    }

    async fn call_auth(&self, method: u16, attrs: Vec<(u16, Vec<u8>)>) -> Result<Message> {
        let resp = self
            .call(method, self.cfg.dial_timeout(), attrs.clone())
            .await?;
        if resp.class() == 3 && resp.error_code().0 == 438 {
            self.authorize(&resp)?;
            return self.call(method, self.cfg.dial_timeout(), attrs).await;
        }
        Ok(resp)
    }

    async fn allocate(&self) -> Result<()> {
        let deadline = Instant::now() + self.cfg.dial_timeout();
        for _ in 0..3 {
            let remain = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(200));
            let resp = self
                .call(
                    METHOD_ALLOCATE,
                    remain,
                    vec![
                        (
                            ATTR_REQUESTED_TRANSPORT,
                            (17u32 << 24).to_be_bytes().to_vec(),
                        ),
                        (
                            ATTR_LIFETIME,
                            (self.cfg.requested_lifetime().as_secs() as u32)
                                .to_be_bytes()
                                .to_vec(),
                        ),
                    ],
                )
                .await?;
            if resp.class() == 3 {
                let code = resp.error_code().0;
                if code != 401 && code != 438 {
                    let (code, reason) = resp.error_code();
                    return Err(Error::Message(format!(
                        "turn: allocate rejected: {code} {reason}"
                    )));
                }
                self.authorize(&resp)?;
                continue;
            }
            let relayed = resp
                .get(ATTR_XOR_RELAYED)
                .and_then(|v| xor_address(v, &resp.txid))
                .ok_or_else(|| Error::Message("turn: relayed address missing".into()))?;
            *self.relayed.lock().unwrap() = Some(relayed);
            let life = resp
                .get(ATTR_LIFETIME)
                .filter(|v| v.len() == 4)
                .map(|v| Duration::from_secs(u32::from_be_bytes(v.try_into().unwrap()) as u64))
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(600))
                .clamp(Duration::from_secs(60), Duration::from_secs(3600));
            *self.lifetime.lock().unwrap() = life;
            *self.next_refresh.lock().unwrap() = Instant::now() + life * 2 / 3;
            return Ok(());
        }
        Err(Error::Message("turn: authentication failed".into()))
    }

    async fn refresh(&self) -> Result<()> {
        let life = *self.lifetime.lock().unwrap();
        let resp = self
            .call_auth(
                METHOD_REFRESH,
                vec![(
                    ATTR_LIFETIME,
                    (life.as_secs() as u32).to_be_bytes().to_vec(),
                )],
            )
            .await?;
        if resp.class() != 2 {
            let (code, reason) = resp.error_code();
            return Err(Error::Message(format!(
                "turn: refresh rejected: {code} {reason}"
            )));
        }
        if let Some(secs) = resp
            .get(ATTR_LIFETIME)
            .filter(|v| v.len() == 4)
            .map(|v| u32::from_be_bytes(v.try_into().unwrap()))
            .filter(|s| *s > 0)
        {
            *self.lifetime.lock().unwrap() = Duration::from_secs(secs as u64)
                .clamp(Duration::from_secs(60), Duration::from_secs(3600));
        }
        let life = *self.lifetime.lock().unwrap();
        *self.next_refresh.lock().unwrap() = Instant::now() + life * 2 / 3;
        Ok(())
    }

    async fn deallocate(&self) {
        let raw = {
            let auth = self.auth.lock().unwrap();
            build_message(
                METHOD_REFRESH,
                0,
                &[(ATTR_LIFETIME, 0u32.to_be_bytes().to_vec())],
                auth.as_ref().map(|a| (self.username.as_str(), a)),
            )
            .1
        };
        let _ = self.socket.send_to(&raw, self.server).await;
    }

    fn peer_marker(addr: SocketAddr) -> (u16, Vec<u8>) {
        let mut value = vec![0u8; 18];
        match addr.ip() {
            IpAddr::V4(v4) => {
                value[0] = 4;
                value[1..5].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                value[..16].copy_from_slice(&v6.octets());
            }
        }
        value[16..].copy_from_slice(&addr.port().to_be_bytes());
        (ATTR_XOR_PEER, value)
    }

    async fn permission(&self, addrs: &[SocketAddr]) -> Result<()> {
        if addrs.is_empty() {
            return Ok(());
        }
        let attrs = addrs.iter().map(|a| Self::peer_marker(*a)).collect();
        let resp = self.call_auth(METHOD_CREATE_PERMISSION, attrs).await?;
        if resp.class() != 2 {
            let (code, reason) = resp.error_code();
            return Err(Error::Message(format!(
                "turn: create permission rejected: {code} {reason}"
            )));
        }
        Ok(())
    }

    async fn ensure_permission(&self, peer: &Arc<Mutex<Peer>>) -> Result<()> {
        {
            let peer = peer.lock().unwrap();
            if let Some(until) = peer.perm_until
                && Instant::now() + Duration::from_secs(60) < until
            {
                return Ok(());
            }
        }
        let addr = peer.lock().unwrap().addr;
        self.permission(&[addr]).await?;
        peer.lock().unwrap().perm_until = Some(Instant::now() + Duration::from_secs(300));
        Ok(())
    }

    fn peer_for(&self, addr: SocketAddr) -> Arc<Mutex<Peer>> {
        self.peers
            .lock()
            .unwrap()
            .entry(addr)
            .or_insert_with(|| {
                Arc::new(Mutex::new(Peer {
                    addr,
                    conns: Vec::new(),
                    perm_until: None,
                    channel: 0,
                    channel_until: None,
                    binding: false,
                    sent: 0,
                    bind_next: None,
                    last_used: Instant::now(),
                }))
            })
            .clone()
    }

    async fn send(self: &Arc<Self>, peer: &Arc<Mutex<Peer>>, payload: &[u8]) -> Result<usize> {
        if self.is_closed() {
            return Err(Error::Message("turn: allocation closed".into()));
        }
        if payload.is_empty() {
            return Ok(0);
        }
        if payload.len() > 65507 - 64 {
            return Err(Error::Message("turn: packet too large".into()));
        }
        let (sent, channel, channel_until, addr) = {
            let mut peer = peer.lock().unwrap();
            peer.last_used = Instant::now();
            peer.sent += 1;
            (peer.sent, peer.channel, peer.channel_until, peer.addr)
        };
        if channel != 0 && channel_until.is_some_and(|until| Instant::now() < until) {
            let mut wire = Vec::with_capacity(4 + payload.len() + 3);
            wire.extend(channel.to_be_bytes());
            wire.extend((payload.len() as u16).to_be_bytes());
            wire.extend_from_slice(payload);
            while wire.len() % 4 != 0 {
                wire.push(0);
            }
            if self.socket.send_to(&wire, self.server).await.is_ok() {
                return Ok(payload.len());
            }
            let mut peer = peer.lock().unwrap();
            if peer.channel == channel {
                peer.channel = 0;
            }
        }
        self.ensure_permission(peer).await?;
        if sent >= 4 && !self.cfg.disable_channel_bind {
            self.bind_async(peer.clone());
        }
        let mut txid = [0u8; 12];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut txid);
        let raw = build_message_with_txid(
            METHOD_SEND,
            1,
            txid,
            &[
                (ATTR_DATA, payload.to_vec()),
                (ATTR_XOR_PEER, encode_xor_address(addr, &txid)),
            ],
            None,
        );
        self.socket.send_to(&raw, self.server).await?;
        Ok(payload.len())
    }

    fn bind_async(self: &Arc<Self>, peer: Arc<Mutex<Peer>>) {
        {
            let mut peer_guard = peer.lock().unwrap();
            if peer_guard.binding
                || peer_guard.channel != 0
                || peer_guard
                    .bind_next
                    .is_some_and(|next| Instant::now() < next)
            {
                return;
            }
            peer_guard.binding = true;
        }
        let alloc = self.clone();
        tokio::spawn(async move {
            let channel = {
                let mut free = alloc.free_channels.lock().unwrap();
                if let Some(ch) = free.pop() {
                    Some(ch)
                } else {
                    let mut next = alloc.next_channel.lock().unwrap();
                    if *next > 0x7fff {
                        None
                    } else {
                        let ch = *next;
                        *next += 1;
                        Some(ch)
                    }
                }
            };
            let Some(channel) = channel else {
                peer.lock().unwrap().binding = false;
                return;
            };
            let addr = peer.lock().unwrap().addr;
            alloc.by_channel.lock().unwrap().insert(channel, addr);
            let resp = alloc
                .call_auth(
                    METHOD_CHANNEL_BIND,
                    vec![
                        (
                            ATTR_CHANNEL_NUMBER,
                            ((channel as u32) << 16).to_be_bytes().to_vec(),
                        ),
                        Self::peer_marker(addr),
                    ],
                )
                .await;
            let ok = resp.is_ok_and(|r| r.class() == 2);
            {
                let mut peer_guard = peer.lock().unwrap();
                peer_guard.binding = false;
                if ok {
                    peer_guard.channel = channel;
                    peer_guard.channel_until = Some(Instant::now() + Duration::from_secs(300));
                } else {
                    peer_guard.bind_next = Some(Instant::now() + Duration::from_secs(30));
                }
            }
            if !ok {
                alloc.by_channel.lock().unwrap().remove(&channel);
                alloc.free_channels.lock().unwrap().push(channel);
            }
        });
    }

    async fn refresh_loop(self: Arc<Self>) {
        let mut fails = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if self.is_closed() {
                return;
            }
            let now = Instant::now();
            if now >= *self.next_refresh.lock().unwrap() {
                match self.refresh().await {
                    Ok(()) => {
                        fails = 0;
                        continue;
                    }
                    Err(_) => {
                        fails += 1;
                        if fails >= 3 {
                            self.stop();
                            return;
                        }
                        *self.next_refresh.lock().unwrap() = now + Duration::from_secs(2);
                        continue;
                    }
                }
            }
            if *self.refs.lock().unwrap() == 0
                && self.idle_at.lock().unwrap().is_some_and(|at| now >= at)
            {
                self.deallocate().await;
                self.stop();
                return;
            }
            self.maintain(now).await;
        }
    }

    async fn maintain(&self, now: Instant) {
        let peers: Vec<Arc<Mutex<Peer>>> = self.peers.lock().unwrap().values().cloned().collect();
        let mut perm_peers = Vec::new();
        let mut chan_peer: Option<(Arc<Mutex<Peer>>, u16)> = None;
        for peer in peers {
            let (active, last_used, need_perm, rebind) = {
                let peer_guard = peer.lock().unwrap();
                let active = !peer_guard.conns.is_empty();
                let need_perm = active
                    && peer_guard
                        .perm_until
                        .is_none_or(|until| now + Duration::from_secs(60) > until);
                let rebind = active
                    && peer_guard.channel != 0
                    && peer_guard
                        .channel_until
                        .is_some_and(|until| now + Duration::from_secs(60) > until)
                    && chan_peer.is_none();
                (active, peer_guard.last_used, need_perm, rebind)
            };
            if rebind {
                let channel = peer.lock().unwrap().channel;
                chan_peer = Some((peer.clone(), channel));
            }
            if need_perm {
                perm_peers.push(peer.clone());
            }
            if !active && now.duration_since(last_used) > self.cfg.idle_time() {
                let addr = peer.lock().unwrap().addr;
                let channel = peer.lock().unwrap().channel;
                self.peers.lock().unwrap().remove(&addr);
                if channel != 0 {
                    self.by_channel.lock().unwrap().remove(&channel);
                    self.free_channels.lock().unwrap().push(channel);
                }
            }
        }
        perm_peers.truncate(8);
        if !perm_peers.is_empty() {
            let addrs: Vec<SocketAddr> =
                perm_peers.iter().map(|p| p.lock().unwrap().addr).collect();
            if self.permission(&addrs).await.is_ok() {
                for peer in &perm_peers {
                    peer.lock().unwrap().perm_until =
                        Some(Instant::now() + Duration::from_secs(300));
                }
            } else {
                for peer in &perm_peers {
                    let addr = peer.lock().unwrap().addr;
                    if self.permission(&[addr]).await.is_ok() {
                        peer.lock().unwrap().perm_until =
                            Some(Instant::now() + Duration::from_secs(300));
                    }
                }
            }
        }
        if let Some((peer, channel)) = chan_peer {
            let addr = peer.lock().unwrap().addr;
            let resp = self
                .call_auth(
                    METHOD_CHANNEL_BIND,
                    vec![
                        (
                            ATTR_CHANNEL_NUMBER,
                            ((channel as u32) << 16).to_be_bytes().to_vec(),
                        ),
                        Self::peer_marker(addr),
                    ],
                )
                .await;
            if resp.is_ok_and(|r| r.class() == 2) {
                peer.lock().unwrap().channel_until =
                    Some(Instant::now() + Duration::from_secs(300));
            }
        }
    }

    pub fn new_conn(self: &Arc<Self>, peer_addr: SocketAddr) -> TurnConn {
        let peer = self.peer_for(peer_addr);
        let (tx, rx) = mpsc::channel(256);
        {
            let mut peer_guard = peer.lock().unwrap();
            peer_guard.conns.push(tx.clone());
            peer_guard.last_used = Instant::now();
        }
        TurnConn {
            alloc: self.clone(),
            peer,
            peer_addr,
            tx,
            rx: tokio::sync::Mutex::new(rx),
            closed: Mutex::new(false),
        }
    }
}

/// One TURN packet conn to a fixed peer (Go `turn.conn`).
pub struct TurnConn {
    alloc: Arc<Allocation>,
    peer: Arc<Mutex<Peer>>,
    peer_addr: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: Mutex<bool>,
}
impl TurnConn {
    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        if *self.closed.lock().unwrap() {
            return Err(Error::Message("turn: allocation closed".into()));
        }
        let target = if addr != self.peer_addr && !addr.ip().is_unspecified() {
            let peer = self.alloc.peer_for(addr);
            peer.lock().unwrap().conns.push(self.tx.clone());
            peer
        } else {
            self.peer.clone()
        };
        self.alloc.send(&target, payload).await
    }
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(payload) => {
                if payload.len() > buf.len() {
                    return Err(Error::Message("turn: short buffer".into()));
                }
                buf[..payload.len()].copy_from_slice(&payload);
                Ok((payload.len(), self.peer_addr))
            }
            None => Err(Error::Message("turn: allocation closed".into())),
        }
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.alloc.relayed.lock().unwrap().unwrap_or(self.peer_addr)
    }
    pub fn close(&self) {
        let mut closed = self.closed.lock().unwrap();
        if *closed {
            return;
        }
        *closed = true;
        drop(closed);
        // Detach from peers; allocation idles out on its own.
        let peers: Vec<Arc<Mutex<Peer>>> =
            self.alloc.peers.lock().unwrap().values().cloned().collect();
        for peer in peers {
            peer.lock()
                .unwrap()
                .conns
                .retain(|tx| !tx.same_channel(&self.tx));
        }
        self.alloc.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_forms() {
        assert_eq!(
            parse_server("turn:example.com").unwrap(),
            "example.com:3478"
        );
        assert_eq!(
            parse_server("turn://example.com:3479?transport=udp").unwrap(),
            "example.com:3479"
        );
        assert_eq!(parse_server("[::1]").unwrap(), "[::1]:3478");
        assert!(parse_server("turns:example.com").is_err());
        assert!(parse_server("stun:example.com").is_err());
        assert!(parse_server("turn:example.com?transport=tcp").is_err());
        assert!(parse_server("").is_err());
    }

    #[test]
    fn stun_message_roundtrip() {
        let auth = Auth {
            realm: "example.com".into(),
            nonce: "nonce".into(),
            integrity_key: Md5::digest(b"user:example.com:pass").to_vec(),
        };
        let (txid, raw) = build_message(
            METHOD_ALLOCATE,
            0,
            &[(
                ATTR_REQUESTED_TRANSPORT,
                (17u32 << 24).to_be_bytes().to_vec(),
            )],
            Some(("user", &auth)),
        );
        let msg = parse_message(&raw).unwrap();
        assert_eq!(msg.txid, txid);
        assert_eq!(msg.method(), METHOD_ALLOCATE);
        assert_eq!(msg.class(), 0);
        assert_eq!(msg.get(ATTR_USERNAME), Some(b"user".as_slice()));
        // Fingerprint verifies.
        let fp_offset = raw.len() - 8;
        let stored = u32::from_be_bytes(raw[fp_offset + 4..].try_into().unwrap());
        assert_eq!(stored, crc32(&raw[..fp_offset]) ^ 0x5354_554e);
    }
}
