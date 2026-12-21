//! dns-router inbound (xray-rs extension, not Go parity): one public
//! UDP listener routes SlowDNS queries by QNAME suffix to local
//! SlowDNS backends, one per protocol/domain. Behaviour follows the
//! user's dns-router reference (/root/proyek/dns-router) and the
//! dnsdist setup script as specification: longest label-boundary
//! suffix wins, case-insensitive, unknown domain gets REFUSED, the
//! payload is forwarded untouched (no Noise/KCP decryption), only
//! the DNS ID is rewritten and restored on the reply. Bounded
//! inflight table per upstream socket with ID quarantine until the
//! original deadline; replies with a mismatched ID, question
//! fingerprint, or direction flag are dropped. UDP only: no TCP DNS
//! fallback, DoH/DoT frontend, or hot reload.
//!
//! Listening on port 53 directly needs privilege: run as root or
//! grant CAP_NET_BIND_SERVICE (systemd AmbientCapabilities), or
//! redirect 53 to a high port with firewall rules as before.

pub mod config_pb;

use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, DatagramSocket};
use crate::features::inbound::{InboundHandler, InboundResult};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn default_timeout_ms() -> u64 {
    5000
}
fn default_max_inflight() -> usize {
    8192
}
fn default_upstream_sockets() -> usize {
    1
}
fn default_max_packet() -> usize {
    4096
}
fn default_stats_seconds() -> u64 {
    30
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteSettings {
    pub domain: String,
    pub address: String,
    pub port: u16,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub routes: Vec<RouteSettings>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    #[serde(default = "default_upstream_sockets")]
    pub upstream_sockets: usize,
    #[serde(default = "default_max_packet")]
    pub max_packet: usize,
    #[serde(default = "default_stats_seconds")]
    pub stats_seconds: u64,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| Error::Config(format!("dns-router: {m}"));
        if self.routes.is_empty() || self.routes.len() > 128 {
            return Err(bad("routes must contain 1..=128 entries"));
        }
        if !(1..=16).contains(&self.upstream_sockets)
            || self.routes.len() * self.upstream_sockets > 128
        {
            return Err(bad(
                "upstreamSockets must be 1..=16 and routes*sockets <= 128",
            ));
        }
        if !(100..=60000).contains(&self.timeout_ms) {
            return Err(bad("timeoutMs must be 100..=60000"));
        }
        if !(1..=65536).contains(&self.max_inflight) {
            return Err(bad("maxInflight must be 1..=65536"));
        }
        // Listener datagram buffer is Go's 8192; larger would
        // break Go UDP truncation parity for other inbounds.
        if !(512..=8192).contains(&self.max_packet) {
            return Err(bad("maxPacket must be 512..=8192"));
        }
        if self.stats_seconds > 86400 {
            return Err(bad("statsSeconds must be 0..=86400"));
        }
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for route in &self.routes {
            let wire = domain_wire(&route.domain).map_err(Error::Config)?;
            if seen.contains(&wire) {
                return Err(bad("duplicate route domain"));
            }
            seen.push(wire);
            let ip: std::net::IpAddr = route.address.parse().map_err(|_| {
                bad("route address must be an IP literal (backend SlowDNS listener)")
            })?;
            if route.port == 0 || ip.is_unspecified() || ip.is_multicast() {
                return Err(bad("invalid backend address"));
            }
        }
        Ok(())
    }
    fn backends(&self) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut routes: Vec<(Vec<u8>, SocketAddr)> = self
            .routes
            .iter()
            .map(|r| {
                (
                    domain_wire(&r.domain).expect("validated"),
                    SocketAddr::new(r.address.parse().expect("validated"), r.port),
                )
            })
            .collect();
        // Longest suffix first, like the reference.
        routes.sort_by_key(|r| std::cmp::Reverse(r.0.len()));
        routes
    }
}

/// Canonical wire form of a route domain (lowercase labels).
pub fn domain_wire(input: &str) -> std::result::Result<Vec<u8>, String> {
    let mut wire = Vec::new();
    let text = input.trim_end_matches('.');
    if text.is_empty() {
        return Err("dns-router: empty route domain".into());
    }
    for label in text.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("dns-router: invalid domain: {input}"));
        }
        wire.push(label.len() as u8);
        wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    wire.push(0);
    if wire.len() > 255 {
        return Err("dns-router: domain exceeds 255 wire bytes".into());
    }
    Ok(wire)
}

/// Parse exactly one ordinary DNS question, including bounded
/// backward pointers. Returns (canonical wire name length, question
/// end) and fills `name` with the lowercased wire name.
pub fn question(packet: &[u8], name: &mut [u8; 255]) -> Option<(usize, usize)> {
    if packet.len() < 12 || packet[2] & 0x78 != 0 || packet[4..6] != [0, 1] {
        return None;
    }
    let mut pos = 12;
    let mut end = None;
    let mut used = 0;
    let mut jumps = 0;
    loop {
        let len = *packet.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            let next = ((len & 63) << 8) | *packet.get(pos + 1)? as usize;
            if next >= pos || next < 12 || jumps >= 16 {
                return None;
            }
            end.get_or_insert(pos + 2);
            jumps += 1;
            pos = next;
            continue;
        }
        if len > 63 || used + len + 1 > 255 {
            return None;
        }
        name[used] = len as u8;
        used += 1;
        pos += 1;
        if len == 0 {
            let end = end.unwrap_or(pos);
            packet.get(end..end + 4)?;
            return Some((used, end + 4));
        }
        let label = packet.get(pos..pos + len)?;
        name[used..used + len].copy_from_slice(label);
        name[used..used + len].make_ascii_lowercase();
        used += len;
        pos += len;
    }
}

fn fingerprint(state: &RandomState, name: &[u8], packet: &[u8], end: usize) -> u64 {
    let mut h = state.build_hasher();
    h.write(name);
    h.write(&packet[end - 4..end]);
    h.finish()
}

/// Label-boundary suffix match on canonical wire names.
pub fn suffix(name: &[u8], domain: &[u8]) -> bool {
    if !name.ends_with(domain) {
        return false;
    }
    let target = name.len() - domain.len();
    let mut offset = 0;
    while offset <= target {
        if offset == target {
            return true;
        }
        let len = name[offset] as usize;
        if len == 0 {
            break;
        }
        offset += len + 1;
    }
    false
}

#[derive(Clone)]
struct Pending {
    client: SocketAddr,
    reply: Arc<dyn DatagramSocket>,
    original_id: [u8; 2],
    fingerprint: u64,
}

/// Bounded ID table: at most `limit` active queries; completed IDs
/// stay quarantined until their original deadline (reference table).
struct Table {
    slots: Box<[Option<Pending>]>,
    index: Box<[u32]>,
    vacant: Vec<u32>,
    free: VecDeque<u16>,
    deadlines: VecDeque<(u64, u16)>,
    active: usize,
    limit: usize,
}

impl Table {
    fn new(limit: usize, mut seed: u64) -> Self {
        let mut ids: Vec<u16> = (0..=u16::MAX).collect();
        for i in (1..ids.len()).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ids.swap(i, (seed as usize) % (i + 1));
        }
        Self {
            slots: vec![None; limit].into_boxed_slice(),
            index: vec![u32::MAX; 65536].into_boxed_slice(),
            vacant: (0..limit as u32).rev().collect(),
            free: ids.into(),
            deadlines: VecDeque::with_capacity(65536),
            active: 0,
            limit,
        }
    }
    fn reserve(&mut self, pending: Pending, now: u64, timeout: u64) -> Option<u16> {
        if self.active >= self.limit {
            return None;
        }
        let id = self.free.pop_front()?;
        let slot = self.vacant.pop().expect("active limit reserves a slot");
        self.index[id as usize] = slot;
        self.slots[slot as usize] = Some(pending);
        self.deadlines.push_back((now + timeout, id));
        self.active += 1;
        Some(id)
    }
    fn get(&self, id: u16) -> Option<Pending> {
        let slot = self.index[id as usize];
        if slot == u32::MAX {
            None
        } else {
            self.slots[slot as usize].clone()
        }
    }
    fn complete(&mut self, id: u16) -> Option<Pending> {
        let slot = std::mem::replace(&mut self.index[id as usize], u32::MAX);
        if slot == u32::MAX {
            return None;
        }
        let pending = self.slots[slot as usize].take()?;
        self.vacant.push(slot);
        self.active -= 1;
        Some(pending)
    }
    fn expire(&mut self, now: u64) -> usize {
        let mut expired = 0;
        while self.deadlines.front().is_some_and(|&(when, _)| when <= now) {
            let (_, id) = self.deadlines.pop_front().unwrap();
            if self.complete(id).is_some() {
                expired += 1;
            }
            self.free.push_back(id);
        }
        expired
    }
}

#[derive(Default)]
struct Stats {
    queries: AtomicU64,
    forwarded: AtomicU64,
    replies: AtomicU64,
    refused: AtomicU64,
    malformed: AtomicU64,
    overload: AtomicU64,
    expired: AtomicU64,
    bad_reply: AtomicU64,
    io_drop: AtomicU64,
}
impl Stats {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

struct Upstream {
    socket: Arc<UdpSocket>,
    table: Mutex<Table>,
}

struct Runtime {
    // Per route (longest first): wire domain, backend, sockets, rr.
    routes: Vec<(Vec<u8>, SocketAddr, Vec<Arc<Upstream>>, AtomicUsize)>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

pub struct Server {
    tag: String,
    settings: Settings,
    hash: RandomState,
    stats: Arc<Stats>,
    started: Instant,
    runtime: Mutex<Option<Arc<Runtime>>>,
}

impl Server {
    pub fn new(tag: &str, settings: Settings) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            tag: tag.to_owned(),
            settings,
            hash: RandomState::new(),
            stats: Arc::new(Stats::default()),
            started: Instant::now(),
            runtime: Mutex::new(None),
        })
    }
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
    fn ensure_runtime(&self) -> Result<Arc<Runtime>> {
        let mut guard = self.runtime.lock().unwrap();
        if let Some(runtime) = &*guard {
            return Ok(runtime.clone());
        }
        let mut routes = Vec::new();
        let mut tasks = Vec::new();
        for (wire, backend) in self.settings.backends() {
            let mut sockets = Vec::new();
            for _ in 0..self.settings.upstream_sockets {
                let bind: SocketAddr = if backend.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                // Connected UDP: only the configured backend can reply.
                let std_socket = std::net::UdpSocket::bind(bind)?;
                std_socket.connect(backend)?;
                std_socket.set_nonblocking(true)?;
                let sock_ref = socket2::SockRef::from(&std_socket);
                let _ = sock_ref.set_recv_buffer_size(1024 * 1024);
                let _ = sock_ref.set_send_buffer_size(1024 * 1024);
                let socket = Arc::new(UdpSocket::from_std(std_socket)?);
                let upstream = Arc::new(Upstream {
                    socket: socket.clone(),
                    table: Mutex::new(Table::new(
                        self.settings.max_inflight,
                        rand::random::<u64>() | 1,
                    )),
                });
                tasks.push(tokio::spawn(reply_loop(
                    upstream.clone(),
                    self.settings.max_packet,
                    self.hash.clone(),
                    self.stats.clone(),
                    self.started,
                    self.settings.timeout_ms,
                )));
                sockets.push(upstream);
            }
            crate::common::errors::log_info(format!(
                "dns-router[{}]: route backend={} sockets={}",
                self.tag, backend, self.settings.upstream_sockets
            ));
            routes.push((wire, backend, sockets, AtomicUsize::new(0)));
        }
        let runtime = Arc::new(Runtime {
            routes,
            tasks: Mutex::new(tasks),
        });
        // Sweeper: expire quarantined IDs without scanning per query.
        let sweep_runtime = runtime.clone();
        let sweep_stats = self.stats.clone();
        let started = self.started;
        let stats_seconds = self.settings.stats_seconds;
        let tag = self.tag.clone();
        let sweeper = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            let mut report = stats_seconds.saturating_mul(1000);
            loop {
                tick.tick().await;
                let now = started.elapsed().as_millis() as u64;
                let mut active = 0usize;
                for (_, _, sockets, _) in &sweep_runtime.routes {
                    for upstream in sockets {
                        let mut table = upstream.table.lock().unwrap();
                        Stats::add(&sweep_stats.expired, table.expire(now) as u64);
                        active += table.active;
                    }
                }
                if stats_seconds > 0 && now >= report {
                    let s = &sweep_stats;
                    crate::common::errors::log_info(format!(
                        "dns-router[{tag}] uptime_ms={now} active={active} queries={} forwarded={} replies={} refused={} malformed={} overload={} expired={} bad_reply={} io_drop={}",
                        s.queries.load(Ordering::Relaxed),
                        s.forwarded.load(Ordering::Relaxed),
                        s.replies.load(Ordering::Relaxed),
                        s.refused.load(Ordering::Relaxed),
                        s.malformed.load(Ordering::Relaxed),
                        s.overload.load(Ordering::Relaxed),
                        s.expired.load(Ordering::Relaxed),
                        s.bad_reply.load(Ordering::Relaxed),
                        s.io_drop.load(Ordering::Relaxed),
                    ));
                    report = now.saturating_add(stats_seconds.saturating_mul(1000));
                }
            }
        });
        runtime.tasks.lock().unwrap().push(sweeper);
        *guard = Some(runtime.clone());
        Ok(runtime)
    }
}

async fn reply_loop(
    upstream: Arc<Upstream>,
    max_packet: usize,
    hash: RandomState,
    stats: Arc<Stats>,
    started: Instant,
    _timeout_ms: u64,
) {
    let mut packet = vec![0u8; 65536];
    let mut name = [0u8; 255];
    loop {
        let len = match upstream.socket.recv(&mut packet).await {
            Ok(len) => len,
            Err(_) => {
                // Connected UDP surfaces ICMP refusals; keep serving.
                Stats::inc(&stats.io_drop);
                tokio::time::sleep(Duration::from_millis(1)).await;
                continue;
            }
        };
        if len > max_packet {
            Stats::inc(&stats.malformed);
            continue;
        }
        let Some((n, end)) = question(&packet[..len], &mut name) else {
            Stats::inc(&stats.malformed);
            continue;
        };
        let now = started.elapsed().as_millis() as u64;
        let id = u16::from_be_bytes([packet[0], packet[1]]);
        let pending = {
            let mut table = upstream.table.lock().unwrap();
            Stats::add(&stats.expired, table.expire(now) as u64);
            table.get(id)
        };
        let Some(pending) = pending else {
            Stats::inc(&stats.bad_reply);
            continue;
        };
        // No RD equality check (deviation from the reference):
        // SlowDNS servers answer with RD=0 while clients query
        // RD=1 (both the Go fork and xray-rs), so the reference
        // check would drop every SlowDNS reply. QR + ID +
        // question fingerprint still bind the reply.
        if packet[2] & 0x80 == 0
            || fingerprint(&hash, &name[..n], &packet[..len], end) != pending.fingerprint
        {
            Stats::inc(&stats.bad_reply);
            continue;
        }
        {
            let mut table = upstream.table.lock().unwrap();
            if table.complete(id).is_none() {
                Stats::inc(&stats.bad_reply);
                continue;
            }
        }
        packet[..2].copy_from_slice(&pending.original_id);
        match pending.reply.send_to(&packet[..len], pending.client).await {
            Ok(_) => Stats::inc(&stats.replies),
            Err(_) => Stats::inc(&stats.io_drop),
        }
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_stream(&self) -> bool {
        false
    }
    fn supports_datagram(&self) -> bool {
        true
    }
    async fn start(&self) -> Result<()> {
        self.ensure_runtime()?;
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        if let Some(runtime) = self.runtime.lock().unwrap().take() {
            for task in runtime.tasks.lock().unwrap().drain(..) {
                task.abort();
            }
        }
        Ok(())
    }
    async fn handle_datagram(
        &self,
        mut packet: Vec<u8>,
        remote_addr: SocketAddr,
        socket: Arc<dyn DatagramSocket>,
        _dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let runtime = self.ensure_runtime()?;
        if packet.len() > self.settings.max_packet {
            Stats::inc(&self.stats.malformed);
            return Ok(());
        }
        let mut name = [0u8; 255];
        let Some((n, end)) = question(&packet, &mut name) else {
            Stats::inc(&self.stats.malformed);
            return Ok(());
        };
        if packet[2] & 0x80 != 0 {
            Stats::inc(&self.stats.malformed);
            return Ok(());
        }
        Stats::inc(&self.stats.queries);
        let Some((_, _, sockets, next)) = runtime
            .routes
            .iter()
            .find(|(wire, _, _, _)| suffix(&name[..n], wire))
        else {
            Stats::inc(&self.stats.refused);
            // Bounded REFUSED preserving only the question.
            packet[2] = 0x80 | (packet[2] & 1);
            packet[3] = 5;
            packet[6..12].fill(0);
            if socket.send_to(&packet[..end], remote_addr).await.is_err() {
                Stats::inc(&self.stats.io_drop);
            }
            return Ok(());
        };
        let print = fingerprint(&self.hash, &name[..n], &packet, end);
        let now = self.now_ms();
        let mut selected = None;
        for _ in 0..sockets.len() {
            let i = next.fetch_add(1, Ordering::Relaxed) % sockets.len();
            let upstream = &sockets[i];
            let pending = Pending {
                client: remote_addr,
                reply: socket.clone(),
                original_id: [packet[0], packet[1]],
                fingerprint: print,
            };
            let mut table = upstream.table.lock().unwrap();
            Stats::add(&self.stats.expired, table.expire(now) as u64);
            if let Some(id) = table.reserve(pending, now, self.settings.timeout_ms) {
                selected = Some((upstream.clone(), id));
                break;
            }
        }
        let Some((upstream, id)) = selected else {
            Stats::inc(&self.stats.overload);
            return Ok(());
        };
        packet[..2].copy_from_slice(&id.to_be_bytes());
        match upstream.socket.send(&packet).await {
            Ok(_) => Stats::inc(&self.stats.forwarded),
            Err(_) => {
                Stats::inc(&self.stats.io_drop);
                upstream.table.lock().unwrap().complete(id);
            }
        }
        Ok(())
    }
    async fn handle_connection(
        &self,
        _stream: BoxStream,
        _remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Err(Error::Unsupported(
            "dns-router is UDP only (no TCP DNS fallback)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[u8], id: u16) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        p.extend(name);
        p.extend([0, 16, 0, 1]);
        p
    }

    #[test]
    fn labels_case_and_longest_suffix() {
        let mut scratch = [0; 255];
        let p = query(b"\x03AbC\x01T\x07example\0", 0x1234);
        let (n, end) = question(&p, &mut scratch).unwrap();
        assert_eq!(end, p.len());
        assert!(suffix(&scratch[..n], &domain_wire("t.example").unwrap()));
        assert!(!suffix(
            &scratch[..n],
            &domain_wire("bc.t.example").unwrap()
        ));
        assert!(domain_wire("a..example").is_err());
        assert!(domain_wire("").is_err());
    }

    #[test]
    fn rejects_truncation_and_bad_counts() {
        let mut scratch = [0; 255];
        let p = query(&domain_wire("t.example").unwrap(), 1);
        for i in 0..p.len() {
            assert!(question(&p[..i], &mut scratch).is_none());
        }
        let mut p = p;
        p[5] = 2;
        assert!(question(&p, &mut scratch).is_none());
    }

    #[test]
    fn settings_validation() {
        let route = |domain: &str, port: u16| RouteSettings {
            domain: domain.into(),
            address: "127.0.0.1".into(),
            port,
        };
        let base = Settings {
            routes: vec![route("ssh.example.com", 5300)],
            timeout_ms: 5000,
            max_inflight: 8192,
            upstream_sockets: 1,
            max_packet: 4096,
            stats_seconds: 30,
        };
        assert!(base.validate().is_ok());
        let mut dup = base.clone();
        dup.routes.push(route("SSH.example.com.", 5301));
        assert!(dup.validate().is_err());
        let mut bad = base.clone();
        bad.routes[0].address = "example.com".into();
        assert!(bad.validate().is_err());
        let mut bad = base;
        bad.max_inflight = 0;
        assert!(bad.validate().is_err());
    }
}
