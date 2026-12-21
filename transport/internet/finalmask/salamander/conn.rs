//! Port of Go `transport/internet/finalmask/salamander/conn.go`.
//!
//! Plain Salamander is a header conn (`HeaderConn()` in Go): the
//! finalmask header manager owns the socket and hands this conn a
//! buffer with `Size()` bytes of headroom; `read_from_in_place` /
//! `write_to_in_place` transform it in place exactly like Go
//! `salamanderConn.ReadFrom`/`WriteTo`.
//!
//! Gecko is not a header conn: it wraps a real packet conn,
//! fragmenting QUIC long-header packets into padded chunks and
//! reassembling them on read, passing short-header packets through
//! (still Salamander-obfuscated).
use super::config_pb::{Config, GeckoConfig};
use super::gecko::{
    FrameHeader, GECKO_HEADER_SIZE, GECKO_MAX_FRAGMENT_CHUNKS, GECKO_MIN_FRAGMENT_CHUNKS,
    decode_frame, encode_frame,
};
use super::salamander::{SM_KEY_LEN, SM_SALT_LEN, SalamanderObfuscator};
use crate::common::errors::{Error, Result};
use crate::transport::internet::finalmask::UDP_SIZE;
use rand::RngCore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

/// The raw packet conn Gecko wraps, mirroring Go `net.PacketConn`;
/// tests substitute a recording fake.
#[async_trait::async_trait]
pub trait PacketSink: Send + Sync {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
    fn close(&self) {}
}

#[async_trait::async_trait]
impl PacketSink for UdpSocket {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        Ok(UdpSocket::send_to(self, payload, addr).await?)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok(UdpSocket::recv_from(self, buf).await?)
    }
}

// ---------- plain salamander header conn ----------

pub struct SalamanderConn {
    obfs: SalamanderObfuscator,
}

/// Legacy name kept for existing callers.
pub type SalamanderPacketConn = SalamanderConn;

pub fn new_salamander_conn_client(config: &Config) -> Result<SalamanderConn> {
    let obfs = SalamanderObfuscator::new(config.password.as_bytes().to_vec())?;
    Ok(SalamanderConn { obfs })
}

pub fn new_salamander_conn_server(config: &Config) -> Result<SalamanderConn> {
    new_salamander_conn_client(config)
}

impl SalamanderConn {
    pub fn new_client(config: &Config) -> Result<Self> {
        new_salamander_conn_client(config)
    }
    pub fn new_server(config: &Config) -> Result<Self> {
        new_salamander_conn_server(config)
    }
    /// Go `Size`.
    pub fn size(&self) -> usize {
        SM_SALT_LEN
    }
    /// Go `ReadFrom`: `p` is the whole wire packet; the plaintext is
    /// written back at `p[SM_SALT_LEN..]` and its length returned.
    /// The header manager drops packets shorter than the headroom
    /// before calling, so a short buffer yields 0 here instead of
    /// Go's slice panic.
    pub fn read_from_in_place(&self, p: &mut [u8]) -> usize {
        if p.len() <= SM_SALT_LEN {
            return 0;
        }
        let key = self.obfs.key(&p[..SM_SALT_LEN]);
        for (i, b) in p[SM_SALT_LEN..].iter_mut().enumerate() {
            *b ^= key[i % SM_KEY_LEN];
        }
        p.len() - SM_SALT_LEN
    }
    /// Go `WriteTo`: `p` carries `SM_SALT_LEN` bytes of headroom
    /// followed by the plaintext; the salt is written into the
    /// headroom and the payload obfuscated in place.
    pub fn write_to_in_place(&self, p: &mut [u8]) -> usize {
        if p.len() <= SM_SALT_LEN {
            return 0;
        }
        rand::thread_rng().fill_bytes(&mut p[..SM_SALT_LEN]);
        let key = self.obfs.key(&p[..SM_SALT_LEN]);
        for (i, b) in p[SM_SALT_LEN..].iter_mut().enumerate() {
            *b ^= key[i % SM_KEY_LEN];
        }
        p.len()
    }
    pub fn mask(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; payload.len() + SM_SALT_LEN];
        self.obfs.obfuscate_slice(payload, &mut out);
        out
    }
    pub fn unmask(&self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() <= SM_SALT_LEN {
            return Err(Error::Protocol("salamander packet too short".into()));
        }
        let mut out = vec![0u8; packet.len() - SM_SALT_LEN];
        let n = self.obfs.deobfuscate_slice(packet, &mut out);
        if n == 0 {
            return Err(Error::Protocol("salamander deobfuscate failed".into()));
        }
        Ok(out)
    }
}

// ---------- gecko packet conn ----------

pub const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
pub const GECKO_MAX_REASSEMBLY: usize = 4096;
pub const GECKO_MAX_PER_SOURCE: usize = 8;
pub const GECKO_BUFFER_SIZE: i32 = 2048;
pub const GECKO_DEFAULT_MIN_PACKET: i32 = 512;
pub const GECKO_DEFAULT_MAX_PACKET: i32 = 1200;

struct ReassemblyEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

#[derive(Default)]
struct Reassembly {
    entries: HashMap<(String, u8), ReassemblyEntry>,
    per_source: HashMap<String, usize>,
}

impl Reassembly {
    fn drop_entry(&mut self, key: &(String, u8)) {
        if self.entries.remove(key).is_none() {
            return;
        }
        if let Some(count) = self.per_source.get_mut(&key.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&key.0);
            }
        }
    }
    fn evict_oldest(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.deadline)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            self.drop_entry(&key);
        }
    }
    fn gc_expired(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| now > e.deadline)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            self.drop_entry(&key);
        }
    }
}

pub struct GeckoConn {
    sink: Arc<dyn PacketSink>,
    obfs: SalamanderObfuscator,
    min_pkt: i32,
    max_pkt: i32,
    msg_id: AtomicU32,
    reassembly: Arc<Mutex<Reassembly>>,
    closed: CancellationToken,
}

pub fn new_gecko_conn_client(config: &GeckoConfig, raw: Arc<UdpSocket>) -> Result<GeckoConn> {
    new_gecko_conn_client_with_sink(config, raw)
}

pub fn new_gecko_conn_server(config: &GeckoConfig, raw: Arc<UdpSocket>) -> Result<GeckoConn> {
    new_gecko_conn_client(config, raw)
}

pub fn new_gecko_conn_client_with_sink(
    config: &GeckoConfig,
    sink: Arc<dyn PacketSink>,
) -> Result<GeckoConn> {
    let obfs = SalamanderObfuscator::new(config.password.as_bytes().to_vec())?;
    let mut min_pkt = config.min_packet_size;
    let mut max_pkt = config.max_packet_size;
    if min_pkt == 0 {
        min_pkt = GECKO_DEFAULT_MIN_PACKET;
    }
    if max_pkt == 0 {
        max_pkt = GECKO_DEFAULT_MAX_PACKET;
    }
    if min_pkt <= 0 || min_pkt > max_pkt || max_pkt > GECKO_BUFFER_SIZE {
        return Err(Error::Message("gecko: invalid min/max packet size".into()));
    }
    let conn = GeckoConn {
        sink,
        obfs,
        min_pkt,
        max_pkt,
        msg_id: AtomicU32::new(0),
        reassembly: Arc::new(Mutex::new(Reassembly::default())),
        closed: CancellationToken::new(),
    };
    conn.spawn_gc();
    Ok(conn)
}

impl GeckoConn {
    /// Go `gcLoop`: sweep expired reassembly entries every TTL/2
    /// until close.
    fn spawn_gc(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let reassembly = self.reassembly.clone();
        let closed = self.closed.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(GECKO_REASSEMBLY_TTL / 2);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = closed.cancelled() => return,
                    _ = ticker.tick() => {
                        reassembly.lock().unwrap().gc_expired(Instant::now());
                    }
                }
            }
        });
    }

    async fn read_obfs(&self, p: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = tokio::select! {
                biased;
                _ = self.closed.cancelled() => return Err(Error::Closed),
                result = self.sink.recv_from(p) => result?,
            };
            if n < SM_SALT_LEN {
                continue;
            }
            // Go Deobfuscate(p[:n], p): plaintext lands at p[..n-salt]
            // by XORing each ciphertext byte with the key stream.
            let key = self.obfs.key(&p[..SM_SALT_LEN]);
            for i in 0..n - SM_SALT_LEN {
                p[i] = p[i + SM_SALT_LEN] ^ key[i % SM_KEY_LEN];
            }
            return Ok((n - SM_SALT_LEN, addr));
        }
    }

    async fn write_obfs(&self, p: &[u8], addr: SocketAddr) -> Result<usize> {
        let mut out = vec![0u8; p.len() + SM_SALT_LEN];
        self.obfs.obfuscate_slice(p, &mut out);
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = self.sink.send_to(&out, addr) => result,
        }
    }

    /// Go `WriteTo`: empty writes are no-ops, QUIC long-header
    /// packets (top bit set) are fragmented, short-header packets
    /// pass through obfuscated.
    pub async fn write_to(&self, p: &[u8], addr: SocketAddr) -> Result<usize> {
        if p.is_empty() {
            return Ok(0);
        }
        if p[0] & 0x80 != 0 {
            return self.write_fragmented(p, addr).await;
        }
        self.write_obfs(p, addr).await
    }

    async fn write_fragmented(&self, p: &[u8], addr: SocketAddr) -> Result<usize> {
        let chunks = random_fragment_chunks();
        let chunk_size = p.len() / chunks;
        let msg_id = self.msg_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1) as u8;
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i < chunks - 1 {
                start + chunk_size
            } else {
                p.len()
            };
            let chunk = &p[start..end];
            let pad_len = self.random_pad_len(chunk.len());
            let mut buf = vec![0u8; GECKO_HEADER_SIZE + pad_len as usize + chunk.len()];
            let n = encode_frame(
                FrameHeader {
                    pad_len,
                    msg_id,
                    chunk_idx: i as u8,
                    total_chunks: chunks as u8,
                },
                chunk,
                &mut buf,
            )?;
            self.write_obfs(&buf[..n], addr).await?;
        }
        Ok(p.len())
    }

    fn random_pad_len(&self, chunk_len: usize) -> u16 {
        let base = (SM_SALT_LEN + GECKO_HEADER_SIZE + chunk_len) as i32;
        let lo = self.min_pkt.max(base);
        if lo > self.max_pkt {
            return 0;
        }
        (lo - base + rand_intn(self.max_pkt - lo + 1)) as u16
    }

    /// Go `ReadFrom`: reassembles fragment frames, drops malformed
    /// frames silently, passes short-header packets through.
    pub async fn read_from(&self, p: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut buf = vec![0u8; UDP_SIZE];
        loop {
            let (n, addr) = self.read_obfs(&mut buf).await?;
            if n == 0 {
                continue;
            }
            if buf[0] & 0x80 == 0 {
                let copied = p.len().min(n);
                p[..copied].copy_from_slice(&buf[..copied]);
                return Ok((copied, addr));
            }
            let Ok((header, payload)) = decode_frame(&buf[..n]) else {
                continue;
            };
            let payload = payload.to_vec();
            if let Some(out) = self.accept_chunk(addr, header, &payload) {
                let copied = p.len().min(out.len());
                p[..copied].copy_from_slice(&out[..copied]);
                return Ok((copied, addr));
            }
        }
    }

    fn accept_chunk(&self, addr: SocketAddr, h: FrameHeader, payload: &[u8]) -> Option<Vec<u8>> {
        let key = (addr.to_string(), h.msg_id);
        let mut state = self.reassembly.lock().unwrap();
        if !state.entries.contains_key(&key) {
            if state.per_source.get(&key.0).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if state.entries.len() >= GECKO_MAX_REASSEMBLY {
                state.evict_oldest();
            }
            state.entries.insert(
                key.clone(),
                ReassemblyEntry {
                    chunks: vec![None; h.total_chunks as usize],
                    received: 0,
                    total: h.total_chunks,
                    deadline: Instant::now() + GECKO_REASSEMBLY_TTL,
                },
            );
            *state.per_source.entry(key.0.clone()).or_insert(0) += 1;
        } else if state.entries[&key].total != h.total_chunks {
            return None;
        }
        let entry = state.entries.get_mut(&key).unwrap();
        if h.chunk_idx as usize >= entry.chunks.len()
            || entry.chunks[h.chunk_idx as usize].is_some()
        {
            return None;
        }
        entry.chunks[h.chunk_idx as usize] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < entry.total as usize {
            return None;
        }
        let mut out = Vec::new();
        for chunk in entry.chunks.iter().flatten() {
            out.extend_from_slice(chunk);
        }
        state.drop_entry(&key);
        Some(out)
    }

    /// Go `Close`: stops the GC loop and closes the raw conn.
    pub fn close(&self) {
        self.closed.cancel();
        self.sink.close();
    }
}

impl Drop for GeckoConn {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

/// Go `randomFragmentChunks`.
fn random_fragment_chunks() -> usize {
    GECKO_MIN_FRAGMENT_CHUNKS as usize
        + rand_intn((GECKO_MAX_FRAGMENT_CHUNKS - GECKO_MIN_FRAGMENT_CHUNKS + 1) as i32) as usize
}

/// Go `randIntn`: crypto-random uint32 modulo n (bias included).
fn rand_intn(n: i32) -> i32 {
    if n <= 1 {
        return 0;
    }
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    (u32::from_be_bytes(b) % n as u32) as i32
}
