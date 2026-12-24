//! WireGuard device: Noise IKpsk2 handshake + transport
//! (wireguard-go device semantics, Go proxy/wireguard bind).
//!
//! One UDP packet conn, peers keyed by static public key, sessions
//! keyed by receiver index, allowed-IPs longest-prefix routing,
//! endpoint roaming, replay window, rekey/keepalive timers.

use crate::common::errors::{Error, Result};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{Rng, RngExt};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use super::config::{DeviceConfig, PeerConfig};
use crate::transport::internet::finalmask::BoxMaskPacketConn;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_COOKIE: u8 = 3;
const MSG_TRANSPORT: u8 = 4;

const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = hash(&[key]);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner_parts: Vec<&[u8]> = vec![&inner];
    inner_parts.extend_from_slice(parts);
    let inner_hash = hash(&inner_parts);
    hash(&[&outer, &inner_hash])
}

fn kdf1(ck: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let temp = hmac(ck, &[input]);
    hmac(&temp, &[&[1]])
}

fn kdf2(ck: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(ck, &[input]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    (out1, out2)
}

fn kdf3(ck: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let temp = hmac(ck, &[input]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    let out3 = hmac(&temp, &[&out2, &[3]]);
    (out1, out2, out3)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .expect("chacha20poly1305 seal")
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .ok()
}

fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return None;
    }
    Some(shared.to_bytes())
}

// BLAKE2s keyed MAC truncated to 16 bytes (mac1/mac2/cookie).
fn blake2s_mac(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    blake2s_keyed(key, data, out_len)
}

fn blake2s_keyed(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    // BLAKE2s parameter block: digest_length, key_length, fanout=1, depth=1.
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    fn compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u32;
        v[13] ^= (t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for round in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
            g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
            g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
            g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
            g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
            g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
            g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
            g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out_len as u32;
    let mut input = Vec::new();
    if !key.is_empty() {
        let mut key_block = [0u8; 64];
        key_block[..key.len()].copy_from_slice(key);
        input.extend_from_slice(&key_block);
    }
    input.extend_from_slice(data);
    let total = input.len() as u64;
    let mut offset = 0usize;
    while input.len() - offset > 64 {
        let block: [u8; 64] = input[offset..offset + 64].try_into().unwrap();
        compress(&mut h, &block, (offset + 64) as u64, false);
        offset += 64;
    }
    let mut last_block = [0u8; 64];
    let remaining = &input[offset..];
    last_block[..remaining.len()].copy_from_slice(remaining);
    compress(&mut h, &last_block, total, true);
    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

fn mac1_key(public: &[u8; 32]) -> [u8; 32] {
    hash(&[LABEL_MAC1, public])
}

fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() + 4611686018427387914u64; // TAI64 epoch offset 2^62 + 10
    let nanos = now.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl Prefix {
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, bits) = match text.split_once('/') {
            Some((addr, bits)) => {
                let addr: IpAddr = addr
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid allowed IP {text}")))?;
                let bits: u8 = bits
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid allowed IP {text}")))?;
                (addr, bits)
            }
            None => {
                let addr: IpAddr = text
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid allowed IP {text}")))?;
                let bits = if addr.is_ipv4() { 32 } else { 128 };
                (addr, bits)
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(Error::Config(format!("invalid allowed IP {text}")));
        }
        Ok(Self { addr, bits })
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.bits as u32);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.bits as u32);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

struct Session {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    recv_window: ReplayWindow,
    created: Instant,
    is_initiator: bool,
    local_index: u32,
    remote_index: u32,
}

struct ReplayWindow {
    highest: u64,
    seen: [u64; 32], // 2048-bit window
    started: bool,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            seen: [0; 32],
            started: false,
        }
    }
    fn check_and_mark(&mut self, counter: u64) -> bool {
        if !self.started {
            self.started = true;
            self.highest = counter;
            self.seen = [0; 32];
            self.seen[0] = 1;
            return true;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= 2048 {
                self.seen = [0; 32];
            } else {
                // Shift window left by `shift` bits (bit 0 = highest).
                let words = (shift / 64) as usize;
                let bits = (shift % 64) as u32;
                let mut next = [0u64; 32];
                for i in (0..32).rev() {
                    let mut value = 0u64;
                    if i >= words {
                        value = self.seen[i - words] << bits;
                        if bits > 0 && i > words {
                            value |= self.seen[i - words - 1] >> (64 - bits);
                        }
                    }
                    next[i] = value;
                }
                self.seen = next;
            }
            self.highest = counter;
            self.seen[0] |= 1;
            return true;
        }
        let diff = self.highest - counter;
        if diff >= 2048 {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = 1u64 << (diff % 64);
        if self.seen[word] & bit != 0 {
            return false;
        }
        self.seen[word] |= bit;
        true
    }
}

struct PendingHandshake {
    ephemeral_secret: StaticSecret,
    hash: [u8; 32],
    chaining: [u8; 32],
    local_index: u32,
    sent_at: Instant,
    attempts_started: Instant,
}

pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub endpoint: Mutex<Option<SocketAddr>>,
    pub allowed_ips: Vec<Prefix>,
    pub keepalive: Option<Duration>,
    pub email: String,
    pub level: u32,
    session: Mutex<Option<Session>>,
    pending: Mutex<Option<PendingHandshake>>,
    last_timestamp: Mutex<[u8; 12]>,
    last_sent: Mutex<Instant>,
    last_received: Mutex<Instant>,
    cookie: Mutex<Option<([u8; 16], Instant)>>,
    last_mac1: Mutex<Option<Vec<u8>>>,
}

impl Peer {
    fn new(config: &PeerConfig) -> Result<Self> {
        let allowed_ips = config
            .allowed_ips
            .iter()
            .map(|ip| Prefix::parse(ip))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            public_key: config.public_key,
            preshared_key: config.preshared_key,
            endpoint: Mutex::new(config.endpoint_addr),
            allowed_ips,
            keepalive: (config.keep_alive > 0)
                .then(|| Duration::from_secs(config.keep_alive as u64)),
            email: config.email.clone(),
            level: config.level,
            session: Mutex::new(None),
            pending: Mutex::new(None),
            last_timestamp: Mutex::new([0; 12]),
            last_sent: Mutex::new(Instant::now() - Duration::from_secs(3600)),
            last_received: Mutex::new(Instant::now() - Duration::from_secs(3600)),
            cookie: Mutex::new(None),
            last_mac1: Mutex::new(None),
        })
    }
    fn allows(&self, ip: IpAddr) -> Option<u8> {
        self.allowed_ips
            .iter()
            .filter(|prefix| prefix.contains(ip))
            .map(|prefix| prefix.bits)
            .max()
    }
}

pub struct Device {
    secret: StaticSecret,
    pub public_key: [u8; 32],
    peers: Vec<Arc<Peer>>,
    conn: BoxMaskPacketConn,
    reserved: [u8; 3],
    pub mtu: u32,
    /// Decrypted IP packets toward the stack.
    pub inbound: mpsc::UnboundedSender<Vec<u8>>,
    closed: Mutex<bool>,
}

impl Device {
    pub fn new(
        config: &DeviceConfig,
        conn: BoxMaskPacketConn,
        inbound: mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let secret = StaticSecret::from(config.secret_key);
        let public_key = PublicKey::from(&secret).to_bytes();
        let peers = config
            .peers
            .iter()
            .map(Peer::new)
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .map(Arc::new)
            .collect();
        let mut reserved = [0u8; 3];
        if config.reserved.len() == 3 {
            reserved.copy_from_slice(&config.reserved);
        }
        Ok(Arc::new(Self {
            secret,
            public_key,
            peers,
            conn,
            reserved,
            mtu: if config.mtu == 0 {
                1420
            } else {
                config.mtu as u32
            },
            inbound,
            closed: Mutex::new(false),
        }))
    }

    pub fn peers(&self) -> &[Arc<Peer>] {
        &self.peers
    }

    pub fn peer_for_ip(&self, ip: IpAddr) -> Option<Arc<Peer>> {
        self.peers
            .iter()
            .filter_map(|peer| peer.allows(ip).map(|bits| (bits, peer.clone())))
            .max_by_key(|(bits, _)| *bits)
            .map(|(_, peer)| peer)
    }

    pub fn peer_by_allowed(&self, ip: IpAddr) -> Option<Arc<Peer>> {
        self.peer_for_ip(ip)
    }

    fn header(&self, msg_type: u8) -> [u8; 4] {
        [
            msg_type,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
        ]
    }

    async fn send_raw(&self, peer: &Peer, packet: &[u8]) -> Result<()> {
        let endpoint = *peer.endpoint.lock().unwrap();
        let Some(endpoint) = endpoint else {
            return Err(Error::Message("wireguard: peer without endpoint".into()));
        };
        self.conn.send_to(packet, endpoint).await?;
        *peer.last_sent.lock().unwrap() = Instant::now();
        Ok(())
    }

    fn add_macs(&self, peer: &Peer, packet: &mut Vec<u8>) {
        let mac1 = blake2s_mac(&mac1_key(&peer.public_key), packet, 16);
        *peer.last_mac1.lock().unwrap() = Some(mac1.clone());
        packet.extend_from_slice(&mac1);
        let mac2 = match &*peer.cookie.lock().unwrap() {
            Some((cookie, at)) if at.elapsed() < Duration::from_secs(120) => {
                blake2s_mac(cookie, packet, 16)
            }
            _ => vec![0u8; 16],
        };
        packet.extend_from_slice(&mac2);
    }

    fn verify_mac1(&self, packet: &[u8]) -> bool {
        if packet.len() < 32 {
            return false;
        }
        let (body, macs) = packet.split_at(packet.len() - 32);
        let expected = blake2s_mac(&mac1_key(&self.public_key), body, 16);
        constant_time_eq(&expected, &macs[..16])
    }

    pub async fn initiate(self: &Arc<Self>, peer: &Arc<Peer>) -> Result<()> {
        let packet = {
            let mut pending = peer.pending.lock().unwrap();
            if let Some(existing) = pending.as_ref()
                && existing.sent_at.elapsed() < REKEY_TIMEOUT
            {
                return Ok(());
            }
            let ephemeral_secret = StaticSecret::from(rand_bytes_32());
            let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();
            let mut ck = hash(&[CONSTRUCTION]);
            let mut h = hash(&[&ck, IDENTIFIER]);
            h = hash(&[&h, &peer.public_key]);
            let mut packet = Vec::with_capacity(148);
            packet.extend_from_slice(&self.header(MSG_INITIATION));
            let local_index = loop {
                let index: u32 = rand::rng().random();
                if index != 0 {
                    break index;
                }
            };
            packet.extend_from_slice(&local_index.to_le_bytes());
            packet.extend_from_slice(&ephemeral_public);
            h = hash(&[&h, &ephemeral_public]);
            ck = kdf1(&ck, &ephemeral_public);
            let shared = dh(&ephemeral_secret, &peer.public_key)
                .ok_or_else(|| Error::Message("wireguard: bad peer public key".into()))?;
            let (next_ck, key) = kdf2(&ck, &shared);
            ck = next_ck;
            let encrypted_static = aead_seal(&key, 0, &self.public_key, &h);
            packet.extend_from_slice(&encrypted_static);
            h = hash(&[&h, &encrypted_static]);
            let shared = dh(&self.secret, &peer.public_key)
                .ok_or_else(|| Error::Message("wireguard: bad peer public key".into()))?;
            let (next_ck, key) = kdf2(&ck, &shared);
            ck = next_ck;
            let encrypted_timestamp = aead_seal(&key, 0, &tai64n_now(), &h);
            packet.extend_from_slice(&encrypted_timestamp);
            h = hash(&[&h, &encrypted_timestamp]);
            let attempts_started = pending
                .as_ref()
                .map(|p| p.attempts_started)
                .unwrap_or_else(Instant::now);
            *pending = Some(PendingHandshake {
                ephemeral_secret,
                hash: h,
                chaining: ck,
                local_index,
                sent_at: Instant::now(),
                attempts_started,
            });
            packet
        };
        let mut packet = packet;
        self.add_macs(peer, &mut packet);
        self.send_raw(peer, &packet).await
    }

    async fn handle_initiation(self: &Arc<Self>, packet: &[u8], source: SocketAddr) -> Result<()> {
        // type(4) sender(4) ephemeral(32) static(48) timestamp(28) mac1(16) mac2(16)
        if packet.len() != 148 || !self.verify_mac1(packet) {
            return Ok(());
        }
        let sender_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
        let ephemeral: [u8; 32] = packet[8..40].try_into().unwrap();
        let mut ck = hash(&[CONSTRUCTION]);
        let mut h = hash(&[&ck, IDENTIFIER]);
        h = hash(&[&h, &self.public_key]);
        h = hash(&[&h, &ephemeral]);
        ck = kdf1(&ck, &ephemeral);
        let Some(shared) = dh(&self.secret, &ephemeral) else {
            return Ok(());
        };
        let (next_ck, key) = kdf2(&ck, &shared);
        ck = next_ck;
        let Some(static_public) = aead_open(&key, 0, &packet[40..88], &h) else {
            return Ok(());
        };
        let static_public: [u8; 32] = static_public.try_into().unwrap();
        h = hash(&[&h, &packet[40..88]]);
        let Some(peer) = self
            .peers
            .iter()
            .find(|peer| peer.public_key == static_public)
            .cloned()
        else {
            return Ok(());
        };
        let Some(shared) = dh(&self.secret, &static_public) else {
            return Ok(());
        };
        let (next_ck, key) = kdf2(&ck, &shared);
        ck = next_ck;
        let Some(timestamp) = aead_open(&key, 0, &packet[88..116], &h) else {
            return Ok(());
        };
        let timestamp: [u8; 12] = timestamp.try_into().unwrap();
        {
            let mut last = peer.last_timestamp.lock().unwrap();
            if timestamp <= *last {
                return Ok(());
            }
            *last = timestamp;
        }
        h = hash(&[&h, &packet[88..116]]);
        *peer.endpoint.lock().unwrap() = Some(source);
        *peer.last_received.lock().unwrap() = Instant::now();

        // Response.
        let ephemeral_secret = StaticSecret::from(rand_bytes_32());
        let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();
        let local_index = loop {
            let index: u32 = rand::rng().random();
            if index != 0 {
                break index;
            }
        };
        let mut response = Vec::with_capacity(92);
        response.extend_from_slice(&self.header(MSG_RESPONSE));
        response.extend_from_slice(&local_index.to_le_bytes());
        response.extend_from_slice(&sender_index.to_le_bytes());
        response.extend_from_slice(&ephemeral_public);
        h = hash(&[&h, &ephemeral_public]);
        ck = kdf1(&ck, &ephemeral_public);
        let Some(shared) = dh(&ephemeral_secret, &ephemeral) else {
            return Ok(());
        };
        let (next_ck, _, key) = kdf3(&ck, &shared);
        ck = next_ck;
        let _ = key;
        let Some(shared) = dh(&ephemeral_secret, &static_public) else {
            return Ok(());
        };
        let (next_ck, _, _) = kdf3(&ck, &shared);
        ck = next_ck;
        let (next_ck, tau, key) = kdf3(&ck, &peer.preshared_key);
        ck = next_ck;
        h = hash(&[&h, &tau]);
        let encrypted_empty = aead_seal(&key, 0, &[], &h);
        response.extend_from_slice(&encrypted_empty);
        let (recv_key, send_key) = kdf2(&ck, &[]);
        {
            let mut session = peer.session.lock().unwrap();
            *session = Some(Session {
                send_key,
                recv_key,
                send_counter: 0,
                recv_window: ReplayWindow::new(),
                created: Instant::now(),
                is_initiator: false,
                local_index,
                remote_index: sender_index,
            });
        }
        self.add_macs(&peer, &mut response);
        self.send_raw(&peer, &response).await
    }

    async fn handle_response(self: &Arc<Self>, packet: &[u8], source: SocketAddr) -> Result<()> {
        // type(4) sender(4) receiver(4) ephemeral(32) empty(16) mac1 mac2
        if packet.len() != 92 || !self.verify_mac1(packet) {
            return Ok(());
        }
        let sender_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
        let receiver_index = u32::from_le_bytes(packet[8..12].try_into().unwrap());
        let ephemeral: [u8; 32] = packet[12..44].try_into().unwrap();
        let Some(peer) = self
            .peers
            .iter()
            .find(|peer| {
                peer.pending
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|pending| pending.local_index == receiver_index)
            })
            .cloned()
        else {
            return Ok(());
        };
        let pending = peer.pending.lock().unwrap().take();
        let Some(pending) = pending else {
            return Ok(());
        };
        let mut ck = pending.chaining;
        let mut h = pending.hash;
        h = hash(&[&h, &ephemeral]);
        ck = kdf1(&ck, &ephemeral);
        let Some(shared) = dh(&pending.ephemeral_secret, &ephemeral) else {
            return Ok(());
        };
        let (next_ck, _, _) = kdf3(&ck, &shared);
        ck = next_ck;
        let Some(shared) = dh(&self.secret, &ephemeral) else {
            return Ok(());
        };
        let (next_ck, _, _) = kdf3(&ck, &shared);
        ck = next_ck;
        let (next_ck, tau, key) = kdf3(&ck, &peer.preshared_key);
        ck = next_ck;
        h = hash(&[&h, &tau]);
        if aead_open(&key, 0, &packet[44..60], &h).is_none() {
            return Ok(());
        }
        let (send_key, recv_key) = kdf2(&ck, &[]);
        *peer.endpoint.lock().unwrap() = Some(source);
        *peer.last_received.lock().unwrap() = Instant::now();
        {
            let mut session = peer.session.lock().unwrap();
            *session = Some(Session {
                send_key,
                recv_key,
                send_counter: 0,
                recv_window: ReplayWindow::new(),
                created: Instant::now(),
                is_initiator: true,
                local_index: receiver_index,
                remote_index: sender_index,
            });
        }
        // Initiator sends keepalive to confirm.
        self.send_transport(&peer, &[]).await
    }

    fn handle_cookie(&self, packet: &[u8]) {
        // type(4) receiver(4) nonce(24) encrypted cookie(32)
        if packet.len() != 64 {
            return;
        }
        let receiver_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
        let Some(peer) = self.peers.iter().find(|peer| {
            peer.pending
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|pending| pending.local_index == receiver_index)
        }) else {
            return;
        };
        let key = hash(&[LABEL_COOKIE, &peer.public_key]);
        let mac1 = peer.last_mac1.lock().unwrap().clone().unwrap_or_default();
        let nonce: [u8; 24] = packet[8..32].try_into().unwrap();
        if let Ok(cookie) = XChaCha20Poly1305::new_from_slice(&key).unwrap().decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &packet[32..64],
                aad: &mac1,
            },
        ) && cookie.len() == 16
        {
            *peer.cookie.lock().unwrap() = Some((cookie.try_into().unwrap(), Instant::now()));
        }
    }

    async fn handle_transport(self: &Arc<Self>, packet: &[u8], source: SocketAddr) -> Result<()> {
        if packet.len() < 32 {
            return Ok(());
        }
        let receiver_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
        let Some(peer) = self
            .peers
            .iter()
            .find(|peer| {
                peer.session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|session| session.local_index == receiver_index)
            })
            .cloned()
        else {
            return Ok(());
        };
        let plaintext = {
            let mut session_guard = peer.session.lock().unwrap();
            let Some(session) = session_guard.as_mut() else {
                return Ok(());
            };
            if session.created.elapsed() > REJECT_AFTER_TIME {
                *session_guard = None;
                return Ok(());
            }
            let Some(mut plaintext) = aead_open(&session.recv_key, counter, &packet[16..], &[])
            else {
                return Ok(());
            };
            if !session.recv_window.check_and_mark(counter) {
                return Ok(());
            }
            // Strip padding: IP total length determines real size.
            if let Some(len) = ip_packet_len(&plaintext) {
                plaintext.truncate(len);
            } else if !plaintext.is_empty() {
                return Ok(());
            }
            plaintext
        };
        *peer.endpoint.lock().unwrap() = Some(source);
        *peer.last_received.lock().unwrap() = Instant::now();
        if plaintext.is_empty() {
            return Ok(());
        }
        let Some(src) = ip_packet_src(&plaintext) else {
            return Ok(());
        };
        if peer.allows(src).is_none() {
            return Ok(());
        }
        let _ = self.inbound.send(plaintext);
        Ok(())
    }

    pub async fn send_transport(
        self: &Arc<Self>,
        peer: &Arc<Peer>,
        ip_packet: &[u8],
    ) -> Result<()> {
        let packet = {
            let mut session_guard = peer.session.lock().unwrap();
            let expired = session_guard
                .as_ref()
                .is_some_and(|s| s.created.elapsed() > REJECT_AFTER_TIME);
            if expired {
                *session_guard = None;
            }
            session_guard.as_mut().map(|session| {
                let counter = session.send_counter;
                session.send_counter += 1;
                let mut padded = ip_packet.to_vec();
                let padded_len = padded.len().div_ceil(16) * 16;
                padded.resize(padded_len, 0);
                let ciphertext = aead_seal(&session.send_key, counter, &padded, &[]);
                let mut packet = Vec::with_capacity(16 + ciphertext.len());
                packet.extend_from_slice(&self.header(MSG_TRANSPORT));
                packet.extend_from_slice(&session.remote_index.to_le_bytes());
                packet.extend_from_slice(&counter.to_le_bytes());
                packet.extend_from_slice(&ciphertext);
                packet
            })
        };
        let Some(packet) = packet else {
            self.initiate(peer).await?;
            return Err(Error::Message("wireguard: handshake in progress".into()));
        };
        self.send_raw(peer, &packet).await
    }

    /// Route one outbound IP packet by allowed IPs.
    pub async fn send_ip(self: &Arc<Self>, ip_packet: &[u8]) -> Result<()> {
        let Some(dst) = ip_packet_dst(ip_packet) else {
            return Ok(());
        };
        let Some(peer) = self.peer_for_ip(dst) else {
            return Ok(());
        };
        match self.send_transport(&peer, ip_packet).await {
            Ok(()) => Ok(()),
            Err(_) => {
                // Queue-less like wireguard-go staged packets are
                // dropped here; TCP retransmits, handshake proceeds.
                Ok(())
            }
        }
    }

    pub fn has_session(&self, peer: &Peer) -> bool {
        peer.session
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|session| session.created.elapsed() <= REJECT_AFTER_TIME)
    }

    pub async fn ensure_session(self: &Arc<Self>, peer: &Arc<Peer>) -> Result<()> {
        if self.has_session(peer) {
            return Ok(());
        }
        self.initiate(peer).await?;
        let deadline = Instant::now() + REKEY_ATTEMPT_TIME;
        while Instant::now() < deadline {
            if self.has_session(peer) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            if peer
                .pending
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|pending| pending.sent_at.elapsed() >= REKEY_TIMEOUT)
            {
                self.initiate(peer).await?;
            }
        }
        Err(Error::Timeout)
    }

    pub fn spawn(self: &Arc<Self>) {
        let device = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if *device.closed.lock().unwrap() {
                    return;
                }
                match device.conn.recv_from(&mut buf).await {
                    Ok((n, source)) => {
                        let packet = buf[..n].to_vec();
                        if packet.is_empty() {
                            continue;
                        }
                        let result = match packet[0] {
                            MSG_INITIATION => device.handle_initiation(&packet, source).await,
                            MSG_RESPONSE => device.handle_response(&packet, source).await,
                            MSG_COOKIE => {
                                device.handle_cookie(&packet);
                                Ok(())
                            }
                            MSG_TRANSPORT => device.handle_transport(&packet, source).await,
                            _ => Ok(()),
                        };
                        let _ = result;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        // Timers: persistent keepalive, passive keepalive, rekey.
        let device = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if *device.closed.lock().unwrap() {
                    return;
                }
                for peer in &device.peers {
                    let has_session = device.has_session(peer);
                    if !has_session {
                        continue;
                    }
                    let session_age = peer
                        .session
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|s| (s.created.elapsed(), s.is_initiator));
                    if let Some((age, is_initiator)) = session_age
                        && is_initiator
                        && age > REKEY_AFTER_TIME
                    {
                        let _ = device.initiate(peer).await;
                        continue;
                    }
                    if let Some(keepalive) = peer.keepalive
                        && peer.last_sent.lock().unwrap().elapsed() >= keepalive
                    {
                        let _ = device.send_transport(peer, &[]).await;
                        continue;
                    }
                    // Passive keepalive: received data, nothing sent.
                    if peer.last_received.lock().unwrap().elapsed() < KEEPALIVE_TIMEOUT
                        && peer.last_sent.lock().unwrap().elapsed() >= KEEPALIVE_TIMEOUT
                    {
                        let _ = device.send_transport(peer, &[]).await;
                    }
                }
            }
        });
    }

    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
        self.conn.close();
    }
}

fn rand_bytes_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn ip_packet_len(packet: &[u8]) -> Option<usize> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            (len >= 20 && len <= packet.len()).then_some(len)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let len = 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize;
            (len <= packet.len()).then_some(len)
        }
        _ => None,
    }
}

pub fn ip_packet_src(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        _ => None,
    }
}

pub fn ip_packet_dst(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_mac_known_answer() {
        // RFC 7693 Appendix B: BLAKE2s-256("abc").
        let digest = blake2s_keyed(&[], b"abc", 32);
        assert_eq!(
            crate::common::hex::encode(digest),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        // Keyed 16-byte MAC differs from truncated unkeyed.
        let mac = blake2s_mac(&[1u8; 32], b"abc", 16);
        assert_eq!(mac.len(), 16);
    }

    #[test]
    fn replay_window_rejects_duplicates() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_mark(10));
        assert!(!window.check_and_mark(10));
        assert!(window.check_and_mark(12));
        assert!(window.check_and_mark(11));
        assert!(!window.check_and_mark(11));
        assert!(window.check_and_mark(5000));
        assert!(!window.check_and_mark(10));
    }
}
