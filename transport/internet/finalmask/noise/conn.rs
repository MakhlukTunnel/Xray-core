//! Port of Go `transport/internet/finalmask/noise/conn.go`: before
//! the first payload to a peer (and again after the reset interval)
//! the configured noise packets go out first, each followed by its
//! delay. Reads pass through untouched.
use super::config_pb::{Config, Item, Segment, SegmentKind};
use super::script::{ScriptEngine, ScriptPacket};
use crate::common::{
    crypto::{rand_between, rand_bytes_between},
    errors::Result,
};
use rand::RngCore;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, sync::Mutex};

const ASCII_LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

#[derive(Default)]
struct State {
    peers: HashMap<String, Instant>,
    noise: Vec<ScriptPacket>,
}

/// The raw packet conn noise wraps, mirroring Go net.PacketConn;
/// tests substitute a recording fake like Go fakePacketConn.
#[async_trait::async_trait]
pub trait PacketSink: Send + Sync {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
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

pub struct NoiseConn {
    sink: Arc<dyn PacketSink>,
    config: Arc<Config>,
    script: Option<Arc<ScriptEngine>>,
    state: Mutex<State>,
    counter: AtomicU32,
}

pub fn new_conn_client(config: Arc<Config>, raw: Arc<UdpSocket>) -> Result<NoiseConn> {
    new_conn_client_with_sink(config, raw)
}

pub fn new_conn_client_with_sink(
    config: Arc<Config>,
    sink: Arc<dyn PacketSink>,
) -> Result<NoiseConn> {
    let script = if config.script.is_empty() {
        None
    } else {
        Some(config.engine().map_err(|e| {
            e.context(format!(
                "failed to initialize the noise script {}",
                config.script
            ))
        })?)
    };
    Ok(NoiseConn {
        sink,
        config,
        script,
        state: Mutex::new(State::default()),
        counter: AtomicU32::new(0),
    })
}

pub fn new_conn_server(config: Arc<Config>, raw: Arc<UdpSocket>) -> Result<NoiseConn> {
    new_conn_client(config, raw)
}

impl NoiseConn {
    #[cfg(test)]
    pub fn config_items(&self) -> Vec<Item> {
        self.config.items.clone()
    }

    pub fn build_packet(&self, item: &Item) -> Vec<u8> {
        if item.segments.is_empty() {
            if item.rand_max > 0 {
                let mut buf = vec![0u8; rand_between(item.rand_min, item.rand_max).max(0) as usize];
                rand_bytes_between(
                    &mut buf,
                    item.rand_range_min as u8,
                    item.rand_range_max as u8,
                );
                return buf;
            }
            return item.packet.clone();
        }
        let mut out = Vec::new();
        for seg in &item.segments {
            out.extend_from_slice(&self.build_segment(seg));
        }
        out
    }

    pub fn build_segment(&self, seg: &Segment) -> Vec<u8> {
        match SegmentKind::try_from(seg.kind) {
            Ok(SegmentKind::Bytes) => seg.bytes.clone(),
            Ok(SegmentKind::Timestamp) => {
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                secs.to_be_bytes().to_vec()
            }
            Ok(SegmentKind::Counter) => self
                .counter
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
            Ok(SegmentKind::Nonce) => {
                let mut b = vec![0u8; 8];
                rand::thread_rng().fill_bytes(&mut b);
                b
            }
            Ok(kind) => {
                let size = rand_between(seg.min_size, seg.max_size + 1);
                if size <= 0 {
                    return Vec::new();
                }
                let mut buf = vec![0u8; size as usize];
                rand::thread_rng().fill_bytes(&mut buf);
                match kind {
                    SegmentKind::RandomAscii => {
                        for b in &mut buf {
                            *b = ASCII_LETTERS[*b as usize % ASCII_LETTERS.len()];
                        }
                    }
                    SegmentKind::RandomDigit => {
                        for b in &mut buf {
                            *b = b'0' + *b % 10;
                        }
                    }
                    _ => {}
                }
                buf
            }
            // Unknown kinds fall into Go's default random branch.
            Err(_) => {
                let size = rand_between(seg.min_size, seg.max_size + 1);
                if size <= 0 {
                    return Vec::new();
                }
                let mut buf = vec![0u8; size as usize];
                rand::thread_rng().fill_bytes(&mut buf);
                buf
            }
        }
    }

    async fn send_noise(&self, state: &mut State, addr: SocketAddr) {
        if let Some(script) = &self.script {
            let into = std::mem::take(&mut state.noise);
            match script.packets(&addr.to_string(), into) {
                Ok(packets) => {
                    for packet in &packets {
                        let _ = self.sink.send_to(&packet.packet, addr).await;
                        tokio::time::sleep(packet.delay).await;
                    }
                    state.noise = packets;
                }
                Err(e) => {
                    crate::common::errors::log_warning_inner(
                        &e,
                        "the noise script produced no packets",
                    );
                }
            }
            return;
        }
        for item in &self.config.items {
            let _ = self.sink.send_to(&self.build_packet(item), addr).await;
            let delay = rand_between(item.delay_min, item.delay_max).max(0) as u64;
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    pub async fn write_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        // Go holds the mutex across noise, delays and the payload.
        let mut state = self.state.lock().await;
        let key = addr.to_string();
        let due = match state.peers.get(&key) {
            None => true,
            Some(t) => self.config.reset_max > 0 && Instant::now() > *t,
        };
        if due {
            self.send_noise(&mut state, addr).await;
        }
        let reset = rand_between(self.config.reset_min, self.config.reset_max);
        state.peers.insert(
            key,
            Instant::now() + Duration::from_secs(reset.max(0) as u64),
        );
        Ok(self.sink.send_to(payload, addr).await?)
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok(self.sink.recv_from(buf).await?)
    }
}
