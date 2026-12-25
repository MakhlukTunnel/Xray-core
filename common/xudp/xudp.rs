use crate::common::errors::{Error, Result};
use crate::common::net::{Address, Destination};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const XUDP_MAGIC: u16 = 0x5855;
pub const XUDP_MAX_PACKET_SIZE: usize = 65535;

pub fn write_address_port(buf: &mut Vec<u8>, addr: &Address, port: u16) {
    buf.extend_from_slice(&port.to_be_bytes());
    match addr {
        Address::Ipv4(v4) => {
            buf.push(1);
            buf.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            buf.extend_from_slice(&[2, d.len() as u8]);
            buf.extend_from_slice(d.as_bytes());
        }
        Address::Ipv6(v6) => {
            buf.push(3);
            buf.extend_from_slice(&v6.octets());
        }
    }
}

pub fn read_address_port(data: &[u8]) -> Result<(Address, u16, usize)> {
    if data.len() < 3 {
        return Err(Error::Protocol("short address buffer".into()));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    match data[2] {
        1 => {
            let ip: [u8; 4] = data
                .get(3..7)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| Error::Protocol("short IPv4 buffer".into()))?;
            Ok((Address::Ipv4(Ipv4Addr::from(ip)), port, 7))
        }
        2 => {
            let len = *data
                .get(3)
                .ok_or_else(|| Error::Protocol("short domain length byte".into()))?
                as usize;
            let raw = data
                .get(4..4 + len)
                .ok_or_else(|| Error::Protocol("short domain buffer".into()))?;
            let s = std::str::from_utf8(raw)
                .map_err(|e| Error::Protocol(format!("invalid domain: {}", e)))?;
            Ok((Address::Domain(s.to_string()), port, 4 + len))
        }
        3 => {
            let ip: [u8; 16] = data
                .get(3..19)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| Error::Protocol("short IPv6 buffer".into()))?;
            Ok((Address::Ipv6(Ipv6Addr::from(ip)), port, 19))
        }
        other => Err(Error::Protocol(format!(
            "unknown address family: {}",
            other
        ))),
    }
}

pub struct PacketWriter<W> {
    writer: W,
    dest: Destination,
    global_id: [u8; 8],
    is_first: bool,
    /// Reusable frame buffer (meta + payload in one write).
    frame: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    pub fn new(writer: W, dest: Destination, global_id: [u8; 8]) -> Self {
        Self {
            writer,
            dest,
            global_id,
            is_first: true,
            frame: Vec::new(),
        }
    }
    pub fn destination(&self) -> &Destination {
        &self.dest
    }
    pub async fn write_packet(&mut self, payload: &[u8], is_proxy_req: bool) -> Result<()> {
        // Destination clone only needed for the Keep path; the
        // first (New) packet reads self.dest directly. Avoid the
        // clone by passing None and letting Keep fall back below.
        if self.is_first {
            return self.write_packet_to(payload, None, is_proxy_req).await;
        }
        let dest = self.dest.clone();
        self.write_packet_to(payload, Some(&dest), is_proxy_req)
            .await
    }
    /// Go `PacketWriter.WriteMultiBuffer` for one buffer: the first
    /// packet is `New` with the writer destination and, for a user proxy
    /// request, the GlobalID; later packets are `Keep` carrying the
    /// per-packet destination when present. Empty packets and packets
    /// that cannot fit a Go `buf.Buffer` (`len+666 > buf.Size`) are
    /// skipped, exactly like Go.
    pub async fn write_packet_to(
        &mut self,
        payload: &[u8],
        packet_dest: Option<&Destination>,
        is_proxy_req: bool,
    ) -> Result<()> {
        if payload.is_empty() || payload.len() + 666 > 8192 {
            return Ok(());
        }
        let meta = &mut self.frame;
        meta.clear();
        meta.reserve(64 + payload.len());
        meta.extend_from_slice(&[0, 0, 0, 0]);
        if self.is_first {
            meta.extend_from_slice(&[1, 1, 2]); // New, Opt, UDP
            write_address_port(meta, &self.dest.address, self.dest.port);
            if is_proxy_req {
                meta.extend_from_slice(&self.global_id);
            }
            self.is_first = false;
        } else {
            meta.extend_from_slice(&[2, 1]); // Keep, Opt
            if let Some(dest) = packet_dest {
                meta.push(2); // UDP
                write_address_port(meta, &dest.address, dest.port);
            }
        }
        let meta_len = (meta.len() - 2) as u16;
        meta[0..2].copy_from_slice(&meta_len.to_be_bytes());
        meta.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        meta.extend_from_slice(payload);
        self.writer
            .write_all(&self.frame)
            .await
            .map_err(Error::Io)?;
        self.writer.flush().await.map_err(Error::Io)?;
        Ok(())
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        self.writer.shutdown().await.map_err(Error::Io)
    }
}

pub struct PacketReader<R> {
    reader: R,
    /// Reusable meta buffer.
    meta: Vec<u8>,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            meta: Vec::new(),
        }
    }
    /// Go `PacketReader.ReadMultiBuffer`: `Keep` frames yield their
    /// payload (with the per-packet destination when the UDP flag is
    /// set), `End` frames are discarded, anything else is EOF. Frames
    /// without the data option or with a zero payload length are
    /// skipped.
    pub async fn read_packet(&mut self) -> Result<(Destination, Vec<u8>)> {
        loop {
            let mut len_buf = [0u8; 2];
            self.reader
                .read_exact(&mut len_buf)
                .await
                .map_err(Error::Io)?;
            let meta_len = u16::from_be_bytes(len_buf) as usize;
            if meta_len < 4 {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )));
            }
            self.meta.clear();
            self.meta.resize(meta_len, 0);
            self.reader
                .read_exact(&mut self.meta)
                .await
                .map_err(Error::Io)?;
            let meta = &self.meta;
            let mut dest = Destination::udp(Address::Ipv4(Ipv4Addr::UNSPECIFIED), 0);
            let discard = match meta[2] {
                2 => {
                    // Keep; MUST check the flag first (Go).
                    if meta_len > 4 && meta[4] == 2 {
                        let (addr, port, _) = read_address_port(&meta[5..])?;
                        dest = Destination::udp(addr, port);
                    }
                    false
                }
                4 => true, // End
                _ => {
                    return Err(Error::Io(std::io::Error::from(
                        std::io::ErrorKind::UnexpectedEof,
                    )));
                }
            };
            if meta[3] == 1 {
                self.reader
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(Error::Io)?;
                let length = u16::from_be_bytes(len_buf) as usize;
                if length > 0 {
                    let mut payload = Vec::with_capacity(length);
                    (&mut self.reader)
                        .take(length as u64)
                        .read_to_end(&mut payload)
                        .await
                        .map_err(Error::Io)?;
                    if payload.len() != length {
                        return Err(Error::Io(std::io::Error::from(
                            std::io::ErrorKind::UnexpectedEof,
                        )));
                    }
                    if !discard {
                        return Ok((dest, payload));
                    }
                }
            }
        }
    }
}

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, RwLock};

/// Go `xudp.Show` (`xray.xudp.show`).
static SHOW: AtomicBool = AtomicBool::new(false);
/// Go `xudp.baseKey` (`xray.xudp.basekey`).
static BASE_KEY: RwLock<Option<[u8; 32]>> = RwLock::new(None);

pub(crate) fn initialize_env_settings() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        crate::common::platform::register_env_reload(reload_env_settings);
    });
}

/// Go `reloadEnvSettings`: refresh `Show`, then either keep/generate the
/// random base key (empty value) or require a 32-byte raw-url-base64
/// key. An invalid configured key is an error, never a silent random
/// fallback.
pub fn reload_env_settings() -> Result<()> {
    use crate::common::platform::{EnvFlag, XUDP_BASE_KEY, XUDP_LOG};
    SHOW.store(
        EnvFlag::new(XUDP_LOG).get_value(String::new).to_lowercase() == "true",
        Ordering::SeqCst,
    );
    let raw = EnvFlag::new(XUDP_BASE_KEY).get_value(String::new);
    if raw.is_empty() {
        ensure_base_key();
        return Ok(());
    }
    let key = decode_raw_url_base64(&raw);
    if key.len() != 32 {
        return Err(Error::Message(format!(
            "{XUDP_BASE_KEY}: invalid value (BaseKey must be 32 bytes): {raw} len {}",
            key.len()
        )));
    }
    *BASE_KEY.write().unwrap_or_else(|e| e.into_inner()) =
        Some(key.try_into().expect("32 bytes checked"));
    Ok(())
}

/// Go `base64.RawURLEncoding.DecodeString` with the error ignored, as
/// in `reloadEnvSettings`: bytes decoded before the first invalid
/// character are kept, so the reported length matches Go.
pub(crate) fn decode_raw_url_base64(raw: &str) -> Vec<u8> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let mut acc = 0u32;
        for &byte in chunk {
            let Some(v) = value(byte) else {
                return out;
            };
            acc = (acc << 6) | v;
        }
        out.extend_from_slice(&acc.to_be_bytes()[1..]);
    }
    let rest = chunks.remainder();
    if rest.len() >= 2 {
        let mut acc = 0u32;
        for &byte in rest {
            let Some(v) = value(byte) else {
                return out;
            };
            acc = (acc << 6) | v;
        }
        // Raw encoding: 2 chars carry 1 byte, 3 chars carry 2 bytes.
        acc <<= 6 * (4 - rest.len());
        out.extend_from_slice(&acc.to_be_bytes()[1..rest.len()]);
    }
    out
}

fn ensure_base_key() -> [u8; 32] {
    if let Some(key) = *BASE_KEY.read().unwrap_or_else(|e| e.into_inner()) {
        return key;
    }
    let mut key = [0u8; 32];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut key);
    let mut guard = BASE_KEY.write().unwrap_or_else(|e| e.into_inner());
    *guard.get_or_insert(key)
}

/// Go `xudp.GetGlobalID` derivation for one source: blake3 keyed hash
/// with an 8-byte output over `inbound.Source.String()`, which is
/// `udp:<ip>:<port>` (`udp:[<ip6>]:<port>` for IPv6).
pub fn generate_global_id(src: &SocketAddr, base_key: &[u8; 32]) -> [u8; 8] {
    let mut out = [0u8; 8];
    crate::common::crypto::blake3::keyed_hash(base_key, format!("udp:{src}").as_bytes(), &mut out);
    out
}

/// Go `xudp.GetGlobalID`: only UDP inbounds that identify a stable
/// client endpoint (dokodemo-door, socks, shadowsocks, tun) get a
/// non-zero association ID. With `xray.xudp.show=true` the source and
/// ID are logged exactly like Go.
pub fn get_global_id(inbound_name: Option<&str>, source: Option<SocketAddr>) -> [u8; 8] {
    let (Some(name), Some(source)) = (inbound_name, source) else {
        return [0; 8];
    };
    if !matches!(name, "dokodemo-door" | "socks" | "shadowsocks" | "tun") {
        return [0; 8];
    }
    initialize_env_settings();
    let global_id = generate_global_id(&source, &ensure_base_key());
    if SHOW.load(Ordering::SeqCst) {
        crate::common::errors::log_info_fmt(format_args!(
            "XUDP inbound.Source.String(): udp:{source}\tglobalID: [{}]\n",
            global_id
                .iter()
                .map(|byte| byte.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    global_id
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpPacket {
    pub destination: Destination,
    pub payload: Vec<u8>,
}

impl XudpPacket {
    pub fn new(destination: Destination, payload: Vec<u8>) -> Self {
        Self {
            destination,
            payload,
        }
    }
    pub async fn encode<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(32 + self.payload.len());
        buf.extend_from_slice(&self.destination.port.to_be_bytes());
        match &self.destination.address {
            Address::Ipv4(v4) => {
                buf.push(1);
                buf.extend_from_slice(&v4.octets());
            }
            Address::Domain(d) => {
                buf.extend_from_slice(&[2, d.len() as u8]);
                buf.extend_from_slice(d.as_bytes());
            }
            Address::Ipv6(v6) => {
                buf.push(3);
                buf.extend_from_slice(&v6.octets());
            }
        }
        buf.extend_from_slice(&self.payload);
        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }
    pub async fn decode<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let port = reader.read_u16().await?;
        let address =
            match reader.read_u8().await? {
                1 => {
                    let mut ip = [0u8; 4];
                    reader.read_exact(&mut ip).await?;
                    Address::Ipv4(Ipv4Addr::from(ip))
                }
                2 => {
                    let mut dom = vec![0u8; reader.read_u8().await? as usize];
                    reader.read_exact(&mut dom).await?;
                    Address::Domain(String::from_utf8(dom).map_err(|e| {
                        Error::Protocol(format!("Invalid UTF-8 domain in XUDP: {}", e))
                    })?)
                }
                3 => {
                    let mut ip = [0u8; 16];
                    reader.read_exact(&mut ip).await?;
                    Address::Ipv6(Ipv6Addr::from(ip))
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "Invalid XUDP address type: {}",
                        other
                    )));
                }
            };
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).await?;
        Ok(Self {
            destination: Destination::udp(address, port),
            payload,
        })
    }
}
