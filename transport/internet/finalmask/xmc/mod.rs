//! XMC finalmask: Minecraft login/configuration-state tunnel
//! (Go transport/internet/finalmask/xmc, v26.12.22).
//!
//! Wire summary: handshake + Login Start, RSA-1024 PKCS#1 v1.5
//! encryption request/response (legacy mode appends the password to
//! the verify token and pins the password-derived public key;
//! Yggdrasil mode joins the session server instead), optional Set
//! Compression framing, Login Finished/Acknowledged, startup padding
//! turns as custom-payload frames on the padding channel, then a
//! 50 ms tick stream of custom payloads on the data channel plus a
//! 1-byte padding frame per tick. Server also answers status and
//! pre-1.7 legacy pings like vanilla.

use crate::common::crypto::hash::Sha1;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination};
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use rand::{Rng, RngExt};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::Read as _;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, mpsc};

pub const MAX_LEGACY_PASSWORD_LENGTH: usize = 128 - 11 - 4;
pub const DEFAULT_DATA_CHANNEL: &str = "xmc:data";
pub const DEFAULT_PADDING_CHANNEL: &str = "xmc:pad";
const MAX_CHANNEL_ID_LENGTH: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PACKET_DATA: usize = 1024 * 1024;
const MAX_TICK_DATA: usize = 24 * 1024;
const MAX_QUEUED_DATA: usize = 4 * 1024 * 1024;
const TICK: Duration = Duration::from_millis(50);
const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Padding {
    pub length_min: i64,
    pub length_max: i64,
    /// 1 = client-to-server, 2 = server-to-client.
    pub direction: i32,
    pub delay_min: i64,
    pub delay_max: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct YggdrasilAllow {
    pub uuid: [u8; 16],
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Yggdrasil {
    pub api: String,
    pub username: String,
    pub password: String,
    pub player: String,
    pub allow: Vec<YggdrasilAllow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub hostname: String,
    pub profiles: Vec<Profile>,
    pub password: String,
    pub paddings: Vec<Padding>,
    pub no_padding: bool,
    pub data_channel: String,
    pub padding_channel: String,
    pub protocol_version: u32,
    pub rsa_private_key: Vec<u8>,
    pub rsa_public_key: Vec<u8>,
    pub yggdrasil: Option<Yggdrasil>,
}

impl Config {
    pub fn channel_ids(&self) -> Result<(String, String)> {
        let data = if self.data_channel.is_empty() {
            DEFAULT_DATA_CHANNEL.to_string()
        } else {
            self.data_channel.clone()
        };
        let padding = if self.padding_channel.is_empty() {
            DEFAULT_PADDING_CHANNEL.to_string()
        } else {
            self.padding_channel.clone()
        };
        validate_channel_id(&data).map_err(|e| msg(format!("data channel: {e}")))?;
        validate_channel_id(&padding).map_err(|e| msg(format!("padding channel: {e}")))?;
        if data == padding {
            return Err(msg(format!(
                "data and padding channels must differ: {data:?}"
            )));
        }
        Ok((data, padding))
    }

    pub fn validate_padding(&self) -> Result<()> {
        if self.no_padding {
            if !self.paddings.is_empty() {
                return Err(msg("padding is disabled and configured at the same time"));
            }
            return Ok(());
        }
        schedule_from_config(&self.paddings).map(|_| ())
    }

    fn schedule(&self, is_client: bool) -> Result<Vec<Turn>> {
        if self.no_padding {
            if !self.paddings.is_empty() {
                return Err(msg("padding is disabled and configured at the same time"));
            }
            return Ok(Vec::new());
        }
        if !self.paddings.is_empty() {
            return schedule_from_config(&self.paddings);
        }
        Ok(preset_schedule(is_client))
    }

    fn game_version(&self) -> Result<Version> {
        validate_protocol_version(self.protocol_version)?;
        if self.protocol_version == 0 {
            return Ok(*VERSIONS.last().unwrap());
        }
        Ok(version_by_number(self.protocol_version as i32).unwrap())
    }
}

pub fn validate_channel_id(id: &str) -> Result<()> {
    if id.is_empty() {
        return Err(msg("empty channel id"));
    }
    if id.len() > MAX_CHANNEL_ID_LENGTH {
        return Err(msg(format!(
            "channel id {id:?} is longer than {MAX_CHANNEL_ID_LENGTH} bytes"
        )));
    }
    let Some((namespace, path)) = id.split_once(':') else {
        return Err(msg(format!("channel id {id:?} is not namespace:path")));
    };
    if path.contains(':') {
        return Err(msg(format!("channel id {id:?} is not namespace:path")));
    }
    if namespace.is_empty()
        || namespace == ".."
        || !namespace.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
    {
        return Err(msg(format!(
            "channel id {id:?} has an invalid namespace: only a-z, 0-9, '_', '.' and '-' are allowed, and it cannot be \"..\""
        )));
    }
    if namespace == "minecraft" {
        return Err(msg(format!(
            "channel id {id:?} uses the vanilla \"minecraft\" namespace; vanilla custom payload ids belong to the game"
        )));
    }
    if path.is_empty()
        || !path.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(msg(format!(
            "channel id {id:?} has an invalid path: only a-z, 0-9, '_', '-', '.' and '/' are allowed"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    number: i32,
    name: &'static str,
    session_id: bool,
}

const VERSIONS: &[Version] = &[
    Version {
        number: 767,
        name: "1.21.1",
        session_id: false,
    },
    Version {
        number: 768,
        name: "1.21.3",
        session_id: false,
    },
    Version {
        number: 769,
        name: "1.21.4",
        session_id: false,
    },
    Version {
        number: 770,
        name: "1.21.5",
        session_id: false,
    },
    Version {
        number: 771,
        name: "1.21.6",
        session_id: false,
    },
    Version {
        number: 772,
        name: "1.21.8",
        session_id: false,
    },
    Version {
        number: 773,
        name: "1.21.9",
        session_id: false,
    },
    Version {
        number: 774,
        name: "1.21.11",
        session_id: false,
    },
    Version {
        number: 775,
        name: "26.1",
        session_id: false,
    },
    Version {
        number: 776,
        name: "26.2",
        session_id: true,
    },
    Version {
        number: 777,
        name: "26.3",
        session_id: true,
    },
];

fn version_by_number(number: i32) -> Option<Version> {
    VERSIONS.iter().find(|v| v.number == number).copied()
}

pub fn validate_protocol_version(number: u32) -> Result<()> {
    if number == 0 || version_by_number(number as i32).is_some() {
        return Ok(());
    }
    Err(msg(format!(
        "unsupported protocol version {number} (supported: 767 (1.21.1) to 777 (26.3))"
    )))
}

fn msg(s: impl Into<String>) -> Error {
    Error::Message(s.into())
}

// Packet ids shared by protocol rows 767..=777 (Go protocol_table.go).
mod ids {
    pub const HANDSHAKE: i32 = 0;
    pub const STATUS_REQUEST: i32 = 0;
    pub const STATUS_PING: i32 = 1;
    pub const STATUS_RESPONSE: i32 = 0;
    pub const STATUS_PONG: i32 = 1;
    // Login serverbound.
    pub const LOGIN_START: i32 = 0;
    pub const KEY: i32 = 1;
    pub const CUSTOM_QUERY_ANSWER: i32 = 2;
    pub const LOGIN_ACK: i32 = 3;
    pub const LOGIN_COOKIE_RESPONSE: i32 = 4;
    // Login clientbound.
    pub const LOGIN_DISCONNECT: i32 = 0;
    pub const HELLO: i32 = 1;
    pub const LOGIN_FINISHED: i32 = 2;
    pub const LOGIN_COMPRESSION: i32 = 3;
    pub const CUSTOM_QUERY: i32 = 4;
    pub const LOGIN_COOKIE_REQUEST: i32 = 5;
    // Configuration serverbound.
    pub const CFG_COOKIE_RESPONSE: i32 = 1;
    pub const CFG_CUSTOM_PAYLOAD_SB: i32 = 2;
    pub const CFG_KEEP_ALIVE_SB: i32 = 4;
    pub const CFG_PONG: i32 = 5;
    // Configuration clientbound.
    pub const CFG_COOKIE_REQUEST: i32 = 0;
    pub const CFG_CUSTOM_PAYLOAD_CB: i32 = 1;
    pub const CFG_DISCONNECT: i32 = 2;
    pub const CFG_KEEP_ALIVE_CB: i32 = 4;
    pub const CFG_PING: i32 = 5;
}

// ---------- wire encoding helpers ----------

fn push_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = value as u32;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn varint_size(value: i32) -> usize {
    let mut v = value as u32;
    let mut size = 0;
    loop {
        size += 1;
        v >>= 7;
        if v == 0 {
            return size;
        }
    }
}

fn push_string(out: &mut Vec<u8>, s: &str) {
    push_varint(out, s.len() as i32);
    out.extend_from_slice(s.as_bytes());
}

fn push_bytes_field(out: &mut Vec<u8>, b: &[u8]) {
    push_varint(out, b.len() as i32);
    out.extend_from_slice(b);
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(msg("read packet field: unexpected EOF"));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn varint(&mut self) -> Result<i32> {
        let mut value: i32 = 0;
        for index in 0..5 {
            let b = *self.take(1)?.first().unwrap();
            if index == 4 && b & 0xf0 != 0 {
                return Err(msg("read varint: too large"));
            }
            value |= ((b & 0x7f) as i32) << (7 * index);
            if b & 0x80 == 0 {
                if index + 1 != varint_size(value) {
                    return Err(msg("read varint: non-canonical encoding"));
                }
                return Ok(value);
            }
        }
        Err(msg("read varint: too large"))
    }
    fn string(&mut self) -> Result<String> {
        let len = self.varint()?;
        if !(0..=4096).contains(&len) {
            return Err(msg(format!("read string: bad length: {len}")));
        }
        let bytes = self.take(len as usize)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
    fn bytes_field(&mut self) -> Result<Vec<u8>> {
        let len = self.varint()?;
        if !(0..1024).contains(&len) {
            return Err(msg(format!("read bytes: invalid size: {len}")));
        }
        Ok(self.take(len as usize)?.to_vec())
    }
    fn boolean(&mut self) -> Result<bool> {
        let b = self.take(1)?[0];
        if b > 1 {
            return Err(msg(format!("read boolean: invalid value: {b}")));
        }
        Ok(b == 1)
    }
    fn uuid(&mut self) -> Result<[u8; 16]> {
        let mut id = [0u8; 16];
        id.copy_from_slice(self.take(16)?);
        Ok(id)
    }
    fn u16be(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn i32be(&mut self) -> Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i64be(&mut self) -> Result<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes(b.try_into().unwrap()))
    }
}

#[derive(Debug, Clone)]
struct Packet {
    id: i32,
    data: Vec<u8>,
}

fn decode_packet_body(body: &[u8]) -> Result<Packet> {
    if body.is_empty() || body.len() > MAX_PACKET_DATA + 5 {
        return Err(msg(format!("read packet: bad length: {}", body.len())));
    }
    let mut cur = Cursor::new(body);
    let id = cur
        .varint()
        .map_err(|e| msg(format!("read packet ID: {e}")))?;
    if cur.remaining() > MAX_PACKET_DATA {
        return Err(msg(format!("read packet: bad length: {}", cur.remaining())));
    }
    Ok(Packet {
        id,
        data: body[cur.pos..].to_vec(),
    })
}

fn packet_body(id: i32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(varint_size(id) + data.len());
    push_varint(&mut body, id);
    body.extend_from_slice(data);
    body
}

// ---------- CFB8 stream cipher ----------

struct Cfb8 {
    cipher: aes::Aes128,
    iv: [u8; 16],
    decrypt: bool,
}

impl Cfb8 {
    fn new(secret: &[u8], decrypt: bool) -> Self {
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&secret[..16]);
        Self {
            cipher: aes::Aes128::new_from_slice(&secret[..16]).unwrap(),
            iv,
            decrypt,
        }
    }
    fn process(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let mut block = aes::Block::try_from(&self.iv[..]).unwrap();
            self.cipher.encrypt_block(&mut block);
            let input = *byte;
            *byte ^= block[0];
            let ciphertext = if self.decrypt { input } else { *byte };
            self.iv.copy_within(1.., 0);
            self.iv[15] = ciphertext;
        }
    }
}

// ---------- connection halves ----------

struct ReadSide {
    half: ReadHalf<BoxStream>,
    inbox: VecDeque<u8>,
    dec: Option<Cfb8>,
    compression: bool,
}

struct WriteSide {
    half: WriteHalf<BoxStream>,
    enc: Option<Cfb8>,
    compression: bool,
}

impl ReadSide {
    async fn fill_some(&mut self) -> Result<usize> {
        let mut buf = vec![0u8; 32 * 1024];
        let n = self.half.read(&mut buf).await.map_err(io_err)?;
        if n == 0 {
            return Ok(0);
        }
        buf.truncate(n);
        if let Some(dec) = &mut self.dec {
            dec.process(&mut buf);
        }
        self.inbox.extend(buf);
        Ok(n)
    }
    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.inbox.len() < n {
            if self.fill_some().await? == 0 {
                return Err(msg("unexpected EOF"));
            }
        }
        Ok(self.inbox.drain(..n).collect())
    }
    async fn read_byte(&mut self) -> Result<u8> {
        Ok(self.read_exact(1).await?[0])
    }
    async fn read_varint(&mut self) -> Result<(i32, usize)> {
        let mut value: i32 = 0;
        for index in 0..5 {
            let b = self.read_byte().await?;
            if index == 4 && b & 0xf0 != 0 {
                return Err(msg("read varint: too large"));
            }
            value |= ((b & 0x7f) as i32) << (7 * index);
            if b & 0x80 == 0 {
                if index + 1 != varint_size(value) {
                    return Err(msg("read varint: non-canonical encoding"));
                }
                return Ok((value, index + 1));
            }
        }
        Err(msg("read varint: too large"))
    }
    async fn read_packet(&mut self) -> Result<Packet> {
        if self.compression {
            let (packet_len, _) = self
                .read_varint()
                .await
                .map_err(|e| msg(format!("read compressed packet length: {e}")))?;
            if packet_len < 1 || packet_len as usize > (1 << 21) - 1 {
                return Err(msg(format!(
                    "read compressed packet: bad length: {packet_len}"
                )));
            }
            let payload = self.read_exact(packet_len as usize).await?;
            let mut cur = Cursor::new(&payload);
            let data_len = cur
                .varint()
                .map_err(|e| msg(format!("read compressed data length: {e}")))?;
            if data_len < 0 || data_len as usize > (1 << 23) {
                return Err(msg(format!(
                    "read compressed packet: bad uncompressed length: {data_len}"
                )));
            }
            let rest = &payload[cur.pos..];
            let body = if data_len > 0 {
                let mut decoder = flate2::read::ZlibDecoder::new(rest);
                let mut out = vec![0u8; data_len as usize];
                decoder
                    .read_exact(&mut out)
                    .map_err(|e| msg(format!("decompress packet: {e}")))?;
                out
            } else {
                rest.to_vec()
            };
            if body.is_empty() {
                return Err(msg("read compressed packet: empty body"));
            }
            return decode_packet_body(&body);
        }
        let (frame_len, _) = self
            .read_varint()
            .await
            .map_err(|e| msg(format!("read packet length: {e}")))?;
        if frame_len < 1 || frame_len as usize > MAX_PACKET_DATA + 5 {
            return Err(msg(format!("read packet: bad length: {frame_len}")));
        }
        let body = self.read_exact(frame_len as usize).await?;
        decode_packet_body(&body)
    }
}

impl WriteSide {
    async fn write_plain(&mut self, bytes: &[u8]) -> Result<()> {
        let mut buf = bytes.to_vec();
        if let Some(enc) = &mut self.enc {
            enc.process(&mut buf);
        }
        self.half.write_all(&buf).await.map_err(io_err)?;
        self.half.flush().await.map_err(io_err)
    }
    /// Returns the plain (pre-compression) frame length, like Go
    /// writePacketWithLength.
    async fn write_packet(&mut self, id: i32, data: &[u8]) -> Result<usize> {
        if data.len() > MAX_PACKET_DATA {
            return Err(msg(format!("write packet: bad length: {}", data.len())));
        }
        let body = packet_body(id, data);
        let plain_len = varint_size(body.len() as i32) + body.len();
        let frame = if self.compression {
            let mut f = Vec::with_capacity(body.len() + 4);
            push_varint(&mut f, (1 + body.len()) as i32);
            f.push(0);
            f.extend_from_slice(&body);
            f
        } else {
            let mut f = Vec::with_capacity(plain_len);
            push_varint(&mut f, body.len() as i32);
            f.extend_from_slice(&body);
            f
        };
        self.write_plain(&frame).await?;
        Ok(plain_len)
    }
    async fn write_custom_payload(
        &mut self,
        id: i32,
        channel: &str,
        payload: &[u8],
    ) -> Result<usize> {
        let mut data = Vec::with_capacity(channel.len() + 2 + payload.len());
        push_string(&mut data, channel);
        data.extend_from_slice(payload);
        self.write_packet(id, &data).await
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Message(e.to_string())
}

fn split_conn(conn: BoxStream) -> (ReadSide, WriteSide) {
    let (read, write) = tokio::io::split(conn);
    (
        ReadSide {
            half: read,
            inbox: VecDeque::new(),
            dec: None,
            compression: false,
        },
        WriteSide {
            half: write,
            enc: None,
            compression: false,
        },
    )
}

// ---------- padding ----------

const MAX_PADDING_CHUNK: usize = 48 * 1024;
const MAX_PADDING_TURN: usize = 8 * 1024 * 1024;
const MAX_PADDING_TURNS: usize = 256;
const MAX_PADDING_TOTAL: i64 = 64 << 20;
const MAX_PADDING_FRAME_DATA: usize = 32767;

#[derive(Debug, Clone, Copy, Default)]
struct DelayRange {
    min: Duration,
    max: Duration,
}

impl DelayRange {
    fn ms(min: u64, max: u64) -> Self {
        Self {
            min: Duration::from_millis(min),
            max: Duration::from_millis(max),
        }
    }
    fn sample(&self) -> Duration {
        if self.min >= self.max {
            return self.min;
        }
        let span = (self.max - self.min).as_nanos() as u64;
        self.min + Duration::from_nanos(rand::rng().random_range(0..=span))
    }
}

#[derive(Debug, Clone, Default)]
struct Variant {
    chunks: Vec<usize>,
    delays: Vec<DelayRange>,
}

impl Variant {
    fn len(&self) -> usize {
        self.chunks.iter().sum()
    }
}

#[derive(Debug, Clone, Default)]
struct Turn {
    /// 1 = client-to-server, 2 = server-to-client.
    direction: u8,
    min_length: usize,
    max_length: usize,
    delay: DelayRange,
    variants: Vec<Variant>,
    start_delay: DelayRange,
    chunk_delay: DelayRange,
    write_chunk_min: usize,
    write_chunk_length: usize,
    send_range: Option<(usize, usize)>,
}

fn schedule_from_config(paddings: &[Padding]) -> Result<Vec<Turn>> {
    if paddings.is_empty() {
        return Ok(Vec::new());
    }
    if paddings.len() > MAX_PADDING_TURNS {
        return Err(msg(format!(
            "too many padding turns: {} (at most {MAX_PADDING_TURNS})",
            paddings.len()
        )));
    }
    let mut total_length: i64 = 0;
    let mut total_delay_ms: i64 = 0;
    let mut schedule = Vec::with_capacity(paddings.len());
    for (i, turn) in paddings.iter().enumerate() {
        if turn.length_min < 1
            || turn.length_max < turn.length_min
            || turn.length_max > MAX_PADDING_TURN as i64
        {
            return Err(msg(format!("invalid padding length range at turn {i}")));
        }
        if turn.delay_min < 0 || turn.delay_max < turn.delay_min {
            return Err(msg(format!(
                "invalid padding delay range {}-{} at turn {i} (must be non-negative and ordered)",
                turn.delay_min, turn.delay_max
            )));
        }
        total_length += turn.length_max;
        if total_length > MAX_PADDING_TOTAL {
            return Err(msg(format!(
                "padding turns are longer than {MAX_PADDING_TOTAL} bytes in total"
            )));
        }
        total_delay_ms += turn.delay_max;
        if total_delay_ms > (HANDSHAKE_TIMEOUT - Duration::from_secs(10)).as_millis() as i64 {
            return Err(msg(format!(
                "padding pauses are longer than {:?} in total",
                HANDSHAKE_TIMEOUT - Duration::from_secs(10)
            )));
        }
        let direction = match turn.direction {
            1 => 1,
            2 => 2,
            other => {
                return Err(msg(format!(
                    "invalid padding direction {other} at turn {i} (1=client-to-server, 2=server-to-client)"
                )));
            }
        };
        schedule.push(Turn {
            direction,
            min_length: turn.length_min as usize,
            max_length: turn.length_max as usize,
            delay: DelayRange::ms(turn.delay_min as u64, turn.delay_max as u64),
            ..Default::default()
        });
    }
    validate_schedule(&schedule, 2)?;
    Ok(schedule)
}

fn turn_bounds(turn: &Turn) -> Result<(usize, usize)> {
    if turn.variants.is_empty() {
        if turn.min_length < 1
            || turn.max_length < turn.min_length
            || turn.max_length > MAX_PADDING_TURN
        {
            return Err(msg(format!(
                "invalid range: {}-{}",
                turn.min_length, turn.max_length
            )));
        }
        return Ok((turn.min_length, turn.max_length));
    }
    let mut min = usize::MAX;
    let mut max = 0;
    for variant in &turn.variants {
        if variant.chunks.is_empty()
            || variant
                .chunks
                .iter()
                .any(|c| *c < 1 || *c > MAX_PADDING_CHUNK)
            || variant.len() > MAX_PADDING_TURN
        {
            return Err(msg("invalid padding variant"));
        }
        min = min.min(variant.len());
        max = max.max(variant.len());
    }
    Ok((min, max))
}

fn validate_schedule(schedule: &[Turn], first_prefix: usize) -> Result<()> {
    if schedule.is_empty() {
        return Err(msg("empty padding schedule"));
    }
    if first_prefix > 0 && schedule[0].direction != 1 {
        return Err(msg("first prefixed padding turn is not client-to-server"));
    }
    for (i, turn) in schedule.iter().enumerate() {
        if turn.direction != 1 && turn.direction != 2 {
            return Err(msg(format!(
                "padding turn {i} has invalid direction: {}",
                turn.direction
            )));
        }
        let (min, _) = turn_bounds(turn).map_err(|e| msg(format!("padding turn {i}: {e}")))?;
        if i == 0 && min <= first_prefix {
            return Err(msg(format!(
                "padding turn 0 is too short for {first_prefix} prefix bytes"
            )));
        }
    }
    Ok(())
}

struct Framing {
    channel: String,
}

impl Framing {
    fn overhead(&self) -> usize {
        3 + self.channel.len()
    }
    fn frame_length(&self, data_length: usize) -> usize {
        let body = 2 + self.channel.len() + data_length;
        varint_size(body as i32) + body
    }
    fn frame_data_length(&self, frame_length: usize) -> Option<usize> {
        for overhead in self.overhead()..=self.overhead() + 2 {
            if frame_length < overhead {
                continue;
            }
            let data = frame_length - overhead;
            if data <= MAX_PADDING_FRAME_DATA && self.frame_length(data) == frame_length {
                return Some(data);
            }
        }
        None
    }
    fn plan(&self, length: usize) -> Result<Vec<usize>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let overhead = self.overhead();
        if length < overhead {
            return Ok(vec![overhead]);
        }
        let max_frame = self.frame_length(MAX_PADDING_FRAME_DATA);
        let mut frames = Vec::new();
        let mut remaining = length;
        while remaining > 0 {
            let mut candidate = remaining.min(max_frame);
            let mut picked = 0;
            while candidate >= overhead {
                if self.frame_data_length(candidate).is_some() {
                    let rest = remaining - candidate;
                    if rest == 0 || rest >= overhead {
                        picked = candidate;
                        break;
                    }
                }
                candidate -= 1;
            }
            if picked == 0 {
                return Err(msg(format!("cannot frame {length} padding bytes")));
            }
            frames.push(picked);
            remaining -= picked;
        }
        Ok(frames)
    }
}

async fn write_padding_turn(
    writer: &mut WriteSide,
    turn: &Turn,
    prefix_length: usize,
    packet_id: i32,
    framing: &Framing,
) -> Result<()> {
    tokio::time::sleep(turn.start_delay.sample()).await;
    let (target, chunks, delays) = if turn.variants.is_empty() {
        let (min, max) = turn
            .send_range
            .unwrap_or((turn.min_length, turn.max_length));
        let target = if min >= max {
            min
        } else {
            rand::rng().random_range(min..=max)
        };
        (target, Vec::new(), Vec::new())
    } else {
        let variant = &turn.variants[rand::rng().random_range(0..turn.variants.len())];
        // Trim the prefix (Login Acknowledged) off whole chunks.
        let mut remaining = prefix_length;
        let mut first = 0;
        while first < variant.chunks.len() && remaining > 0 {
            if remaining < variant.chunks[first] {
                return Err(msg(format!(
                    "prefix length {prefix_length} splits chunk {first}"
                )));
            }
            remaining -= variant.chunks[first];
            first += 1;
        }
        if remaining != 0 || first >= variant.chunks.len() {
            return Err(msg(format!(
                "prefix length {prefix_length} leaves no padding record"
            )));
        }
        let chunks = variant.chunks[first..].to_vec();
        let mut delays = vec![DelayRange::default(); chunks.len()];
        if variant.delays.len() == variant.chunks.len() {
            delays.copy_from_slice(&variant.delays[first..]);
        }
        (variant.len(), chunks, delays)
    };
    if target <= prefix_length {
        return Err(msg(format!(
            "target length {target} leaves an invalid padding payload"
        )));
    }
    let payload_length = target - prefix_length;
    let (chunks, delays) = if chunks.is_empty() {
        let write_chunk = if turn.write_chunk_length == 0 {
            16 * 1024
        } else if turn.write_chunk_min > 0 && turn.write_chunk_min < turn.write_chunk_length {
            rand::rng().random_range(turn.write_chunk_min..=turn.write_chunk_length)
        } else {
            turn.write_chunk_length
        };
        let mut chunks = Vec::new();
        let mut remaining = payload_length;
        while remaining > 0 {
            let n = remaining.min(write_chunk);
            chunks.push(n);
            remaining -= n;
        }
        let mut delays = vec![DelayRange::default(); chunks.len()];
        for delay in delays.iter_mut().skip(1) {
            *delay = turn.chunk_delay;
        }
        (chunks, delays)
    } else {
        (chunks, delays)
    };
    let zeros = vec![0u8; MAX_PADDING_FRAME_DATA];
    for (i, chunk) in chunks.iter().enumerate() {
        if let Some(delay) = delays.get(i) {
            tokio::time::sleep(delay.sample()).await;
        }
        for frame_length in framing.plan(*chunk)? {
            let data_length = framing
                .frame_data_length(frame_length)
                .ok_or_else(|| msg(format!("unframed padding length {frame_length}")))?;
            writer
                .write_custom_payload(packet_id, &framing.channel, &zeros[..data_length])
                .await?;
        }
    }
    Ok(())
}

async fn run_padding_schedule(
    writer: &mut WriteSide,
    is_client: bool,
    first_prefix: usize,
    schedule: &[Turn],
    padding_channel: &str,
) -> Result<()> {
    if schedule.is_empty() {
        return Ok(());
    }
    validate_schedule(schedule, first_prefix)?;
    let framing = Framing {
        channel: padding_channel.to_string(),
    };
    let packet_id = if is_client {
        ids::CFG_CUSTOM_PAYLOAD_SB
    } else {
        ids::CFG_CUSTOM_PAYLOAD_CB
    };
    for (i, turn) in schedule.iter().enumerate() {
        let prefix = if i == 0 { first_prefix } else { 0 };
        if is_client != (turn.direction == 1) {
            tokio::time::sleep(turn.delay.min).await;
            continue;
        }
        tokio::time::sleep(turn.delay.sample()).await;
        write_padding_turn(writer, turn, prefix, packet_id, &framing)
            .await
            .map_err(|e| msg(format!("write padding turn {i}: {e}")))?;
    }
    Ok(())
}

// Built-in 26.1.2 padding preset (Go padding_preset.go).
fn variant(chunks: &[usize]) -> Variant {
    Variant {
        chunks: chunks.to_vec(),
        delays: Vec::new(),
    }
}

fn paced(chunks: &[usize], pauses: &[(usize, DelayRange)]) -> Variant {
    let mut delays = vec![DelayRange::default(); chunks.len()];
    for (index, delay) in pauses {
        delays[*index] = *delay;
    }
    Variant {
        chunks: chunks.to_vec(),
        delays,
    }
}

fn play_start(chunks: &[usize]) -> Variant {
    paced(
        chunks,
        &[
            (chunks.len() / 2, DelayRange::ms(1, 5)),
            (chunks.len() - 1, DelayRange::ms(9, 20)),
        ],
    )
}

fn preset_schedule(is_client: bool) -> Vec<Turn> {
    let mut schedule: Vec<Turn> = Vec::new();
    let startup: Vec<Turn> = vec![
        Turn {
            direction: 1,
            variants: vec![variant(&[2, 26, 16])],
            ..Default::default()
        },
        Turn {
            direction: 2,
            variants: vec![variant(&[26, 21, 25])],
            start_delay: DelayRange::ms(0, 20),
            ..Default::default()
        },
        Turn {
            direction: 1,
            variants: vec![variant(&[25])],
            start_delay: DelayRange::ms(2, 22),
            ..Default::default()
        },
        Turn {
            direction: 2,
            variants: vec![paced(
                &[
                    1590, 226, 329, 229, 186, 151, 78, 81, 79, 235, 67, 67, 78, 71, 82, 74, 982,
                    117, 1118, 1038, 970, 400, 239, 49, 50, 95, 65, 104, 32320, 2,
                ],
                &[(28, DelayRange::ms(1, 4)), (29, DelayRange::ms(44, 61))],
            )],
            start_delay: DelayRange::ms(20, 50),
            ..Default::default()
        },
        Turn {
            direction: 1,
            variants: vec![variant(&[2])],
            start_delay: DelayRange::ms(10, 35),
            ..Default::default()
        },
        Turn {
            direction: 2,
            variants: vec![
                play_start(&[4941, 252, 259, 267, 268, 251, 303, 259, 264, 54, 346]),
                play_start(&[
                    4941, 262, 284, 272, 260, 260, 313, 264, 151, 224, 207, 215, 224, 390,
                ]),
                play_start(&[
                    4941, 257, 272, 275, 260, 260, 313, 283, 274, 226, 207, 230, 215, 204, 221, 352,
                ]),
                play_start(&[
                    4941, 259, 272, 288, 260, 260, 311, 270, 70, 236, 223, 201, 210, 352,
                ]),
                play_start(&[4941, 255, 269, 277, 263, 260, 136, 207, 210, 232, 325]),
                play_start(&[4941, 259, 270, 274, 263, 258, 327, 170, 210, 375]),
                play_start(&[
                    4941, 257, 275, 291, 260, 260, 325, 269, 70, 230, 226, 207, 221, 352,
                ]),
                play_start(&[4941, 252, 273, 262, 252, 254, 306, 93]),
                play_start(&[4941, 273, 270, 269, 258, 256, 322, 221, 207, 215, 438]),
                play_start(&[
                    4941, 259, 275, 274, 250, 258, 308, 267, 154, 233, 209, 207, 213, 393,
                ]),
                play_start(&[
                    4941, 254, 267, 272, 260, 253, 311, 167, 204, 232, 207, 481, 8,
                ]),
                play_start(&[4941, 259, 269, 272, 261, 313, 207, 213, 500, 19]),
                play_start(&[
                    4941, 262, 269, 274, 263, 274, 311, 270, 242, 210, 229, 221, 210, 431,
                ]),
                play_start(&[
                    4941, 259, 265, 277, 263, 277, 316, 269, 156, 204, 210, 226, 207, 413,
                ]),
                play_start(&[4941, 215, 251, 249, 317, 260, 270, 249, 52]),
                play_start(&[
                    4941, 224, 263, 277, 316, 267, 272, 260, 138, 230, 226, 207, 204, 352,
                ]),
                play_start(&[
                    4941, 221, 258, 263, 319, 269, 288, 263, 136, 204, 210, 220, 207, 378,
                ]),
                play_start(&[
                    4941, 221, 258, 260, 316, 273, 291, 226, 204, 229, 213, 489, 8,
                ]),
                play_start(&[
                    4941, 238, 260, 261, 306, 272, 277, 260, 224, 241, 212, 207, 204, 393,
                ]),
                play_start(&[
                    4941, 224, 260, 260, 309, 272, 277, 277, 138, 207, 207, 212, 241, 352,
                ]),
            ],
            start_delay: DelayRange::ms(35, 50),
            ..Default::default()
        },
    ];
    let startup_len = startup.len();
    schedule.extend(startup);
    // Play-state join tail: alternating client/server turns.
    let play: &[(usize, usize)] = &[
        (6, 883),
        (346, 58638),
        (6, 887),
        (388, 61077),
        (2, 50),
        (575, 65584),
        (6, 45),
        (86, 63563),
        (2, 44),
        (42, 51983),
        (2, 851),
        (309, 25083),
        (2, 19),
        (74, 63885),
        (8, 24),
        (30, 66128),
        (2, 19),
        (26, 35818),
        (6, 19),
        (35, 59407),
        (6, 19),
        (37, 65328),
        (2, 19),
        (26, 60622),
        (6, 19),
        (11, 60808),
        (8, 43),
        (55, 62027),
        (2, 19),
        (427, 65622),
        (5, 19),
        (35, 59401),
        (6, 19),
    ];
    for (i, (min, max)) in play.iter().enumerate() {
        if i % 2 == 0 {
            schedule.push(Turn {
                direction: 1,
                min_length: *min,
                max_length: *max,
                start_delay: DelayRange::ms(1, 30),
                write_chunk_length: 1024,
                ..Default::default()
            });
        } else {
            schedule.push(Turn {
                direction: 2,
                min_length: *min,
                max_length: *max,
                start_delay: DelayRange::ms(1, 45),
                chunk_delay: DelayRange::ms(1, 4),
                write_chunk_min: 32 * 1024,
                write_chunk_length: MAX_PADDING_CHUNK,
                ..Default::default()
            });
        }
    }
    if is_client {
        // One client initialization burst in a sampled slot.
        let bursts: [(usize, (usize, usize), (usize, usize)); 3] = [
            (0, (6, 44), (877, 883)),
            (2, (6, 45), (884, 887)),
            (10, (2, 19), (851, 851)),
        ];
        let choices = [
            0usize, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2,
        ];
        let selected = choices[rand::rng().random_range(0..choices.len())];
        for (i, (play_index, regular, burst)) in bursts.iter().enumerate() {
            let range = if i == selected { *burst } else { *regular };
            schedule[startup_len + play_index].send_range = Some(range);
        }
    } else {
        let branches: [((usize, usize), (usize, usize)); 16] = [
            ((346, 18812), (51702, 58638)),
            ((388, 20689), (51445, 61077)),
            ((575, 20915), (41428, 65584)),
            ((86, 2772), (41428, 63563)),
            ((42, 26813), (51983, 51983)),
            ((309, 19484), (24837, 25083)),
            ((74, 40686), (63885, 63885)),
            ((30, 44114), (66128, 66128)),
            ((26, 1464), (9941, 35818)),
            ((35, 42885), (52194, 59407)),
            ((37, 47553), (61765, 65328)),
            ((26, 1121), (16162, 60622)),
            ((11, 45629), (60808, 60808)),
            ((55, 10035), (30237, 62027)),
            ((427, 52536), (64014, 65622)),
            ((35, 22708), (38987, 59401)),
        ];
        let masks: [u32; 20] = [
            0x011c, 0x090a, 0x0821, 0xe921, 0x2102, 0x0844, 0xa101, 0x1106, 0x2e00, 0xab01, 0xe900,
            0xac01, 0xab01, 0x8b80, 0x0808, 0x2001, 0x0901, 0x000a, 0x2c01, 0x0801,
        ];
        let profile = masks[rand::rng().random_range(0..masks.len())];
        for (i, (small, large)) in branches.iter().enumerate() {
            let range = if profile & (1 << i) != 0 {
                *large
            } else {
                *small
            };
            schedule[startup_len + 1 + i * 2].send_range = Some(range);
        }
    }
    schedule
}

// ---------- RSA key derivation (Go derivation.go) ----------

fn sha256_stream_bytes(seed: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter: u64 = 0;
    while out.len() < n {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(format!("-{counter}").as_bytes());
        counter += 1;
        out.extend_from_slice(&hasher.finalize());
    }
    out.truncate(n);
    out
}

fn rem_small(n: &rsa::BoxedUint, p: u64) -> u64 {
    let mut acc: u64 = 0;
    for byte in n.to_be_bytes().iter() {
        acc = ((acc << 8) + *byte as u64) % p;
    }
    acc
}

fn is_probable_prime(n: &rsa::BoxedUint) -> bool {
    // Trial division by small primes, then Miller-Rabin with the
    // first prime bases. Go uses ProbablyPrime(20) (BPSW + MR);
    // a composite passing both is not a practical concern, and the
    // candidate walk (+2) matches Go exactly.
    const SMALL: &[u64] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
        191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281,
        283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397,
        401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
        509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619,
        631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743,
        751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863,
        877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
    ];
    for p in SMALL {
        if rem_small(n, *p) == 0 {
            return false;
        }
    }
    // n - 1 = d * 2^s
    let one = rsa::BoxedUint::from(1u64);
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while rem_small(&d, 2) == 0 {
        d >>= 1u32;
        s += 1;
    }
    let odd_n = n.clone().to_odd().unwrap();
    let precision = n.bits_precision();
    let d = rsa::BoxedUint::from_be_slice(&d.to_be_bytes(), precision).unwrap();
    let two = rsa::BoxedUint::from_be_slice(&[2], precision).unwrap();
    for base in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let base_uint = rsa::BoxedUint::from_be_slice(&base.to_be_bytes(), precision).unwrap();
        let mut x = base_uint.pow_mod(&d, &odd_n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.pow_mod(&two, &odd_n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn derive_prime(seed: &[u8]) -> rsa::BoxedUint {
    let mut bytes = sha256_stream_bytes(seed, 64);
    bytes[0] |= 0xc0;
    bytes[63] |= 0x01;
    let mut p = rsa::BoxedUint::from_be_slice_vartime(&bytes);
    loop {
        if is_probable_prime(&p) {
            // gcd(p-1, 65537) == 1  <=>  (p-1) mod 65537 != 0 (65537 prime)
            let p_minus_1 = &p - rsa::BoxedUint::from(1u64);
            if rem_small(&p_minus_1, 65537) != 0 {
                return p;
            }
        }
        p += 2u64;
    }
}

/// Go DeriveRSAKey: returns (PKCS#1 private DER, SPKI public DER).
#[allow(deprecated)]
pub fn derive_rsa_key(password: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let p = derive_prime(format!("{password}-p-prime").as_bytes());
    let mut q = derive_prime(format!("{password}-q-prime").as_bytes());
    while p == q {
        q += 2u64;
        while !is_probable_prime(&q) || rem_small(&(&q - rsa::BoxedUint::from(1u64)), 65537) == 0 {
            q += 2u64;
        }
    }
    let e = rsa::BoxedUint::from(65537u64);
    let p_wide = rsa::BoxedUint::from_be_slice(&p.to_be_bytes(), 1024).unwrap();
    let q_wide = rsa::BoxedUint::from_be_slice(&q.to_be_bytes(), 1024).unwrap();
    let n = &p_wide * &q_wide;
    let totient = &(&p_wide - rsa::BoxedUint::from(1u64)) * &(&q_wide - rsa::BoxedUint::from(1u64));
    // inv_mod needs matching precision; resize e to totient precision.
    let e_resized = rsa::BoxedUint::from_be_slice(&[1, 0, 1], totient.bits_precision()).unwrap();
    let d: rsa::BoxedUint = e_resized
        .inv_mod(&totient)
        .into_option()
        .ok_or_else(|| msg("failed to compute mod inverse"))?;
    let key = rsa::RsaPrivateKey::from_components(n, e, d, vec![p, q])
        .map_err(|e| msg(format!("derive minecraft rsa key: {e}")))?;
    encode_rsa_key(&key)
}

pub fn generate_rsa_key() -> Result<(Vec<u8>, Vec<u8>)> {
    let mut rng = rand::rng();
    let key = rsa::RsaPrivateKey::new(&mut rng, 1024)
        .map_err(|e| msg(format!("generate minecraft rsa key: {e}")))?;
    encode_rsa_key(&key)
}

fn encode_rsa_key(key: &rsa::RsaPrivateKey) -> Result<(Vec<u8>, Vec<u8>)> {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::EncodePublicKey;
    let private = key
        .to_pkcs1_der()
        .map_err(|e| msg(format!("marshal minecraft rsa private key: {e}")))?;
    let public = rsa::RsaPublicKey::from(key)
        .to_public_key_der()
        .map_err(|e| msg(format!("marshal minecraft rsa public key: {e}")))?;
    Ok((private.as_bytes().to_vec(), public.as_bytes().to_vec()))
}

fn parse_rsa_private(der: &[u8]) -> Result<rsa::RsaPrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    rsa::RsaPrivateKey::from_pkcs1_der(der).map_err(|e| msg(format!("parse rsa private key: {e}")))
}

fn parse_rsa_public(der: &[u8]) -> Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    rsa::RsaPublicKey::from_public_key_der(der)
        .map_err(|e| msg(format!("parse server public key: {e}")))
}

// ---------- profiles ----------

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoginProperty {
    name: String,
    value: String,
    signature: String,
    signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoginProfile {
    username: String,
    uuid: [u8; 16],
    properties: Vec<LoginProperty>,
}

impl LoginProfile {
    fn textures(&self) -> Option<&LoginProperty> {
        self.properties.iter().find(|p| p.name == "textures")
    }
}

fn profiles_from_config(configured: &[Profile]) -> Result<Vec<LoginProfile>> {
    let mut profiles = Vec::with_capacity(configured.len());
    for profile in configured {
        if profile.username.is_empty() {
            return Err(msg("invalid profile"));
        }
        if profile.textures_value.is_empty() || profile.textures_signature.is_empty() {
            return Err(msg("incomplete profile textures"));
        }
        profiles.push(LoginProfile {
            username: profile.username.clone(),
            uuid: profile.uuid,
            properties: vec![LoginProperty {
                name: "textures".to_string(),
                value: profile.textures_value.clone(),
                signature: profile.textures_signature.clone(),
                signed: true,
            }],
        });
    }
    Ok(profiles)
}

fn same_profile(a: &LoginProfile, b: &LoginProfile, textures: bool) -> bool {
    if a.username != b.username || a.uuid != b.uuid {
        return false;
    }
    if !textures {
        return true;
    }
    match (a.textures(), b.textures()) {
        (Some(x), Some(y)) => x.value == y.value && x.signature == y.signature,
        (None, None) => true,
        _ => false,
    }
}

fn write_login_finished_data(version: Version, profile: &LoginProfile) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&profile.uuid);
    push_string(&mut data, &profile.username);
    push_varint(&mut data, profile.properties.len() as i32);
    for property in &profile.properties {
        push_string(&mut data, &property.name);
        push_string(&mut data, &property.value);
        data.push(u8::from(property.signed));
        if property.signed {
            push_string(&mut data, &property.signature);
        }
    }
    if version.session_id {
        data.extend_from_slice(&server_session_id());
    }
    data
}

fn server_session_id() -> [u8; 16] {
    static ID: LazyLock<[u8; 16]> = LazyLock::new(|| {
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        id
    });
    *ID
}

fn read_login_finished(version: Version, packet: &Packet) -> Result<LoginProfile> {
    let mut cur = Cursor::new(&packet.data);
    let uuid = cur.uuid()?;
    let username = cur.string()?;
    let count = cur.varint()?;
    if !(0..=16).contains(&count) {
        return Err(msg(format!("read property count: bad value: {count}")));
    }
    let mut properties = Vec::new();
    for _ in 0..count {
        let name = cur.string()?;
        let value = cur.string()?;
        let signed = cur.boolean()?;
        let signature = if signed { cur.string()? } else { String::new() };
        properties.push(LoginProperty {
            name,
            value,
            signature,
            signed,
        });
    }
    if version.session_id {
        let _ = cur.uuid()?;
    }
    Ok(LoginProfile {
        username,
        uuid,
        properties,
    })
}

pub fn parse_uuid(value: &str) -> Result<[u8; 16]> {
    let cleaned: String = value.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != 32 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(msg(format!("invalid minecraft UUID {value:?}")));
    }
    let mut id = [0u8; 16];
    for i in 0..16 {
        id[i] = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16)
            .map_err(|e| msg(format!("invalid minecraft UUID {value:?}: {e}")))?;
    }
    Ok(id)
}

#[allow(dead_code)]
fn format_uuid(id: &[u8; 16]) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        hex_str(&id[0..4]),
        hex_str(&id[4..6]),
        hex_str(&id[6..8]),
        hex_str(&id[8..10]),
        hex_str(&id[10..16])
    )
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn minecraft_server_id(server_id: &str, shared_secret: &[u8], public_key: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(server_id.as_bytes());
    hasher.update(shared_secret);
    hasher.update(public_key);
    let mut digest: Vec<u8> = hasher.finalize().to_vec();
    let negative = digest[0] & 0x80 != 0;
    if negative {
        // Two's complement.
        let mut carry = true;
        for byte in digest.iter_mut().rev() {
            *byte = !*byte;
            if carry {
                *byte = byte.wrapping_add(1);
                carry = *byte == 0;
            }
        }
    }
    let rendered = hex_str(&digest);
    let rendered = rendered.trim_start_matches('0');
    let rendered = if rendered.is_empty() { "0" } else { rendered };
    if negative {
        format!("-{rendered}")
    } else {
        rendered.to_string()
    }
}

// ---------- Yggdrasil ----------

#[derive(Debug, Clone)]
struct YggConfig {
    scheme: String,
    host: String,
    port: u16,
    /// Path prefix without trailing slash, e.g. "/api/yggdrasil".
    base_path: String,
    username: String,
    password: String,
    player: String,
}

impl YggConfig {
    fn parse(api: &str, username: &str, password: &str, player: &str) -> Result<Self> {
        let api = api.trim();
        let (scheme, rest) = api
            .split_once("://")
            .ok_or_else(|| msg(format!("invalid yggdrasil api scheme: {api:?}")))?;
        if scheme != "http" && scheme != "https" {
            return Err(msg(format!("invalid yggdrasil api scheme: {scheme:?}")));
        }
        if rest.contains('?') || rest.contains('#') {
            return Err(msg(
                "invalid yggdrasil api: query and fragment are not allowed",
            ));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(msg("invalid yggdrasil api: missing host"));
        }
        let (host, port) = parse_authority(authority, if scheme == "https" { 443 } else { 80 })?;
        Ok(Self {
            scheme: scheme.to_string(),
            host,
            port,
            base_path: path.trim_end_matches('/').to_string(),
            username: username.to_string(),
            password: password.to_string(),
            player: player.to_string(),
        })
    }
    fn endpoint(&self, parts: &[&str]) -> String {
        format!("{}/{}", self.base_path, parts.join("/"))
    }
    fn base_url(&self) -> String {
        format!(
            "{}://{}:{}{}",
            self.scheme,
            if self.host.contains(':') {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            },
            self.port,
            self.base_path
        )
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| msg("invalid yggdrasil api: missing host"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse().map_err(|_| msg("invalid yggdrasil api port"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => Ok((
            host.to_string(),
            port.parse()
                .map_err(|_| msg("invalid yggdrasil api port"))?,
        )),
        _ => Ok((authority.to_string(), default_port)),
    }
}

#[derive(Debug)]
struct YggError {
    status: u16,
    code: String,
    message: String,
}

impl std::fmt::Display for YggError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

fn ygg_err(e: YggError) -> Error {
    // Preserve status/code for the forbidden check via a marker prefix.
    Error::Message(format!("yggdrasil[{}:{}] {}", e.status, e.code, e))
}

fn is_forbidden(err: &Error) -> bool {
    let text = err.to_string();
    text.contains("yggdrasil[403:") || text.contains(":ForbiddenOperationException]")
}

async fn ygg_http(
    config: &YggConfig,
    method: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
) -> std::result::Result<serde_json::Value, Error> {
    let fut = ygg_http_inner(config, method, path_and_query, body);
    tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| msg("yggdrasil request: timeout"))?
}

async fn ygg_http_inner(
    config: &YggConfig,
    method: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value> {
    let stream = tokio::net::TcpStream::connect((config.host.as_str(), config.port))
        .await
        .map_err(|e| msg(format!("yggdrasil request: {e}")))?;
    let host_header = if config.host.contains(':') {
        format!("[{}]:{}", config.host, config.port)
    } else {
        format!("{}:{}", config.host, config.port)
    };
    let payload = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
    let mut request = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(payload) = &payload {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    if let Some(payload) = &payload {
        bytes.extend_from_slice(payload);
    }
    let raw = if config.scheme == "https" {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from(config.host.clone())
            .map_err(|e| msg(format!("yggdrasil request: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| msg(format!("yggdrasil request: {e}")))?;
        tls.write_all(&bytes)
            .await
            .map_err(|e| msg(format!("yggdrasil request: {e}")))?;
        read_http_response(&mut tls).await?
    } else {
        let mut stream = stream;
        stream
            .write_all(&bytes)
            .await
            .map_err(|e| msg(format!("yggdrasil request: {e}")))?;
        read_http_response(&mut stream).await?
    };
    let (status, content) = raw;
    if !(200..300).contains(&status) {
        let parsed: serde_json::Value =
            serde_json::from_slice(&content).unwrap_or(serde_json::Value::Null);
        let code = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{status}"));
        let message = parsed
            .get("errorMessage")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        return Err(ygg_err(YggError {
            status,
            code,
            message,
        }));
    }
    if content.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&content).map_err(|e| msg(format!("decode yggdrasil response: {e}")))
}

async fn read_http_response<S>(stream: &mut S) -> Result<(u16, Vec<u8>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| msg(format!("read yggdrasil response: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > (1 << 20) + 64 * 1024 {
            break;
        }
        // Stop early once a Content-Length body is complete.
        if let Some((head_len, content_length)) = http_head(&raw)
            && let Some(len) = content_length
            && raw.len() >= head_len + len
        {
            break;
        }
    }
    let (head_len, content_length) =
        http_head(&raw).ok_or_else(|| msg("read yggdrasil response: bad HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..head_len]).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| msg("read yggdrasil response: bad status"))?;
    let mut body = raw[head_len..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = decode_chunked(&body);
    } else if let Some(len) = content_length {
        body.truncate(len.min(1 << 20));
    } else {
        body.truncate(1 << 20);
    }
    Ok((status, body))
}

fn http_head(raw: &[u8]) -> Option<(usize, Option<usize>)> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
    let mut content_length = None;
    for line in head.lines() {
        if let Some(value) = line.strip_prefix("content-length:") {
            content_length = value.trim().parse().ok();
        }
    }
    Some((pos + 4, content_length))
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(line_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&data[pos..pos + line_end]).into_owned();
        let Ok(size) = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        pos += line_end + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2;
        if out.len() > (1 << 20) {
            out.truncate(1 << 20);
            break;
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct YggProfileRef {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Default)]
struct YggToken {
    access_token: String,
    client_token: String,
    profile: YggProfileRef,
}

struct YggAuth {
    config: YggConfig,
    token: Mutex<YggToken>,
    signature_key: Mutex<Option<rsa::RsaPublicKey>>,
    login_lock: Mutex<()>,
}

static YGG_AUTHS: LazyLock<StdMutex<HashMap<String, Arc<YggAuth>>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

fn ygg_auth_for(ygg: &Yggdrasil) -> Result<Arc<YggAuth>> {
    if ygg.username.is_empty() || ygg.password.is_empty() {
        return Err(msg(
            "yggdrasil username and password are required on client",
        ));
    }
    let config = YggConfig::parse(&ygg.api, &ygg.username, &ygg.password, &ygg.player)?;
    let digest = Sha256::digest(ygg.password.as_bytes());
    let key = format!(
        "{}\0{}\0{}\0{}",
        config.base_url(),
        ygg.username,
        hex_str(&digest),
        ygg.player
    );
    let mut map = YGG_AUTHS.lock().unwrap();
    if let Some(auth) = map.get(&key) {
        return Ok(auth.clone());
    }
    let auth = Arc::new(YggAuth {
        config,
        token: Mutex::new(YggToken::default()),
        signature_key: Mutex::new(None),
        login_lock: Mutex::new(()),
    });
    map.insert(key, auth.clone());
    Ok(auth)
}

fn profile_ref(value: &serde_json::Value) -> YggProfileRef {
    YggProfileRef {
        id: value
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        name: value
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    }
}

impl YggAuth {
    async fn login_locked(&self, token: &mut YggToken) -> Result<YggToken> {
        if !token.access_token.is_empty() && !token.profile.id.is_empty() {
            return Ok(token.clone());
        }
        let response = ygg_http(
            &self.config,
            "POST",
            &self.config.endpoint(&["authserver", "authenticate"]),
            Some(&serde_json::json!({
                "agent": {"name": "Minecraft", "version": 1},
                "username": self.config.username,
                "password": self.config.password,
                "clientToken": token.client_token,
            })),
        )
        .await
        .map_err(|e| msg(format!("yggdrasil authenticate: {e}")))?;
        let access_token = response
            .get("accessToken")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if access_token.is_empty() {
            return Err(msg("yggdrasil authenticate: empty access token"));
        }
        let available: Vec<YggProfileRef> = response
            .get("availableProfiles")
            .and_then(|v| v.as_array())
            .map(|items| items.iter().map(profile_ref).collect())
            .unwrap_or_default();
        let selected = response
            .get("selectedProfile")
            .filter(|v| !v.is_null())
            .map(profile_ref);
        let profile = self.select_profile(&available, selected.as_ref())?;
        parse_uuid(&profile.id)?;
        let mut new_token = YggToken {
            access_token,
            client_token: response
                .get("clientToken")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&token.client_token)
                .to_string(),
            profile: profile.clone(),
        };
        let bound = selected
            .as_ref()
            .map(|s| same_ygg_id(&s.id, &profile.id))
            .unwrap_or(false);
        if !bound {
            let refreshed = ygg_http(
                &self.config,
                "POST",
                &self.config.endpoint(&["authserver", "refresh"]),
                Some(&serde_json::json!({
                    "accessToken": new_token.access_token,
                    "clientToken": new_token.client_token,
                    "selectedProfile": {"id": profile.id, "name": profile.name},
                })),
            )
            .await
            .map_err(|e| msg(format!("yggdrasil refresh: {e}")))?;
            let refreshed_token = refreshed
                .get("accessToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if refreshed_token.is_empty() {
                return Err(msg("yggdrasil refresh: empty access token"));
            }
            new_token.access_token = refreshed_token;
            if let Some(client_token) = refreshed
                .get("clientToken")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                new_token.client_token = client_token.to_string();
            }
            if let Some(selected) = refreshed.get("selectedProfile").filter(|v| !v.is_null()) {
                new_token.profile = profile_ref(selected);
            }
        }
        *token = new_token.clone();
        Ok(new_token)
    }

    fn select_profile(
        &self,
        available: &[YggProfileRef],
        selected: Option<&YggProfileRef>,
    ) -> Result<YggProfileRef> {
        if !self.config.player.is_empty() {
            if let Some(profile) = available.iter().find(|p| p.name == self.config.player) {
                return Ok(profile.clone());
            }
            if let Some(profile) = available
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(&self.config.player))
            {
                return Ok(profile.clone());
            }
            return Err(msg(format!(
                "yggdrasil profile {:?} is not available for this account",
                self.config.player
            )));
        }
        if let Some(selected) = selected {
            return Ok(selected.clone());
        }
        match available.len() {
            1 => Ok(available[0].clone()),
            0 => Err(msg("yggdrasil account has no available profiles")),
            _ => Err(msg(format!(
                "yggdrasil account has multiple profiles ({}), set \"player\" to choose one",
                available
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    async fn login(&self) -> Result<YggToken> {
        let mut token = self.token.lock().await;
        self.login_locked(&mut token).await
    }

    async fn join(&self, server_id: &str) -> Result<YggToken> {
        let mut token_guard = self.token.lock().await;
        let mut last_err = msg("yggdrasil join: no attempt");
        for _ in 0..2 {
            let token = self.login_locked(&mut token_guard).await?;
            let result = ygg_http(
                &self.config,
                "POST",
                &self
                    .config
                    .endpoint(&["sessionserver", "session", "minecraft", "join"]),
                Some(&serde_json::json!({
                    "accessToken": token.access_token,
                    "selectedProfile": token.profile.id.replace('-', ""),
                    "serverId": server_id,
                })),
            )
            .await;
            match result {
                Ok(_) => return Ok(token),
                Err(e) => {
                    let forbidden = is_forbidden(&e);
                    last_err = msg(format!("yggdrasil join: {e}"));
                    if !forbidden {
                        break;
                    }
                    *token_guard = YggToken::default();
                }
            }
        }
        Err(last_err)
    }

    async fn fetch_signature_key(&self) -> Result<rsa::RsaPublicKey> {
        let paths = if self.config.base_path.is_empty() {
            vec!["/".to_string()]
        } else {
            vec![
                self.config.base_path.clone(),
                format!("{}/", self.config.base_path),
            ]
        };
        let mut last_err = msg("yggdrasil metadata: no endpoint");
        for path in paths {
            match ygg_http(&self.config, "GET", &path, None).await {
                Ok(metadata) => {
                    let value = metadata
                        .get("signaturePublickey")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    return parse_ygg_public_key(value);
                }
                Err(e) => last_err = e,
            }
        }
        Err(msg(format!("yggdrasil metadata: {last_err}")))
    }

    async fn verify_login_profile(&self, profile: &LoginProfile) -> Result<()> {
        let textures = profile
            .textures()
            .ok_or_else(|| msg("login success has no textures property"))?;
        if !textures.signed || textures.signature.is_empty() {
            return Err(msg("textures property is not signed"));
        }
        let cached = {
            let guard = self.signature_key.lock().await;
            guard.clone()
        };
        let first = match cached {
            Some(key) => Ok(key),
            None => match self.fetch_signature_key().await {
                Ok(key) => {
                    *self.signature_key.lock().await = Some(key.clone());
                    Ok(key)
                }
                Err(e) => Err(e),
            },
        };
        if let Ok(key) = &first
            && verify_ygg_property(key, &textures.value, &textures.signature).is_ok()
        {
            return Ok(());
        }
        // Key may have rotated: fetch again and retry once.
        let key = self.fetch_signature_key().await.map_err(|e| match first {
            Err(first_err) => msg(format!("fetch texture signature key: {first_err}")),
            Ok(_) => msg(format!("refresh texture signature key: {e}")),
        })?;
        *self.signature_key.lock().await = Some(key.clone());
        verify_ygg_property(&key, &textures.value, &textures.signature)
            .map_err(|e| msg(format!("invalid textures signature: {e}")))
    }
}

fn same_ygg_id(a: &str, b: &str) -> bool {
    a.replace('-', "").eq_ignore_ascii_case(&b.replace('-', ""))
}

fn parse_ygg_public_key(value: &str) -> Result<rsa::RsaPublicKey> {
    let value = value.trim();
    if value.is_empty() {
        return Err(msg("yggdrasil api does not expose signaturePublickey"));
    }
    let der = if value.contains("-----BEGIN") {
        let body: String = value
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        crate::common::base64::decode(body.as_bytes())
            .map_err(|e| msg(format!("decode signaturePublickey: {e}")))?
    } else {
        let compact: String = value.split_whitespace().collect();
        crate::common::base64::decode(compact.as_bytes())
            .map_err(|e| msg(format!("decode signaturePublickey: {e}")))?
    };
    parse_rsa_public(&der).map_err(|e| msg(format!("parse signaturePublickey: {e}")))
}

fn verify_ygg_property(key: &rsa::RsaPublicKey, value: &str, signature: &str) -> Result<()> {
    let raw = crate::common::base64::decode(signature.as_bytes())
        .map_err(|e| msg(format!("decode property signature: {e}")))?;
    // DigestInfo prefix for SHA-1 (RFC 8017) with the own SHA-1;
    // new_unprefixed verifies exactly these bytes.
    let mut digest_info = vec![
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    digest_info.extend_from_slice(&Sha1::digest(value.as_bytes()));
    key.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &digest_info, &raw)
        .map_err(|e| msg(format!("verify property signature: {e}")))
}

struct YggVerifier {
    config: YggConfig,
}

static YGG_VERIFIERS: LazyLock<StdMutex<HashMap<String, Arc<YggVerifier>>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

fn ygg_verifier_for(api: &str) -> Result<Arc<YggVerifier>> {
    let config = YggConfig::parse(api, "", "", "")?;
    let key = config.base_url();
    let mut map = YGG_VERIFIERS.lock().unwrap();
    if let Some(verifier) = map.get(&key) {
        return Ok(verifier.clone());
    }
    let verifier = Arc::new(YggVerifier { config });
    map.insert(key, verifier.clone());
    Ok(verifier)
}

impl YggVerifier {
    async fn has_joined(&self, username: &str, server_id: &str) -> Result<Option<LoginProfile>> {
        let path = format!(
            "{}?username={}&serverId={}",
            self.config
                .endpoint(&["sessionserver", "session", "minecraft", "hasJoined"]),
            url_escape(username),
            url_escape(server_id)
        );
        let response = ygg_http(&self.config, "GET", &path, None)
            .await
            .map_err(|e| msg(format!("yggdrasil hasJoined: {e}")))?;
        if response.is_null() {
            return Ok(None);
        }
        let id = response.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let name = response.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if id.is_empty() && name.is_empty() {
            return Ok(None);
        }
        let uuid = parse_uuid(id)?;
        let properties = response
            .get("properties")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        let signature = item
                            .get("signature")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        LoginProperty {
                            name: item
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            value: item
                                .get("value")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            signed: !signature.is_empty(),
                            signature,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(LoginProfile {
            username: name.to_string(),
            uuid,
            properties,
        }))
    }
}

fn url_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// ---------- tick stream relay ----------

enum WriterCmd {
    Data(Vec<u8>),
    Control(i32, Vec<u8>),
    Close,
}

struct RelayParams {
    is_client: bool,
    data_channel: String,
    padding_channel: String,
    schedule: Vec<Turn>,
    first_prefix: usize,
}

fn spawn_relay(reader: ReadSide, writer: WriteSide, params: RelayParams) -> BoxStream {
    let (plain, plain_peer) = tokio::io::duplex(64 * 1024);
    let (mut plain_read, mut plain_write) = tokio::io::split(plain_peer);
    let (writer_tx, writer_rx) = mpsc::channel::<WriterCmd>(64);
    let (plain_tx, mut plain_rx) = mpsc::channel::<Vec<u8>>(64);

    let writer_params = RelayParams {
        is_client: params.is_client,
        data_channel: params.data_channel.clone(),
        padding_channel: params.padding_channel.clone(),
        schedule: params.schedule.clone(),
        first_prefix: params.first_prefix,
    };
    let writer_task = tokio::spawn(async move {
        writer_loop(writer, writer_rx, writer_params).await;
    });

    let reader_writer_tx = writer_tx.clone();
    let reader_task = tokio::spawn(async move {
        reader_loop(reader, params, plain_tx, reader_writer_tx).await;
    });

    let plain_in_tx = writer_tx.clone();
    let plain_in_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match plain_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if plain_in_tx
                        .send(WriterCmd::Data(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = plain_in_tx.send(WriterCmd::Close).await;
    });

    let plain_out_task = tokio::spawn(async move {
        while let Some(data) = plain_rx.recv().await {
            if plain_write.write_all(&data).await.is_err() {
                break;
            }
            let _ = plain_write.flush().await;
        }
        let _ = plain_write.shutdown().await;
    });

    tokio::spawn(async move {
        let mut writer_task = writer_task;
        let mut reader_task = reader_task;
        tokio::select! {
            _ = &mut writer_task => {}
            _ = &mut reader_task => {}
        }
        writer_task.abort();
        reader_task.abort();
        plain_in_task.abort();
        plain_out_task.abort();
    });
    Box::pin(plain)
}

async fn writer_loop(
    mut writer: WriteSide,
    mut rx: mpsc::Receiver<WriterCmd>,
    params: RelayParams,
) {
    if run_padding_schedule(
        &mut writer,
        params.is_client,
        params.first_prefix,
        &params.schedule,
        &params.padding_channel,
    )
    .await
    .is_err()
    {
        let _ = writer.half.shutdown().await;
        return;
    }
    let local_payload_id = if params.is_client {
        ids::CFG_CUSTOM_PAYLOAD_SB
    } else {
        ids::CFG_CUSTOM_PAYLOAD_CB
    };
    let mut queue: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(TICK);
    tick.tick().await;
    let mut keep_alive = tokio::time::interval(KEEP_ALIVE_PERIOD);
    keep_alive.tick().await;
    let mut keep_alive_id: i64 = 0;
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(WriterCmd::Data(data)) => {
                        // Bounded queue: flush immediately past the cap
                        // instead of growing without bound.
                        if queue.len() + data.len() > MAX_QUEUED_DATA && !queue.is_empty()
                            && flush_queue(&mut writer, local_payload_id, &params.data_channel, &mut queue).await.is_err() {
                                break;
                            }
                        queue.extend_from_slice(&data);
                    }
                    Some(WriterCmd::Control(id, data)) => {
                        if writer.write_packet(id, &data).await.is_err() {
                            break;
                        }
                    }
                    Some(WriterCmd::Close) | None => {
                        let _ = flush_queue(&mut writer, local_payload_id, &params.data_channel, &mut queue).await;
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                if flush_queue(&mut writer, local_payload_id, &params.data_channel, &mut queue).await.is_err() {
                    break;
                }
                if writer
                    .write_custom_payload(local_payload_id, &params.padding_channel, &[0])
                    .await
                    .is_err()
                {
                    break;
                }
            }
            _ = keep_alive.tick(), if !params.is_client => {
                keep_alive_id += 1;
                if writer
                    .write_packet(ids::CFG_KEEP_ALIVE_CB, &keep_alive_id.to_be_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    let _ = writer.half.shutdown().await;
}

async fn flush_queue(
    writer: &mut WriteSide,
    payload_id: i32,
    data_channel: &str,
    queue: &mut Vec<u8>,
) -> Result<()> {
    let data = std::mem::take(queue);
    for chunk in data.chunks(MAX_TICK_DATA) {
        writer
            .write_custom_payload(payload_id, data_channel, chunk)
            .await?;
    }
    Ok(())
}

async fn reader_loop(
    mut reader: ReadSide,
    params: RelayParams,
    plain_tx: mpsc::Sender<Vec<u8>>,
    writer_tx: mpsc::Sender<WriterCmd>,
) {
    let remote_payload_id = if params.is_client {
        ids::CFG_CUSTOM_PAYLOAD_CB
    } else {
        ids::CFG_CUSTOM_PAYLOAD_SB
    };
    // Drain startup padding: skip padding-channel frames until the
    // first non-padding packet, which is then processed normally.
    let mut first: Option<Packet>;
    loop {
        let packet = match reader.read_packet().await {
            Ok(packet) => packet,
            Err(_) => return,
        };
        if packet.id == remote_payload_id
            && let Some(channel) = custom_payload_channel(&packet)
            && channel == params.padding_channel
        {
            continue;
        }
        first = Some(packet);
        break;
    }
    loop {
        let packet = match first.take() {
            Some(packet) => packet,
            None => match reader.read_packet().await {
                Ok(packet) => packet,
                Err(_) => return,
            },
        };
        if packet.id == remote_payload_id {
            match parse_custom_payload(&packet, &params.data_channel) {
                Ok(Some(payload)) if !payload.is_empty() => {
                    if plain_tx.send(payload).await.is_err() {
                        return;
                    }
                }
                Ok(_) => continue,
                Err(_) => return,
            }
            continue;
        }
        if !params.is_client {
            continue;
        }
        match packet.id {
            ids::CFG_KEEP_ALIVE_CB => {
                let mut cur = Cursor::new(&packet.data);
                let Ok(id) = cur.i64be() else { return };
                if writer_tx
                    .send(WriterCmd::Control(
                        ids::CFG_KEEP_ALIVE_SB,
                        id.to_be_bytes().to_vec(),
                    ))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            ids::CFG_PING => {
                let mut cur = Cursor::new(&packet.data);
                let Ok(id) = cur.i32be() else { return };
                if writer_tx
                    .send(WriterCmd::Control(ids::CFG_PONG, id.to_be_bytes().to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            ids::CFG_COOKIE_REQUEST => {
                let mut cur = Cursor::new(&packet.data);
                let Ok(key) = cur.string() else { return };
                let mut data = Vec::new();
                push_string(&mut data, &key);
                data.push(0);
                if writer_tx
                    .send(WriterCmd::Control(ids::CFG_COOKIE_RESPONSE, data))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            ids::CFG_DISCONNECT => return,
            _ => continue,
        }
    }
}

fn custom_payload_channel(packet: &Packet) -> Option<String> {
    let mut cur = Cursor::new(&packet.data);
    cur.string().ok()
}

fn parse_custom_payload(packet: &Packet, data_channel: &str) -> Result<Option<Vec<u8>>> {
    let mut cur = Cursor::new(&packet.data);
    let channel = cur
        .string()
        .map_err(|e| msg(format!("read minecraft custom payload channel: {e}")))?;
    if channel != data_channel {
        return Ok(None);
    }
    Ok(Some(packet.data[cur.pos..].to_vec()))
}

// ---------- protocol probe ----------

static PROBE_CACHE: LazyLock<StdMutex<HashMap<String, (i32, String, Instant)>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

fn forget_probed_versions() {
    PROBE_CACHE.lock().unwrap().clear();
}

async fn client_protocol(config: &Config, dest: &Destination) -> Result<Version> {
    validate_protocol_version(config.protocol_version)?;
    if config.protocol_version != 0 {
        return config.game_version();
    }
    match detect_protocol_version(config, dest).await {
        Ok((number, name)) => version_by_number(number).ok_or_else(|| {
            msg(format!(
                "the peer reports Minecraft {name:?} (protocol {number}), which is not in the supported table (767 (1.21.1) to 777 (26.3)); set protocolVersion to override the detection"
            ))
        }),
        Err(_) => Ok(*VERSIONS.last().unwrap()),
    }
}

async fn detect_protocol_version(config: &Config, dest: &Destination) -> Result<(i32, String)> {
    let key = format!("{}|{}", dest.net_addr(), dest.port);
    {
        let cache = PROBE_CACHE.lock().unwrap();
        if let Some((number, name, expires)) = cache.get(&key)
            && *expires > Instant::now()
        {
            return Ok((*number, name.clone()));
        }
    }
    let result = tokio::time::timeout(Duration::from_secs(5), probe_protocol_version(config, dest))
        .await
        .map_err(|_| msg("status probe: timeout"))??;
    let mut cache = PROBE_CACHE.lock().unwrap();
    if cache.len() >= 256 {
        let now = Instant::now();
        cache.retain(|_, (_, _, expires)| *expires > now);
        if cache.len() >= 256 {
            cache.clear();
        }
    }
    cache.insert(
        key,
        (
            result.0,
            result.1.clone(),
            Instant::now() + Duration::from_secs(600),
        ),
    );
    Ok(result)
}

async fn probe_protocol_version(config: &Config, dest: &Destination) -> Result<(i32, String)> {
    let stream = match dest.to_socket_addr() {
        Some(addr) => tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| msg(format!("status probe: dial: {e}")))?,
        None => {
            let host = match &dest.address {
                Address::Domain(domain) => domain.clone(),
                other => other.to_string(),
            };
            tokio::net::TcpStream::connect((host.as_str(), dest.port))
                .await
                .map_err(|e| msg(format!("status probe: dial: {e}")))?
        }
    };
    let (mut reader, mut writer) = split_conn(Box::pin(stream));
    let address = if config.hostname.is_empty() {
        dest_host(dest)
    } else {
        config.hostname.clone()
    };
    let mut data = Vec::new();
    push_varint(&mut data, VERSIONS.last().unwrap().number);
    push_string(&mut data, &address);
    data.extend_from_slice(&dest.port.to_be_bytes());
    push_varint(&mut data, 1);
    writer
        .write_packet(ids::HANDSHAKE, &data)
        .await
        .map_err(|e| msg(format!("status probe: write handshake: {e}")))?;
    writer
        .write_packet(ids::STATUS_REQUEST, &[])
        .await
        .map_err(|e| msg(format!("status probe: write status request: {e}")))?;
    let packet = reader
        .read_packet()
        .await
        .map_err(|e| msg(format!("status probe: read status response: {e}")))?;
    if packet.id != ids::STATUS_RESPONSE {
        return Err(msg(format!(
            "status probe: unexpected status packet id: 0x{:02x}",
            packet.id
        )));
    }
    let mut cur = Cursor::new(&packet.data);
    let payload = cur
        .string()
        .map_err(|e| msg(format!("status probe: read status payload: {e}")))?;
    let status: serde_json::Value = serde_json::from_str(&payload)
        .map_err(|e| msg(format!("status probe: decode status response: {e}")))?;
    let protocol = status
        .get("version")
        .and_then(|v| v.get("protocol"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if protocol <= 0 {
        return Err(msg("status probe: status response has no version"));
    }
    let name = status
        .get("version")
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok((protocol as i32, name))
}

fn dest_host(dest: &Destination) -> String {
    match &dest.address {
        Address::Ipv4(ip) => ip.to_string(),
        Address::Ipv6(ip) => ip.to_string(),
        Address::Domain(domain) => domain.clone(),
    }
}

// ---------- client ----------

pub async fn wrap_conn_client(
    conn: BoxStream,
    config: &Config,
    dest: &Destination,
) -> Result<BoxStream> {
    let profiles = profiles_from_config(&config.profiles)
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let schedule = config
        .schedule(true)
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let (data_channel, padding_channel) = config
        .channel_ids()
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let version = client_protocol(config, dest)
        .await
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let auth = match &config.yggdrasil {
        Some(ygg) => Some(ygg_auth_for(ygg).map_err(|e| msg(format!("minecraft finalmask: {e}")))?),
        None => None,
    };
    if auth.is_none() && profiles.is_empty() {
        return Err(msg("minecraft finalmask: empty profiles"));
    }
    if auth.is_none() && config.rsa_public_key.is_empty() {
        return Err(msg("minecraft finalmask: empty rsa public key"));
    }
    if config.password.len() > MAX_LEGACY_PASSWORD_LENGTH {
        return Err(msg(format!(
            "minecraft finalmask: password is longer than {MAX_LEGACY_PASSWORD_LENGTH} bytes"
        )));
    }
    let (mut reader, mut writer) = split_conn(conn);
    let handshake = client_handshake(
        &mut reader,
        &mut writer,
        config,
        version,
        &profiles,
        auth.as_ref(),
        dest,
    );
    let ack_length = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| msg("minecraft finalmask: handshake timeout"))??;
    Ok(spawn_relay(
        reader,
        writer,
        RelayParams {
            is_client: true,
            data_channel,
            padding_channel,
            schedule,
            first_prefix: ack_length,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn client_handshake(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    config: &Config,
    version: Version,
    profiles: &[LoginProfile],
    auth: Option<&Arc<YggAuth>>,
    dest: &Destination,
) -> Result<usize> {
    let address = if config.hostname.is_empty() {
        dest_host(dest)
    } else {
        config.hostname.clone()
    };
    let port = if dest.port == 0 { 25565 } else { dest.port };
    let mut data = Vec::new();
    push_varint(&mut data, version.number);
    push_string(&mut data, &address);
    data.extend_from_slice(&port.to_be_bytes());
    push_varint(&mut data, 2);
    writer
        .write_packet(ids::HANDSHAKE, &data)
        .await
        .map_err(|e| msg(format!("write handshake packet: {e}")))?;

    // Serialize logins per Yggdrasil account until Login Finished.
    let _login_guard = match auth {
        Some(auth) => Some(auth.login_lock.lock().await),
        None => None,
    };

    let mut selected = if let Some(auth) = auth {
        let token = auth
            .login()
            .await
            .map_err(|e| msg(format!("yggdrasil login: {e}")))?;
        LoginProfile {
            username: token.profile.name.clone(),
            uuid: parse_uuid(&token.profile.id)
                .map_err(|e| msg(format!("yggdrasil login: {e}")))?,
            properties: Vec::new(),
        }
    } else {
        profiles[rand::rng().random_range(0..profiles.len())].clone()
    };
    let mut data = Vec::new();
    push_string(&mut data, &selected.username);
    data.extend_from_slice(&selected.uuid);
    writer
        .write_packet(ids::LOGIN_START, &data)
        .await
        .map_err(|e| msg(format!("write login start: {e}")))?;

    let mut handled_encryption = false;
    let mut joined_session = false;
    loop {
        let packet = reader
            .read_packet()
            .await
            .map_err(|e| msg(format!("read login packet: {e}")))?;
        match packet.id {
            ids::HELLO => {
                if handled_encryption {
                    return Err(msg("duplicate encryption request"));
                }
                handled_encryption = true;
                let (updated, joined) = client_encryption_request(
                    reader,
                    writer,
                    config,
                    auth,
                    &packet,
                    selected.clone(),
                )
                .await?;
                selected = updated;
                joined_session = joined;
            }
            ids::LOGIN_COMPRESSION => {
                let mut cur = Cursor::new(&packet.data);
                let threshold = cur
                    .varint()
                    .map_err(|e| msg(format!("read login compression threshold: {e}")))?;
                if threshold >= 0 {
                    reader.compression = true;
                    writer.compression = true;
                }
            }
            ids::CUSTOM_QUERY => {
                let mut cur = Cursor::new(&packet.data);
                let transaction = cur
                    .varint()
                    .map_err(|e| msg(format!("read login query: {e}")))?;
                let mut data = Vec::new();
                push_varint(&mut data, transaction);
                data.push(0);
                writer
                    .write_packet(ids::CUSTOM_QUERY_ANSWER, &data)
                    .await
                    .map_err(|e| msg(format!("write login query answer: {e}")))?;
            }
            ids::LOGIN_COOKIE_REQUEST => {
                let mut cur = Cursor::new(&packet.data);
                let key = cur
                    .string()
                    .map_err(|e| msg(format!("read login cookie request: {e}")))?;
                let mut data = Vec::new();
                push_string(&mut data, &key);
                data.push(0);
                writer
                    .write_packet(ids::LOGIN_COOKIE_RESPONSE, &data)
                    .await
                    .map_err(|e| msg(format!("write login cookie response: {e}")))?;
            }
            ids::LOGIN_DISCONNECT => {
                let mut cur = Cursor::new(&packet.data);
                let reason = cur.string().unwrap_or_default();
                if reason.contains("multiplayer.disconnect.incompatible")
                    || reason.contains("multiplayer.disconnect.outdated_client")
                {
                    forget_probed_versions();
                }
                if reason.is_empty() {
                    return Err(msg("authentication rejected"));
                }
                return Err(msg(format!("authentication rejected: {reason}")));
            }
            ids::LOGIN_FINISHED => {
                if !handled_encryption {
                    return Err(msg(
                        "server finished the login without an encryption request: offline-mode servers are not supported",
                    ));
                }
                let received = read_login_finished(version, &packet)
                    .map_err(|e| msg(format!("read login finished fields: {e}")))?;
                if joined_session {
                    if !same_profile(&received, &selected, false) {
                        return Err(msg("login profile mismatch"));
                    }
                    if let Some(auth) = auth {
                        auth.verify_login_profile(&received)
                            .await
                            .map_err(|e| msg(format!("verify login profile: {e}")))?;
                    }
                } else if auth.is_none() && !same_profile(&received, &selected, true) {
                    return Err(msg("login profile mismatch"));
                }
                let ack_length = writer
                    .write_packet(ids::LOGIN_ACK, &[])
                    .await
                    .map_err(|e| msg(format!("write login acknowledged: {e}")))?;
                return Ok(ack_length);
            }
            other => {
                return Err(msg(format!("unexpected login packet: 0x{other:02x}")));
            }
        }
    }
}

async fn client_encryption_request(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    config: &Config,
    auth: Option<&Arc<YggAuth>>,
    packet: &Packet,
    profile: LoginProfile,
) -> Result<(LoginProfile, bool)> {
    let mut cur = Cursor::new(&packet.data);
    let server_id = cur
        .string()
        .map_err(|e| msg(format!("read encryption request fields: {e}")))?;
    let public_key = cur
        .bytes_field()
        .map_err(|e| msg(format!("read encryption request fields: {e}")))?;
    let mut verify_token = cur
        .bytes_field()
        .map_err(|e| msg(format!("read encryption request fields: {e}")))?;
    let should_authenticate = cur
        .boolean()
        .map_err(|e| msg(format!("read encryption request fields: {e}")))?;
    if auth.is_some() && !should_authenticate {
        return Err(msg(
            "server asked the client not to authenticate: offline-mode servers are not supported",
        ));
    }
    if auth.is_none() && public_key != config.rsa_public_key {
        return Err(msg("server public key mismatch"));
    }
    let rsa_public = parse_rsa_public(&public_key)?;
    {
        use rsa::traits::PublicKeyParts;
        if rsa_public.n().bit_width() < 1024 {
            return Err(msg(format!(
                "server public key is too short: {} bits",
                rsa_public.n().bit_width()
            )));
        }
    }
    let mut shared_secret = [0u8; 16];
    rand::rng().fill_bytes(&mut shared_secret);
    if auth.is_none() {
        verify_token.extend_from_slice(config.password.as_bytes());
    }
    let (encrypted_secret, encrypted_token) = {
        let mut rng = rand::rng();
        let encrypted_secret = rsa_public
            .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &shared_secret)
            .map_err(|e| msg(format!("encrypt shared secret: {e}")))?;
        let encrypted_token = rsa_public
            .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &verify_token)
            .map_err(|e| msg(format!("encrypt verify token: {e}")))?;
        (encrypted_secret, encrypted_token)
    };
    let mut data = Vec::new();
    push_bytes_field(&mut data, &encrypted_secret);
    push_bytes_field(&mut data, &encrypted_token);
    writer
        .write_packet(ids::KEY, &data)
        .await
        .map_err(|e| msg(format!("write encryption response: {e}")))?;
    reader.dec = Some(Cfb8::new(&shared_secret, true));
    writer.enc = Some(Cfb8::new(&shared_secret, false));
    let Some(auth) = auth else {
        return Ok((profile, false));
    };
    let session_id = minecraft_server_id(&server_id, &shared_secret, &public_key);
    let token = auth
        .join(&session_id)
        .await
        .map_err(|e| msg(format!("yggdrasil session join: {e}")))?;
    Ok((
        LoginProfile {
            username: token.profile.name.clone(),
            uuid: parse_uuid(&token.profile.id)
                .map_err(|e| msg(format!("yggdrasil session join: {e}")))?,
            properties: Vec::new(),
        },
        true,
    ))
}

// ---------- server ----------

pub fn wrap_conn_server(conn: BoxStream, config: &Config) -> Result<BoxStream> {
    let profiles = profiles_from_config(&config.profiles)
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let schedule = config
        .schedule(false)
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let (data_channel, padding_channel) = config
        .channel_ids()
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let verifier = match &config.yggdrasil {
        Some(ygg) => {
            Some(ygg_verifier_for(&ygg.api).map_err(|e| msg(format!("minecraft finalmask: {e}")))?)
        }
        None => None,
    };
    if verifier.is_none() && profiles.is_empty() {
        return Err(msg("minecraft finalmask: empty profiles"));
    }
    if config.rsa_private_key.is_empty() {
        return Err(msg("minecraft finalmask: empty rsa private key"));
    }
    if config.rsa_public_key.is_empty() {
        return Err(msg("minecraft finalmask: empty rsa public key"));
    }
    let private_key = parse_rsa_private(&config.rsa_private_key)
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let version = config
        .game_version()
        .map_err(|e| msg(format!("minecraft finalmask: {e}")))?;
    let allow: HashMap<[u8; 16], String> = config
        .yggdrasil
        .as_ref()
        .map(|ygg| {
            ygg.allow
                .iter()
                .map(|entry| (entry.uuid, entry.name.clone()))
                .collect()
        })
        .unwrap_or_default();
    let (plain, plain_peer) = tokio::io::duplex(64 * 1024);
    let config = config.clone();
    tokio::spawn(async move {
        let (mut reader, mut writer) = split_conn(conn);
        let handshake = server_handshake(
            &mut reader,
            &mut writer,
            &config,
            version,
            &profiles,
            &private_key,
            verifier.as_ref(),
            &allow,
        );
        match tokio::time::timeout(SERVER_HANDSHAKE_TIMEOUT + HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(ack_length)) => {
                let relay = spawn_relay(
                    reader,
                    writer,
                    RelayParams {
                        is_client: false,
                        data_channel,
                        padding_channel,
                        schedule,
                        first_prefix: ack_length,
                    },
                );
                let (mut relay_read, mut relay_write) = tokio::io::split(relay);
                let (mut plain_read, mut plain_write) = tokio::io::split(plain_peer);
                let up = async {
                    let _ = tokio::io::copy(&mut plain_read, &mut relay_write).await;
                    let _ = relay_write.shutdown().await;
                };
                let down = async {
                    let _ = tokio::io::copy(&mut relay_read, &mut plain_write).await;
                    let _ = plain_write.shutdown().await;
                };
                tokio::select! {
                    _ = up => {}
                    _ = down => {}
                }
            }
            _ => {
                let _ = writer.half.shutdown().await;
            }
        }
    });
    Ok(Box::pin(plain))
}

const DISCONNECT_TRANSFERS: &str = "{\"translate\":\"multiplayer.disconnect.transfers_disabled\"}";
const DISCONNECT_UNVERIFIED: &str =
    "{\"translate\":\"multiplayer.disconnect.unverified_username\"}";
const DISCONNECT_AUTH_DOWN: &str = "{\"translate\":\"multiplayer.disconnect.authservers_down\"}";
const DISCONNECT_NOT_WHITELISTED: &str =
    "{\"translate\":\"multiplayer.disconnect.not_whitelisted\"}";

fn generic_reason(exception: &str) -> String {
    format!("{{\"translate\":\"disconnect.genericReason\",\"with\":[{exception:?}]}}")
}

async fn reject_login(writer: &mut WriteSide, reason: &str) -> Error {
    let mut data = Vec::new();
    push_string(&mut data, reason);
    let _ = writer.write_packet(ids::LOGIN_DISCONNECT, &data).await;
    msg(format!("login rejected: {reason}"))
}

#[allow(clippy::too_many_arguments)]
async fn server_handshake(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    config: &Config,
    version: Version,
    profiles: &[LoginProfile],
    private_key: &rsa::RsaPrivateKey,
    verifier: Option<&Arc<YggVerifier>>,
    allow: &HashMap<[u8; 16], String>,
) -> Result<usize> {
    // Pre-1.7 legacy ping.
    if reader.fill_some().await? > 0
        && let Some((consumed, body)) =
            legacy_response(&reader.inbox.iter().copied().collect::<Vec<_>>(), version)
    {
        reader.inbox.drain(..consumed);
        write_legacy_kick(writer, &body).await?;
        return Err(msg("legacy ping"));
    }
    let packet = tokio::time::timeout(SERVER_HANDSHAKE_TIMEOUT, reader.read_packet())
        .await
        .map_err(|_| msg("read handshake packet: timeout"))?
        .map_err(|e| msg(format!("read handshake packet: {e}")))?;
    if packet.id != ids::HANDSHAKE {
        return Err(msg("bad handshake packet id"));
    }
    let mut cur = Cursor::new(&packet.data);
    let protocol_number = cur
        .varint()
        .map_err(|e| msg(format!("read handshake packet: {e}")))?;
    let _address = cur
        .string()
        .map_err(|e| msg(format!("read handshake packet: {e}")))?;
    let _port = cur
        .u16be()
        .map_err(|e| msg(format!("read handshake packet: {e}")))?;
    let next_state = cur
        .varint()
        .map_err(|e| msg(format!("read handshake packet: {e}")))?;
    match next_state {
        1 => {
            server_status(reader, writer, version).await?;
            Err(msg("status"))
        }
        2 | 3 => {
            if next_state == 3 {
                let mut data = Vec::new();
                push_string(&mut data, DISCONNECT_TRANSFERS);
                let _ = writer.write_packet(ids::LOGIN_DISCONNECT, &data).await;
                return Err(msg("transfers are disabled"));
            }
            if version_by_number(protocol_number) != Some(version) {
                let key = if protocol_number < 754 {
                    "multiplayer.disconnect.outdated_client"
                } else {
                    "multiplayer.disconnect.incompatible"
                };
                let reason = format!("{{\"translate\":{key:?},\"with\":[{:?}]}}", version.name);
                let mut data = Vec::new();
                push_string(&mut data, &reason);
                let _ = writer.write_packet(ids::LOGIN_DISCONNECT, &data).await;
                return Err(msg(format!(
                    "unsupported protocol version: {protocol_number} (server presents {})",
                    version.number
                )));
            }
            server_login(
                reader,
                writer,
                config,
                version,
                profiles,
                private_key,
                verifier,
                allow,
            )
            .await
        }
        other => Err(msg(format!(
            "bad handshake packet: bad next state: {other}"
        ))),
    }
}

async fn server_status(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    version: Version,
) -> Result<()> {
    let mut responded = false;
    loop {
        let packet = reader
            .read_packet()
            .await
            .map_err(|e| msg(format!("read status packet: {e}")))?;
        match packet.id {
            ids::STATUS_REQUEST => {
                if responded {
                    return Err(msg("duplicate status request"));
                }
                responded = true;
                let json = format!(
                    "{{\"description\":\"A Minecraft Server\",\"players\":{{\"max\":20,\"online\":0}},\"version\":{{\"name\":{:?},\"protocol\":{}}},\"enforcesSecureChat\":true}}",
                    version.name, version.number
                );
                let mut data = Vec::new();
                push_string(&mut data, &json);
                writer
                    .write_packet(ids::STATUS_RESPONSE, &data)
                    .await
                    .map_err(|e| msg(format!("write status response: {e}")))?;
            }
            ids::STATUS_PING => {
                let mut cur = Cursor::new(&packet.data);
                let payload = cur
                    .i64be()
                    .map_err(|e| msg(format!("read ping packet: {e}")))?;
                writer
                    .write_packet(ids::STATUS_PONG, &payload.to_be_bytes())
                    .await
                    .map_err(|e| msg(format!("write ping response: {e}")))?;
                return Err(msg("ping"));
            }
            other => return Err(msg(format!("bad status packet id: {other}"))),
        }
    }
}

fn legacy_response(data: &[u8], version: Version) -> Option<(usize, String)> {
    if data.is_empty() || data[0] != 0xfe {
        return None;
    }
    let version0 = "A Minecraft Server§0§20".to_string();
    // §1 NUL 127 NUL name NUL motd NUL 0 NUL 20
    let version1 = format!(
        "§1\u{0}127\u{0}{}\u{0}A Minecraft Server\u{0}0\u{0}20",
        version.name
    );
    if data.len() == 1 {
        return Some((1, version0));
    }
    if data[1] != 0x01 {
        return None;
    }
    if data.len() == 2 {
        return Some((2, version1));
    }
    if !valid_legacy_custom_payload(&data[2..]) {
        return None;
    }
    Some((data.len(), version1))
}

fn valid_legacy_custom_payload(data: &[u8]) -> bool {
    let mut pos = 0usize;
    let read_byte = |pos: &mut usize| -> Option<u8> {
        let b = *data.get(*pos)?;
        *pos += 1;
        Some(b)
    };
    let read_short = |pos: &mut usize| -> Option<usize> {
        let hi = read_byte(pos)? as usize;
        let lo = read_byte(pos)? as usize;
        Some((hi << 8) | lo)
    };
    let read_string = |pos: &mut usize| -> Option<String> {
        let count = read_short(pos)?;
        if *pos + count * 2 > data.len() {
            return None;
        }
        let units: Vec<u16> = (0..count)
            .map(|i| ((data[*pos + 2 * i] as u16) << 8) | data[*pos + 2 * i + 1] as u16)
            .collect();
        *pos += count * 2;
        Some(String::from_utf16_lossy(&units))
    };
    if read_byte(&mut pos) != Some(250) {
        return false;
    }
    if read_string(&mut pos).as_deref() != Some("MC|PingHost") {
        return false;
    }
    let Some(payload_size) = read_short(&mut pos) else {
        return false;
    };
    if payload_size != data.len() - pos {
        return false;
    }
    match read_byte(&mut pos) {
        Some(protocol) if protocol >= 73 => {}
        _ => return false,
    }
    if read_string(&mut pos).is_none() {
        return false;
    }
    let mut port: u32 = 0;
    for _ in 0..4 {
        match read_byte(&mut pos) {
            Some(b) => port = (port << 8) | b as u32,
            None => return false,
        }
    }
    port <= 65535
}

async fn write_legacy_kick(writer: &mut WriteSide, reason: &str) -> Result<()> {
    let units: Vec<u16> = reason.encode_utf16().collect();
    let mut buf = vec![0xff, (units.len() >> 8) as u8, units.len() as u8];
    for unit in units {
        buf.extend_from_slice(&unit.to_be_bytes());
    }
    writer.write_plain(&buf).await
}

#[allow(clippy::too_many_arguments)]
async fn server_login(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    config: &Config,
    version: Version,
    profiles: &[LoginProfile],
    private_key: &rsa::RsaPrivateKey,
    verifier: Option<&Arc<YggVerifier>>,
    allow: &HashMap<[u8; 16], String>,
) -> Result<usize> {
    let login_deadline = Instant::now() + SERVER_HANDSHAKE_TIMEOUT;
    let packet = read_login_packet(reader, writer, login_deadline, false).await?;
    if packet.id != ids::LOGIN_START {
        return Err(msg("bad login start packet id"));
    }
    // Player name: readUtf(16) semantics.
    let mut cur = Cursor::new(&packet.data);
    let name_len = cur
        .varint()
        .map_err(|e| msg(format!("read login start packet: {e}")))?;
    if !(0..=48).contains(&name_len) {
        return Err(
            reject_login(
                writer,
                &generic_reason(
                    "Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'",
                ),
            )
            .await,
        );
    }
    let name_bytes = cur
        .take(name_len as usize)
        .map_err(|e| msg(format!("read login start packet: {e}")))?;
    let username = String::from_utf8_lossy(name_bytes).into_owned();
    if username.encode_utf16().count() > 16 {
        return Err(
            reject_login(
                writer,
                &generic_reason(
                    "Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'",
                ),
            )
            .await,
        );
    }
    let uuid = cur
        .uuid()
        .map_err(|e| msg(format!("read login start packet: {e}")))?;
    if username.len() > 16 || username.bytes().any(|b| b <= 32 || b >= 127) {
        return Err(
            reject_login(
                writer,
                &generic_reason(
                    "Internal Exception: java.lang.IllegalStateException: Invalid characters in username",
                ),
            )
            .await,
        );
    }
    let found = profiles
        .iter()
        .find(|p| p.username == username && p.uuid == uuid)
        .cloned();

    let mut verify_token = [0u8; 4];
    rand::rng().fill_bytes(&mut verify_token);
    let mut data = Vec::new();
    push_string(&mut data, "");
    push_bytes_field(&mut data, &config.rsa_public_key);
    push_bytes_field(&mut data, &verify_token);
    data.push(1);
    writer
        .write_packet(ids::HELLO, &data)
        .await
        .map_err(|e| msg(format!("write encryption request: {e}")))?;

    let packet = read_login_packet(reader, writer, login_deadline, true).await?;
    if packet.id == ids::LOGIN_START {
        return Err(reject_login(
            writer,
            &generic_reason(
                "Internal Exception: java.lang.IllegalStateException: Unexpected hello packet",
            ),
        )
        .await);
    }
    if packet.id != ids::KEY {
        return Err(msg("bad encrypt response packet id"));
    }
    let mut cur = Cursor::new(&packet.data);
    let encrypted_secret = cur
        .bytes_field()
        .map_err(|e| msg(format!("read encrypt response: {e}")))?;
    let encrypted_token = cur
        .bytes_field()
        .map_err(|e| msg(format!("read encrypt response: {e}")))?;

    // Challenge first (plaintext verdict, like vanilla), then the
    // shared secret with a session-key countermeasure: a random
    // secret stands unless decryption yields exactly 16 bytes.
    let decrypted_token = private_key
        .decrypt(rsa::Pkcs1v15Encrypt, &encrypted_token)
        .ok();
    let token_ok = decrypted_token
        .as_ref()
        .map(|plain| {
            plain.len() >= verify_token.len()
                && constant_time_eq(&plain[..verify_token.len()], &verify_token)
        })
        .unwrap_or(false);
    if !token_ok {
        return Err(reject_login(
            writer,
            &generic_reason("Internal Exception: java.lang.IllegalStateException: Protocol error"),
        )
        .await);
    }
    let decrypted_token = decrypted_token.unwrap();
    let mut shared_secret = [0u8; 16];
    rand::rng().fill_bytes(&mut shared_secret);
    if let Ok(plain) = private_key.decrypt(rsa::Pkcs1v15Encrypt, &encrypted_secret)
        && plain.len() == 16
    {
        shared_secret.copy_from_slice(&plain);
    }
    reader.dec = Some(Cfb8::new(&shared_secret, true));
    writer.enc = Some(Cfb8::new(&shared_secret, false));

    let mut reason: Option<&str> = None;
    let profile = if let Some(verifier) = verifier {
        if decrypted_token.len() != verify_token.len() {
            return Err(reject_login(
                writer,
                &generic_reason(
                    "Internal Exception: java.lang.IllegalStateException: Protocol error",
                ),
            )
            .await);
        }
        let session_id = minecraft_server_id("", &shared_secret, &config.rsa_public_key);
        match verify_ygg_login(verifier, &username, uuid, &session_id).await {
            Ok(profile) => {
                if !allow.is_empty() && !allow.contains_key(&profile.uuid) {
                    reason = Some(DISCONNECT_NOT_WHITELISTED);
                }
                profile
            }
            Err(reject) => {
                reason = Some(reject);
                LoginProfile {
                    username: username.clone(),
                    uuid,
                    properties: Vec::new(),
                }
            }
        }
    } else {
        let received_password = &decrypted_token[verify_token.len()..];
        if !constant_time_eq(received_password, config.password.as_bytes()) {
            reason = Some(DISCONNECT_UNVERIFIED);
        } else if found.is_none() {
            reason = Some(DISCONNECT_NOT_WHITELISTED);
        }
        found.unwrap_or(LoginProfile {
            username: username.clone(),
            uuid,
            properties: Vec::new(),
        })
    };
    if let Some(reason) = reason {
        let mut data = Vec::new();
        push_string(&mut data, reason);
        writer
            .write_packet(ids::LOGIN_DISCONNECT, &data)
            .await
            .map_err(|e| msg(format!("write login disconnect: {e}")))?;
        return Err(msg("authentication rejected"));
    }
    writer
        .write_packet(
            ids::LOGIN_FINISHED,
            &write_login_finished_data(version, &profile),
        )
        .await
        .map_err(|e| msg(format!("write login finished: {e}")))?;
    let packet = read_login_packet(reader, writer, login_deadline, true).await?;
    if packet.id == ids::LOGIN_START {
        return Err(reject_login(
            writer,
            &generic_reason(
                "Internal Exception: java.lang.IllegalStateException: Unexpected hello packet",
            ),
        )
        .await);
    }
    if packet.id == ids::KEY {
        return Err(reject_login(
            writer,
            &generic_reason(
                "Internal Exception: java.lang.IllegalStateException: Unexpected key packet",
            ),
        )
        .await);
    }
    if packet.id != ids::LOGIN_ACK {
        return Err(msg(format!(
            "bad login acknowledged packet id: {}",
            packet.id
        )));
    }
    if !packet.data.is_empty() {
        return Err(msg(format!(
            "bad login acknowledged packet data length: {}",
            packet.data.len()
        )));
    }
    // Plain frame length of Login Acknowledged: 2 bytes.
    Ok(2)
}

async fn read_login_packet(
    reader: &mut ReadSide,
    writer: &mut WriteSide,
    deadline: Instant,
    login_heard: bool,
) -> Result<Packet> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match tokio::time::timeout(remaining, reader.read_packet()).await {
        Ok(result) => result,
        Err(_) => {
            if login_heard {
                let mut data = Vec::new();
                push_string(
                    &mut data,
                    "{\"translate\":\"multiplayer.disconnect.slow_login\"}",
                );
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    writer.write_packet(ids::LOGIN_DISCONNECT, &data),
                )
                .await;
            }
            Err(msg("read login packet: timeout"))
        }
    }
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

async fn verify_ygg_login(
    verifier: &YggVerifier,
    username: &str,
    uuid: [u8; 16],
    session_id: &str,
) -> std::result::Result<LoginProfile, &'static str> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut poll = Duration::from_millis(10);
    loop {
        match verifier.has_joined(username, session_id).await {
            Ok(Some(profile)) => {
                if profile.uuid != uuid || profile.username != username {
                    return Err(DISCONNECT_UNVERIFIED);
                }
                return Ok(profile);
            }
            Ok(None) => {}
            Err(_) => return Err(DISCONNECT_AUTH_DOWN),
        }
        if Instant::now() >= deadline {
            return Err(DISCONNECT_UNVERIFIED);
        }
        tokio::time::sleep(poll).await;
        poll = (poll * 2).min(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_channels() {
        for value in [0, 1, 127, 128, 25565, 777, -1, i32::MAX] {
            let mut buf = Vec::new();
            push_varint(&mut buf, value);
            let mut cur = Cursor::new(&buf);
            assert_eq!(cur.varint().unwrap(), value);
        }
        assert!(validate_channel_id("xmc:data").is_ok());
        assert!(validate_channel_id("minecraft:brand").is_err());
        assert!(validate_channel_id("Bad:Path").is_err());
        assert!(validate_protocol_version(777).is_ok());
        assert!(validate_protocol_version(766).is_err());
    }

    #[test]
    fn minecraft_server_id_rendering() {
        // Known vanilla example shape: hex, possibly negative.
        let id = minecraft_server_id("", &[0u8; 16], &[1, 2, 3]);
        assert!(!id.is_empty());
        assert!(id.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
    }

    #[test]
    fn padding_framing_plan_exact() {
        let framing = Framing {
            channel: DEFAULT_PADDING_CHANNEL.to_string(),
        };
        for length in [10usize, 25, 100, 4941, 32767, 65584] {
            let plan = framing.plan(length).unwrap();
            assert_eq!(plan.iter().sum::<usize>(), length, "length {length}");
        }
    }

    #[test]
    fn derive_rsa_key_deterministic() {
        let (private1, public1) = derive_rsa_key("test-password").unwrap();
        let (private2, public2) = derive_rsa_key("test-password").unwrap();
        assert_eq!(private1, private2);
        assert_eq!(public1, public2);
        let key = parse_rsa_private(&private1).unwrap();
        let mut rng = rand::rng();
        let encrypted = parse_rsa_public(&public1)
            .unwrap()
            .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, b"hello")
            .unwrap();
        assert_eq!(
            key.decrypt(rsa::Pkcs1v15Encrypt, &encrypted).unwrap(),
            b"hello"
        );
    }

    #[tokio::test]
    async fn legacy_roundtrip_no_padding() {
        let (private, public) = derive_rsa_key("pw").unwrap();
        let profile = Profile {
            username: "Steve".to_string(),
            uuid: [7u8; 16],
            textures_value: "value".to_string(),
            textures_signature: "signature".to_string(),
        };
        let config = Config {
            profiles: vec![profile],
            password: "pw".to_string(),
            no_padding: true,
            protocol_version: 777,
            rsa_private_key: private,
            rsa_public_key: public,
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_config = config.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut masked = wrap_conn_server(Box::pin(stream), &server_config).unwrap();
            let mut buf = vec![0u8; 5];
            masked.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            masked.write_all(b"world").await.unwrap();
            masked.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), addr.port());
        let mut client = wrap_conn_client(Box::pin(stream), &config, &dest)
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = vec![0u8; 5];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"world");
    }
}

/// Go xmc/config.proto prost mirror for TypedMessage convert/API.
pub mod config_pb {
    use super::{Config, Padding, Profile, Yggdrasil, YggdrasilAllow};

    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    pub struct ProfilePb {
        #[prost(string, tag = "1")]
        pub username: String,
        #[prost(bytes = "vec", tag = "2")]
        pub uuid: Vec<u8>,
        #[prost(string, tag = "3")]
        pub textures_value: String,
        #[prost(string, tag = "4")]
        pub textures_signature: String,
    }
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    pub struct YggdrasilAllowPb {
        #[prost(bytes = "vec", tag = "1")]
        pub uuid: Vec<u8>,
        #[prost(string, tag = "2")]
        pub name: String,
    }
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    pub struct YggdrasilPb {
        #[prost(string, tag = "1")]
        pub api: String,
        #[prost(string, tag = "2")]
        pub username: String,
        #[prost(string, tag = "3")]
        pub password: String,
        #[prost(string, tag = "4")]
        pub player: String,
        #[prost(message, repeated, tag = "5")]
        pub allow: Vec<YggdrasilAllowPb>,
    }
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    pub struct PaddingPb {
        #[prost(int64, tag = "1")]
        pub length_min: i64,
        #[prost(int64, tag = "2")]
        pub length_max: i64,
        #[prost(int32, tag = "3")]
        pub direction: i32,
        #[prost(int64, tag = "4")]
        pub delay_min: i64,
        #[prost(int64, tag = "5")]
        pub delay_max: i64,
    }
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    pub struct ConfigPb {
        #[prost(string, tag = "1")]
        pub password: String,
        #[prost(bytes = "vec", tag = "8")]
        pub rsa_private_key: Vec<u8>,
        #[prost(bytes = "vec", tag = "9")]
        pub rsa_public_key: Vec<u8>,
        #[prost(string, tag = "10")]
        pub hostname: String,
        #[prost(message, repeated, tag = "11")]
        pub profiles: Vec<ProfilePb>,
        #[prost(message, repeated, tag = "12")]
        pub paddings: Vec<PaddingPb>,
        #[prost(message, optional, tag = "13")]
        pub yggdrasil: Option<YggdrasilPb>,
        #[prost(bool, tag = "14")]
        pub no_padding: bool,
        #[prost(string, tag = "15")]
        pub data_channel: String,
        #[prost(string, tag = "16")]
        pub padding_channel: String,
        #[prost(uint32, tag = "17")]
        pub protocol_version: u32,
    }

    impl From<&Config> for ConfigPb {
        fn from(config: &Config) -> Self {
            Self {
                password: config.password.clone(),
                rsa_private_key: config.rsa_private_key.clone(),
                rsa_public_key: config.rsa_public_key.clone(),
                hostname: config.hostname.clone(),
                profiles: config
                    .profiles
                    .iter()
                    .map(|p| ProfilePb {
                        username: p.username.clone(),
                        uuid: p.uuid.to_vec(),
                        textures_value: p.textures_value.clone(),
                        textures_signature: p.textures_signature.clone(),
                    })
                    .collect(),
                paddings: config
                    .paddings
                    .iter()
                    .map(|p| PaddingPb {
                        length_min: p.length_min,
                        length_max: p.length_max,
                        direction: p.direction,
                        delay_min: p.delay_min,
                        delay_max: p.delay_max,
                    })
                    .collect(),
                yggdrasil: config.yggdrasil.as_ref().map(|y| YggdrasilPb {
                    api: y.api.clone(),
                    username: y.username.clone(),
                    password: y.password.clone(),
                    player: y.player.clone(),
                    allow: y
                        .allow
                        .iter()
                        .map(|a| YggdrasilAllowPb {
                            uuid: a.uuid.to_vec(),
                            name: a.name.clone(),
                        })
                        .collect(),
                }),
                no_padding: config.no_padding,
                data_channel: config.data_channel.clone(),
                padding_channel: config.padding_channel.clone(),
                protocol_version: config.protocol_version,
            }
        }
    }

    impl From<ConfigPb> for Config {
        fn from(pb: ConfigPb) -> Self {
            fn uuid(bytes: &[u8]) -> [u8; 16] {
                let mut id = [0u8; 16];
                let n = bytes.len().min(16);
                id[..n].copy_from_slice(&bytes[..n]);
                id
            }
            Self {
                hostname: pb.hostname,
                profiles: pb
                    .profiles
                    .into_iter()
                    .map(|p| Profile {
                        username: p.username,
                        uuid: uuid(&p.uuid),
                        textures_value: p.textures_value,
                        textures_signature: p.textures_signature,
                    })
                    .collect(),
                password: pb.password,
                paddings: pb
                    .paddings
                    .into_iter()
                    .map(|p| Padding {
                        length_min: p.length_min,
                        length_max: p.length_max,
                        direction: p.direction,
                        delay_min: p.delay_min,
                        delay_max: p.delay_max,
                    })
                    .collect(),
                no_padding: pb.no_padding,
                data_channel: pb.data_channel,
                padding_channel: pb.padding_channel,
                protocol_version: pb.protocol_version,
                rsa_private_key: pb.rsa_private_key,
                rsa_public_key: pb.rsa_public_key,
                yggdrasil: pb.yggdrasil.map(|y| Yggdrasil {
                    api: y.api,
                    username: y.username,
                    password: y.password,
                    player: y.player,
                    allow: y
                        .allow
                        .into_iter()
                        .map(|a| YggdrasilAllow {
                            uuid: uuid(&a.uuid),
                            name: a.name,
                        })
                        .collect(),
                }),
            }
        }
    }
}
