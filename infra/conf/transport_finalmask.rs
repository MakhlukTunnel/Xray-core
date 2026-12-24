//! Mirrors Go infra/conf/transport_finalmask.go: JSON build layer for
//! finalmask layers (`finalmask.tcp` / `finalmask.udp` / `quicParams`).
//!
//! Sudoku/XMC/XICMP/TURN are core finalmasks, gated out of the client-only build, and
//! fail as Unsupported instead of building like Go. Built layers are
//! consumed by the finalmask manager (increment 196).

use crate::common::errors::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::net::IpAddr;

/// Go Int32Range JSON form: plain integer or "from-to" string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Int32Range {
    pub from: i32,
    pub to: i32,
}

impl Int32Range {
    pub fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }
}

pub fn parse_range_string(s: &str) -> std::result::Result<(i32, i32), String> {
    let s = s.trim();
    if let Ok(v) = s.parse::<i32>() {
        return Ok((v, v));
    }
    // Negative bounds: split on the '-' that is not a leading sign.
    let bytes = s.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'-' {
            let (a, b) = s.split_at(i);
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<i32>(), b[1..].trim().parse::<i32>()) {
                return Ok((lo, hi));
            }
        }
    }
    Err(format!("invalid range: {s}"))
}

impl<'de> Deserialize<'de> for Int32Range {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(d)?;
        match &value {
            Value::Number(n) => {
                let v = n
                    .as_i64()
                    .ok_or_else(|| serde::de::Error::custom("invalid integer range"))?;
                let v = i32::try_from(v)
                    .map_err(|_| serde::de::Error::custom("integer range out of bounds"))?;
                Ok(Self { from: v, to: v })
            }
            Value::String(s) => {
                let (from, to) = parse_range_string(s).map_err(serde::de::Error::custom)?;
                // Go ensureOrder swaps when From > To.
                Ok(if from <= to {
                    Self { from, to }
                } else {
                    Self { from: to, to: from }
                })
            }
            _ => Err(serde::de::Error::custom(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer.",
            )),
        }
    }
}

/// Go PraseByteSlice (sic).
pub fn parse_byte_slice(data: Option<&Value>, typ: &str) -> Result<Vec<u8>> {
    match typ.to_ascii_lowercase().as_str() {
        "" | "array" => match data {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| Error::Message(format!("invalid byte value: {v}")))
                })
                .collect(),
            Some(other) => Err(Error::Message(format!(
                "json: cannot unmarshal {} into Go value of type []uint8",
                json_kind(other)
            ))),
        },
        "str" => match data {
            Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
            _ => Err(Error::Message(
                "json: cannot unmarshal into Go value of type string".into(),
            )),
        },
        "hex" => match data {
            Some(Value::String(s)) => {
                hex_decode(s).map_err(|e| Error::Message(format!("encoding/hex: {e}")))
            }
            _ => Err(Error::Message(
                "json: cannot unmarshal into Go value of type string".into(),
            )),
        },
        "base64" => match data {
            Some(Value::String(s)) => {
                base64_decode(s).map_err(|e| Error::Message(format!("illegal base64 data: {e}")))
            }
            _ => Err(Error::Message(
                "json: cannot unmarshal into Go value of type string".into(),
            )),
        },
        _ => Err(Error::Message("unknown type".into())),
    }
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd length hex string".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| format!("invalid byte: {:?}", &s[i..i + 2]))
        })
        .collect()
}

fn base64_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("input length is not a multiple of 4".into());
    }
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
            } else if pad > 0 {
                return Err("unexpected padding".into());
            } else {
                vals[i] = TABLE
                    .iter()
                    .position(|&t| t == c)
                    .ok_or_else(|| format!("invalid character {:?}", c as char))?
                    as u32;
            }
        }
        if pad > 2 {
            return Err("too much padding".into());
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ---------- built mask shapes (proto-equivalent) ----------

#[derive(Debug, Clone, PartialEq)]
pub enum BuiltMask {
    Filter(FilterConfig),
    ProxyProtocol(ProxyProtocolConfig),
    Fragment(crate::transport::internet::finalmask::fragment::Config),
    Noise(NoiseConfig),
    MkcpLegacy(super::conf::MkcpLegacyConfig),
    Salamander(SalamanderConfig),
    Gecko(GeckoConfig),
    UdpHop(UdpHopConfig),
    HeaderCustomTcp(HeaderCustomTcpConfig),
    HeaderCustomUdp(HeaderCustomUdpConfig),
    Realm(crate::transport::internet::finalmask::realm::Config),
    #[cfg(not(feature = "client-only"))]
    Xdns(crate::transport::internet::finalmask::xdns::Config),
    #[cfg(not(feature = "client-only"))]
    Sudoku(crate::transport::internet::finalmask::sudoku::SudokuConfig),
    #[cfg(not(feature = "client-only"))]
    Xicmp(crate::transport::internet::finalmask::xicmp::conn::Config),
    #[cfg(not(feature = "client-only"))]
    Turn(crate::transport::internet::finalmask::turn::Config),
    #[cfg(not(feature = "client-only"))]
    Xmc(crate::transport::internet::finalmask::xmc::Config),
}

/// Runtime filter config (increment 184): built masks hold the
/// transport config directly, like realm/custom/xdns/noise.
pub type FilterConfig = crate::transport::internet::finalmask::filter::Config;

/// Runtime proxy-protocol config (increment 186): built masks
/// hold the transport config directly, like filter.
pub type ProxyProtocolConfig = crate::transport::internet::finalmask::proxyprotocol::Config;

/// Runtime noise types (increment 179): built masks hold the
/// transport config directly, like realm/custom/xdns.
pub type NoiseSegment = crate::transport::internet::finalmask::noise::Segment;
pub type NoiseItemBuilt = crate::transport::internet::finalmask::noise::Item;
pub type NoiseConfig = crate::transport::internet::finalmask::noise::Config;

/// Runtime udphop config (increment 187): built masks hold the
/// transport config directly, like proxy-protocol.
pub type UdpHopConfig = crate::transport::internet::finalmask::udphop::Config;

/// Runtime salamander/gecko configs (increment 195): built masks
/// hold the transport config directly, like udphop. A `packetSize`
/// range builds Gecko, otherwise plain Salamander, as Go
/// `Salamander.Build`.
pub type SalamanderConfig = crate::transport::internet::finalmask::salamander::Config;
pub type GeckoConfig = crate::transport::internet::finalmask::salamander::GeckoConfig;

/// Runtime header/custom types (increment 177): built masks hold
/// the transport config directly, like realm.
pub type CustomExpr = crate::transport::internet::finalmask::header::custom::Expr;
pub type CustomExprArg = crate::transport::internet::finalmask::header::custom::ExprArg;
pub type CustomTcpItem = crate::transport::internet::finalmask::header::custom::TCPItem;
pub type HeaderCustomTcpConfig = crate::transport::internet::finalmask::header::custom::TCPConfig;
pub type CustomUdpItem = crate::transport::internet::finalmask::header::custom::UDPItem;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HeaderCustomUdpConfig {
    pub standalone: bool,
    pub client: Vec<CustomUdpItem>,
    pub server: Vec<CustomUdpItem>,
}

impl HeaderCustomUdpConfig {
    pub fn udp_config(&self) -> crate::transport::internet::finalmask::header::custom::UDPConfig {
        crate::transport::internet::finalmask::header::custom::UDPConfig {
            client: self.client.clone(),
            server: self.server.clone(),
        }
    }

    pub fn standalone_config(
        &self,
    ) -> crate::transport::internet::finalmask::header::custom::UDPStandaloneConfig {
        crate::transport::internet::finalmask::header::custom::UDPStandaloneConfig {
            client: self.client.clone(),
            server: self.server.clone(),
        }
    }
}

// ---------- JSON shapes ----------

fn de<'a, T: Deserialize<'a>>(settings: &'a Value) -> Result<T> {
    T::deserialize(settings).map_err(|e| Error::Message(e.to_string()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FilterJson {
    #[serde(default, rename = "blockedSourceIPs")]
    blocked: Vec<String>,
    #[serde(default, rename = "allowedSourceIPs")]
    allowed: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProxyProtocolJson {
    #[serde(default)]
    version: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FragmentJson {
    #[serde(default)]
    packets: String,
    #[serde(default)]
    length: Int32Range,
    #[serde(default)]
    delay: Int32Range,
    #[serde(default)]
    lengths: Vec<Int32Range>,
    #[serde(default)]
    delays: Vec<Int32Range>,
    #[serde(default, rename = "maxSplit")]
    max_split: Int32Range,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NoiseItemJson {
    #[serde(default)]
    rand: Int32Range,
    #[serde(default, rename = "randRange")]
    rand_range: Option<Int32Range>,
    #[serde(default, rename = "type")]
    typ: String,
    #[serde(default)]
    packet: Option<Value>,
    #[serde(default)]
    delay: Int32Range,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NoiseJson {
    #[serde(default)]
    reset: Int32Range,
    #[serde(default)]
    noise: Vec<NoiseItemJson>,
    #[serde(default)]
    script: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SalamanderJson {
    #[serde(default)]
    password: String,
    #[serde(default, rename = "packetSize")]
    packet_size: Int32Range,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct UdpHopJson {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    interval: Int32Range,
    #[serde(default, rename = "remoteIPs")]
    remote_ips: Vec<String>,
    #[serde(default, rename = "remotePorts")]
    remote_ports: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CustomTransformJson {
    #[serde(default)]
    op: String,
    #[serde(default)]
    args: Vec<CustomTransformArgJson>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CustomTransformArgJson {
    #[serde(default, rename = "type")]
    typ: String,
    #[serde(default)]
    bytes: Option<Value>,
    #[serde(default)]
    u64: Option<u64>,
    #[serde(default)]
    reuse: String,
    #[serde(default)]
    metadata: String,
    #[serde(default)]
    transform: Option<Box<CustomTransformJson>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TcpItemJson {
    #[serde(default)]
    delay: Int32Range,
    #[serde(default)]
    rand: i32,
    #[serde(default, rename = "randRange")]
    rand_range: Option<Int32Range>,
    #[serde(default)]
    capture: String,
    #[serde(default, rename = "type")]
    typ: String,
    #[serde(default)]
    reuse: String,
    #[serde(default)]
    transform: Option<CustomTransformJson>,
    #[serde(default)]
    packet: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HeaderCustomTcpJson {
    #[serde(default)]
    clients: Vec<Vec<TcpItemJson>>,
    #[serde(default)]
    servers: Vec<Vec<TcpItemJson>>,
    #[serde(default)]
    errors: Vec<Vec<TcpItemJson>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct UdpItemJson {
    #[serde(default)]
    rand: i32,
    #[serde(default, rename = "randRange")]
    rand_range: Option<Int32Range>,
    #[serde(default)]
    capture: String,
    #[serde(default, rename = "type")]
    typ: String,
    #[serde(default)]
    reuse: String,
    #[serde(default)]
    transform: Option<CustomTransformJson>,
    #[serde(default)]
    packet: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HeaderCustomUdpJson {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    client: Vec<UdpItemJson>,
    #[serde(default)]
    server: Vec<UdpItemJson>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RealmTlsJson {
    #[serde(default, rename = "serverName")]
    server_name: String,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default, rename = "disableSystemRoot")]
    disable_system_root: bool,
    #[serde(default, rename = "minVersion")]
    min_version: String,
    #[serde(default, rename = "maxVersion")]
    max_version: String,
    #[serde(default, rename = "cipherSuites")]
    cipher_suites: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default, rename = "rejectUnknownSni")]
    reject_unknown_sni: bool,
    #[serde(default, rename = "enableSessionResumption")]
    enable_session_resumption: bool,
    #[serde(default, rename = "useSystemCa")]
    use_system_ca: bool,
    #[serde(
        default,
        rename = "curvePreferences",
        deserialize_with = "super::router::optional_string_list"
    )]
    curve_preferences: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RealmJson {
    #[serde(default)]
    url: String,
    #[serde(default, rename = "stunServers")]
    stun_servers: Vec<String>,
    #[serde(default, rename = "tlsConfig")]
    tls_config: Option<RealmTlsJson>,
    #[serde(default, rename = "ipMode")]
    ip_mode: String,
    #[serde(default, rename = "portMapping")]
    port_mapping: Option<crate::transport::internet::finalmask::realm::PortMapping>,
}

#[cfg(not(feature = "client-only"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct XdnsDomainJson {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default, rename = "lenLimit")]
    len_limit: i32,
    #[serde(default, rename = "labelLimit")]
    label_limit: i32,
    #[serde(default)]
    types: Vec<i32>,
    #[serde(default)]
    edns0: i32,
    #[serde(default)]
    alphabet: String,
}

#[cfg(not(feature = "client-only"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct XdnsResolverJson {
    #[serde(default)]
    addrs: Vec<String>,
    #[serde(default)]
    worker: i32,
    #[serde(default, rename = "tlsConfig")]
    tls_config: Option<RealmTlsJson>,
    #[serde(default, rename = "quicConfig")]
    quic_config: Option<QuicParamsConfig>,
}

#[cfg(not(feature = "client-only"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct XdnsJson {
    #[serde(default)]
    domains: Vec<XdnsDomainJson>,
    #[serde(default)]
    resolvers: Vec<XdnsResolverJson>,
    #[serde(default, rename = "extraPoll")]
    extra_poll: i32,
}

// ---------- builders ----------

fn build_filter(settings: &Value) -> Result<BuiltMask> {
    let c: FilterJson = de(settings)?;
    let blocked = crate::common::geodata::rule_parser::parse_ip_rules(&c.blocked, None)
        .map_err(|e| Error::Message(format!("invalid \"blockedSourceIPs\" > {e}")))?;
    let allowed = crate::common::geodata::rule_parser::parse_ip_rules(&c.allowed, None)
        .map_err(|e| Error::Message(format!("invalid \"allowedSourceIPs\" > {e}")))?;
    Ok(BuiltMask::Filter(FilterConfig {
        blocked_source_ips: blocked,
        allowed_source_ips: allowed,
    }))
}

fn build_proxy_protocol(settings: &Value) -> Result<BuiltMask> {
    let c: ProxyProtocolJson = de(settings)?;
    let version = if c.version == 0 { 2 } else { c.version };
    if version != 1 && version != 2 {
        return Err(Error::Message(
            "PROXY protocol version must be 1 or 2".into(),
        ));
    }
    Ok(BuiltMask::ProxyProtocol(ProxyProtocolConfig { version }))
}

fn build_fragment(settings: &Value) -> Result<BuiltMask> {
    let c: FragmentJson = de(settings)?;
    let mut cfg = crate::transport::internet::finalmask::fragment::Config::default();
    match c.packets.to_ascii_lowercase().as_str() {
        "tlshello" => {
            cfg.packets_from = 0;
            cfg.packets_to = 1;
        }
        "" => {
            cfg.packets_from = 0;
            cfg.packets_to = 0;
        }
        _ => {
            let (from, to) = parse_range_string(&c.packets)
                .map_err(|e| Error::Message(format!("Invalid PacketsFrom > {e}")))?;
            cfg.packets_from = from as i64;
            cfg.packets_to = to as i64;
            if cfg.packets_from == 0 {
                return Err(Error::Message("PacketsFrom can't be 0".into()));
            }
        }
    }
    let lengths = if c.lengths.is_empty() {
        vec![c.length]
    } else {
        c.lengths
    };
    for r in &lengths {
        cfg.lengths_min.push(r.from as i64);
        cfg.lengths_max.push(r.to as i64);
    }
    if cfg.lengths_min.last() == Some(&0) {
        return Err(Error::Message("last lengths entry min can't be 0".into()));
    }
    let delays = if c.delays.is_empty() {
        vec![c.delay]
    } else {
        c.delays
    };
    for r in &delays {
        cfg.delays_min.push(r.from as i64);
        cfg.delays_max.push(r.to as i64);
    }
    cfg.length_min = cfg.lengths_min[0];
    cfg.length_max = cfg.lengths_max[0];
    cfg.delay_min = cfg.delays_min[0];
    cfg.delay_max = cfg.delays_max[0];
    cfg.max_split_min = c.max_split.from as i64;
    cfg.max_split_max = c.max_split.to as i64;
    Ok(BuiltMask::Fragment(cfg))
}

pub fn parse_noise_exp(exp: &str) -> Result<Vec<NoiseSegment>> {
    let mut segments = Vec::new();
    let mut rest = exp;
    loop {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        if !trimmed.starts_with('<') {
            let near: String = trimmed.chars().take_while(|c| *c != '<').collect();
            return Err(Error::Message(format!("invalid noise exp near {near}")));
        }
        let Some(end) = trimmed.find('>') else {
            return Err(Error::Message(format!("invalid noise exp near {trimmed}")));
        };
        let inner = trimmed[1..end].trim();
        let (key, arg) = match inner.split_once(char::is_whitespace) {
            Some((k, a)) => (k, a.trim()),
            None => (inner, ""),
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(Error::Message(format!(
                "invalid noise exp near {}",
                &trimmed[..=end]
            )));
        }
        segments.push(build_noise_segment(key, arg)?);
        rest = &trimmed[end + 1..];
    }
    if segments.is_empty() {
        return Err(Error::Message(format!("empty noise exp: {exp}")));
    }
    Ok(segments)
}

fn build_noise_segment(key: &str, arg: &str) -> Result<NoiseSegment> {
    let size_segment = |kind: i32| -> Result<NoiseSegment> {
        if arg.is_empty() {
            return Err(Error::Message(format!("<{key}> in noise exp needs a size")));
        }
        let (lo, hi) = parse_range_string(arg).map_err(Error::Message)?;
        if lo < 0 || hi < lo || hi > 65535 {
            return Err(Error::Message(format!("invalid size in noise exp: {arg}")));
        }
        Ok(NoiseSegment {
            kind,
            bytes: Vec::new(),
            min_size: lo as i64,
            max_size: hi as i64,
        })
    };
    match key {
        "b" => {
            let joined: String = arg.split_whitespace().collect();
            let hex_str = joined
                .strip_prefix("0x")
                .or_else(|| joined.strip_prefix("0X"))
                .unwrap_or(&joined);
            if hex_str.is_empty() {
                return Err(Error::Message("empty bytes in noise exp".into()));
            }
            let raw = hex_decode(hex_str)
                .map_err(|e| Error::Message(format!("invalid hex in noise exp: {arg} > {e}")))?;
            Ok(NoiseSegment {
                kind: 0,
                bytes: raw,
                min_size: 0,
                max_size: 0,
            })
        }
        "r" => size_segment(1),
        "rc" => size_segment(2),
        "rd" => size_segment(3),
        "t" | "c" | "n" => {
            if !arg.is_empty() {
                return Err(Error::Message(format!(
                    "<{key}> in noise exp takes no argument"
                )));
            }
            Ok(NoiseSegment {
                kind: match key {
                    "t" => 4,
                    "c" => 5,
                    _ => 6,
                },
                ..Default::default()
            })
        }
        _ => Err(Error::Message(format!("unknown <{key}> in noise exp"))),
    }
}

fn build_noise(settings: &Value) -> Result<BuiltMask> {
    let c: NoiseJson = de(settings)?;
    if !c.script.is_empty() {
        if !c.noise.is_empty() {
            return Err(Error::Message(
                "\"script\" and \"noise\" can't be used together".into(),
            ));
        }
        crate::common::lua::program::Program::compile(&c.script)
            .map_err(|e| Error::Message(format!("failed to compile the noise script > {e}")))?;
        return Ok(BuiltMask::Noise(NoiseConfig {
            reset_min: c.reset.from as i64,
            reset_max: c.reset.to as i64,
            items: Vec::new(),
            script: c.script,
        }));
    }
    let mut items = Vec::new();
    for item in &c.noise {
        let has_packet = item.packet.as_ref().is_some_and(|p| !p.is_null());
        if has_packet && item.rand.to > 0 {
            return Err(Error::Message(
                "len(item.Packet) > 0 && item.Rand.To > 0".into(),
            ));
        }
        if item.typ.eq_ignore_ascii_case("exp") {
            let exp = item
                .packet
                .as_ref()
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    Error::Message("\"packet\" of noise \"type\": \"exp\" must be a string".into())
                })?;
            items.push(NoiseItemBuilt {
                delay_min: item.delay.from as i64,
                delay_max: item.delay.to as i64,
                segments: parse_noise_exp(exp)?,
                ..Default::default()
            });
            continue;
        }
        let rand_range = item.rand_range.unwrap_or(Int32Range::new(0, 255));
        if rand_range.from < 0 || rand_range.to > 255 {
            return Err(Error::Message("invalid randRange".into()));
        }
        items.push(NoiseItemBuilt {
            rand_min: item.rand.from as i64,
            rand_max: item.rand.to as i64,
            rand_range_min: rand_range.from,
            rand_range_max: rand_range.to,
            packet: parse_byte_slice(item.packet.as_ref(), &item.typ)?,
            delay_min: item.delay.from as i64,
            delay_max: item.delay.to as i64,
            segments: Vec::new(),
        });
    }
    Ok(BuiltMask::Noise(NoiseConfig {
        reset_min: c.reset.from as i64,
        reset_max: c.reset.to as i64,
        items,
        script: String::new(),
    }))
}

fn build_salamander(settings: &Value) -> Result<BuiltMask> {
    let c: SalamanderJson = de(settings)?;
    if c.packet_size.to > 0 {
        if c.packet_size.from <= 0 || c.packet_size.to > 2048 {
            return Err(Error::Message("gecko: invalid min/max packet size".into()));
        }
        return Ok(BuiltMask::Gecko(GeckoConfig {
            password: c.password,
            min_packet_size: c.packet_size.from,
            max_packet_size: c.packet_size.to,
        }));
    }
    Ok(BuiltMask::Salamander(SalamanderConfig {
        password: c.password,
    }))
}

fn build_udphop(settings: &Value) -> Result<BuiltMask> {
    let c: UdpHopJson = de(settings)?;
    let (mut local, mut remote, mut remote_once) = (false, false, false);
    for mode in c.mode.split(',') {
        match mode.to_ascii_lowercase().as_str() {
            "intervallocal" => local = true,
            "intervalremote" => remote = true,
            "perconnremote" => remote_once = true,
            _ => return Err(Error::Message(format!("invalid mode {mode}"))),
        }
    }
    let mut remote_ips = Vec::new();
    for ip in &c.remote_ips {
        if let Some((addr, prefix)) = ip.split_once('/') {
            let parsed: IpAddr = addr
                .parse()
                .map_err(|_| Error::Message(format!("invalid ip {ip}")))?;
            let bits = if parsed.is_ipv4() { 32 } else { 128 };
            let prefix: u32 = prefix
                .parse()
                .ok()
                .filter(|p| *p <= bits)
                .ok_or_else(|| Error::Message(format!("invalid ip {ip}")))?;
            remote_ips.push(format!("{parsed}/{prefix}"));
        } else {
            let parsed: IpAddr = ip
                .parse()
                .map_err(|_| Error::Message(format!("invalid ip {ip}")))?;
            let bits = if parsed.is_ipv4() { 32 } else { 128 };
            remote_ips.push(format!("{parsed}/{bits}"));
        }
    }
    let mut interval = c.interval;
    if interval.from == 0 && interval.to == 0 {
        interval = Int32Range::new(30, 30);
    }
    if interval.from < 5 {
        return Err(Error::Message("interval must be at least 5".into()));
    }
    let remote_ports = match &c.remote_ports {
        None => Vec::new(),
        Some(v) => super::router::port_list(Some(v.clone()))?
            .map(|list| {
                list.range
                    .iter()
                    .flat_map(|r| r.from..=r.to)
                    .collect::<Vec<u32>>()
            })
            .unwrap_or_default(),
    };
    Ok(BuiltMask::UdpHop(UdpHopConfig {
        local,
        remote,
        remote_once,
        interval_min: interval.from as i64,
        interval_max: interval.to as i64,
        remote_ips,
        remote_ports,
    }))
}

fn validate_var_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(Error::Message("invalid variable name".into()));
    }
    Ok(())
}

fn validate_custom_item(
    capture: &str,
    packet: Option<&Value>,
    rand: i32,
    reuse: &str,
    transform: Option<&CustomTransformJson>,
) -> Result<()> {
    validate_var_name(capture)?;
    validate_var_name(reuse)?;
    let mut kinds = 0;
    if packet.is_some_and(|p| !p.is_null()) {
        kinds += 1;
    }
    if rand > 0 {
        kinds += 1;
    }
    if !reuse.is_empty() {
        kinds += 1;
    }
    if transform.is_some() {
        kinds += 1;
    }
    if kinds > 1 || (kinds == 0 && !capture.is_empty()) {
        return Err(Error::Message("exactly one item kind must be set".into()));
    }
    Ok(())
}

fn build_custom_transform(t: Option<&CustomTransformJson>) -> Result<Option<CustomExpr>> {
    let Some(t) = t else { return Ok(None) };
    if t.op.is_empty() {
        return Err(Error::Message("transform op is required".into()));
    }
    if t.args.is_empty() {
        return Err(Error::Message("transform args are required".into()));
    }
    let mut args = Vec::new();
    for arg in &t.args {
        args.push(build_custom_transform_arg(arg)?);
    }
    Ok(Some(CustomExpr {
        op: t.op.clone(),
        args,
    }))
}

fn build_custom_transform_arg(arg: &CustomTransformArgJson) -> Result<CustomExprArg> {
    let mut kinds = 0;
    if arg.bytes.as_ref().is_some_and(|b| !b.is_null()) {
        kinds += 1;
    }
    if arg.u64.is_some() {
        kinds += 1;
    }
    if !arg.reuse.is_empty() {
        kinds += 1;
    }
    if !arg.metadata.is_empty() {
        kinds += 1;
    }
    if arg.transform.is_some() {
        kinds += 1;
    }
    if kinds != 1 {
        return Err(Error::Message(
            "transform arg must set exactly one value".into(),
        ));
    }
    if arg.bytes.as_ref().is_some_and(|b| !b.is_null()) {
        return Ok(CustomExprArg {
            value: Some(crate::transport::internet::finalmask::header::custom::config::expr_arg::Value::Bytes(parse_byte_slice(arg.bytes.as_ref(), &arg.typ)?)),
        });
    }
    if let Some(v) = arg.u64 {
        return Ok(CustomExprArg {
            value: Some(
                crate::transport::internet::finalmask::header::custom::config::expr_arg::Value::U64(
                    v,
                ),
            ),
        });
    }
    if !arg.reuse.is_empty() {
        validate_var_name(&arg.reuse)?;
        return Ok(CustomExprArg {
            value: Some(
                crate::transport::internet::finalmask::header::custom::config::expr_arg::Value::Var(
                    arg.reuse.clone(),
                ),
            ),
        });
    }
    if !arg.metadata.is_empty() {
        return Ok(CustomExprArg { value: Some(crate::transport::internet::finalmask::header::custom::config::expr_arg::Value::Metadata(arg.metadata.clone())) });
    }
    let expr = build_custom_transform(arg.transform.as_deref())?
        .ok_or_else(|| Error::Message("transform arg must set exactly one value".into()))?;
    Ok(CustomExprArg {
        value: Some(
            crate::transport::internet::finalmask::header::custom::config::expr_arg::Value::Expr(
                Box::new(expr),
            ),
        ),
    })
}

fn rand_range(r: Option<Int32Range>) -> Result<Int32Range> {
    let r = r.unwrap_or(Int32Range::new(0, 255));
    if r.from < 0 || r.to > 255 {
        return Err(Error::Message("invalid randRange".into()));
    }
    Ok(r)
}

fn build_header_custom_tcp(settings: &Value) -> Result<BuiltMask> {
    let c: HeaderCustomTcpJson = de(settings)?;
    let convert = |seqs: &[Vec<TcpItemJson>]| -> Result<
        Vec<crate::transport::internet::finalmask::header::custom::TCPSequence>,
    > {
        let mut out = Vec::new();
        for seq in seqs {
            let mut items = Vec::new();
            for item in seq {
                validate_custom_item(
                    &item.capture,
                    item.packet.as_ref(),
                    item.rand,
                    &item.reuse,
                    item.transform.as_ref(),
                )?;
                let rr = rand_range(item.rand_range)?;
                items.push(CustomTcpItem {
                    delay_min: item.delay.from as i64,
                    delay_max: item.delay.to as i64,
                    rand: item.rand,
                    rand_min: rr.from,
                    rand_max: rr.to,
                    packet: parse_byte_slice(item.packet.as_ref(), &item.typ)?,
                    save: item.capture.clone(),
                    var: item.reuse.clone(),
                    expr: build_custom_transform(item.transform.as_ref())?,
                });
            }
            out.push(
                crate::transport::internet::finalmask::header::custom::TCPSequence {
                    sequence: items,
                },
            );
        }
        Ok(out)
    };
    Ok(BuiltMask::HeaderCustomTcp(HeaderCustomTcpConfig {
        clients: convert(&c.clients)?,
        servers: convert(&c.servers)?,
        errors: convert(&c.errors)?,
    }))
}

fn build_header_custom_udp(settings: &Value) -> Result<BuiltMask> {
    let c: HeaderCustomUdpJson = de(settings)?;
    match c.mode.as_str() {
        "" | "prefix" | "standalone" => {}
        _ => return Err(Error::Message("unknown udp mode".into())),
    }
    let convert = |items: &[UdpItemJson]| -> Result<Vec<CustomUdpItem>> {
        let mut out = Vec::new();
        for item in items {
            validate_custom_item(
                &item.capture,
                item.packet.as_ref(),
                item.rand,
                &item.reuse,
                item.transform.as_ref(),
            )?;
            let rr = rand_range(item.rand_range)?;
            out.push(CustomUdpItem {
                rand: item.rand,
                rand_min: rr.from,
                rand_max: rr.to,
                packet: parse_byte_slice(item.packet.as_ref(), &item.typ)?,
                save: item.capture.clone(),
                var: item.reuse.clone(),
                expr: build_custom_transform(item.transform.as_ref())?,
            });
        }
        Ok(out)
    };
    Ok(BuiltMask::HeaderCustomUdp(HeaderCustomUdpConfig {
        standalone: c.mode == "standalone",
        client: convert(&c.client)?,
        server: convert(&c.server)?,
    }))
}

fn percent_decode(s: &str) -> std::result::Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("invalid URL escape {:?}", &s[i..]));
            }
            out.push(
                u8::from_str_radix(&s[i + 1..i + 3], 16)
                    .map_err(|_| format!("invalid URL escape {:?}", &s[i..i + 3]))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

fn build_realm(settings: &Value) -> Result<BuiltMask> {
    let c: RealmJson = de(settings)?;
    let (raw_scheme, rest) = c
        .url
        .split_once("://")
        .ok_or_else(|| Error::Message(format!("parse {:?}: missing protocol scheme", c.url)))?;
    let scheme = match raw_scheme {
        "realm" => "https",
        "realm+http" => "http",
        other => return Err(Error::Message(format!("invalid scheme{other}"))),
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, rest)) => (
                h.to_string(),
                rest.strip_prefix(':').unwrap_or("").to_string(),
            ),
            None => (hostport.to_string(), String::new()),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (hostport.to_string(), String::new()),
        }
    };
    if host.is_empty() {
        return Err(Error::Message("invalid host".into()));
    }
    let port = if port.is_empty() {
        if scheme == "http" { "80" } else { "443" }.to_string()
    } else {
        port
    };
    let token = percent_decode(userinfo).map_err(Error::Message)?;
    if token.is_empty() {
        return Err(Error::Message("invalid token".into()));
    }
    let id = percent_decode(path).map_err(Error::Message)?;
    if id.is_empty() {
        return Err(Error::Message("invalid id".into()));
    }
    if c.stun_servers.is_empty() {
        return Err(Error::Message("empty stunServers".into()));
    }
    for s in &c.stun_servers {
        // Go net.SplitHostPort.
        let ok = if let Some(stripped) = s.strip_prefix('[') {
            stripped
                .split_once(']')
                .is_some_and(|(_, rest)| rest.starts_with(':') && rest.len() > 1)
        } else {
            s.rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && !p.is_empty() && !h.contains(':'))
        };
        if !ok {
            return Err(Error::Message(format!(
                "address {s}: missing port in address"
            )));
        }
    }
    // Go builds tlsConfig via TLSConfig.Build when present.
    let tls_config = c
        .tls_config
        .map(|t| crate::transport::internet::tls::config_pb::Config {
            server_name: t.server_name,
            next_protocol: t.alpn,
            enable_session_resumption: t.enable_session_resumption,
            disable_system_root: t.disable_system_root,
            min_version: t.min_version,
            max_version: t.max_version,
            cipher_suites: t.cipher_suites,
            fingerprint: t.fingerprint,
            reject_unknown_sni: t.reject_unknown_sni,
            use_system_ca: t.use_system_ca,
            curve_preferences: t.curve_preferences.unwrap_or_default(),
            ..Default::default()
        });
    Ok(BuiltMask::Realm(
        crate::transport::internet::finalmask::realm::Config {
            scheme: scheme.to_string(),
            host,
            port,
            token,
            id,
            stun_servers: c.stun_servers,
            tls_config,
            ip_mode: c.ip_mode.to_ascii_lowercase(),
            port_mapping: c.port_mapping,
        },
    ))
}

#[cfg(not(feature = "client-only"))]
fn build_xdns(settings: &Value) -> Result<BuiltMask> {
    use crate::transport::internet::finalmask::xdns::config_pb::{
        Config as XdnsConfig, DomainProto, QuicParams, ResolverProto,
    };
    let c: XdnsJson = de(settings)?;
    let mut domains = Vec::new();
    for d in &c.domains {
        let len_limit = if d.len_limit == 0 { 255 } else { d.len_limit };
        let label_limit = if d.label_limit == 0 {
            63
        } else {
            d.label_limit
        };
        for name in &d.names {
            // Go validates with all four types regardless of the
            // configured Types (copied to proto as-is).
            let domain = crate::transport::internet::finalmask::xdns::Domain::new(
                name,
                len_limit,
                label_limit,
                &[1, 5, 16, 28],
                d.edns0 as u16,
                &d.alphabet,
            )?;
            let _ = domain.show();
            domains.push(DomainProto {
                name: name.clone(),
                len_limit,
                label_limit,
                types: d.types.clone(),
                edns0: d.edns0,
                alphabet: d.alphabet.clone(),
            });
        }
    }
    let mut resolvers = Vec::new();
    for r in &c.resolvers {
        let worker = if r.worker == 0 { 32 } else { r.worker };
        let tls_config =
            r.tls_config
                .as_ref()
                .map(|t| crate::transport::internet::tls::config_pb::Config {
                    server_name: t.server_name.clone(),
                    next_protocol: t.alpn.clone(),
                    enable_session_resumption: t.enable_session_resumption,
                    disable_system_root: t.disable_system_root,
                    min_version: t.min_version.clone(),
                    max_version: t.max_version.clone(),
                    cipher_suites: t.cipher_suites.clone(),
                    fingerprint: t.fingerprint.clone(),
                    reject_unknown_sni: t.reject_unknown_sni,
                    use_system_ca: t.use_system_ca,
                    curve_preferences: t.curve_preferences.clone().unwrap_or_default(),
                    ..Default::default()
                });
        let quic_config = r
            .quic_config
            .as_ref()
            .map(|q| {
                if q.congestion.eq_ignore_ascii_case("brutal") {
                    return Err(Error::Config(
                        "XDNS: \"brutal\" is for Hysteria, use \"force-brutal\", \"bbr\" or \"reno\""
                            .into(),
                    ));
                }
                q.build().map(|b| QuicParams {
                    congestion: b.congestion,
                    bbr_profile: b.bbr_profile,
                    brutal_up: b.brutal_up,
                    brutal_down: b.brutal_down,
                    brutal_disable_loss_compensation: b.brutal_disable_loss_compensation,
                    init_stream_receive_window: b.init_stream_receive_window,
                    max_stream_receive_window: b.max_stream_receive_window,
                    init_conn_receive_window: b.init_conn_receive_window,
                    max_conn_receive_window: b.max_conn_receive_window,
                    max_idle_timeout: b.max_idle_timeout,
                    keep_alive_period: b.keep_alive_period,
                    disable_path_mtu_discovery: b.disable_path_mtu_discovery,
                    disable_chrome_parrot: b.disable_chrome_parrot,
                    disable_gso: b.disable_gso,
                    max_incoming_streams: b.max_incoming_streams,
                    disable_stateless_reset: b.disable_stateless_reset,
                })
            })
            .transpose()?;
        for addr in &r.addrs {
            let url = if addr.contains("://") {
                addr.clone()
            } else {
                format!("udp://{addr}")
            };
            let (scheme, rest) = url
                .split_once("://")
                .ok_or_else(|| Error::Message(format!("parse {url:?}: missing protocol scheme")))?;
            let scheme = scheme.to_ascii_lowercase();
            let addr = match scheme.as_str() {
                "tcp" | "udp" => {
                    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                    let authority = authority.rsplit('@').next().unwrap_or(authority);
                    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
                        match stripped.split_once(']') {
                            Some((h, rest)) => (
                                h.to_string(),
                                rest.strip_prefix(':').unwrap_or("").to_string(),
                            ),
                            None => (authority.to_string(), String::new()),
                        }
                    } else {
                        match authority.rsplit_once(':') {
                            Some((h, p)) if !h.contains(':') => (h.to_string(), p.to_string()),
                            _ => (authority.to_string(), String::new()),
                        }
                    };
                    let port = if port.is_empty() { "53" } else { &port };
                    // net.JoinHostPort
                    if host.contains(':') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    }
                }
                "https" => url.clone(),
                _ => return Err(Error::Message("invalid protocol".into())),
            };
            resolvers.push(ResolverProto {
                r#type: scheme,
                addr,
                worker,
                tls_config: tls_config.clone(),
                quic_config: quic_config.clone(),
            });
        }
    }
    if !(0..=3).contains(&c.extra_poll) {
        return Err(Error::Message("c.ExtraPoll < 0 || c.ExtraPoll > 3".into()));
    }
    Ok(BuiltMask::Xdns(XdnsConfig {
        domains,
        resolvers,
        extra_poll: c.extra_poll,
    }))
}

/// Go Mask.Build: dispatch by type for the tcp/udp loader tables.
#[cfg(not(feature = "client-only"))]
fn build_sudoku(settings: &Value) -> Result<BuiltMask> {
    let config: crate::transport::internet::finalmask::sudoku::SudokuConfig = de(settings)?;
    // Validate tables/ascii/padding at config time like Go use.
    crate::transport::internet::finalmask::sudoku::SudokuTcpConn::new_client(&config)?;
    Ok(BuiltMask::Sudoku(config))
}

#[cfg(not(feature = "client-only"))]
fn build_xicmp(settings: &Value) -> Result<BuiltMask> {
    #[derive(serde::Deserialize, Default)]
    struct Json {
        #[serde(default)]
        dgram: bool,
        #[serde(default)]
        ips: Vec<String>,
    }
    let json: Json = de(settings)?;
    for ip in &json.ips {
        ip.parse::<std::net::IpAddr>()
            .map_err(|e| Error::Message(e.to_string()))?;
    }
    Ok(BuiltMask::Xicmp(
        crate::transport::internet::finalmask::xicmp::conn::Config {
            dgram: json.dgram,
            ips: json.ips,
        },
    ))
}

#[cfg(not(feature = "client-only"))]
fn build_turn(settings: &Value) -> Result<BuiltMask> {
    #[derive(serde::Deserialize, Default)]
    struct ServerJson {
        #[serde(default)]
        server: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
    }
    #[derive(serde::Deserialize, Default)]
    struct Json {
        #[serde(default)]
        servers: Vec<Option<ServerJson>>,
        #[serde(default)]
        timeout: i64,
        #[serde(default)]
        lifetime: i64,
        #[serde(default)]
        idle: i64,
        #[serde(default, rename = "noChannelBind")]
        no_channel_bind: bool,
    }
    let json: Json = de(settings)?;
    if json.servers.is_empty() {
        return Err(Error::Message("\"servers\" cannot be empty".into()));
    }
    let mut servers = Vec::new();
    for entry in json.servers {
        let entry = entry.ok_or_else(|| Error::Message("empty entry in \"servers\"".into()))?;
        let server = crate::transport::internet::finalmask::turn::parse_server(&entry.server)
            .map_err(|e| {
                Error::Message(format!("invalid \"servers\" entry: {}: {e}", entry.server))
            })?;
        if entry.username.is_empty() || entry.password.is_empty() {
            return Err(Error::Message(format!(
                "\"username\" and \"password\" are required for {}",
                entry.server
            )));
        }
        servers.push(crate::transport::internet::finalmask::turn::Server {
            server,
            username: entry.username,
            password: entry.password,
        });
    }
    Ok(BuiltMask::Turn(
        crate::transport::internet::finalmask::turn::Config {
            servers,
            timeout: json.timeout,
            lifetime: json.lifetime,
            idle: json.idle,
            disable_channel_bind: json.no_channel_bind,
        },
    ))
}

pub fn build_mask(mask_type: &str, settings: Option<&Value>, tcp: bool) -> Result<BuiltMask> {
    let empty = Value::Object(Default::default());
    let settings = settings.unwrap_or(&empty);
    let typ = mask_type.to_ascii_lowercase();
    match typ.as_str() {
        #[cfg(feature = "client-only")]
        "sudoku" | "xdns" | "xmc" | "xicmp" | "turn" => Err(Error::Unsupported(format!(
            "finalmask {typ} is not available in the client-only build"
        ))),
        #[cfg(not(feature = "client-only"))]
        "sudoku" => build_sudoku(settings),
        #[cfg(not(feature = "client-only"))]
        "xicmp" if !tcp => build_xicmp(settings),
        #[cfg(not(feature = "client-only"))]
        "turn" if !tcp => build_turn(settings),
        #[cfg(not(feature = "client-only"))]
        "xmc" if tcp => super::transport_finalmask_xmc::build_xmc(settings),
        "filter" => build_filter(settings),
        "proxy-protocol" if tcp => build_proxy_protocol(settings),
        "fragment" if tcp => build_fragment(settings),
        "header-custom" if tcp => build_header_custom_tcp(settings),
        "header-custom" => build_header_custom_udp(settings),
        "mkcp-legacy" if !tcp => {
            let s: super::conf::FinalmaskSettingsJson = de(settings)?;
            Ok(BuiltMask::MkcpLegacy(super::conf::build_mkcp_legacy(&s)?))
        }
        "noise" if !tcp => build_noise(settings),
        "salamander" if !tcp => build_salamander(settings),
        #[cfg(not(feature = "client-only"))]
        "xdns" if !tcp => build_xdns(settings),
        "realm" if !tcp => build_realm(settings),
        "udphop" if !tcp => build_udphop(settings),
        _ => Err(Error::NotFound(format!("unknown config id: {typ}"))),
    }
}

/// Build the runtime finalmask manager from `streamSettings.finalmask`
/// layers, in configuration order (the manager reverses internally,
/// like Go `NewFinalMask`). Excluded masks fail Unsupported via
/// `build_mask`, before any layer is consumed.
pub fn build_finalmask_manager(
    tcp: Option<&[super::conf::FinalmaskLayerJson]>,
    udp: Option<&[super::conf::FinalmaskLayerJson]>,
) -> Result<Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>>> {
    let mut tcp_built = Vec::new();
    for layer in tcp.unwrap_or_default() {
        tcp_built.push(build_mask(&layer.mask_type, layer.settings.as_ref(), true)?);
    }
    let mut udp_built = Vec::new();
    for layer in udp.unwrap_or_default() {
        udp_built.push(build_mask(
            &layer.mask_type,
            layer.settings.as_ref(),
            false,
        )?);
    }
    manager_from_built(tcp_built, udp_built)
}

fn manager_from_built(
    tcp: Vec<BuiltMask>,
    udp: Vec<BuiltMask>,
) -> Result<Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>>> {
    use crate::transport::internet::finalmask::{
        FinalMask, MkcpLegacyLayer, TcpMaskLayer, UdpMaskLayer,
    };
    let mut tcp_masks = Vec::new();
    for built in tcp {
        tcp_masks.push(match built {
            BuiltMask::Filter(config) => TcpMaskLayer::Filter(config),
            BuiltMask::ProxyProtocol(config) => TcpMaskLayer::ProxyProtocol(config),
            BuiltMask::Fragment(config) => TcpMaskLayer::Fragment(config),
            BuiltMask::HeaderCustomTcp(config) => TcpMaskLayer::HeaderCustom(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Sudoku(config) => TcpMaskLayer::Sudoku(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Xmc(config) => TcpMaskLayer::Xmc(config),
            _ => {
                return Err(Error::NotFound(
                    "unknown config id: finalmask tcp layer".into(),
                ));
            }
        });
    }
    let mut udp_masks = Vec::new();
    for built in udp {
        udp_masks.push(match built {
            BuiltMask::Filter(config) => UdpMaskLayer::Filter(config),
            BuiltMask::Noise(config) => UdpMaskLayer::Noise(std::sync::Arc::new(config)),
            BuiltMask::MkcpLegacy(config) => UdpMaskLayer::MkcpLegacy(match config {
                super::conf::MkcpLegacyConfig::Original => MkcpLegacyLayer::Original,
                super::conf::MkcpLegacyConfig::Aes128Gcm { password } => {
                    MkcpLegacyLayer::Aes128Gcm { password }
                }
                super::conf::MkcpLegacyConfig::Header(config) => MkcpLegacyLayer::Header(config),
            }),
            BuiltMask::Salamander(config) => UdpMaskLayer::Salamander(config),
            BuiltMask::Gecko(config) => UdpMaskLayer::Gecko(config),
            BuiltMask::UdpHop(config) => UdpMaskLayer::UdpHop(config),
            BuiltMask::HeaderCustomUdp(config) => {
                if config.standalone {
                    UdpMaskLayer::HeaderCustomStandalone(config.standalone_config())
                } else {
                    UdpMaskLayer::HeaderCustom(config.udp_config())
                }
            }
            BuiltMask::Realm(config) => UdpMaskLayer::Realm(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Xdns(config) => UdpMaskLayer::Xdns(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Sudoku(config) => UdpMaskLayer::Sudoku(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Xicmp(config) => UdpMaskLayer::Xicmp(config),
            #[cfg(not(feature = "client-only"))]
            BuiltMask::Turn(config) => UdpMaskLayer::Turn(config),
            _ => {
                return Err(Error::NotFound(
                    "unknown config id: finalmask udp layer".into(),
                ));
            }
        });
    }
    if tcp_masks.is_empty() && udp_masks.is_empty() {
        return Ok(None);
    }
    Ok(Some(std::sync::Arc::new(FinalMask::new(
        tcp_masks, udp_masks,
    ))))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuicParamsConfig {
    #[serde(default)]
    pub congestion: String,
    #[serde(default)]
    pub debug: bool,
    #[serde(default, rename = "bbrProfile")]
    pub bbr_profile: String,
    #[serde(default, rename = "brutalUp")]
    pub brutal_up: String,
    #[serde(default, rename = "brutalDown")]
    pub brutal_down: String,
    #[serde(default, rename = "brutalDisableLossCompensation")]
    pub brutal_disable_loss_compensation: bool,
    #[serde(default, rename = "initStreamReceiveWindow")]
    pub init_stream_receive_window: u64,
    #[serde(default, rename = "maxStreamReceiveWindow")]
    pub max_stream_receive_window: u64,
    #[serde(default, rename = "initConnectionReceiveWindow")]
    pub init_connection_receive_window: u64,
    #[serde(default, rename = "maxConnectionReceiveWindow")]
    pub max_connection_receive_window: u64,
    #[serde(default, rename = "maxIdleTimeout")]
    pub max_idle_timeout: i64,
    #[serde(default, rename = "keepAlivePeriod")]
    pub keep_alive_period: i64,
    #[serde(default, rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: bool,
    #[serde(default, rename = "disableChromeParrot")]
    pub disable_chrome_parrot: bool,
    #[serde(default, rename = "disableGSO")]
    pub disable_gso: bool,
    #[serde(default, rename = "maxIncomingStreams")]
    pub max_incoming_streams: i64,
    #[serde(default, rename = "disableStatelessReset")]
    pub disable_stateless_reset: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicParamsBuilt {
    pub congestion: String,
    pub bbr_profile: String,
    pub brutal_up: u64,
    pub brutal_down: u64,
    pub brutal_disable_loss_compensation: bool,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_conn_receive_window: u64,
    pub max_conn_receive_window: u64,
    pub max_idle_timeout: i64,
    pub keep_alive_period: i64,
    pub disable_path_mtu_discovery: bool,
    pub disable_chrome_parrot: bool,
    pub disable_gso: bool,
    pub max_incoming_streams: i64,
    pub disable_stateless_reset: bool,
}

impl QuicParamsConfig {
    pub fn build(&self) -> Result<QuicParamsBuilt> {
        let mut profile = self.bbr_profile.to_ascii_lowercase();
        match profile.as_str() {
            "" => profile = "standard".to_string(),
            "conservative" | "standard" | "aggressive" => {}
            _ => return Err(Error::Message("unknown bbr profile".into())),
        }
        let up = super::transport_method::bandwidth_bps(&self.brutal_up)?;
        let down = super::transport_method::bandwidth_bps(&self.brutal_down)?;
        if up > 0 && up < 65536 {
            return Err(Error::Message(
                "BrutalUp must be at least 65536 bytes per second".into(),
            ));
        }
        if down > 0 && down < 65536 {
            return Err(Error::Message(
                "BrutalDown must be at least 65536 bytes per second".into(),
            ));
        }
        let congestion = self.congestion.to_ascii_lowercase();
        match congestion.as_str() {
            "" | "brutal" | "reno" | "bbr" => {}
            "force-brutal" => {
                if up == 0 {
                    return Err(Error::Message("force-brutal requires up".into()));
                }
            }
            _ => {
                return Err(Error::Message(format!(
                    "unknown congestion control: {congestion}, valid values: reno, bbr, brutal, force-brutal"
                )));
            }
        }
        for (value, name) in [
            (self.init_stream_receive_window, "InitStreamReceiveWindow"),
            (self.max_stream_receive_window, "MaxStreamReceiveWindow"),
            (
                self.init_connection_receive_window,
                "InitConnectionReceiveWindow",
            ),
            (
                self.max_connection_receive_window,
                "MaxConnectionReceiveWindow",
            ),
        ] {
            if value > 0 && value < 16384 {
                return Err(Error::Message(format!("{name} must be at least 16384")));
            }
        }
        if self.max_idle_timeout != 0 && !(4..=120).contains(&self.max_idle_timeout) {
            return Err(Error::Message(
                "MaxIdleTimeout must be between 4 and 120".into(),
            ));
        }
        if self.keep_alive_period != 0 && !(2..=60).contains(&self.keep_alive_period) {
            return Err(Error::Message(
                "KeepAlivePeriod must be between 2 and 60".into(),
            ));
        }
        if self.max_incoming_streams != 0 && self.max_incoming_streams < 8 {
            return Err(Error::Message(
                "MaxIncomingStreams must be at least 8".into(),
            ));
        }
        if self.debug {
            crate::common::platform::apply_env_overrides(
                &[
                    ("HYSTERIA_BBR_DEBUG".to_string(), "true".to_string()),
                    ("HYSTERIA_BRUTAL_DEBUG".to_string(), "true".to_string()),
                ]
                .into_iter()
                .collect(),
            );
        }
        Ok(QuicParamsBuilt {
            congestion,
            bbr_profile: profile,
            brutal_up: up,
            brutal_down: down,
            brutal_disable_loss_compensation: self.brutal_disable_loss_compensation,
            init_stream_receive_window: self.init_stream_receive_window,
            max_stream_receive_window: self.max_stream_receive_window,
            init_conn_receive_window: self.init_connection_receive_window,
            max_conn_receive_window: self.max_connection_receive_window,
            max_idle_timeout: self.max_idle_timeout,
            keep_alive_period: self.keep_alive_period,
            disable_path_mtu_discovery: self.disable_path_mtu_discovery,
            disable_chrome_parrot: self.disable_chrome_parrot,
            disable_gso: self.disable_gso,
            max_incoming_streams: self.max_incoming_streams,
            disable_stateless_reset: self.disable_stateless_reset,
        })
    }
}

/// Go FinalMask JSON shape.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FinalMask {
    #[serde(default)]
    pub tcp: Vec<MaskJson>,
    #[serde(default)]
    pub udp: Vec<MaskJson>,
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<QuicParamsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskJson {
    #[serde(rename = "type")]
    pub mask_type: String,
    #[serde(default)]
    pub settings: Option<Value>,
}

impl FinalMask {
    pub fn build(&self) -> Result<(Vec<BuiltMask>, Vec<BuiltMask>, Option<QuicParamsBuilt>)> {
        let mut tcp = Vec::new();
        for mask in &self.tcp {
            tcp.push(build_mask(&mask.mask_type, mask.settings.as_ref(), true)?);
        }
        let mut udp = Vec::new();
        for mask in &self.udp {
            udp.push(build_mask(&mask.mask_type, mask.settings.as_ref(), false)?);
        }
        let quic = self.quic_params.as_ref().map(|q| q.build()).transpose()?;
        Ok((tcp, udp, quic))
    }
}

/// Build the manager from protobuf `StreamConfig.tcpmasks` /
/// `udpmasks` TypedMessages (Go `ToMemoryStreamConfig` GetInstance
/// path). Runtime configs are the prost config types, so decoding
/// is direct. Sudoku/XICMP/XMC/TURN decode in core builds and
/// stay gated out of the client-only build.
pub fn build_finalmask_manager_prost(
    tcpmasks: &[crate::common::serial::TypedMessage],
    udpmasks: &[crate::common::serial::TypedMessage],
) -> Result<Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>>> {
    use crate::transport::internet::finalmask as fm;
    fn decode<M: prost::Message + Default>(
        message: &crate::common::serial::TypedMessage,
    ) -> Result<M> {
        M::decode(message.value.as_slice())
            .map_err(|e| Error::Config(format!("invalid {}: {e}", message.type_name())))
    }
    let mut tcp = Vec::new();
    for message in tcpmasks {
        tcp.push(match message.type_name() {
            "xray.transport.internet.finalmask.filter.Config" => {
                BuiltMask::Filter(decode(message)?)
            }
            "xray.transport.internet.finalmask.proxyprotocol.Config" => {
                BuiltMask::ProxyProtocol(decode(message)?)
            }
            "xray.transport.internet.finalmask.fragment.Config" => {
                let mut config: fm::fragment::Config = decode(message)?;
                config.length_min = config.lengths_min.first().copied().unwrap_or(0);
                config.length_max = config.lengths_max.first().copied().unwrap_or(0);
                config.delay_min = config.delays_min.first().copied().unwrap_or(0);
                config.delay_max = config.delays_max.first().copied().unwrap_or(0);
                BuiltMask::Fragment(config)
            }
            "xray.transport.internet.finalmask.header.custom.TCPConfig" => {
                BuiltMask::HeaderCustomTcp(decode(message)?)
            }
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.sudoku.Config" => {
                BuiltMask::Sudoku(decode(message)?)
            }
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.xmc.Config" => {
                let config: fm::xmc::config_pb::ConfigPb = decode(message)?;
                BuiltMask::Xmc(config.into())
            }
            other if is_excluded_mask_type(other) => {
                return Err(excluded_mask_error(other));
            }
            other => return Err(Error::NotFound(format!("unknown config id: {other}"))),
        });
    }
    let mut udp = Vec::new();
    for message in udpmasks {
        udp.push(match message.type_name() {
            "xray.transport.internet.finalmask.filter.Config" => {
                BuiltMask::Filter(decode(message)?)
            }
            "xray.transport.internet.finalmask.noise.Config" => BuiltMask::Noise(decode(message)?),
            "xray.transport.internet.finalmask.salamander.Config" => {
                BuiltMask::Salamander(decode(message)?)
            }
            "xray.transport.internet.finalmask.salamander.GeckoConfig" => {
                BuiltMask::Gecko(decode(message)?)
            }
            "xray.transport.internet.finalmask.udphop.Config" => {
                BuiltMask::UdpHop(decode(message)?)
            }
            "xray.transport.internet.finalmask.mkcp.original.Config" => {
                BuiltMask::MkcpLegacy(super::conf::MkcpLegacyConfig::Original)
            }
            "xray.transport.internet.finalmask.mkcp.aes128gcm.Config" => {
                let config: fm::mkcp::aes128gcm::config_pb::Config = decode(message)?;
                BuiltMask::MkcpLegacy(super::conf::MkcpLegacyConfig::Aes128Gcm {
                    password: config.key,
                })
            }
            "xray.transport.internet.finalmask.mkcp.header.Config" => {
                BuiltMask::MkcpLegacy(super::conf::MkcpLegacyConfig::Header(decode(message)?))
            }
            "xray.transport.internet.finalmask.header.custom.UDPConfig" => {
                let config: fm::header::custom::UDPConfig = decode(message)?;
                BuiltMask::HeaderCustomUdp(HeaderCustomUdpConfig {
                    standalone: false,
                    client: config.client,
                    server: config.server,
                })
            }
            "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig" => {
                let config: fm::header::custom::UDPStandaloneConfig = decode(message)?;
                BuiltMask::HeaderCustomUdp(HeaderCustomUdpConfig {
                    standalone: true,
                    client: config.client,
                    server: config.server,
                })
            }
            "xray.transport.internet.finalmask.realm.Config" => BuiltMask::Realm(decode(message)?),
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.xdns.Config" => BuiltMask::Xdns(decode(message)?),
            #[cfg(feature = "client-only")]
            "xray.transport.internet.finalmask.xdns.Config" => {
                return Err(Error::Unsupported(
                    "finalmask xdns is not available in the client-only build".into(),
                ));
            }
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.sudoku.Config" => {
                BuiltMask::Sudoku(decode(message)?)
            }
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.xicmp.Config" => BuiltMask::Xicmp(decode(message)?),
            #[cfg(not(feature = "client-only"))]
            "xray.transport.internet.finalmask.turn.Config" => BuiltMask::Turn(decode(message)?),
            other if is_excluded_mask_type(other) => {
                return Err(excluded_mask_error(other));
            }
            other => return Err(Error::NotFound(format!("unknown config id: {other}"))),
        });
    }
    manager_from_built(tcp, udp)
}

fn excluded_mask_error(type_name: &str) -> Error {
    Error::Unsupported(format!(
        "finalmask {type_name} is not available in the client-only build"
    ))
}

fn is_excluded_mask_type(type_name: &str) -> bool {
    // Core builds decode sudoku/xicmp/xmc/turn above; only the
    // client-only build gates them out.
    cfg!(feature = "client-only")
        && (type_name.contains(".finalmask.sudoku.")
            || type_name.contains(".finalmask.xicmp.")
            || type_name.contains(".finalmask.xmc.")
            || type_name.contains(".finalmask.turn."))
}
