//! Port of Go `transport/internet/finalmask/proxyprotocol/config.go`
//! plus the `github.com/pires/go-proxyproto` v0.16.0 behavior it
//! relies on: the client writes a PROXY v1/v2 header (version 0
//! means 2, anything but 1/2 is rejected) carrying the dialer
//! source address when present, otherwise the connection local
//! address; the server wraps the connection with policy REQUIRE,
//! so the peer must open with a PROXY header (either version,
//! regardless of the configured client version) within the 10s
//! header timeout, and the reported remote/local addresses then
//! come from the header. This is the real header parsing the
//! filter mask (increment 184) judges source addresses by.
use super::config_pb::Config;
use crate::common::errors::{Error, Result};
use crate::transport::internet::finalmask::filter::SourceConn;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub const SIG_V1: &[u8; 5] = b"PROXY";
pub const SIG_V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// go-proxyproto `DefaultReadHeaderTimeout`.
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// go-proxyproto `MaxV2HeaderSize`.
pub const MAX_V2_HEADER_SIZE: u16 = 4096;
const READ_BUFFER_SIZE: usize = 256;

const ERR_CANT_READ_V1: &str = "proxyproto: can't read version 1 header";
const ERR_V1_TOO_LONG: &str = "proxyproto: version 1 header must be 107 bytes or less";
const ERR_LINE_CRLF: &str = "proxyproto: version 1 header is invalid, must end with \\r\\n";
const ERR_CANT_READ_VERSION_COMMAND: &str =
    "proxyproto: can't read proxy protocol version and command";
const ERR_CANT_READ_FAMILY: &str = "proxyproto: can't read address family or protocol";
const ERR_CANT_READ_LENGTH: &str = "proxyproto: can't read length";
const ERR_NO_PROXY: &str = "proxyproto: proxy protocol signature not present";
const ERR_UNKNOWN_VERSION: &str = "proxyproto: unknown proxy protocol version";
const ERR_UNSUPPORTED_VERSION_COMMAND: &str =
    "proxyproto: unsupported proxy protocol version and command";
const ERR_UNSUPPORTED_FAMILY: &str = "proxyproto: unsupported address family and protocol";
const ERR_INVALID_LENGTH: &str = "proxyproto: invalid length";
const ERR_INVALID_ADDRESS: &str = "proxyproto: invalid address";
const ERR_INVALID_PORT: &str = "proxyproto: invalid port number";

fn msg(s: impl Into<String>) -> Error {
    Error::Message(s.into())
}

/// A `net.Addr` as go-proxyproto distinguishes them: the header
/// family is inferred only when both ends are the same kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Addr {
    Tcp(SocketAddr),
    Udp(SocketAddr),
    Unix { datagram: bool, name: String },
}

impl Addr {
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Addr::Tcp(a) | Addr::Udp(a) => Some(*a),
            Addr::Unix { .. } => None,
        }
    }

    fn ip_port(&self) -> Option<(IpAddr, u16)> {
        self.socket_addr().map(|a| (a.ip(), a.port()))
    }

    /// Go `net.Addr.String` rendering (v4-mapped collapses to v4).
    pub fn go_string(&self) -> String {
        match self {
            Addr::Tcp(a) | Addr::Udp(a) => match a.ip() {
                IpAddr::V4(ip) => format!("{ip}:{}", a.port()),
                IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                    Some(v4) => format!("{v4}:{}", a.port()),
                    None => format!("[{ip}]:{}", a.port()),
                },
            },
            Addr::Unix { name, .. } => name.clone(),
        }
    }
}

/// PROXY protocol v2 command byte (v1 UNKNOWN maps to Local).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Local,
    Proxy,
}

impl Command {
    pub fn byte(self) -> u8 {
        match self {
            Command::Local => 0x20,
            Command::Proxy => 0x21,
        }
    }
    pub fn is_local(self) -> bool {
        self == Command::Local
    }
}

/// Address family + transport protocol byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Unspec,
    TcpV4,
    UdpV4,
    TcpV6,
    UdpV6,
    UnixStream,
    UnixDatagram,
}

impl Transport {
    pub fn byte(self) -> u8 {
        match self {
            Transport::Unspec => 0x00,
            Transport::TcpV4 => 0x11,
            Transport::UdpV4 => 0x12,
            Transport::TcpV6 => 0x21,
            Transport::UdpV6 => 0x22,
            Transport::UnixStream => 0x31,
            Transport::UnixDatagram => 0x32,
        }
    }
    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x00 => Transport::Unspec,
            0x11 => Transport::TcpV4,
            0x12 => Transport::UdpV4,
            0x21 => Transport::TcpV6,
            0x22 => Transport::UdpV6,
            0x31 => Transport::UnixStream,
            0x32 => Transport::UnixDatagram,
            _ => return None,
        })
    }
    fn is_ipv4(self) -> bool {
        matches!(self, Transport::TcpV4 | Transport::UdpV4)
    }
    fn is_ipv6(self) -> bool {
        matches!(self, Transport::TcpV6 | Transport::UdpV6)
    }
    fn is_unix(self) -> bool {
        matches!(self, Transport::UnixStream | Transport::UnixDatagram)
    }
    fn is_stream(self) -> bool {
        matches!(
            self,
            Transport::TcpV4 | Transport::TcpV6 | Transport::UnixStream
        )
    }
}

/// go-proxyproto `Header`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub command: Command,
    pub transport: Transport,
    pub source: Option<Addr>,
    pub destination: Option<Addr>,
    raw_tlvs: Vec<u8>,
}

fn to4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn to16(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

impl Header {
    /// go-proxyproto `HeaderProxyFromAddrs`: best-effort; mismatched
    /// address kinds (e.g. a UDP inbound source on a TCP dial) stay
    /// LOCAL/UNSPEC with no addresses. The family is v4 only when
    /// both ends are v4 (mapped counts), otherwise v6.
    pub fn from_addrs(version: u8, source: Option<Addr>, destination: Option<Addr>) -> Header {
        let version = if !(1..=2).contains(&version) {
            2
        } else {
            version
        };
        let mut header = Header {
            version,
            command: Command::Local,
            transport: Transport::Unspec,
            source: None,
            destination: None,
            raw_tlvs: Vec::new(),
        };
        let transport = match (&source, &destination) {
            (Some(Addr::Tcp(s)), Some(Addr::Tcp(d))) => {
                if to4(s.ip()).is_some() && to4(d.ip()).is_some() {
                    Transport::TcpV4
                } else {
                    Transport::TcpV6
                }
            }
            (Some(Addr::Udp(s)), Some(Addr::Udp(d))) => {
                if to4(s.ip()).is_some() && to4(d.ip()).is_some() {
                    Transport::UdpV4
                } else {
                    Transport::UdpV6
                }
            }
            (Some(Addr::Unix { datagram: sd, .. }), Some(Addr::Unix { datagram: dd, .. }))
                if sd == dd =>
            {
                if *sd {
                    Transport::UnixDatagram
                } else {
                    Transport::UnixStream
                }
            }
            _ => Transport::Unspec,
        };
        if transport != Transport::Unspec {
            header.command = Command::Proxy;
            header.transport = transport;
            header.source = source;
            header.destination = destination;
        }
        header
    }

    pub fn raw_tlvs(&self) -> &[u8] {
        &self.raw_tlvs
    }

    pub fn set_raw_tlvs(&mut self, tlvs: Vec<u8>) {
        self.raw_tlvs = tlvs;
    }

    /// go-proxyproto `Header.Format`.
    pub fn format(&self) -> Result<Vec<u8>> {
        match self.version {
            1 => self.format_v1(),
            2 => self.format_v2(),
            _ => Err(msg(ERR_UNKNOWN_VERSION)),
        }
    }

    fn format_v1(&self) -> Result<Vec<u8>> {
        let proto = match self.transport {
            Transport::TcpV4 => "TCP4",
            Transport::TcpV6 => "TCP6",
            _ => return Ok(b"PROXY UNKNOWN\r\n".to_vec()),
        };
        let (Some(source), Some(destination)) = (&self.source, &self.destination) else {
            return Err(msg(ERR_INVALID_ADDRESS));
        };
        let (Some((source_ip, source_port)), Some((dest_ip, dest_port))) =
            (source.ip_port(), destination.ip_port())
        else {
            return Err(msg(ERR_INVALID_ADDRESS));
        };
        if !matches!(source, Addr::Tcp(_)) || !matches!(destination, Addr::Tcp(_)) {
            return Err(msg(ERR_INVALID_ADDRESS));
        }
        let (source_text, dest_text) = match self.transport {
            Transport::TcpV4 => {
                let (Some(s), Some(d)) = (to4(source_ip), to4(dest_ip)) else {
                    return Err(msg(ERR_INVALID_ADDRESS));
                };
                (s.to_string(), d.to_string())
            }
            _ => (to16(source_ip).to_string(), to16(dest_ip).to_string()),
        };
        Ok(
            format!("PROXY {proto} {source_text} {dest_text} {source_port} {dest_port}\r\n")
                .into_bytes(),
        )
    }

    fn format_v2(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(16 + 36 + self.raw_tlvs.len());
        buf.extend_from_slice(SIG_V2);
        buf.push(self.command.byte());
        buf.push(self.transport.byte());
        if self.transport == Transport::Unspec {
            let len = u16::try_from(self.raw_tlvs.len())
                .map_err(|_| msg("proxyproto: uint16 overflow"))?;
            buf.extend_from_slice(&len.to_be_bytes());
        } else {
            let (addr_len, source_bytes, dest_bytes, ports) = if self.transport.is_ipv4() {
                let (s, d, sp, dp) = self.ip_parts()?;
                let (Some(s), Some(d)) = (to4(s), to4(d)) else {
                    return Err(msg(ERR_INVALID_ADDRESS));
                };
                (
                    12usize,
                    s.octets().to_vec(),
                    d.octets().to_vec(),
                    Some((sp, dp)),
                )
            } else if self.transport.is_ipv6() {
                let (s, d, sp, dp) = self.ip_parts()?;
                (
                    36usize,
                    to16(s).octets().to_vec(),
                    to16(d).octets().to_vec(),
                    Some((sp, dp)),
                )
            } else {
                let (Some(Addr::Unix { name: s, .. }), Some(Addr::Unix { name: d, .. })) =
                    (&self.source, &self.destination)
                else {
                    return Err(msg(ERR_INVALID_ADDRESS));
                };
                (216usize, unix_name_bytes(s), unix_name_bytes(d), None)
            };
            let total = addr_len + self.raw_tlvs.len();
            if total >= 1 << 16 {
                return Err(msg("proxyproto: uint16 overflow"));
            }
            buf.extend_from_slice(&(total as u16).to_be_bytes());
            buf.extend_from_slice(&source_bytes);
            buf.extend_from_slice(&dest_bytes);
            if let Some((source_port, dest_port)) = ports {
                buf.extend_from_slice(&source_port.to_be_bytes());
                buf.extend_from_slice(&dest_port.to_be_bytes());
            }
        }
        buf.extend_from_slice(&self.raw_tlvs);
        Ok(buf)
    }

    fn ip_parts(&self) -> Result<(IpAddr, IpAddr, u16, u16)> {
        let (Some(source), Some(destination)) = (&self.source, &self.destination) else {
            return Err(msg(ERR_INVALID_ADDRESS));
        };
        let (Some((s, sp)), Some((d, dp))) = (source.ip_port(), destination.ip_port()) else {
            return Err(msg(ERR_INVALID_ADDRESS));
        };
        Ok((s, d, sp, dp))
    }
}

fn unix_name_bytes(name: &str) -> Vec<u8> {
    let bytes = name.as_bytes();
    let mut out = vec![0u8; 108];
    let n = bytes.len().min(108);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Buffered stream reader mirroring go-proxyproto's bufio usage:
/// the signature peek fills the buffer, a v1 line must be complete
/// inside that first buffer (slow-loris defense), v2 refills freely.
struct HeaderReader<S> {
    stream: S,
    data: Vec<u8>,
    eof: bool,
}

impl<S: AsyncRead + Unpin> HeaderReader<S> {
    /// Fill until `n` bytes are buffered or EOF. Returns buffered len.
    async fn fill_until(&mut self, n: usize) -> std::io::Result<usize> {
        while self.data.len() < n && !self.eof {
            let mut chunk = [0u8; READ_BUFFER_SIZE];
            let read = self.stream.read(&mut chunk).await?;
            if read == 0 {
                self.eof = true;
            } else {
                self.data.extend_from_slice(&chunk[..read]);
            }
        }
        Ok(self.data.len())
    }

    async fn read_header(&mut self) -> Result<(Header, Vec<u8>)> {
        // Peek(1): EOF means no PROXY protocol.
        if self.fill_until(1).await.map_err(Error::Io)? == 0 {
            return Err(msg(ERR_NO_PROXY));
        }
        let first = self.data[0];
        if first != SIG_V1[0] && first != SIG_V2[0] {
            return Err(msg(ERR_NO_PROXY));
        }
        // Peek(5).
        if self.fill_until(5).await.map_err(Error::Io)? < 5 {
            return Err(msg(ERR_NO_PROXY));
        }
        if &self.data[..5] == SIG_V1 {
            return self.parse_v1();
        }
        // Peek(12).
        if self.fill_until(12).await.map_err(Error::Io)? < 12 {
            return Err(msg(ERR_NO_PROXY));
        }
        if &self.data[..12] == SIG_V2 {
            return self.parse_v2().await;
        }
        Err(msg(ERR_NO_PROXY))
    }

    fn parse_v1(&mut self) -> Result<(Header, Vec<u8>)> {
        // ReadByte loop over the peek buffer only: a byte that is
        // not LF and empties the buffer aborts the header.
        let buf = &self.data;
        let mut line_len = None;
        for i in 0..buf.len() {
            if buf[i] == b'\n' {
                line_len = Some(i + 1);
                break;
            }
            if i + 1 == 107 {
                return Err(msg(ERR_V1_TOO_LONG));
            }
            if i + 1 == buf.len() {
                return Err(msg(ERR_CANT_READ_V1));
            }
        }
        let Some(line_len) = line_len else {
            return Err(msg(ERR_CANT_READ_V1));
        };
        let line = &buf[..line_len];
        if line_len < 2 || line[line_len - 2] != b'\r' {
            return Err(msg(ERR_LINE_CRLF));
        }
        let text = String::from_utf8_lossy(&line[..line_len - 2]);
        let tokens: Vec<&str> = text.split(' ').collect();
        if tokens[0] != "PROXY" {
            return Err(msg(ERR_CANT_READ_V1));
        }
        if tokens.len() < 2 {
            return Err(msg(ERR_CANT_READ_FAMILY));
        }
        let transport = match tokens[1] {
            "TCP4" => Transport::TcpV4,
            "TCP6" => Transport::TcpV6,
            "UNKNOWN" => Transport::Unspec,
            _ => return Err(msg(ERR_CANT_READ_FAMILY)),
        };
        if transport != Transport::Unspec && tokens.len() != 6 {
            return Err(msg(ERR_CANT_READ_FAMILY));
        }
        let leftover = self.data[line_len..].to_vec();
        if transport == Transport::Unspec {
            return Ok((
                Header {
                    version: 1,
                    command: Command::Local,
                    transport,
                    source: None,
                    destination: None,
                    raw_tlvs: Vec::new(),
                },
                leftover,
            ));
        }
        let source_ip = parse_v1_ip(transport, tokens[2])?;
        let dest_ip = parse_v1_ip(transport, tokens[3])?;
        let source_port = parse_v1_port(tokens[4])?;
        let dest_port = parse_v1_port(tokens[5])?;
        Ok((
            Header {
                version: 1,
                command: Command::Proxy,
                transport,
                source: Some(Addr::Tcp(SocketAddr::new(source_ip, source_port))),
                destination: Some(Addr::Tcp(SocketAddr::new(dest_ip, dest_port))),
                raw_tlvs: Vec::new(),
            },
            leftover,
        ))
    }

    async fn parse_v2(&mut self) -> Result<(Header, Vec<u8>)> {
        // Bytes 13/14 and the length: refill freely.
        if self.fill_until(13).await.map_err(Error::Io)? < 13 {
            return Err(msg(format!("{ERR_CANT_READ_VERSION_COMMAND}: EOF")));
        }
        let command = match self.data[12] {
            0x20 => Command::Local,
            0x21 => Command::Proxy,
            _ => return Err(msg(ERR_UNSUPPORTED_VERSION_COMMAND)),
        };
        if self.fill_until(14).await.map_err(Error::Io)? < 14 {
            return Err(msg(format!("{ERR_CANT_READ_FAMILY}: EOF")));
        }
        let Some(transport) = Transport::from_byte(self.data[13]) else {
            return Err(msg(ERR_UNSUPPORTED_FAMILY));
        };
        if transport == Transport::Unspec && command != Command::Local {
            return Err(msg(ERR_UNSUPPORTED_FAMILY));
        }
        let buffered = self.fill_until(16).await.map_err(Error::Io)?;
        if buffered < 16 {
            let inner = if buffered <= 14 {
                "EOF"
            } else {
                "unexpected EOF"
            };
            return Err(msg(format!("{ERR_CANT_READ_LENGTH}: {inner}")));
        }
        let length = u16::from_be_bytes([self.data[14], self.data[15]]);
        let addr_len = match transport {
            t if t.is_ipv4() => 12usize,
            t if t.is_ipv6() => 36,
            t if t.is_unix() => 216,
            _ => 0,
        };
        let mut header = Header {
            version: 2,
            command,
            transport,
            source: None,
            destination: None,
            raw_tlvs: Vec::new(),
        };
        if (length as usize) < addr_len {
            // LOCAL frames with a non-fitting length are skipped
            // whole and normalized to UNSPEC; PROXY is invalid.
            if command != Command::Local {
                return Err(msg(ERR_INVALID_LENGTH));
            }
            if length > MAX_V2_HEADER_SIZE {
                return Err(msg(ERR_INVALID_LENGTH));
            }
            let total = 16 + length as usize;
            if self.fill_until(total).await.map_err(Error::Io)? < total {
                return Err(msg(format!("{ERR_INVALID_LENGTH}: EOF")));
            }
            header.transport = Transport::Unspec;
            return Ok((header, self.data[total..].to_vec()));
        }
        if length == 0 {
            return Ok((header, self.data[16..].to_vec()));
        }
        if length > MAX_V2_HEADER_SIZE {
            return Err(msg(ERR_INVALID_LENGTH));
        }
        let total = 16 + length as usize;
        let buffered = self.fill_until(total).await.map_err(Error::Io)?;
        if buffered < total {
            // Address block short: binary.Read wrap; only TLVs
            // short: ReadFull raw error (EOF when nothing read).
            let have = buffered - 16;
            if have < addr_len {
                let inner = if have == 0 { "EOF" } else { "unexpected EOF" };
                return Err(msg(format!("{ERR_INVALID_ADDRESS}: {inner}")));
            }
            let inner = if have == addr_len {
                return Err(msg(ERR_INVALID_LENGTH));
            } else {
                "unexpected EOF"
            };
            return Err(msg(inner));
        }
        let payload = &self.data[16..total];
        if transport.is_ipv4() || transport.is_ipv6() {
            let ip_len = if transport.is_ipv4() { 4 } else { 16 };
            let source_ip = ip_from_bytes(&payload[..ip_len]);
            let dest_ip = ip_from_bytes(&payload[ip_len..2 * ip_len]);
            let source_port = u16::from_be_bytes([payload[2 * ip_len], payload[2 * ip_len + 1]]);
            let dest_port = u16::from_be_bytes([payload[2 * ip_len + 2], payload[2 * ip_len + 3]]);
            let wrap = |ip, port| {
                if transport.is_stream() {
                    Addr::Tcp(SocketAddr::new(ip, port))
                } else {
                    Addr::Udp(SocketAddr::new(ip, port))
                }
            };
            header.source = Some(wrap(source_ip, source_port));
            header.destination = Some(wrap(dest_ip, dest_port));
        } else if transport.is_unix() {
            let datagram = !transport.is_stream();
            header.source = Some(Addr::Unix {
                datagram,
                name: unix_name(&payload[..108]),
            });
            header.destination = Some(Addr::Unix {
                datagram,
                name: unix_name(&payload[108..216]),
            });
        }
        header.raw_tlvs = payload[addr_len..].to_vec();
        Ok((header, self.data[total..].to_vec()))
    }
}

fn ip_from_bytes(bytes: &[u8]) -> IpAddr {
    if bytes.len() == 4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(bytes);
        IpAddr::V6(Ipv6Addr::from(octets))
    }
}

fn unix_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_v1_ip(transport: Transport, text: &str) -> Result<IpAddr> {
    let Ok(ip) = text.parse::<IpAddr>() else {
        return Err(msg(format!(
            "{ERR_INVALID_ADDRESS}: ParseAddr({text:?}): unable to parse IP"
        )));
    };
    let ok = match (transport, ip) {
        (Transport::TcpV4, IpAddr::V4(_)) => true,
        (Transport::TcpV6, IpAddr::V6(_)) => true,
        _ => false,
    };
    if !ok {
        return Err(msg(ERR_INVALID_ADDRESS));
    }
    Ok(ip)
}

fn parse_v1_port(text: &str) -> Result<u16> {
    if text.len() > 1 && text.starts_with('0') {
        return Err(msg(ERR_INVALID_PORT));
    }
    match text.parse::<u16>() {
        Ok(port) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => Ok(port),
        _ => {
            let inner = if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
                "value out of range"
            } else {
                "invalid syntax"
            };
            Err(msg(format!(
                "{ERR_INVALID_PORT}: strconv.ParseUint: parsing {text:?}: {inner}"
            )))
        }
    }
}

type HeaderFuture<S> = Pin<Box<dyn Future<Output = (S, Result<(Header, Vec<u8>)>)> + Send>>;

enum ProxyState<S> {
    Idle(S),
    Handshaking(HeaderFuture<S>),
    Ready {
        stream: S,
        header: Header,
        leftover: Vec<u8>,
        leftover_pos: usize,
    },
    Failed(Option<S>, String),
}

/// go-proxyproto `Conn` with policy REQUIRE: header processing
/// runs once, lazily, on the first read/write (or explicit
/// `proxy_header`); its error is sticky for every later call and
/// the connection is not closed by the wrapper. Unlike Go, the
/// synchronous address accessors cannot drive the async header
/// read, so they report the header addresses once processing has
/// completed and the socket addresses before that.
pub struct ProxyConn<S> {
    state: ProxyState<S>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

impl<S> ProxyConn<S> {
    pub fn new(stream: S, local: Option<SocketAddr>, remote: Option<SocketAddr>) -> Self {
        Self {
            state: ProxyState::Idle(stream),
            local,
            remote,
        }
    }

    pub fn header(&self) -> Option<&Header> {
        match &self.state {
            ProxyState::Ready { header, .. } => Some(header),
            _ => None,
        }
    }

    /// Go `Conn.RemoteAddr` (header source for PROXY, else socket).
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        if let ProxyState::Ready { header, .. } = &self.state {
            if !header.command.is_local() {
                if let Some(addr) = header.source.as_ref().and_then(Addr::socket_addr) {
                    return Some(addr);
                }
            }
        }
        self.remote
    }

    /// Go `Conn.LocalAddr` (header destination for PROXY).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        if let ProxyState::Ready { header, .. } = &self.state {
            if !header.command.is_local() {
                if let Some(addr) = header.destination.as_ref().and_then(Addr::socket_addr) {
                    return Some(addr);
                }
            }
        }
        self.local
    }

    /// After `proxy_header`, split into the inner stream and
    /// the bytes already read past the header.
    pub fn into_ready_parts(self) -> Option<(S, Vec<u8>)> {
        match self.state {
            ProxyState::Ready {
                stream,
                leftover,
                leftover_pos,
                ..
            } => Some((stream, leftover[leftover_pos..].to_vec())),
            _ => None,
        }
    }

    pub fn into_inner(self) -> Option<S> {
        match self.state {
            ProxyState::Idle(stream) => Some(stream),
            ProxyState::Ready { stream, .. } => Some(stream),
            ProxyState::Failed(stream, _) => stream,
            ProxyState::Handshaking(_) => None,
        }
    }
}

impl<S: AsyncRead + Unpin + Send + 'static> ProxyConn<S> {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<(&mut S, &mut Vec<u8>, &mut usize)>> {
        loop {
            match std::mem::replace(&mut self.state, ProxyState::Failed(None, String::new())) {
                ProxyState::Idle(stream) => {
                    self.state = ProxyState::Handshaking(Box::pin(async move {
                        let mut reader = HeaderReader {
                            stream,
                            data: Vec::new(),
                            eof: false,
                        };
                        // Header timeout expiry reads as no PROXY
                        // protocol, which REQUIRE then rejects,
                        // exactly like Go.
                        let result =
                            match tokio::time::timeout(READ_HEADER_TIMEOUT, reader.read_header())
                                .await
                            {
                                Ok(result) => result,
                                Err(_) => Err(msg(ERR_NO_PROXY)),
                            };
                        (reader.stream, result)
                    }));
                }
                ProxyState::Handshaking(mut future) => match future.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.state = ProxyState::Handshaking(future);
                        return Poll::Pending;
                    }
                    Poll::Ready((stream, Ok((header, leftover)))) => {
                        self.state = ProxyState::Ready {
                            stream,
                            header,
                            leftover,
                            leftover_pos: 0,
                        };
                    }
                    Poll::Ready((stream, Err(e))) => {
                        self.state = ProxyState::Failed(Some(stream), e.to_string());
                    }
                },
                ProxyState::Ready {
                    stream,
                    header,
                    leftover,
                    leftover_pos,
                } => {
                    self.state = ProxyState::Ready {
                        stream,
                        header,
                        leftover,
                        leftover_pos,
                    };
                    match &mut self.state {
                        ProxyState::Ready {
                            stream,
                            leftover,
                            leftover_pos,
                            ..
                        } => return Poll::Ready(Ok((stream, leftover, leftover_pos))),
                        _ => unreachable!(),
                    }
                }
                ProxyState::Failed(stream, error) => {
                    let err = std::io::Error::new(std::io::ErrorKind::InvalidData, error.clone());
                    self.state = ProxyState::Failed(stream, error);
                    return Poll::Ready(Err(err));
                }
            }
        }
    }

    /// Drive header processing (Go `Conn.ProxyHeader`, which
    /// blocks); the error is sticky like Go `readErr`.
    pub async fn proxy_header(&mut self) -> Result<Option<&Header>> {
        std::future::poll_fn(|cx| match self.poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        })
        .await
        .map_err(|e| msg(e.to_string()))?;
        Ok(self.header())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for ProxyConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let (stream, leftover, leftover_pos) = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(parts)) => parts,
        };
        if *leftover_pos < leftover.len() {
            let n = (leftover.len() - *leftover_pos).min(buf.remaining());
            buf.put_slice(&leftover[*leftover_pos..*leftover_pos + n]);
            *leftover_pos += n;
            if *leftover_pos == leftover.len() {
                leftover.clear();
                *leftover_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for ProxyConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // Go Conn.Write ensures the header before writing.
        match self.poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok((stream, _, _))) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            ProxyState::Ready { stream, .. } => Pin::new(stream).poll_flush(cx),
            ProxyState::Failed(_, error) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.clone(),
            ))),
            // Nothing written yet; Go flush has no header trigger.
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            ProxyState::Ready { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            ProxyState::Idle(stream) => Pin::new(stream).poll_shutdown(cx),
            ProxyState::Failed(Some(stream), _) => Pin::new(stream).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

/// The filter mask judges a PROXY conn by its header source,
/// like Go `filter` over `proxyproto.Conn.RemoteAddr`.
impl SourceConn for ProxyConn<TcpStream> {
    fn remote_ip(&self) -> Option<IpAddr> {
        self.remote_addr().map(|a| match a.ip() {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            ip => ip,
        })
    }
    fn close(&mut self) {
        // Dropping the inner stream closes it, like Go conn.Close.
        self.state = ProxyState::Failed(None, "closed".into());
    }
}

impl Config {
    /// Go `(*Config).WrapConnClient` over explicit addresses:
    /// `source` is the dialer source (inbound source) when set,
    /// else the connection local address; the header destination
    /// is the connection remote address.
    pub async fn wrap_conn_client_addrs<S: AsyncWrite + Unpin>(
        &self,
        mut conn: S,
        source: Option<Addr>,
        remote: Option<Addr>,
    ) -> Result<S> {
        let version = if self.version == 0 { 2 } else { self.version };
        if version != 1 && version != 2 {
            return Err(msg("PROXY protocol version must be 1 or 2"));
        }
        let header = Header::from_addrs(version as u8, source, remote);
        let bytes = header
            .format()
            .map_err(|e| msg(format!("failed to write PROXY protocol header > {e}")))?;
        conn.write_all(&bytes)
            .await
            .map_err(|e| msg(format!("failed to write PROXY protocol header > {e}")))?;
        Ok(conn)
    }

    /// Go `(*Config).WrapConnClient` on a TCP connection.
    pub async fn wrap_conn_client(
        &self,
        conn: TcpStream,
        source: Option<Addr>,
    ) -> Result<TcpStream> {
        let source = source.or_else(|| conn.local_addr().ok().map(Addr::Tcp));
        let remote = conn.peer_addr().ok().map(Addr::Tcp);
        self.wrap_conn_client_addrs(conn, source, remote).await
    }

    /// Go `(*Config).WrapConnServer`: policy REQUIRE, either
    /// header version accepted regardless of `version`.
    pub fn wrap_conn_server(&self, conn: TcpStream) -> ProxyConn<TcpStream> {
        let local = conn.local_addr().ok();
        let remote = conn.peer_addr().ok();
        ProxyConn::new(conn, local, remote)
    }

    pub fn wrap_conn_server_addrs<S>(
        &self,
        conn: S,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> ProxyConn<S> {
        ProxyConn::new(conn, local, remote)
    }
}
