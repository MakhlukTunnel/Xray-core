pub const PROTOCOL_NAME: &str = "socks";
pub const VERSION_4: u8 = 0x04;
pub const VERSION_5: u8 = 0x05;
const SOCKS4_GRANTED: u8 = 90;
const SOCKS4_REJECTED: u8 = 91;

use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxPacketConn, BoxStream, Destination, Network};
use crate::common::protocol::{SessionContext, User};
use crate::common::signal::{ActivityTimer, cancel_after_inactivity};
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::http;
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use super::protocol::{
    AUTH_NO_AUTH, AUTH_NO_MATCH, AUTH_PASSWORD, CMD_TCP_BIND, CMD_TCP_CONNECT, CMD_TOR_RESOLVE,
    CMD_TOR_RESOLVE_PTR, CMD_UDP_ASSOCIATE, STATUS_COMMAND_NOT_SUPPORTED, STATUS_GENERAL_FAILURE,
    STATUS_SUCCESS, SocksProtocol, read_username_password,
};
use super::temp_udp_listen::TempUdpConn;

#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub auth: Option<String>,
    pub accounts: HashMap<String, String>,
    pub udp: bool,
    pub ip: Option<String>,
    pub user_level: u32,
}

impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase", default)]
        struct RawSettings {
            auth: Option<String>,
            accounts: Option<serde_json::Value>,
            users: Option<serde_json::Value>,
            udp: bool,
            ip: Option<String>,
            user_level: u32,
        }
        let raw = RawSettings::deserialize(deserializer)?;
        Ok(Self {
            auth: raw.auth,
            accounts: parse_accounts::<D::Error>(raw.accounts.or(raw.users).unwrap_or_default())?,
            udp: raw.udp,
            ip: raw.ip,
            user_level: raw.user_level,
        })
    }
}

fn parse_accounts<E: serde::de::Error>(
    value: serde_json::Value,
) -> std::result::Result<HashMap<String, String>, E> {
    match value {
        serde_json::Value::Null => Ok(HashMap::new()),
        serde_json::Value::Object(accounts) => accounts
            .into_iter()
            .map(|(user, pass)| {
                pass.as_str()
                    .map(|pass| (user, pass.to_string()))
                    .ok_or_else(|| E::custom("SOCKS account passwords must be strings"))
            })
            .collect(),
        serde_json::Value::Array(accounts) => accounts
            .into_iter()
            .map(|account| {
                let user = account
                    .get("user")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| E::custom("SOCKS account requires a user"))?;
                let pass = account
                    .get("pass")
                    .or_else(|| account.get("password"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| E::custom("SOCKS account requires pass"))?;
                Ok((user.to_string(), pass.to_string()))
            })
            .collect(),
        _ => Err(E::custom("SOCKS accounts must be an object or array")),
    }
}

impl Settings {
    fn password_required(&self) -> bool {
        self.auth.as_deref() == Some("password")
    }
    fn bind_ip(&self) -> Result<std::net::IpAddr> {
        self.ip
            .as_deref()
            .unwrap_or("0.0.0.0")
            .parse()
            .map_err(|error| Error::Config(format!("Invalid SOCKS UDP bind IP: {}", error)))
    }
    fn validate(&self) -> Result<()> {
        let _ = self.bind_ip()?;
        Ok(())
    }
}

pub struct Server {
    tag: String,
    settings: Settings,
    http: http::Server,
    stopped: CancellationToken,
}

impl Server {
    pub fn new(tag: impl Into<String>) -> Self {
        Self::from_settings(tag.into(), Settings::default())
    }
    pub fn with_settings(tag: impl Into<String>, settings: Settings) -> Result<Self> {
        settings.validate()?;
        Ok(Self::from_settings(tag.into(), settings))
    }

    fn from_settings(tag: String, settings: Settings) -> Self {
        let http = http::Server::with_settings(
            &tag,
            http::config::ServerConfig {
                accounts: if settings.password_required() {
                    settings.accounts.clone()
                } else {
                    HashMap::new()
                },
                user_level: settings.user_level,
                ..Default::default()
            },
        );
        Self {
            tag,
            settings,
            http,
            stopped: CancellationToken::new(),
        }
    }

    async fn read_request(
        &self,
        stream: &mut BoxStream,
        version: u8,
        remote: SocketAddr,
    ) -> Result<Request> {
        if version == VERSION_4 {
            return self.read_socks4_request(stream, remote).await;
        }
        let methods = stream.read_u8().await? as usize;
        let mut offered = vec![0; methods];
        stream.read_exact(&mut offered).await?;
        let method = if self.settings.password_required() {
            if offered.contains(&AUTH_PASSWORD) {
                AUTH_PASSWORD
            } else {
                AUTH_NO_MATCH
            }
        } else if offered.contains(&AUTH_NO_AUTH) {
            AUTH_NO_AUTH
        } else {
            AUTH_NO_MATCH
        };
        stream.write_all(&[VERSION_5, method]).await?;
        stream.flush().await?;
        if method == AUTH_NO_MATCH {
            return Err(Error::Protocol(
                "SOCKS5 authentication method rejected".into(),
            ));
        }
        let user = if method == AUTH_PASSWORD {
            let (username, password) = read_username_password(stream).await?;
            let name = self.settings.accounts.iter().find_map(|(name, pass)| {
                (name.as_bytes() == username.as_slice() && pass.as_bytes() == password.as_slice())
                    .then(|| name.clone())
            });
            let Some(name) = name else {
                stream.write_all(&[1, AUTH_NO_MATCH]).await?;
                stream.flush().await?;
                return Err(Error::Protocol("SOCKS5 credentials rejected".into()));
            };
            stream.write_all(&[1, 0]).await?;
            stream.flush().await?;
            Some(User::with_email(
                crate::common::uuid::Uuid::nil(),
                name,
                self.settings.user_level,
            ))
        } else {
            None
        };
        let mut header = [0; 3];
        stream.read_exact(&mut header).await?;
        // The primary reads the request version and reserved octet but ignores both.
        // It rejects unsupported commands before consuming the address field.
        let network = match header[1] {
            CMD_TCP_CONNECT | CMD_TOR_RESOLVE | CMD_TOR_RESOLVE_PTR => Network::Tcp,
            CMD_UDP_ASSOCIATE if self.settings.udp => Network::Udp,
            CMD_UDP_ASSOCIATE | CMD_TCP_BIND => {
                Self::write_reply(
                    stream,
                    STATUS_COMMAND_NOT_SUPPORTED,
                    Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
                    0,
                )
                .await?;
                return Err(Error::Protocol("SOCKS command is unsupported".into()));
            }
            _ => {
                Self::write_reply(
                    stream,
                    STATUS_COMMAND_NOT_SUPPORTED,
                    Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
                    0,
                )
                .await?;
                return Err(Error::Protocol("SOCKS command is unsupported".into()));
            }
        };
        let (address, port) = super::protocol::read_address_port(stream).await?;
        Ok(Request {
            destination: Destination {
                network,
                address,
                port,
            },
            user,
            remote,
            replied: false,
        })
    }

    async fn read_socks4_request(
        &self,
        stream: &mut BoxStream,
        remote: SocketAddr,
    ) -> Result<Request> {
        let command = stream.read_u8().await?;
        let reject = [0, SOCKS4_REJECTED, 0, 0, 0, 0, 0, 0];
        if self.settings.password_required() {
            stream.write_all(&reject).await?;
            stream.flush().await?;
            return Err(Error::Protocol(
                "SOCKS4 is not allowed when auth is required".into(),
            ));
        }
        let port = stream.read_u16().await?;
        let mut ip = [0; 4];
        stream.read_exact(&mut ip).await?;
        async fn read_cstring(stream: &mut BoxStream) -> Result<Vec<u8>> {
            let mut value = Vec::new();
            for _ in 0..crate::common::buf::buffer::DEFAULT_BUFFER_SIZE {
                let byte = stream.read_u8().await?;
                if byte == 0 {
                    return Ok(value);
                }
                value.push(byte);
            }
            Err(Error::Protocol(
                "SOCKS4 user or domain exceeds buffer".into(),
            ))
        }
        let _user_id = read_cstring(stream).await?;
        let address = if ip[0] == 0 {
            let domain = String::from_utf8(read_cstring(stream).await?)
                .map_err(|_| Error::Protocol("SOCKS4a domain is not UTF-8".into()))?;
            let domain = domain
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(&domain)
                .trim();
            domain
                .parse::<std::net::IpAddr>()
                .map_or_else(|_| Address::domain(domain), Address::ip)
        } else {
            Address::Ipv4(std::net::Ipv4Addr::from(ip))
        };
        if command != CMD_TCP_CONNECT {
            stream.write_all(&reject).await?;
            stream.flush().await?;
            return Err(Error::Unsupported(format!("SOCKS4 command {command}")));
        }
        stream
            .write_all(&[0, SOCKS4_GRANTED, 0, 0, 0, 0, 0, 0])
            .await?;
        stream.flush().await?;
        Ok(Request {
            destination: Destination::tcp(address, port),
            user: None,
            remote,
            replied: true,
        })
    }

    async fn write_reply(
        stream: &mut BoxStream,
        status: u8,
        address: Address,
        port: u16,
    ) -> Result<()> {
        let mut reply = vec![VERSION_5, status, 0];
        match address {
            Address::Ipv4(ip) => {
                reply.push(1);
                reply.extend_from_slice(&ip.octets());
            }
            Address::Ipv6(ip) => {
                reply.push(4);
                reply.extend_from_slice(&ip.octets());
            }
            Address::Domain(name) => {
                let n = u8::try_from(name.len())
                    .map_err(|_| Error::Protocol("SOCKS reply domain is too long".into()))?;
                reply.push(3);
                reply.push(n);
                reply.extend_from_slice(name.as_bytes());
            }
        }
        reply.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&reply).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn serve_udp(
        &self,
        mut control: BoxStream,
        request: Request,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<()> {
        if !self.settings.udp {
            Self::write_reply(
                &mut control,
                STATUS_COMMAND_NOT_SUPPORTED,
                Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )
            .await?;
            return Err(Error::Unsupported("SOCKS UDP is disabled".into()));
        }
        let bind_ip = if self.settings.ip.is_some() {
            self.settings.bind_ip()?
        } else if request.remote.is_ipv4() {
            "0.0.0.0".parse().expect("valid IPv4 wildcard")
        } else {
            "::".parse().expect("valid IPv6 wildcard")
        };
        let socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
            Ok(socket) => socket,
            Err(error) => {
                Self::write_reply(
                    &mut control,
                    STATUS_GENERAL_FAILURE,
                    Address::ip(bind_ip),
                    0,
                )
                .await?;
                return Err(Error::Io(error));
            }
        };
        // Windows default SO_RCVBUF (8 KiB) drops larger datagrams;
        // Go raises UDP buffers on its listeners.
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(1024 * 1024);
        let local = socket.local_addr()?;
        let advertised = if self.settings.ip.is_some() || local.ip().is_loopback() {
            local.ip()
        } else {
            let probe = UdpSocket::bind(SocketAddr::new(
                if request.remote.is_ipv4() {
                    "0.0.0.0".parse().unwrap()
                } else {
                    "::".parse().unwrap()
                },
                0,
            ))
            .await?;
            probe.connect(request.remote).await?;
            probe.local_addr()?.ip()
        };
        Self::write_reply(
            &mut control,
            STATUS_SUCCESS,
            Address::ip(advertised),
            local.port(),
        )
        .await?;
        let requested_ip = request
            .destination
            .address
            .to_ip()
            .filter(|ip| !ip.is_unspecified());
        let stopped = self.stopped.child_token();
        let mut session =
            SessionContext::new(&self.tag, request.destination.clone()).with_inbound_name("socks");
        session.local = Some(local);
        session.user = request.user.or(Some(User::with_email(
            crate::common::uuid::Uuid::nil(),
            "",
            self.settings.user_level,
        )));
        session.sniffing_request = sniffing.map(std::sync::Arc::new);
        let idle = dispatcher.packet_timeouts(&session).connection_idle;
        let mut socket = TempUdpConn::new(
            socket,
            requested_ip.unwrap_or(request.remote.ip()),
            requested_ip.map_or(0, |_| request.destination.port),
            idle,
            stopped.clone(),
            dispatcher.inbound_counters.clone(),
        );
        // Read into a full-size buffer and truncate afterwards: Windows
        // recv fails with WSAEMSGSIZE instead of truncating when the
        // datagram exceeds the buffer.
        let mut datagram = vec![0; 65535];
        let mut control_buf = [0; 1024];
        let mut first_destination: Option<Destination> = None;
        let mut ray: Option<UdpRay> = None;
        let mut read_udp = true;
        let mut seen_udp_client = false;
        loop {
            tokio::select! {
                _ = stopped.cancelled() => break,
                control_result = control.read(&mut control_buf) => {
                    if matches!(control_result, Ok(0) | Err(_)) { break; }
                }
                packet = socket.read(&mut datagram), if read_udp => {
                    let (size, source) = match packet.map(|(size, source)| (size.min(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE), source)) {
                        Ok(packet) => packet,
                        Err(error) => { crate::common::errors::log_debug_fmt(format_args!("SOCKS UDP read: {error}")); read_udp = false; ray = None; continue; }
                    };
                    if !seen_udp_client {
                        seen_udp_client = true;
                        crate::common::errors::log_info_fmt(format_args!(
                            "client UDP connection from {}",
                            Destination::udp(Address::ip(source.ip()), source.port()).go_string()
                        ));
                    }
                    let (destination, payload) = match SocksProtocol::decode_udp_packet(&datagram[..size]) { Ok(value) => value, Err(error) => { crate::common::errors::log_info_inner(error, "failed to parse UDP request"); continue } };
                    if payload.is_empty() || destination.port == 0 { continue; }
                    crate::common::errors::log_debug_fmt(format_args!(
                        "send packet to {} with {} bytes",
                        destination.go_string(),
                        payload.len()
                    ));
                    let first = first_destination.get_or_insert_with(|| destination.clone());
                    if ray.as_ref().is_some_and(|active| active.expired.is_cancelled()) {
                        ray = None;
                    }
                    if ray.is_none() {
                        // Xray pins outbound selection to the association's
                        // first destination, including after an idle ray is
                        // rebuilt; packet metadata still carries each target.
                        session.destination = first.clone();
                        session.source = Some(source);
                        let connection = tokio::select! {
                            _ = stopped.cancelled() => break,
                            result = dispatcher.connect_packet(session.clone()) => match result {
                                Ok(connection) => connection,
                                Err(error) => { crate::common::errors::log_debug_fmt(format_args!("SOCKS UDP dispatch: {error}")); continue; }
                            }
                        };
                        ray = Some(UdpRay::new(connection, destination.clone()));
                    }
                    let active = ray.as_ref().unwrap();
                    let sent = tokio::select! {
                        _ = stopped.cancelled() => break,
                        result = async {
                            if &destination == first { active.conn.send(&payload).await }
                            else { active.conn.send_to(&payload, &destination).await }
                        } => result,
                    };
                    if let Err(error) = sent {
                        crate::common::errors::log_debug_fmt(format_args!("SOCKS UDP dispatch write: {error}"));
                        ray = None;
                    }
                }
                response = async {
                    match &ray {
                        Some(active) => tokio::select! {
                            _ = active.expired.cancelled() => Err(Error::Closed),
                            response = active.conn.recv_from() => response,
                        },
                        None => std::future::pending().await,
                    }
                } => {
                    let (payload, source) = match response {
                        Ok(packet) => packet,
                        Err(_) => { ray = None; continue; }
                    };
                    let active = ray.as_ref().unwrap();
                    active.timer.update();
                    let source = if source.port == 0 { &active.request } else { &source };
                    crate::common::errors::log_debug_fmt(format_args!(
                        "writing back UDP response with {} bytes",
                        payload.len()
                    ));
                    match SocksProtocol::encode_udp_packet(source, &payload) {
                        Ok(frame) => {
                            let _ = socket.write(&frame).await;
                        }
                        Err(error) => {
                            crate::common::errors::log_warning_inner(
                                error,
                                "failed to write UDP response",
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

struct Request {
    destination: Destination,
    user: Option<User>,
    remote: SocketAddr,
    replied: bool,
}
struct UdpRay {
    conn: BoxPacketConn,
    request: Destination,
    timer: Arc<ActivityTimer>,
    expired: CancellationToken,
}
impl UdpRay {
    fn new(conn: BoxPacketConn, request: Destination) -> Self {
        let expired = CancellationToken::new();
        let stop = expired.clone();
        let closing = conn.clone();
        let timer = cancel_after_inactivity(
            move || {
                closing.close();
                stop.cancel();
            },
            Duration::from_secs(60),
        );
        Self {
            conn,
            request,
            timer,
            expired,
        }
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        let timeout = crate::features::policy::Timeout::default().handshake;
        match self.handshake(stream, remote_addr, None, timeout).await? {
            Some(Handshake::Tcp(result)) => Ok(result),
            Some(Handshake::Udp(..)) => Err(Error::Unsupported(
                "SOCKS UDP requires serve_connection".into(),
            )),
            None => Err(Error::Closed),
        }
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve(stream, remote_addr, dispatcher, None).await
    }
    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: crate::common::session::SniffingRequest,
    ) -> Result<()> {
        self.serve(stream, remote_addr, dispatcher, Some(sniffing))
            .await
    }
    fn shutdown(&self) {
        self.stopped.cancel();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}

enum Handshake {
    Tcp(InboundResult),
    Udp(BoxStream, Request),
}

#[cfg(test)]
use super::protocol::parse_socks_domain;

impl Server {
    async fn handshake(
        &self,
        mut stream: BoxStream,
        remote: SocketAddr,
        local: Option<SocketAddr>,
        timeout: Duration,
    ) -> Result<Option<Handshake>> {
        // The primary starts the protocol deadline after consuming the first byte.
        let mut first = [0];
        if stream.read(&mut first).await? == 0 {
            crate::common::errors::log_info(
                "Connection closed immediately, likely health check connection",
            );
            return Ok(None);
        }
        let result = tokio::time::timeout(
            timeout,
            self.process_first_byte(stream, remote, local, first[0]),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(Some(result))
    }

    async fn process_first_byte(
        &self,
        mut stream: BoxStream,
        remote: SocketAddr,
        local: Option<SocketAddr>,
        first: u8,
    ) -> Result<Handshake> {
        if !matches!(first, VERSION_4 | VERSION_5) {
            crate::common::errors::log_debug("Not Socks request, try to parse as HTTP request");
            let replay = http::PrefixedStream::new(vec![first], stream);
            let result = self
                .http
                .handle_connection(Box::pin(replay), remote)
                .await?;
            return Ok(Handshake::Tcp(result));
        }
        let request = self.read_request(&mut stream, first, remote).await?;
        if request.destination.network == Network::Tcp {
            crate::common::errors::log_info_fmt(format_args!(
                "TCP Connect request to {}",
                request.destination.go_string()
            ));
        }
        if request.destination.network == Network::Udp {
            return Ok(Handshake::Udp(stream, request));
        }
        if !request.replied {
            let (address, port) = local.map_or(
                (Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED), 0),
                |local| (Address::ip(local.ip()), local.port()),
            );
            Self::write_reply(&mut stream, STATUS_SUCCESS, address, port).await?;
        }
        let mut session =
            SessionContext::new(&self.tag, request.destination).with_inbound_name(PROTOCOL_NAME);
        session.source = Some(remote);
        session.user = request.user.or(Some(User::with_email(
            crate::common::uuid::Uuid::nil(),
            "",
            self.settings.user_level,
        )));
        Ok(Handshake::Tcp(InboundResult { stream, session }))
    }

    async fn serve(
        &self,
        mut stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<()> {
        // Go socks Process: a non-SOCKS first byte goes to the
        // HTTP server's full ProcessWithFirstbyte loop, outside
        // the SOCKS handshake deadline.
        let mut first = [0];
        if stream.read(&mut first).await? == 0 {
            crate::common::errors::log_info(
                "Connection closed immediately, likely health check connection",
            );
            return Ok(());
        }
        if !matches!(first[0], VERSION_4 | VERSION_5) {
            crate::common::errors::log_debug("Not Socks request, try to parse as HTTP request");
            let replay: BoxStream = Box::pin(http::PrefixedStream::new(vec![first[0]], stream));
            return match sniffing {
                Some(sniffing) => {
                    self.http
                        .serve_connection_with_sniffing(replay, remote_addr, dispatcher, sniffing)
                        .await
                }
                None => {
                    self.http
                        .serve_connection(replay, remote_addr, dispatcher)
                        .await
                }
            };
        }
        let timeout = dispatcher
            .timeouts_for_level(self.settings.user_level)
            .handshake;
        let local = dispatcher
            .inbound_gateway()
            .or_else(|| dispatcher.inbound_local());
        let handshake = tokio::time::timeout(
            timeout,
            self.process_first_byte(stream, remote_addr, local, first[0]),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        match Some(handshake) {
            None => Ok(()),
            Some(Handshake::Udp(stream, request)) => {
                self.serve_udp(stream, request, dispatcher, sniffing).await
            }
            Some(Handshake::Tcp(mut result)) => {
                result.session.sniffing_request = sniffing.map(std::sync::Arc::new);
                dispatcher.dispatch(result.stream, result.session).await
            }
        }
    }
}

impl Drop for UdpRay {
    fn drop(&mut self) {
        self.timer.finish();
    }
}

#[cfg(test)]
#[path = "socks_server_test.rs"]
mod server_tests;
