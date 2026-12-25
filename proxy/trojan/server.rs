use super::config_pb::{Fallback, ServerConfig};
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::buf::copy::{Shutdown, copy_one_way_with_shutdown};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Network};
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::features::policy::Timeout;
use crate::proxy::UserManager;
use crate::proxy::http::PrefixedStream;
use crate::proxy::trojan::protocol::RequestHeader;
use crate::proxy::trojan::validator::PasswordValidator;
use async_trait::async_trait;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrojanFallback {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub path: String,
    pub dest: String,
    #[serde(default)]
    pub xver: u64,
}

pub struct Server {
    tag: String,
    validator: Arc<PasswordValidator>,
    config: Option<ServerConfig>,
}

enum Accepted<'a> {
    Request(InboundResult),
    Fallback(&'a Fallback, BoxStream),
}

impl Server {
    pub fn new(tag: impl Into<String>, passwords: Vec<String>) -> Self {
        let validator = PasswordValidator::new();
        for pwd in passwords {
            validator.add_password(&pwd);
        }
        Self::with_validator(tag, Arc::new(validator))
    }
    pub fn from_protobuf(tag: impl Into<String>, config: ServerConfig) -> Result<Self> {
        let validator = PasswordValidator::from_config(&config)?;
        let mut server = Self::with_validator(tag, Arc::new(validator));
        server.config = Some(config);
        Ok(server)
    }
    pub fn with_validator(tag: impl Into<String>, validator: Arc<PasswordValidator>) -> Self {
        Self {
            tag: tag.into(),
            validator,
            config: None,
        }
    }
    pub fn with_fallbacks(mut self, fallbacks: Vec<TrojanFallback>) -> Self {
        self.config.get_or_insert_with(Default::default).fallbacks = fallbacks
            .into_iter()
            .map(|fb| Fallback {
                name: fb.name,
                alpn: fb.alpn,
                path: fb.path,
                dest: fb.dest,
                xver: fb.xver,
                r#type: "tcp".into(),
            })
            .collect();
        self
    }
    pub fn add_password(&self, password: &str) {
        self.validator.add_password(password);
    }

    async fn accept(&self, mut stream: BoxStream, remote: SocketAddr) -> Result<Accepted<'_>> {
        // Process in the primary core decides on the first read, before ParseHeader.
        let mut first = vec![0; crate::common::buf::buffer::DEFAULT_BUFFER_SIZE];
        let n = stream.read(&mut first).await?;
        if n == 0 {
            return Err(Error::Closed);
        }
        first.truncate(n);
        crate::common::errors::log_info_fmt(format_args!("firstLen = {n}"));
        let user = if n >= 58 && first[56] == b'\r' {
            self.validator.get(first[..56].try_into().unwrap())
        } else {
            None
        };
        let Some(user) = user else {
            let routes = self
                .config
                .as_ref()
                .map(|c| c.fallbacks.as_slice())
                .unwrap_or_default();
            if routes.is_empty() {
                return Err(Error::AuthFailed("invalid protocol or invalid user".into()));
            }
            crate::common::errors::log_info_inner(
                if n < 58 || first[56] != b'\r' {
                    "not trojan protocol"
                } else {
                    "not a valid user"
                },
                "fallback starts",
            );
            let tls = (stream.as_ref().get_ref() as &dyn std::any::Any)
                .downcast_ref::<tokio_rustls::server::TlsStream<BoxStream>>()
                .map(|s| s.get_ref().1);
            let name = tls.and_then(|s| s.server_name()).unwrap_or_default();
            let alpn = tls
                .and_then(|s| s.alpn_protocol())
                .and_then(|v| std::str::from_utf8(v).ok())
                .unwrap_or_default();
            if tls.is_some() {
                crate::common::errors::log_info_fmt(format_args!("realName ={name}"));
                crate::common::errors::log_info_fmt(format_args!("realAlpn ={alpn}"));
            }
            let name = name.to_lowercase();
            let alpn = alpn.to_lowercase();
            let route = select_route(routes, &name, &alpn, &first)
                .ok_or_else(|| Error::Config("no matching Trojan fallback".into()))?;
            return Ok(Accepted::Fallback(
                route,
                Box::pin(PrefixedStream::new(first, stream)),
            ));
        };
        let mut stream = PrefixedStream::new(first, stream);
        let req = RequestHeader::decode(&mut stream).await?;
        if req.destination.network != Network::Udp {
            crate::common::errors::log_info_fmt(format_args!(
                "received request for {}",
                req.destination.go_string()
            ));
        }
        let mut session =
            SessionContext::new(&self.tag, req.destination).with_inbound_name("trojan");
        session.source = Some(remote);
        session.user = Some(user);
        Ok(Accepted::Request(InboundResult {
            stream: Box::pin(stream),
            session,
        }))
    }

    async fn serve(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
        sniffing: Option<SniffingRequest>,
    ) -> Result<()> {
        let timeouts = dispatcher.timeouts_for_level(0);
        match tokio::time::timeout(timeouts.handshake, self.accept(stream, remote))
            .await
            .map_err(|_| Error::Timeout)??
        {
            Accepted::Request(mut result) => {
                if result.session.destination.network == Network::Udp {
                    // Go handleUDPPayload: packets carry their own
                    // destinations over one association; the stream
                    // dispatch would forward the framing raw.
                    return serve_udp(result, remote, dispatcher).await;
                }
                result.session.sniffing_request = sniffing.map(std::sync::Arc::new);
                dispatcher.dispatch(result.stream, result.session).await
            }
            Accepted::Fallback(route, stream) => {
                fallback(route, stream, remote, dispatcher.inbound_local(), timeouts).await
            }
        }
    }
}

/// Go `handleUDPPayload`: one association, per-packet destinations.
/// Outbound selection is pinned to the first packet's destination
/// (Go `udpServer.Dispatch(ctx, *dest, b)` with `dest` set once),
/// while each packet still carries its own target to the outbound.
async fn serve_udp(
    result: InboundResult,
    remote: SocketAddr,
    dispatcher: Arc<DefaultDispatcher>,
) -> Result<()> {
    use crate::common::net::{BoxPacketConn, Destination};
    let InboundResult {
        stream,
        mut session,
    } = result;
    let level = session.user.as_ref().map_or(0, |user| user.level);
    let idle = dispatcher.timeouts_for_level(level).connection_idle;
    let idle = if idle.is_zero() {
        std::time::Duration::from_secs(300)
    } else {
        idle
    };
    let email = session
        .user
        .as_ref()
        .map(|user| user.email.clone())
        .unwrap_or_default();
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Decode in a task: cancelling a half-read packet in select!
    // would lose framing bytes when a response wins the race.
    let (packet_tx, mut packet_rx) =
        tokio::sync::mpsc::channel::<super::protocol::TrojanUdpPacket>(64);
    tokio::spawn(async move {
        while let Ok(packet) = super::protocol::TrojanUdpPacket::decode(&mut reader).await {
            if packet_tx.send(packet).await.is_err() {
                break;
            }
        }
    });
    let mut ray: Option<BoxPacketConn> = None;
    let mut first_destination: Option<Destination> = None;
    let mut deadline = tokio::time::Instant::now() + idle;
    let outcome: Result<()> = async {
        loop {
            tokio::select! {
                packet = packet_rx.recv() => {
                    let packet = match packet {
                        Some(packet) => packet,
                        // Clean EOF and framing errors both end the
                        // association, like Go requestDone.
                        None => break,
                    };
                    deadline = tokio::time::Instant::now() + idle;
                    crate::common::errors::log_info_fmt(format_args!(
                        "tunnelling request to {}",
                        packet.destination.go_string()
                    ));
                    crate::common::log::record(&crate::common::log::AccessMessage {
                        from: remote.to_string(),
                        to: packet.destination.go_string(),
                        status: crate::common::log::AccessStatus::Accepted,
                        reason: String::new(),
                        email: email.clone(),
                        detour: session.inbound_tag.clone(),
                    });
                    let first = first_destination
                        .get_or_insert_with(|| packet.destination.clone())
                        .clone();
                    if ray.is_none() {
                        session.destination = first.clone();
                        match dispatcher.connect_packet(session.clone()).await {
                            Ok(connection) => ray = Some(connection),
                            Err(error) => {
                                crate::common::errors::log_debug_fmt(format_args!(
                                    "Trojan UDP dispatch failed: {error}"
                                ));
                                continue;
                            }
                        }
                    }
                    if let Some(connection) = &ray {
                        let sent = if packet.destination == first {
                            connection.send(&packet.payload).await
                        } else {
                            connection
                                .send_to(&packet.payload, &packet.destination)
                                .await
                        };
                        if let Err(error) = sent {
                            crate::common::errors::log_debug_fmt(format_args!(
                                "Trojan UDP write failed: {error}"
                            ));
                            if !matches!(error, Error::Unsupported(_))
                                && let Some(connection) = ray.take()
                            {
                                connection.close();
                            }
                        }
                    }
                }
                response = async {
                    match &ray {
                        Some(connection) => connection.recv_from().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match response {
                        Ok((payload, source)) => {
                            deadline = tokio::time::Instant::now() + idle;
                            let source = if source.port == 0 {
                                first_destination.clone().unwrap_or_default()
                            } else {
                                source
                            };
                            super::protocol::TrojanUdpPacket::new(source, payload)
                                .encode(&mut writer)
                                .await?;
                        }
                        Err(_) => {
                            if let Some(connection) = ray.take() {
                                connection.close();
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        Ok(())
    }
    .await;
    if let Some(connection) = ray {
        connection.close();
    }
    outcome
}

fn request_path(first: &[u8]) -> &str {
    if first.len() >= 18 && first[4] != b'*' {
        for i in 4..=8 {
            if first[i - 1] == b' ' && first[i] == b'/' {
                for j in i + 1..first.len().min(64) {
                    match first[j] {
                        b'\r' | b'\n' => break,
                        b'?' | b' ' => {
                            return std::str::from_utf8(&first[i..j]).unwrap_or_default();
                        }
                        _ => {}
                    }
                }
                break;
            }
        }
    }
    ""
}

fn select_route<'a>(
    routes: &'a [Fallback],
    name: &str,
    alpn: &str,
    first: &[u8],
) -> Option<&'a Fallback> {
    use std::collections::HashMap;
    let mut table: HashMap<&str, HashMap<&str, HashMap<&str, &Fallback>>> = HashMap::new();
    for route in routes {
        table
            .entry(&route.name)
            .or_default()
            .entry(&route.alpn)
            .or_default()
            .insert(&route.path, route);
    }
    let global_alpns = table
        .get("")
        .map(|global| global.keys().copied().collect::<Vec<_>>())
        .unwrap_or_default();
    for (name, alpn_map) in table.iter_mut().filter(|(name, _)| !name.is_empty()) {
        let _ = name;
        for alpn in &global_alpns {
            alpn_map.entry(alpn).or_default();
        }
    }
    for alpn_map in table.values_mut() {
        if let Some(global_paths) = alpn_map.get("").cloned() {
            for (alpn, paths) in alpn_map.iter_mut().filter(|(alpn, _)| !alpn.is_empty()) {
                let _ = alpn;
                for (path, route) in &global_paths {
                    paths.entry(path).or_insert(route);
                }
            }
        }
    }
    if let Some(global_alpns) = table.get("").cloned() {
        for (name, alpn_map) in table.iter_mut().filter(|(name, _)| !name.is_empty()) {
            let _ = name;
            for (alpn, global_paths) in &global_alpns {
                let paths = alpn_map.entry(alpn).or_default();
                for (path, route) in global_paths {
                    paths.entry(path).or_insert(route);
                }
            }
        }
    }
    let matched = name.to_lowercase();
    let selected_name = if table.contains_key(matched.as_str()) {
        matched.as_str()
    } else {
        table
            .keys()
            .filter(|key| !key.is_empty() && matched.contains(**key))
            .max_by_key(|key| key.len())
            .copied()
            .unwrap_or("")
    };
    let host = table.get(selected_name)?;
    let bucket = host
        .get(alpn)
        .filter(|paths| !paths.is_empty())
        .or_else(|| host.get(""))?;
    let selected_path = if bucket.len() > 1 || !bucket.contains_key("") {
        let path = request_path(first);
        if !path.is_empty() {
            crate::common::errors::log_info_fmt(format_args!("realPath ={path}"));
        }
        path
    } else {
        ""
    };
    bucket
        .get(selected_path)
        .or_else(|| bucket.get(""))
        .copied()
}

fn proxy_header(version: u64, remote: SocketAddr, local: Option<SocketAddr>) -> Vec<u8> {
    let mut header = Vec::new();
    match version {
        1 => match local {
            None => header.extend_from_slice(b"PROXY UNKNOWN\r\n"),
            Some(local) if remote.is_ipv4() && local.is_ipv4() => {
                header.extend_from_slice(
                    format!(
                        "PROXY TCP4 {} {} {} {}\r\n",
                        remote.ip(),
                        local.ip(),
                        remote.port(),
                        local.port()
                    )
                    .as_bytes(),
                );
            }
            Some(local) if remote.is_ipv6() && local.is_ipv6() => {
                header.extend_from_slice(
                    format!(
                        "PROXY TCP6 {} {} {} {}\r\n",
                        remote.ip(),
                        local.ip(),
                        remote.port(),
                        local.port()
                    )
                    .as_bytes(),
                );
            }
            Some(_) => header.extend_from_slice(b"PROXY UNKNOWN\r\n"),
        },
        2 => {
            header.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            if let Some(local) = local {
                match (remote, local) {
                    (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                        header.extend_from_slice(&[0x21, 0x11, 0, 12]);
                        header.extend_from_slice(&src.ip().octets());
                        header.extend_from_slice(&dst.ip().octets());
                    }
                    (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                        header.extend_from_slice(&[0x21, 0x21, 0, 36]);
                        header.extend_from_slice(&src.ip().octets());
                        header.extend_from_slice(&dst.ip().octets());
                    }
                    _ => {
                        header.extend_from_slice(&[0x20, 0, 0, 0]);
                        return header;
                    }
                }
                header.extend_from_slice(&remote.port().to_be_bytes());
                header.extend_from_slice(&local.port().to_be_bytes());
            } else {
                header.extend_from_slice(&[0x20, 0, 0, 0]);
            }
        }
        _ => {}
    }
    header
}

struct DatagramStream(Arc<tokio::net::UdpSocket>);

impl tokio::io::AsyncRead for DatagramStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.0.poll_recv(cx, buffer)
    }
}

impl tokio::io::AsyncWrite for DatagramStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.0.poll_send(cx, bytes) {
            Poll::Ready(Ok(size)) if size != bytes.len() => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short UDP fallback datagram write",
            ))),
            result => result,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) async fn dial_fallback(network: &str, dest: &str) -> Result<BoxStream> {
    match network {
        "tcp" | "tcp4" | "tcp6" => {
            let addresses = tokio::net::lookup_host(dest)
                .await?
                .filter(|a| match network {
                    "tcp4" => a.is_ipv4(),
                    "tcp6" => a.is_ipv6(),
                    _ => true,
                })
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err(Error::Config("no Trojan fallback address".into()));
            }
            let socket = tokio::net::TcpStream::connect(addresses.as_slice()).await?;
            socket.set_nodelay(true)?;
            Ok(Box::pin(socket))
        }
        "udp" | "udp4" | "udp6" => {
            let addresses = tokio::net::lookup_host(dest)
                .await?
                .filter(|address| match network {
                    "udp4" => address.is_ipv4(),
                    "udp6" => address.is_ipv6(),
                    _ => true,
                })
                .collect::<Vec<_>>();
            let address = *addresses
                .first()
                .ok_or_else(|| Error::Config("no Trojan UDP fallback address".into()))?;
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
            socket.connect(address).await?;
            Ok(Box::pin(DatagramStream(socket)))
        }
        #[cfg(unix)]
        "unix" => {
            use std::os::unix::ffi::OsStrExt;
            let mut path = dest.as_bytes().to_vec();
            if path.first() == Some(&b'@') {
                path[0] = 0;
            }
            Ok(Box::pin(
                tokio::net::UnixStream::connect(std::ffi::OsStr::from_bytes(&path)).await?,
            ))
        }
        // Go net.Dialer with an unknown network errors at dial time;
        // "serve" is handled by the caller before dialing.
        other => Err(Error::Unsupported(format!("fallback network {other}"))),
    }
}

async fn fallback(
    route: &Fallback,
    stream: BoxStream,
    remote: SocketAddr,
    local: Option<SocketAddr>,
    timeouts: Timeout,
) -> Result<()> {
    fallback_parts(
        &route.r#type,
        &route.dest,
        route.xver,
        stream,
        remote,
        local,
        timeouts,
    )
    .await
}

/// Shared Go fallback relay (trojan server.go / vless inbound.go):
/// direct dial under retry.ExponentialBackoff(5, 100), optional PROXY
/// header (xver), then two-way copy under the idle timer. Routing and
/// the dispatcher are bypassed exactly like Go.
pub(crate) async fn fallback_parts(
    network: &str,
    dest: &str,
    xver: u64,
    stream: BoxStream,
    remote: SocketAddr,
    local: Option<SocketAddr>,
    timeouts: Timeout,
) -> Result<()> {
    // The fallback's idle timer also covers dialing and retries.
    let expired = tokio_util::sync::CancellationToken::new();
    let cancel = expired.clone();
    let timer = crate::common::signal::cancel_after_inactivity(
        move || cancel.cancel(),
        timeouts.connection_idle,
    );
    struct Guard(Arc<crate::common::signal::ActivityTimer>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.finish();
        }
    }
    let _guard = Guard(timer.clone());
    let relay = async {
        let backend = crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| dial_fallback(network, dest))
            .await
            .map_err(|error| error.context(format!("failed to dial to {dest}")))?;
        let (request, response) = tokio::io::split(stream);
        let (reader, mut writer) = tokio::io::split(backend);
        let upload = async {
            if xver != 0 {
                writer.write_all(&proxy_header(xver, remote, local)).await?;
            }
            let result = copy_one_way_with_shutdown(
                request,
                writer,
                None,
                |_| timer.update(),
                Shutdown::OnDrop,
            )
            .await;
            timer.set_timeout(timeouts.downlink_only);
            result
        };
        let download = async {
            let result = copy_one_way_with_shutdown(
                reader,
                response,
                None,
                |_| timer.update(),
                Shutdown::OnDrop,
            )
            .await;
            timer.set_timeout(timeouts.uplink_only);
            result
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    };
    tokio::select! {
        _ = expired.cancelled() => Err(Error::Timeout),
        result = relay => result,
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self.validator.as_ref())
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.config.as_ref().map(|config| {
            crate::common::serial::TypedMessage::new(super::config::INBOUND, config.encode_to_vec())
                .encode_to_vec()
        })
    }
    fn supports_unix(&self) -> bool {
        true
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<InboundResult> {
        match self.accept(stream, remote).await? {
            Accepted::Request(mut result) => {
                // Stream-dispatch callers get the fixed-destination
                // packet framing; serve() relays per-packet targets.
                if result.session.destination.network == Network::Udp {
                    result.stream = super::protocol::packet_stream(
                        result.stream,
                        result.session.destination.clone(),
                    );
                }
                Ok(result)
            }
            Accepted::Fallback(route, stream) => {
                fallback(route, stream, remote, None, Timeout::default()).await?;
                Err(Error::Closed)
            }
        }
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.serve(stream, remote, dispatcher, None).await
    }
    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
        sniffing: SniffingRequest,
    ) -> Result<()> {
        self.serve(stream, remote, dispatcher, Some(sniffing)).await
    }
}

pub use Server as TrojanServer;
