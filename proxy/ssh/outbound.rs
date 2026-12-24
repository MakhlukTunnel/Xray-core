//! SSH outbound client. The carrier supplies bytes; russh implements SSH.
use crate::common::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxPacketConn;
use crate::common::net::{Address, BoxStream, Destination, Network};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::transport::internet::{
    TlsClient,
    carrier::{ClientTransport, ClientUpgrade},
};
use async_trait::async_trait;
use russh::{
    client,
    keys::{HashAlg, PublicKey},
};
use serde::Deserialize;
use std::{
    borrow::Cow,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    pub password: String,
    pub host_key: Option<String>,
    #[serde(default = "default_timeout")]
    pub connect_timeout: u32,
    #[serde(default = "default_keepalive", rename = "keepAlive")]
    pub keep_alive: u32,
    #[serde(default)]
    pub compression: bool,
    #[serde(default = "default_udpgw_host")]
    pub udp_gateway_host: String,
    #[serde(default = "default_udpgw_ports")]
    pub udp_gateway_ports: Vec<u16>,
    #[serde(default = "default_udp_enabled")]
    pub udp_enabled: bool,
    #[serde(default = "default_dns_over_tcp")]
    pub dns_over_tcp: bool,
}

pub(super) fn default_port() -> u16 {
    22
}
pub(super) fn default_timeout() -> u32 {
    15
}
pub(super) fn default_keepalive() -> u32 {
    30
}
pub(super) fn default_udpgw_host() -> String {
    "127.0.0.1".into()
}
pub(super) fn default_udpgw_ports() -> Vec<u16> {
    vec![7300, 7200, 7100, 7400, 7500]
}
pub(super) fn default_udp_enabled() -> bool {
    true
}
pub(super) fn default_dns_over_tcp() -> bool {
    true
}

struct HostKey(Arc<StdMutex<Option<String>>>);

impl client::Handler for HostKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let mut expected = self.0.lock().map_err(|_| russh::Error::UnknownKey)?;
        match expected.as_ref() {
            Some(pin) => Ok(pin == &fingerprint),
            None => {
                *expected = Some(fingerprint);
                Ok(true)
            }
        }
    }
}

struct Lifetime(CancellationToken);
impl Drop for Lifetime {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

// russh owns the carrier task. Dropping a handshake or session must stop it too.
struct Carrier {
    stream: BoxStream,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}
impl AsyncRead for Carrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        self.stream.as_mut().poll_read(cx, buf)
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        self.stream.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        self.stream.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_shutdown(cx)
    }
}

struct Session {
    handle: client::Handle<HostKey>,
    lifetime: Lifetime,
}

pub struct Client {
    tag: String,
    settings: Settings,
    host_key: Arc<StdMutex<Option<String>>>,
    /// Shared byte-stream carrier: TCP/TLS plus tcp-header,
    /// websocket/httpupgrade or HTTP Custom upgrade, or a
    /// SlowDNS/XDrive carrier replacing the dial.
    transport: ClientTransport,
    session: Mutex<Option<Arc<Session>>>,
    gateway: Mutex<Option<Arc<crate::proxy::udpgw::client::Gateway>>>,
    closed: AtomicBool,
    shutdown: CancellationToken,
}

impl Client {
    pub fn from_protobuf(
        tag: &str,
        settings: super::config_pb::OutboundConfig,
        tls: Option<(TlsClient, String)>,
    ) -> Result<Self> {
        Self::new(tag, settings.try_into()?, tls)
    }

    pub fn new(tag: &str, settings: Settings, tls: Option<(TlsClient, String)>) -> Result<Self> {
        if settings.address.is_empty()
            || settings.address.len() > 255
            || settings
                .address
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || settings.port == 0
            || settings.username.is_empty()
            || settings.username.len() > 255
            || settings.username.chars().any(char::is_control)
            || !(1..=300).contains(&settings.connect_timeout)
            || settings.keep_alive > 600
        {
            return Err(Error::Config(
                "SSH requires a valid address/username, nonzero port, connectTimeout 1..300 and keepAlive 0..600".into(),
            ));
        }
        if !settings
            .udp_gateway_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            || settings.udp_gateway_ports.is_empty()
            || settings.udp_gateway_ports.len() > 64
            || settings.udp_gateway_ports.contains(&0)
        {
            return Err(Error::Config(
                "SSH UDPGW requires a loopback IP and 1..64 nonzero ports".into(),
            ));
        }
        if settings.password.is_empty() || settings.password.len() > 4096 {
            return Err(Error::Config(
                "SSH requires a password of 1..4096 bytes".into(),
            ));
        }
        if settings.host_key.as_ref().is_some_and(|key| {
            key.strip_prefix("SHA256:")
                .and_then(|value| STANDARD_NO_PAD.decode(value).ok())
                .is_none_or(|bytes| bytes.len() != 32)
        }) {
            return Err(Error::Config(
                "SSH hostKey must be a SHA256 fingerprint".into(),
            ));
        }
        let server = Destination::new(settings.address.parse::<Address>()?, settings.port);
        let host_key = Arc::new(StdMutex::new(settings.host_key.clone()));
        let (tls, sni) = match tls {
            Some((tls, sni)) => (Some(tls), Some(sni)),
            None => (None, None),
        };
        Ok(Self {
            tag: tag.into(),
            settings,
            host_key,
            transport: ClientTransport::new(server, tls, sni),
            session: Mutex::new(None),
            gateway: Mutex::new(None),
            closed: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        })
    }

    /// Go tcp dialer header authenticator, applied inside TLS
    /// before the russh handshake (raw/tcp carrier only; the
    /// config builders reject header+httpcustom/slowdns, and
    /// `open_session` refuses carrier+upgrade combinations
    /// rather than silently dropping a layer).
    pub fn with_tcp_header(
        mut self,
        config: crate::transport::internet::headers::http::Config,
    ) -> Self {
        self.transport = self
            .transport
            .clone()
            .with_upgrade(ClientUpgrade::TcpHeader(config));
        self
    }

    /// WebSocket/httpupgrade carrier applied after TLS and
    /// before russh (SSH-WS/WSS).
    pub fn with_upgrade(mut self, upgrade: ClientUpgrade) -> Self {
        self.transport = self.transport.clone().with_upgrade(upgrade);
        self
    }

    pub fn with_httpcustom(
        mut self,
        settings: crate::transport::internet::httpcustom::Settings,
    ) -> Result<Self> {
        self.transport = self.transport.clone().with_httpcustom(settings)?;
        Ok(self)
    }

    pub fn with_slowdns(
        mut self,
        client: Arc<crate::transport::internet::slowdns::client::Client>,
    ) -> Self {
        self.transport = self.transport.clone().with_slowdns(client);
        self
    }

    pub fn with_carrier(
        mut self,
        carrier: Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.transport = self.transport.clone().with_carrier(carrier);
        self
    }

    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.transport = self.transport.clone().with_proxy(tag);
        self
    }

    async fn open_session(&self) -> Result<Arc<Session>> {
        // A byte-stream carrier (SlowDNS/XDrive) replaces the
        // dial entirely; combining it with an upgrade layer
        // (tcp header, httpcustom, websocket/httpupgrade) would
        // silently drop that layer. Builders reject those
        // configs, and direct API misuse fails here instead.
        if self.transport.has_carrier() && self.transport.has_upgrade() {
            return Err(Error::Unsupported(
                "SSH outbound carrier cannot combine with tcp http header, \
                 httpcustom or websocket/httpupgrade"
                    .into(),
            ));
        }
        if !matches!(
            self.transport.upgrade(),
            ClientUpgrade::None
                | ClientUpgrade::TcpHeader(_)
                | ClientUpgrade::HttpCustom(_)
                | ClientUpgrade::WebSocket { .. }
                | ClientUpgrade::HttpUpgrade { .. }
                | ClientUpgrade::Grpc(_)
        ) {
            return Err(Error::Unsupported(
                "SSH outbound only supports tcp/httpcustom/websocket/httpupgrade/grpc \
                 transport upgrade"
                    .into(),
            ));
        }
        let session = SessionContext::new(self.tag.clone(), self.transport.server().clone());
        let stream = self.transport.open(&self.tag, &session).await?;
        let lifetime = Lifetime(self.shutdown.child_token());
        let carrier = Carrier {
            stream,
            cancelled: Box::pin(lifetime.0.clone().cancelled_owned()),
        };
        let mut config = client::Config {
            keepalive_interval: (self.settings.keep_alive > 0)
                .then(|| Duration::from_secs(u64::from(self.settings.keep_alive))),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        };
        config.preferred.compression = if self.settings.compression {
            Cow::Borrowed(&[
                russh::compression::ZLIB_LEGACY,
                russh::compression::ZLIB,
                russh::compression::NONE,
            ])
        } else {
            Cow::Borrowed(&[russh::compression::NONE])
        };
        let mut handle =
            client::connect_stream(Arc::new(config), carrier, HostKey(self.host_key.clone()))
                .await
                .map_err(ssh_error)?;
        let authenticated = handle
            .authenticate_password(&self.settings.username, &self.settings.password)
            .await
            .map_err(ssh_error)?
            .success();
        if !authenticated {
            return Err(Error::Protocol("SSH authentication rejected".into()));
        }
        Ok(Arc::new(Session { handle, lifetime }))
    }

    async fn connect_inner(&self, context: &SessionContext) -> Result<BoxStream> {
        let session = {
            let mut slot = self.session.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            if slot
                .as_ref()
                .is_none_or(|session| session.handle.is_closed())
            {
                *slot = Some(self.open_session().await?);
            }
            slot.as_ref().unwrap().clone()
        };
        let (origin_host, origin_port) = context
            .source
            .map(|source| (source.ip().to_string(), u32::from(source.port())))
            .unwrap_or_else(|| ("127.0.0.1".into(), 0));
        let channel = session
            .handle
            .channel_open_direct_tcpip(
                context.destination.address.to_string(),
                u32::from(context.destination.port),
                origin_host,
                origin_port,
            )
            .await
            .map_err(ssh_error)?;
        Ok(Box::pin(ChannelStream {
            inner: channel.into_stream(),
            _session: session,
        }))
    }

    async fn open_udpgw_channel(&self) -> Result<BoxStream> {
        if !self.settings.udp_enabled {
            return Err(Error::Unsupported("SSH UDPGW is disabled".into()));
        }
        let session = {
            let mut slot = self.session.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            if slot
                .as_ref()
                .is_none_or(|session| session.handle.is_closed())
            {
                *slot = Some(self.open_session().await?);
            }
            slot.as_ref().unwrap().clone()
        };
        let mut last = None;
        for port in &self.settings.udp_gateway_ports {
            match session
                .handle
                .channel_open_direct_tcpip(
                    self.settings.udp_gateway_host.clone(),
                    u32::from(*port),
                    "127.0.0.1",
                    0,
                )
                .await
            {
                Ok(channel) => {
                    return Ok(Box::pin(ChannelStream {
                        inner: channel.into_stream(),
                        _session: session,
                    }));
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last
            .map(ssh_error)
            .unwrap_or_else(|| Error::Config("SSH UDPGW has no configured ports".into())))
    }
}

fn ssh_error(error: russh::Error) -> Error {
    let kind = match error {
        russh::Error::UnknownKey => io::ErrorKind::PermissionDenied,
        russh::Error::ChannelOpenFailure(_) => io::ErrorKind::ConnectionRefused,
        _ => io::ErrorKind::ConnectionAborted,
    };
    Error::Io(io::Error::new(kind, error))
}

#[async_trait]
impl OutboundHandler for Client {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.transport.attach(manager);
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network != Network::Tcp {
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        if session.destination.port == 0 {
            return Err(Error::Config("SSH target port must not be zero".into()));
        }
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout(Duration::from_secs(u64::from(self.settings.connect_timeout)), self.connect_inner(session)) => {
                result.map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "SSH connection timed out")))?
            }
        }
    }
    async fn connect_packet(&self, context: &SessionContext) -> Result<BoxPacketConn> {
        if context.destination.network != Network::Udp || context.destination.port == 0 {
            return Err(Error::Config(
                "SSH packet connector requires a UDP destination with nonzero port".into(),
            ));
        }
        if !self.settings.udp_enabled {
            return Err(Error::Unsupported("SSH UDP is disabled".into()));
        }
        let operation = async {
            if context.destination.port == 53 && self.settings.dns_over_tcp {
                let mut tcp = context.clone();
                tcp.destination.network = Network::Tcp;
                return Ok(Arc::new(crate::common::net::packet::DnsTcpConn::new(
                    self.connect_inner(&tcp).await?,
                    &self.shutdown,
                )) as BoxPacketConn);
            }
            let remote = if let Some(remote) = context.destination.to_socket_addr() {
                remote
            } else {
                tokio::net::lookup_host(context.destination.net_addr())
                    .await?
                    .next()
                    .ok_or_else(|| Error::NotFound("No SSH UDP destination address".into()))?
            };
            let mut slot = self.gateway.lock().await;
            if slot.as_ref().is_none_or(|gateway| gateway.is_closed()) {
                let stream = self.open_udpgw_channel().await?;
                *slot = Some(crate::proxy::udpgw::client::Gateway::start(
                    stream,
                    &self.shutdown,
                ));
            }
            slot.as_ref().unwrap().open_flow(remote)
        };
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout(Duration::from_secs(u64::from(self.settings.connect_timeout)), operation) =>
                result.map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "SSH UDP open timed out")))?,
        }
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        if let Some(session) = self.session.lock().await.take() {
            session.lifetime.0.cancel();
        }
        Ok(())
    }
    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.cancel();
        self.transport.shutdown();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

struct ChannelStream {
    inner: russh::ChannelStream<client::Msg>,
    _session: Arc<Session>,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for ChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
