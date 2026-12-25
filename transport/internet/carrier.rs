//! Shared byte-stream carriers used underneath protocol-specific clients.

use crate::common::{errors::Result, net::BoxStream};
use async_trait::async_trait;

/// Opens a byte stream before the selected outbound protocol handshake runs.
///
/// A carrier never receives or interprets the target request. The outbound
/// protocol remains responsible for authentication, destination encoding, and
/// application relay after the stream is opened.
#[async_trait]
pub trait ByteStreamCarrier: Send + Sync {
    async fn open_stream(&self) -> Result<BoxStream>;

    fn shutdown(&self) {}
}

use super::{
    TlsClient,
    dialer_proxy::DialerProxy,
    websocket::{DelayDialConn, parse_ws_early_data},
};
use crate::{
    common::{
        net::{Address, Destination},
        protocol::SessionContext,
    },
    features::outbound::OutboundManager,
};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

/// HTTP upgrade applied after the endpoint connection and optional TLS.
#[derive(Clone, Default)]
pub enum ClientUpgrade {
    #[default]
    None,
    XHttp(super::splithttp::config::SplitHttpConfig),
    WebSocket {
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
        heartbeat: u32,
        early_data: usize,
        raw_request: Option<super::httpupgrade::raw_request::RawRequest>,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
        raw_request: Option<super::httpupgrade::raw_request::RawRequest>,
    },
    Grpc(super::grpc::GrpcConfig),
    Kcp(super::kcp::KcpConfig),
    /// Go tcp dialer header authenticator, inside TLS/REALITY.
    TcpHeader(super::headers::http::Config),
    /// HTTP Custom rawRequest prelude, inside TLS (SSH
    /// httpcustom carrier; generic byte-stream layer, the
    /// matching inbound hub currently exists for SSH only).
    HttpCustom(super::httpcustom::Config),
}
impl ClientUpgrade {
    pub fn websocket(
        path: &str,
        host: Option<String>,
        headers: HashMap<String, String>,
        heartbeat: u32,
        raw_request: Option<super::httpupgrade::raw_request::RawRequest>,
    ) -> Self {
        let (path, early_data) = parse_ws_early_data(path);
        Self::WebSocket {
            path,
            host,
            headers,
            heartbeat,
            early_data,
            raw_request,
        }
    }

    pub fn http_upgrade(
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
        raw_request: Option<super::httpupgrade::raw_request::RawRequest>,
    ) -> Self {
        Self::HttpUpgrade {
            path,
            host,
            headers,
            raw_request,
        }
    }
}

/// Context-aware TCP/TLS/HTTP transport shared by protocol clients.
#[derive(Clone)]
pub struct ClientTransport {
    server: Destination,
    tls: Option<Arc<TlsClient>>,
    sni: Option<String>,
    reality: Option<Arc<super::reality::RealityClient>>,
    fragment: Option<super::finalmask::fragment::Config>,
    proxy: Arc<DialerProxy>,
    upgrade: ClientUpgrade,
    /// Byte-stream carrier replacing the TCP dial entirely
    /// (SlowDNS, XDrive): no TLS/upgrade layer above it, the
    /// carrier carries its own security.
    carrier: Option<Arc<dyn ByteStreamCarrier>>,
    finalmask: Option<Arc<super::finalmask::FinalMask>>,
    quic_params: Option<super::config_pb::QuicParams>,
    xhttp_manager: Arc<std::sync::OnceLock<super::splithttp::download::ClientRuntime>>,
}
impl ClientTransport {
    pub fn new(server: Destination, tls: Option<TlsClient>, sni: Option<String>) -> Self {
        Self {
            server,
            tls: tls.map(Arc::new),
            sni,
            reality: None,
            fragment: None,
            proxy: Default::default(),
            upgrade: Default::default(),
            carrier: None,
            finalmask: None,
            quic_params: None,
            xhttp_manager: Default::default(),
        }
    }
    pub(crate) fn server_address(&self) -> &crate::common::net::Address {
        &self.server.address
    }
    pub fn server(&self) -> &Destination {
        &self.server
    }
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }
    /// Effective TLS SNI: explicit SNI, else the server domain,
    /// else `localhost` (Go dialer shape).
    pub fn effective_sni(&self) -> &str {
        self.sni.as_deref().unwrap_or(match &self.server.address {
            Address::Domain(domain) => domain.as_str(),
            _ => "localhost",
        })
    }
    pub fn has_upgrade(&self) -> bool {
        !matches!(self.upgrade, ClientUpgrade::None)
    }
    pub fn has_carrier(&self) -> bool {
        self.carrier.is_some()
    }
    pub fn upgrade(&self) -> &ClientUpgrade {
        &self.upgrade
    }
    pub fn upgrade_mut(&mut self) -> &mut ClientUpgrade {
        &mut self.upgrade
    }
    pub fn proxy_enabled(&self) -> bool {
        self.proxy.enabled()
    }
    pub fn with_security(mut self, tls: Option<TlsClient>, sni: Option<String>) -> Self {
        self.tls = tls.map(Arc::new);
        self.sni = sni;
        self
    }
    pub fn with_proxy(mut self, tag: impl Into<String>) -> Self {
        self.proxy = Arc::new(DialerProxy::new(tag));
        self
    }
    /// Shared-security variant for clients that keep their own
    /// `Arc<TlsClient>` (HTTP outbound's ALPN-aware CONNECT path)
    /// and only build a transport when an upgrade is configured.
    pub fn with_security_arc(mut self, tls: Option<Arc<TlsClient>>, sni: Option<String>) -> Self {
        self.tls = tls;
        self.sni = sni;
        self
    }
    pub fn with_proxy_arc(mut self, proxy: Arc<DialerProxy>) -> Self {
        self.proxy = proxy;
        self
    }
    pub fn attach(&self, manager: Weak<dyn OutboundManager>) {
        self.proxy.attach(manager);
    }
    pub fn with_upgrade(mut self, upgrade: ClientUpgrade) -> Self {
        self.upgrade = upgrade;
        self
    }
    pub fn with_carrier(mut self, carrier: Arc<dyn ByteStreamCarrier>) -> Self {
        self.carrier = Some(carrier);
        self
    }
    /// SlowDNS byte-stream carrier (Noise-secured DNS tunnel).
    pub fn with_slowdns(self, client: Arc<super::slowdns::client::Client>) -> Self {
        self.with_carrier(client)
    }
    /// XDrive byte-stream carrier (storage-backed tunnel).
    #[cfg(not(feature = "client-only"))]
    pub fn with_xdrive(self, carrier: Arc<super::xdrive::XDriveCarrier>) -> Self {
        self.with_carrier(carrier)
    }
    /// HTTP Custom prelude inside TLS. Built against the current
    /// server/SNI, so set security before attaching it.
    pub fn with_httpcustom(mut self, settings: super::httpcustom::Settings) -> Result<Self> {
        let config = super::httpcustom::Config::new(
            settings,
            self.server.address.to_string(),
            self.server.port,
            self.sni.clone().unwrap_or_default(),
        )?;
        self.upgrade = ClientUpgrade::HttpCustom(config);
        Ok(self)
    }
    /// REALITY client: TLS SNI becomes the reality server name
    /// and websocket dials use the `wss` scheme.
    pub fn with_reality(mut self, client: super::reality::RealityClient) -> Self {
        self.reality = Some(Arc::new(client));
        self
    }
    /// Freedom-style fragment wrapping of TCP writes, below TLS.
    pub fn with_fragment(mut self, config: super::finalmask::fragment::Config) -> Self {
        self.fragment = Some(config);
        self
    }
    pub fn with_finalmask(mut self, finalmask: Arc<super::finalmask::FinalMask>) -> Self {
        self.finalmask = Some(finalmask);
        self
    }
    pub fn with_quic_params(mut self, quic_params: Option<super::config_pb::QuicParams>) -> Self {
        self.quic_params = quic_params;
        self
    }
    pub fn finalmask(&self) -> Option<Arc<super::finalmask::FinalMask>> {
        self.finalmask.clone()
    }
    pub fn shutdown(&self) {
        if let Some(carrier) = &self.carrier {
            carrier.shutdown();
        }
    }
    /// SOCKS uses a separate datagram dial to the relay negotiated on this stream.
    pub(crate) async fn open_packet(
        &self,
        owner: &str,
        session: &SessionContext,
        relay: &Destination,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if self.proxy.enabled() {
            return self.proxy.packet(owner, session, relay).await;
        }
        if let Some(finalmask) = &self.finalmask
            && finalmask.has_udp()
        {
            let dest = relay.to_socket_addr().ok_or_else(|| {
                crate::common::errors::Error::Other(format!("cannot resolve destination: {relay}"))
            })?;
            let dial: super::finalmask::DialUdpFn = Arc::new(|dest| {
                Box::pin(async move {
                    let bind: std::net::SocketAddr = if dest.is_ipv4() {
                        ([0, 0, 0, 0], 0).into()
                    } else {
                        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                    };
                    let socket = tokio::net::UdpSocket::bind(bind).await?;
                    super::system_dialer::protect_udp_socket(&socket)?;
                    Ok(Arc::new(socket))
                })
            });
            let conn = finalmask.dial_udp(dest, dial).await?;
            return Ok(Arc::new(super::finalmask::MaskPacketAdapter {
                inner: conn,
                dest,
            }));
        }
        let socket = super::udp::UdpDialer::connected_socket(relay, None).await?;
        Ok(Arc::new(crate::common::net::ConnectedUdp::new(socket)))
    }
    pub async fn open(&self, owner: &str, session: &SessionContext) -> Result<BoxStream> {
        Ok(self.open_inner(owner, session, None, true).await?.0)
    }
    /// Like `open`, also returning the negotiated TLS ALPN
    /// (HTTP outbound h2 CONNECT selection). Carrier/XHTTP/KCP
    /// dials report `None`.
    pub async fn open_with_alpn(
        &self,
        owner: &str,
        session: &SessionContext,
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        self.open_inner(owner, session, None, true).await
    }
    /// Dial immediately with websocket early data instead of the
    /// delayed-dial wrapper `open` installs (VLESS retry path).
    pub(crate) async fn open_with_early_data(
        &self,
        owner: &str,
        session: &SessionContext,
        early_data: Option<&[u8]>,
    ) -> Result<BoxStream> {
        Ok(self.open_inner(owner, session, early_data, false).await?.0)
    }
    async fn open_inner(
        &self,
        owner: &str,
        session: &SessionContext,
        early_data: Option<&[u8]>,
        delay_ws: bool,
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        // Go websocket/grpc/httpupgrade Dial entry log.
        if matches!(
            self.upgrade,
            ClientUpgrade::WebSocket { .. }
                | ClientUpgrade::HttpUpgrade { .. }
                | ClientUpgrade::Grpc(_)
        ) {
            crate::common::errors::log_info_fmt(format_args!(
                "creating connection to {}",
                self.server.go_string()
            ));
        }
        if let Some(carrier) = &self.carrier {
            return Ok((carrier.open_stream().await?, None));
        }
        if let ClientUpgrade::XHttp(config) = &self.upgrade {
            if self.xhttp_manager.get().is_none() {
                let runtime = super::splithttp::download::ClientRuntime::new(
                    config.clone(),
                    self.server.clone(),
                    self.tls.clone(),
                    self.sni.clone(),
                    self.finalmask.clone(),
                    self.quic_params.clone(),
                )?;
                let _ = self.xhttp_manager.set(runtime);
            }
            return Ok((self.xhttp_manager.get().unwrap().dial().await?, None));
        }
        if let ClientUpgrade::Kcp(config) = &self.upgrade {
            crate::common::errors::log_info_fmt(format_args!(
                "dialing mKCP to udp:{}",
                self.server.net_addr()
            ));
            // Go kcp DialKCP: FinalMask.DialUDP below KCP, TLS above KCP.
            let remote = self.server.to_socket_addr().ok_or_else(|| {
                crate::common::errors::Error::Other(format!(
                    "cannot resolve destination: {}",
                    self.server
                ))
            })?;
            let conn: super::finalmask::BoxMaskPacketConn = match &self.finalmask {
                Some(finalmask) if finalmask.has_udp() => {
                    finalmask
                        .dial_udp(remote, super::finalmask::system_dial_udp())
                        .await?
                }
                _ => {
                    let bind: std::net::SocketAddr = if remote.is_ipv4() {
                        ([0, 0, 0, 0], 0).into()
                    } else {
                        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                    };
                    let socket = tokio::net::UdpSocket::bind(bind).await?;
                    super::system_dialer::protect_udp_socket(&socket)?;
                    Arc::new(socket)
                }
            };
            let stream = super::kcp::client_stream(conn, remote, config);
            return match &self.tls {
                Some(tls) => Ok((tls.connect(self.effective_sni(), stream).await?, None)),
                None => Ok((stream, None)),
            };
        }
        if delay_ws
            && let ClientUpgrade::WebSocket { early_data, .. } = &self.upgrade
            && *early_data > 0
        {
            let (transport, owner, session) = (self.clone(), owner.to_owned(), session.clone());
            let dial_fn: super::websocket::DialWsFn = Arc::new(move |ed| {
                let (transport, owner, session) =
                    (transport.clone(), owner.clone(), session.clone());
                Box::pin(
                    async move { Ok(transport.connect(&owner, &session, ed.as_deref()).await?.0) },
                )
            });
            return Ok((Box::pin(DelayDialConn::new(dial_fn, *early_data)), None));
        }
        self.connect(owner, session, early_data).await
    }
    async fn connect(
        &self,
        owner: &str,
        session: &SessionContext,
        early_data: Option<&[u8]>,
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        let future = async {
            // Go transport dialers call FinalMask.DialTCP below TLS and
            // the HTTP upgrade; the raw dial is DialSystem/dialerProxy.
            let stream = match &self.finalmask {
                Some(finalmask) if finalmask.has_tcp() => {
                    finalmask
                        .dial_tcp(&self.server, session.source, || {
                            self.proxy.dial(owner, session, &self.server)
                        })
                        .await?
                }
                _ => self.proxy.dial(owner, session, &self.server).await?,
            };
            let stream: BoxStream = match &self.fragment {
                Some(config) => Box::pin(super::finalmask::fragment::FragmentConn::new_client(
                    config.clone(),
                    stream,
                )),
                None => stream,
            };
            let sni = match &self.reality {
                Some(reality) => reality.server_name.as_str(),
                None => self.effective_sni(),
            };
            let (stream, alpn) = if let Some(tls) = &self.tls {
                tls.connect_with_alpn(sni, stream).await?
            } else {
                (stream, None)
            };
            let fallback = self
                .sni
                .clone()
                .unwrap_or_else(|| self.server.address.to_string());
            let stream = match &self.upgrade {
                ClientUpgrade::XHttp(_) => unreachable!("XHTTP opens its own HTTP connections"),
                ClientUpgrade::Kcp(_) => unreachable!("KCP opens its own UDP connection"),
                ClientUpgrade::Grpc(config) => {
                    // Go grpc dialer: FinalMask.DialTCP below TLS/reality,
                    // HTTP/2 hunk stream above.
                    let authority = if !config.authority.is_empty() {
                        config.authority.clone()
                    } else {
                        fallback.clone()
                    };
                    super::grpc::client_stream(stream, config, &authority).await
                }
                ClientUpgrade::None => Ok(stream),
                ClientUpgrade::TcpHeader(config) => {
                    Ok(super::headers::http::new_authenticator(config.clone())
                        .client_stream(stream))
                }
                ClientUpgrade::HttpCustom(config) => config.connect(stream).await,
                ClientUpgrade::WebSocket {
                    path,
                    host,
                    headers,
                    heartbeat,
                    raw_request,
                    ..
                } => {
                    let address = match &self.server.address {
                        Address::Ipv6(ip) => format!("[{ip}]"),
                        address => address.to_string(),
                    };
                    let url = format!(
                        "{}://{}{}",
                        if self.tls.is_some() || self.reality.is_some() {
                            "wss"
                        } else {
                            "ws"
                        },
                        address,
                        path
                    );
                    if let Some(raw) = raw_request {
                        super::websocket::raw_request::client_handshake(
                            &url,
                            Some(host.as_deref().unwrap_or(&fallback)),
                            Some(headers),
                            stream,
                            *heartbeat,
                            early_data,
                            raw,
                        )
                        .await
                    } else {
                        super::WebSocketStream::client_handshake_with_headers(
                            &url,
                            Some(host.as_deref().unwrap_or(&fallback)),
                            Some(headers),
                            stream,
                            *heartbeat,
                            early_data,
                        )
                        .await
                    }
                }
                ClientUpgrade::HttpUpgrade {
                    path,
                    host,
                    headers,
                    raw_request,
                } => {
                    let host = host.as_deref().unwrap_or(&fallback);
                    match raw_request {
                        Some(raw) => {
                            super::HttpUpgradeStream::client_handshake_with_raw_request(
                                host, path, stream, headers, raw,
                            )
                            .await
                        }
                        None => {
                            super::HttpUpgradeStream::client_handshake(host, path, stream, headers)
                                .await
                        }
                    }
                }
            }?;
            Ok((stream, alpn))
        };
        if matches!(self.upgrade, ClientUpgrade::WebSocket { .. }) {
            tokio::time::timeout(std::time::Duration::from_secs(8), future)
                .await
                .map_err(|_| {
                    crate::common::errors::Error::Protocol(
                        "WebSocket handshake timed out (8s)".into(),
                    )
                })?
        } else {
            future.await
        }
    }
}
