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
    proxy: Arc<DialerProxy>,
    upgrade: ClientUpgrade,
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
        // Go websocket/grpc/httpupgrade Dial entry log.
        if matches!(
            self.upgrade,
            ClientUpgrade::WebSocket { .. }
                | ClientUpgrade::HttpUpgrade { .. }
                | ClientUpgrade::Grpc(_)
        ) {
            crate::common::errors::log_info(format!(
                "creating connection to {}",
                self.server.go_string()
            ));
        }
        if let Some(carrier) = &self.carrier {
            return carrier.open_stream().await;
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
            return self.xhttp_manager.get().unwrap().dial().await;
        }
        if let ClientUpgrade::Kcp(config) = &self.upgrade {
            crate::common::errors::log_info(format!(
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
            let sni = self
                .sni
                .as_deref()
                .unwrap_or_else(|| match &self.server.address {
                    Address::Domain(domain) => domain.as_str(),
                    _ => "localhost",
                });
            return match &self.tls {
                Some(tls) => tls.connect(sni, stream).await,
                None => Ok(stream),
            };
        }
        if let ClientUpgrade::WebSocket { early_data, .. } = &self.upgrade {
            if *early_data > 0 {
                let (transport, owner, session) = (self.clone(), owner.to_owned(), session.clone());
                let dial_fn: super::websocket::DialWsFn = Arc::new(move |ed| {
                    let (transport, owner, session) =
                        (transport.clone(), owner.clone(), session.clone());
                    Box::pin(
                        async move { transport.connect(&owner, &session, ed.as_deref()).await },
                    )
                });
                return Ok(Box::pin(DelayDialConn::new(dial_fn, *early_data)));
            }
        }
        self.connect(owner, session, None).await
    }
    async fn connect(
        &self,
        owner: &str,
        session: &SessionContext,
        early_data: Option<&[u8]>,
    ) -> Result<BoxStream> {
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
            let sni = self
                .sni
                .as_deref()
                .unwrap_or_else(|| match &self.server.address {
                    Address::Domain(domain) => domain.as_str(),
                    _ => "localhost",
                });
            let stream = if let Some(tls) = &self.tls {
                tls.connect(sni, stream).await?
            } else {
                stream
            };
            let fallback = self
                .sni
                .clone()
                .unwrap_or_else(|| self.server.address.to_string());
            match &self.upgrade {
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
                        if self.tls.is_some() { "wss" } else { "ws" },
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
            }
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
