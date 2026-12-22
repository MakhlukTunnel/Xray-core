use crate::app::pingora_bridge::{PingoraStreamPool, pool_key};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::protocol::{RequestCommand, SessionContext};
use crate::features::outbound::OutboundHandler;
use crate::proxy::vless::encoding::{Addons, RequestHeader};
use crate::proxy::vless::flow::{FLOW_VISION, VisionStream};
use crate::proxy::vless::multiplex::client_pool::ClientPool;
use crate::transport::internet::reality::RealityClient;
use crate::transport::internet::websocket::{DelayDialConn, parse_ws_early_data};
use crate::transport::internet::{TcpDialer, TlsClient, WebSocketStream};
use async_trait::async_trait;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

const DEFAULT_TESTPRE_IDLE_SECS: u32 = 45;

struct PingoraPrePool {
    pool: Arc<PingoraStreamPool>,
    key: u64,
    wake_refill: Arc<Notify>,
    refill_slots: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    epoch: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl PingoraPrePool {
    fn touch_activity(&self) {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
        self.wake_refill.notify_waiters();
    }
}

impl Drop for PingoraPrePool {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.refill_slots.close();
        self.wake_refill.notify_waiters();
    }
}

#[derive(Clone)]
struct DialParams {
    server_addr: Destination,
    tls_client: Option<Arc<TlsClient>>,
    tls_sni: Option<String>,
    reality_client: Option<Arc<RealityClient>>,
    ws_path: Option<String>,
    ws_host: Option<String>,
    ws_headers: HashMap<String, String>,
    ws_heartbeat: u32,
    ws_raw_request: Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>,
    ws_ed: usize,
    httpupgrade_path: Option<String>,
    httpupgrade_host: Option<String>,
    httpupgrade_headers: HashMap<String, String>,
    httpupgrade_raw_request:
        Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>,
    splithttp_cfg: Option<crate::transport::internet::SplitHttpConfig>,
    splithttp_manager:
        Arc<OnceLock<crate::transport::internet::splithttp::download::ClientRuntime>>,
    grpc_cfg: Option<crate::transport::internet::grpc::GrpcConfig>,
    kcp_cfg: Option<crate::transport::internet::kcp::KcpConfig>,
    fragment_cfg: Option<crate::transport::internet::finalmask::fragment::Config>,
    finalmask: Option<Arc<crate::transport::internet::finalmask::FinalMask>>,
    quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    carrier: Option<Arc<dyn crate::transport::internet::ByteStreamCarrier>>,
    encryption: Option<Arc<crate::proxy::vless::encryption::ClientInstance>>,
    tcp_header: Option<crate::transport::internet::headers::http::Config>,
}

impl DialParams {
    /// Go outbound `process`: ML-KEM-768 handshake over the dialed
    /// transport stream, before the VLESS request header.
    async fn apply_encryption(&self, stream: BoxStream) -> Result<BoxStream> {
        match &self.encryption {
            Some(encryption) => encryption
                .handshake(stream)
                .await
                .map_err(|e| Error::Protocol(format!("ML-KEM-768 handshake failed: {e}"))),
            None => Ok(stream),
        }
    }
}

/// Go vless outbound `process`: when no pooled/mux connection exists,
/// `dialer.Dial` runs under retry.ExponentialBackoff(5, 200) and
/// exhaustion wraps as "failed to find an available destination".
/// testpre refill dials are not retried in Go and do not pass here.
async fn retry_dial<F, Fut>(mut dial: F) -> Result<BoxStream>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream>>,
{
    crate::common::retry::exponential_backoff(5, 200)
        .on_async(&mut dial)
        .await
        .map_err(|err| err.context("proxy/vless/outbound: failed to find an available destination"))
}

impl DialParams {
    async fn dial_and_handshake(&self) -> Result<BoxStream> {
        self.dial_and_handshake_with_ed(None).await
    }
    async fn dial_and_handshake_with_ed(&self, early_data: Option<&[u8]>) -> Result<BoxStream> {
        pingora_timeout::timeout(
            Duration::from_secs(15),
            self.dial_and_handshake_inner(early_data, None),
        )
        .await
        .map_err(|_| Error::Protocol("VLESS outbound dial/handshake timed out (15s)".into()))?
    }
    async fn dial_and_handshake_inner(
        &self,
        early_data: Option<&[u8]>,
        transport: Option<BoxStream>,
    ) -> Result<BoxStream> {
        if let Some(carrier) = &self.carrier {
            return carrier.open_stream().await;
        }
        if let Some(ref xhttp_cfg) = self.splithttp_cfg {
            if self.splithttp_manager.get().is_none() {
                let runtime = crate::transport::internet::splithttp::download::ClientRuntime::new(
                    xhttp_cfg.clone(),
                    self.server_addr.clone(),
                    self.tls_client.clone(),
                    self.tls_sni.clone(),
                    self.finalmask.clone(),
                    self.quic_params.clone(),
                )?;
                let _ = self.splithttp_manager.set(runtime);
            }
            return self.splithttp_manager.get().unwrap().dial().await;
        }
        if let Some(kcp_cfg) = &self.kcp_cfg {
            // Go kcp DialKCP: FinalMask.DialUDP below KCP, TLS above.
            let remote = self.server_addr.to_socket_addr().ok_or_else(|| {
                Error::Other(format!("cannot resolve destination: {}", self.server_addr))
            })?;
            let conn: crate::transport::internet::finalmask::BoxMaskPacketConn =
                match &self.finalmask {
                    Some(finalmask) if finalmask.has_udp() => {
                        finalmask
                            .dial_udp(
                                remote,
                                crate::transport::internet::finalmask::system_dial_udp(),
                            )
                            .await?
                    }
                    _ => {
                        let bind: std::net::SocketAddr = if remote.is_ipv4() {
                            ([0, 0, 0, 0], 0).into()
                        } else {
                            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                        };
                        Arc::new(tokio::net::UdpSocket::bind(bind).await?)
                    }
                };
            let stream = crate::transport::internet::kcp::client_stream(conn, remote, kcp_cfg);
            let sni = self
                .tls_sni
                .as_deref()
                .unwrap_or(match &self.server_addr.address {
                    crate::common::net::Address::Domain(d) => d.as_str(),
                    _ => "localhost",
                });
            return match &self.tls_client {
                Some(tls) => tls.connect(sni, stream).await,
                None => Ok(stream),
            };
        }
        let tcp_stream = match &self.finalmask {
            Some(finalmask) if finalmask.has_tcp() => {
                finalmask
                    .dial_tcp(&self.server_addr, None, || async {
                        match transport {
                            Some(stream) => Ok(stream),
                            None => TcpDialer::dial(&self.server_addr).await,
                        }
                    })
                    .await?
            }
            _ => match transport {
                Some(stream) => stream,
                None => TcpDialer::dial(&self.server_addr).await?,
            },
        };
        let tcp_stream: BoxStream = match &self.fragment_cfg {
            Some(f_cfg) => Box::pin(
                crate::transport::internet::finalmask::fragment::FragmentConn::new_client(
                    f_cfg.clone(),
                    tcp_stream,
                ),
            ),
            None => tcp_stream,
        };
        let sni = self
            .tls_sni
            .as_deref()
            .unwrap_or(match &self.server_addr.address {
                crate::common::net::Address::Domain(d) => d.as_str(),
                _ => "localhost",
            });
        let stream = if let Some(tls) = &self.tls_client {
            let target_sni = match &self.reality_client {
                Some(r) => r.server_name.as_str(),
                None => sni,
            };
            tls.connect(target_sni, tcp_stream).await?
        } else {
            tcp_stream
        };
        let stream = if let Some(grpc_cfg) = &self.grpc_cfg {
            let authority = if !grpc_cfg.authority.is_empty() {
                grpc_cfg.authority.clone()
            } else {
                sni.to_string()
            };
            crate::transport::internet::grpc::client_stream(stream, grpc_cfg, &authority).await?
        } else if let Some(ref hu_path) = self.httpupgrade_path {
            let host_hdr = self.httpupgrade_host.as_deref().unwrap_or(sni);
            match &self.httpupgrade_raw_request {
                Some(raw) => crate::transport::internet::httpupgrade::HttpUpgradeStream::client_handshake_with_raw_request(
                    host_hdr,
                    hu_path,
                    stream,
                    &self.httpupgrade_headers,
                    raw,
                )
                .await?,
                None => crate::transport::internet::httpupgrade::HttpUpgradeStream::client_handshake(
                    host_hdr,
                    hu_path,
                    stream,
                    &self.httpupgrade_headers,
                )
                .await?,
            }
        } else if let Some(path) = &self.ws_path {
            let dest_host = match &self.server_addr.address {
                crate::common::net::Address::Domain(d) => d.clone(),
                crate::common::net::Address::Ipv4(ip) => ip.to_string(),
                crate::common::net::Address::Ipv6(ip) => format!("[{}]", ip),
            };
            let host_hdr = self.ws_host.as_deref().unwrap_or(sni);
            let scheme = if self.tls_client.is_some() || self.reality_client.is_some() {
                "wss"
            } else {
                "ws"
            };
            let ws_url = format!("{}://{}{}", scheme, dest_host, path);
            if let Some(raw) = &self.ws_raw_request {
                crate::transport::internet::websocket::raw_request::client_handshake(
                    &ws_url,
                    Some(host_hdr),
                    Some(&self.ws_headers),
                    stream,
                    self.ws_heartbeat,
                    early_data,
                    raw,
                )
                .await?
            } else {
                WebSocketStream::client_handshake_with_headers(
                    &ws_url,
                    Some(host_hdr),
                    (!self.ws_headers.is_empty()).then_some(&self.ws_headers),
                    stream,
                    self.ws_heartbeat,
                    early_data,
                )
                .await?
            }
        } else if let Some(header) = &self.tcp_header {
            // Go tcp dialer: header authenticator inside TLS.
            crate::transport::internet::headers::http::new_authenticator(header.clone())
                .client_stream(stream)
        } else {
            stream
        };
        Ok(stream)
    }
}

/// Go `vless.Reverse` on an outbound account: intranet tag plus optional
/// sniffing for traffic arriving through the reverse carrier.
#[derive(Clone)]
pub struct ReverseConfig {
    pub tag: String,
    pub sniffing: Option<crate::common::session::SniffingRequest>,
}

pub struct Client {
    tag: String,
    reverse: Option<ReverseConfig>,
    intranet: std::sync::Mutex<Option<crate::proxy::vless::reverse::IntranetHandle>>,
    level: u32,
    dialer_proxy: Arc<crate::transport::internet::dialer_proxy::DialerProxy>,
    user_id: Uuid,
    flow: Option<String>,
    dial_params: DialParams,
    multiplex_concurrency: usize,
    multiplex_pool: OnceLock<Arc<ClientPool>>,
    multiplex_xudp_concurrency: usize,
    multiplex_xudp_udp443: String,
    multiplex_xudp_pool: OnceLock<Arc<ClientPool>>,
    testpre: u32,
    testpre_idle_secs: u32,
    pre_conns: OnceLock<PingoraPrePool>,
}

/// Outcome of Go `Client.Dispatch` UDP pool selection.
enum UdpMuxPool<'a> {
    Pool(&'a Arc<ClientPool>),
    /// UDP/443 rejected by policy: drain via `proxy::drop`.
    Drop,
    None,
}

impl Client {
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.dialer_proxy = Arc::new(crate::transport::internet::dialer_proxy::DialerProxy::new(
            tag,
        ));
        self
    }

    pub fn new(
        tag: impl Into<String>,
        server_addr: Destination,
        user_id: Uuid,
        tls_client: Option<TlsClient>,
        tls_sni: Option<String>,
        ws_path: Option<String>,
        ws_host: Option<String>,
    ) -> Self {
        let (ws_path, ws_ed) = ws_path.map_or((None, 0), |p| {
            let (c, ed) = parse_ws_early_data(&p);
            (Some(c), ed)
        });
        Self {
            tag: tag.into(),
            reverse: None,
            intranet: std::sync::Mutex::new(None),
            level: 0,
            dialer_proxy: Default::default(),
            user_id,
            flow: None,
            dial_params: DialParams {
                server_addr,
                tls_client: tls_client.map(Arc::new),
                tls_sni,
                reality_client: None,
                ws_path,
                ws_host,
                ws_headers: HashMap::new(),
                ws_heartbeat: 0,
                ws_raw_request: None,
                ws_ed,
                httpupgrade_path: None,
                httpupgrade_host: None,
                httpupgrade_headers: HashMap::new(),
                httpupgrade_raw_request: None,
                splithttp_cfg: None,
                splithttp_manager: Default::default(),
                grpc_cfg: None,
                kcp_cfg: None,
                fragment_cfg: None,
                finalmask: None,
                quic_params: None,
                carrier: None,
                encryption: None,
                tcp_header: None,
            },
            multiplex_concurrency: 0,
            multiplex_pool: OnceLock::new(),
            multiplex_xudp_concurrency: 0,
            multiplex_xudp_udp443: String::new(),
            multiplex_xudp_pool: OnceLock::new(),
            testpre: 0,
            testpre_idle_secs: DEFAULT_TESTPRE_IDLE_SECS,
            pre_conns: OnceLock::new(),
        }
    }
    pub fn has_ws_early_data(&self) -> bool {
        self.dial_params.ws_ed > 0
    }
    pub fn with_ws_headers(mut self, headers: HashMap<String, String>) -> Self {
        self.dial_params.ws_headers = headers;
        self
    }
    pub fn with_ws_raw_request(
        mut self,
        raw: Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>,
    ) -> Self {
        self.dial_params.ws_raw_request = raw;
        self
    }
    pub fn with_ws_heartbeat(mut self, secs: u32) -> Self {
        self.dial_params.ws_heartbeat = secs;
        self
    }
    pub fn with_splithttp(mut self, cfg: crate::transport::internet::SplitHttpConfig) -> Self {
        self.dial_params.splithttp_cfg = Some(cfg);
        self
    }
    pub fn with_grpc(mut self, cfg: crate::transport::internet::grpc::GrpcConfig) -> Self {
        self.dial_params.grpc_cfg = Some(cfg);
        self
    }
    pub fn with_kcp(mut self, cfg: crate::transport::internet::kcp::KcpConfig) -> Self {
        self.dial_params.kcp_cfg = Some(cfg);
        self
    }
    pub fn with_httpupgrade(
        mut self,
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
    ) -> Self {
        self.dial_params.httpupgrade_path = Some(path);
        self.dial_params.httpupgrade_host = host;
        self.dial_params.httpupgrade_headers = headers;
        self
    }
    pub fn with_httpupgrade_raw_request(
        mut self,
        raw_request: crate::transport::internet::httpupgrade::raw_request::RawRequest,
    ) -> Self {
        self.dial_params.httpupgrade_raw_request = Some(raw_request);
        self
    }
    pub fn with_fragment(
        mut self,
        cfg: crate::transport::internet::finalmask::fragment::Config,
    ) -> Self {
        self.dial_params.fragment_cfg = Some(cfg);
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.dial_params.finalmask = Some(finalmask);
        self
    }
    pub fn with_quic_params(
        mut self,
        quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    ) -> Self {
        self.dial_params.quic_params = quic_params;
        self
    }
    pub fn with_carrier(
        mut self,
        carrier: Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.dial_params.carrier = Some(carrier);
        self
    }
    pub fn with_tcp_header(
        mut self,
        config: crate::transport::internet::headers::http::Config,
    ) -> Self {
        self.dial_params.tcp_header = Some(config);
        self
    }
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = Some(flow.into());
        self
    }
    pub fn with_multiplex(mut self, concurrency: usize) -> Self {
        self.multiplex_concurrency = concurrency;
        self
    }
    pub fn with_multiplex_xudp(mut self, concurrency: usize, udp443_policy: String) -> Self {
        self.multiplex_xudp_concurrency = concurrency;
        self.multiplex_xudp_udp443 = udp443_policy;
        self
    }
    pub fn with_reverse(mut self, reverse: ReverseConfig) -> Self {
        self.reverse = Some(reverse);
        self
    }
    pub fn reverse_tag(&self) -> Option<&str> {
        self.reverse.as_ref().map(|reverse| reverse.tag.as_str())
    }

    /// Go outbound `New` with a reverse account: StartIntranet dispatching
    /// through routing. Called when the dispatcher is attached; the
    /// carrier loop itself runs until close/shutdown.
    fn start_reverse(&self, dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>) {
        let Some(reverse) = self.reverse.clone() else {
            return;
        };
        let mut intranet = self.intranet.lock().unwrap();
        if intranet.is_some() {
            return;
        }
        let mut template = SessionContext::new(
            reverse.tag.clone(),
            Destination::tcp(crate::common::net::Address::Domain("reverse".into()), 0),
        )
        .with_inbound_name("vless-reverse");
        template.user = Some(crate::common::protocol::User {
            id: self.user_id,
            email: String::new(),
            level: self.level,
        });
        if let Some(sniffing) = reverse.sniffing.clone().filter(|sniffing| sniffing.enabled) {
            template.sniffing_request = Some(sniffing);
        }
        let child_dispatcher = dispatcher.clone();
        let dispatch: crate::proxy::vless::multiplex::server::ChildDispatch =
            Arc::new(move |stream, session| {
                let dispatcher = child_dispatcher.clone();
                let relay: crate::proxy::vless::multiplex::server::ChildRelay =
                    Box::pin(async move { dispatcher.dispatch_accepted(stream, session).await });
                Box::pin(async move { Ok(relay) })
            });
        let packet_dispatcher = dispatcher.clone();
        let packet_dispatch: crate::proxy::vless::multiplex::server::PacketDispatch =
            Arc::new(move |flow, session| {
                let dispatcher = packet_dispatcher.clone();
                let relay: crate::proxy::vless::multiplex::server::ChildRelay =
                    Box::pin(async move {
                        let timeouts = dispatcher.packet_timeouts(&session);
                        let outbound = tokio::time::timeout(
                            timeouts.handshake,
                            dispatcher.connect_packet(session),
                        )
                        .await
                        .map_err(|_| Error::Timeout)??;
                        crate::common::net::packet::relay_packet_destinations(
                            flow,
                            outbound,
                            if timeouts.connection_idle.is_zero() {
                                Duration::from_secs(300)
                            } else {
                                timeouts.connection_idle
                            },
                        )
                        .await
                    });
                Box::pin(async move { Ok(relay) })
            });
        // The opener needs the client's dial path; rebuild a minimal
        // carrier opener from cloned dial state.
        let opener = ReverseOpener {
            user_id: self.user_id,
            flow: self.flow.clone(),
            dial_params: self.dial_params.clone(),
            dialer_proxy: self.dialer_proxy.clone(),
            tag: self.tag.clone(),
            reverse_tag: reverse.tag.clone(),
        };
        let open: crate::proxy::vless::reverse::OpenCarrier =
            Arc::new(move || Box::pin(opener.clone().open()));
        *intranet = Some(crate::proxy::vless::reverse::start_intranet(
            template,
            dispatch,
            packet_dispatch,
            open,
        ));
    }

    fn multiplex_pool(&self) -> &Arc<ClientPool> {
        self.multiplex_pool.get_or_init(|| {
            Arc::new(ClientPool::new(
                self.multiplex_concurrency,
                self.user_id,
                self.flow.clone(),
            ))
        })
    }
    fn multiplex_xudp_pool(&self) -> &Arc<ClientPool> {
        self.multiplex_xudp_pool.get_or_init(|| {
            Arc::new(ClientPool::new(
                self.multiplex_xudp_concurrency,
                self.user_id,
                self.flow.clone(),
            ))
        })
    }
    /// Go `Client.Dispatch` pool selection: UDP uses the XUDP pool when
    /// configured, otherwise the TCP multiplex pool; UDP/443 follows the
    /// xudpProxyUDP443 policy only when the XUDP pool would carry it.
    /// A rejected UDP/443 flow is drained by `proxy::drop` (Go
    /// `proxy.DropUDP`) instead of refused immediately, so a
    /// re-established QUIC flow cannot bypass the sniffer.
    fn udp_mux_pool(&self, session: &SessionContext) -> UdpMuxPool<'_> {
        if self.multiplex_xudp_concurrency > 0 {
            if session.destination.port == 443 {
                match self.multiplex_xudp_udp443.as_str() {
                    "reject" | "" => return UdpMuxPool::Drop,
                    "skip" => return UdpMuxPool::None,
                    _ => {}
                }
            }
            return UdpMuxPool::Pool(self.multiplex_xudp_pool());
        }
        if self.multiplex_concurrency > 0 {
            return UdpMuxPool::Pool(self.multiplex_pool());
        }
        UdpMuxPool::None
    }
    /// Go outbound `New` with a non-"none" encryption account.
    pub fn with_encryption(
        mut self,
        encryption: Arc<crate::proxy::vless::encryption::ClientInstance>,
    ) -> Self {
        self.dial_params.encryption = Some(encryption);
        self
    }
    pub fn with_reality(mut self, client: RealityClient) -> Self {
        self.dial_params.reality_client = Some(Arc::new(client));
        self
    }
    pub fn with_testpre(self, count: u32) -> Self {
        self.with_testpre_idle(count, DEFAULT_TESTPRE_IDLE_SECS)
    }
    pub fn with_testpre_idle(mut self, count: u32, idle_secs: u32) -> Self {
        self.testpre = count;
        self.testpre_idle_secs = idle_secs;
        if count > 0
            && !self.dialer_proxy.enabled()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let _ = self.init_pre_conns();
        }
        self
    }
    fn init_pre_conns(&self) -> &PingoraPrePool {
        self.pre_conns.get_or_init(|| {
            let cap = (self.testpre as usize).max(1);
            let ttl_secs = if self.testpre_idle_secs == 0 {
                120u64
            } else {
                self.testpre_idle_secs as u64
            };
            let idle_sleep_ms = (self.testpre_idle_secs as u64) * 1000;
            let pool = Arc::new(PingoraStreamPool::new(cap, Duration::from_secs(ttl_secs)));
            let key = pool_key(&format!("{}:{}", self.tag, self.dial_params.server_addr));
            let wake_refill = Arc::new(Notify::new());
            let refill_slots = Arc::new(Semaphore::new(cap));
            let closed = Arc::new(AtomicBool::new(false));
            let epoch = Instant::now();
            let last_activity_ms = Arc::new(AtomicU64::new(0));
            let mode = if idle_sleep_ms == 0 {
                "continuous mode"
            } else {
                "auto-sleep"
            };
            crate::common::errors::log_info(format!(
                "VLESS outbound '{}': starting Pingora testpre pool ({} workers, {}s TTL, {})",
                self.tag, self.testpre, ttl_secs, mode
            ));
            for _ in 0..self.testpre {
                let (pool, wake, slots, closed, last_act, params, _tag) = (
                    pool.clone(),
                    wake_refill.clone(),
                    refill_slots.clone(),
                    closed.clone(),
                    last_activity_ms.clone(),
                    self.dial_params.clone(),
                    self.tag.clone(),
                );
                let is_idle = move || {
                    idle_sleep_ms > 0
                        && (epoch.elapsed().as_millis() as u64)
                            .saturating_sub(last_act.load(Ordering::Relaxed))
                            >= idle_sleep_ms
                };
                tokio::spawn(async move {
                    while !closed.load(Ordering::Relaxed) {
                        if is_idle() {
                            wake.notified().await;
                            continue;
                        }
                        let Ok(permit) = slots.clone().acquire_owned().await else {
                            break;
                        };
                        if closed.load(Ordering::Relaxed) {
                            break;
                        }
                        if is_idle() {
                            drop(permit);
                            wake.notified().await;
                            continue;
                        }
                        match params.dial_and_handshake().await {
                            Ok(conn) if !closed.load(Ordering::Relaxed) => {
                                pool.put_with_permit(key, conn, permit);
                                pingora_timeout::sleep(Duration::from_millis(200)).await;
                            }
                            Ok(_) => break,
                            Err(e) => {
                                drop(permit);
                                crate::common::errors::log_warning_inner(e, "pre-connect failed");
                                pingora_timeout::sleep(Duration::from_millis(500)).await;
                            }
                        }
                    }
                });
            }
            PingoraPrePool {
                pool,
                key,
                wake_refill,
                refill_slots,
                closed,
                epoch,
                last_activity_ms,
            }
        })
    }
    async fn take_or_dial(&self, session: &SessionContext) -> Result<BoxStream> {
        // Encryption handshake runs on the taken/dialed transport
        // stream (Go process), including multiplex carriers and
        // reverse; testpre pools only the transport, like Go.
        let stream = self.take_or_dial_transport(session).await?;
        self.dial_params.apply_encryption(stream).await
    }
    async fn take_or_dial_transport(&self, session: &SessionContext) -> Result<BoxStream> {
        if self.dialer_proxy.enabled() {
            if self.testpre > 0 {
                return Err(Error::Unsupported("VLESS testpre with dialerProxy".into()));
            }
            if self.dial_params.ws_ed > 0 {
                let (proxy, params, session, tag) = (
                    self.dialer_proxy.clone(),
                    self.dial_params.clone(),
                    session.clone(),
                    self.tag.clone(),
                );
                let dial_fn: crate::transport::internet::websocket::DialWsFn =
                    Arc::new(move |ed| {
                        let (proxy, params, session, tag) =
                            (proxy.clone(), params.clone(), session.clone(), tag.clone());
                        Box::pin(async move {
                            retry_dial(|| {
                                let (proxy, params, session, tag, ed) = (
                                    proxy.clone(),
                                    params.clone(),
                                    session.clone(),
                                    tag.clone(),
                                    ed.clone(),
                                );
                                async move {
                                    pingora_timeout::timeout(Duration::from_secs(15), async {
                                        let stream =
                                            proxy.dial(&tag, &session, &params.server_addr).await?;
                                        params
                                            .dial_and_handshake_inner(ed.as_deref(), Some(stream))
                                            .await
                                    })
                                    .await
                                    .map_err(|_| {
                                        Error::Protocol(
                                            "VLESS outbound dial/handshake timed out (15s)".into(),
                                        )
                                    })?
                                }
                            })
                            .await
                        })
                    });
                return Ok(Box::pin(DelayDialConn::new(
                    dial_fn,
                    self.dial_params.ws_ed,
                )));
            }
            return retry_dial(|| async {
                pingora_timeout::timeout(Duration::from_secs(15), async {
                    let stream = self
                        .dialer_proxy
                        .dial(&self.tag, session, &self.dial_params.server_addr)
                        .await?;
                    self.dial_params
                        .dial_and_handshake_inner(None, Some(stream))
                        .await
                })
                .await
                .map_err(|_| {
                    Error::Protocol("VLESS outbound dial/handshake timed out (15s)".into())
                })?
            })
            .await;
        }

        if self.dial_params.ws_ed > 0 && self.testpre == 0 {
            let params = self.dial_params.clone();
            let dial_fn: crate::transport::internet::websocket::DialWsFn = Arc::new(move |ed| {
                let p = params.clone();
                Box::pin(
                    async move { retry_dial(|| p.dial_and_handshake_with_ed(ed.as_deref())).await },
                )
            });
            return Ok(Box::pin(DelayDialConn::new(
                dial_fn,
                self.dial_params.ws_ed,
            )));
        }
        if self.testpre > 0 {
            let pre_pool = self.init_pre_conns();
            pre_pool.touch_activity();
            if let Some(conn) = pre_pool.pool.get(pre_pool.key) {
                let _ = session;
                return Ok(conn);
            }
        }
        retry_dial(|| self.dial_params.dial_and_handshake_with_ed(None)).await
    }
}

#[derive(Clone)]
struct ReverseOpener {
    user_id: Uuid,
    flow: Option<String>,
    dial_params: DialParams,
    dialer_proxy: Arc<crate::transport::internet::dialer_proxy::DialerProxy>,
    tag: String,
    reverse_tag: String,
}

impl ReverseOpener {
    /// Dial the public endpoint and send the Rvs request, Go outbound
    /// `process(ctx, nil, dialer, RequestCommandRvs)`.
    async fn open(self) -> Result<BoxStream> {
        let session = SessionContext::new(
            self.reverse_tag.clone(),
            self.dial_params.server_addr.clone(),
        );
        let stream = retry_dial(|| {
            let this = self.clone();
            let session = session.clone();
            async move {
                if this.dialer_proxy.enabled() {
                    pingora_timeout::timeout(Duration::from_secs(15), async {
                        let stream = this
                            .dialer_proxy
                            .dial(&this.tag, &session, &this.dial_params.server_addr)
                            .await?;
                        this.dial_params
                            .dial_and_handshake_inner(None, Some(stream))
                            .await
                    })
                    .await
                    .map_err(|_| {
                        Error::Protocol("VLESS outbound dial/handshake timed out (15s)".into())
                    })?
                } else {
                    this.dial_params.dial_and_handshake_with_ed(None).await
                }
            }
        })
        .await?;
        let stream = self.dial_params.apply_encryption(stream).await?;
        crate::proxy::vless::multiplex::client::establish_reverse_carrier(
            stream,
            self.user_id,
            self.flow.as_deref(),
        )
        .await
    }
}

#[async_trait]
impl OutboundHandler for Client {
    fn policy_level(&self) -> Option<u32> {
        Some(self.level)
    }

    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.dialer_proxy.attach(manager);
    }
    fn attach_dispatcher(
        &self,
        dispatcher: std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>,
    ) {
        if self.reverse.is_some()
            && let Some(dispatcher) = dispatcher.upgrade()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            self.start_reverse(dispatcher);
        }
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn shutdown(&self) {
        if let Some(intranet) = self.intranet.lock().unwrap().take() {
            intranet.close();
        }
        if let Some(carrier) = &self.dial_params.carrier {
            carrier.shutdown();
        }
        if let Some(pool) = self.multiplex_pool.get() {
            pool.close();
        }
        if let Some(pool) = self.multiplex_xudp_pool.get() {
            pool.close();
        }
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        let command = if session.destination.network == Network::Udp {
            RequestCommand::Udp
        } else {
            RequestCommand::Tcp
        };
        if command == RequestCommand::Udp
            && session.destination.port == 443
            && self.flow.as_deref() == Some(FLOW_VISION)
        {
            // Go outbound process: DropUDP, then the rejection
            // error. The drop stream drains the flow for the same
            // inactivity window before EOF.
            crate::common::errors::log_warning("XTLS rejected UDP/443 traffic");
            return Ok(Box::pin(crate::proxy::drop::DropStream::new()));
        }
        if command == RequestCommand::Tcp && self.multiplex_concurrency > 0 {
            return self
                .multiplex_pool()
                .open(session.destination.clone(), || self.take_or_dial(session))
                .await;
        }
        if command == RequestCommand::Udp {
            match self.udp_mux_pool(session) {
                UdpMuxPool::Drop => {
                    crate::common::errors::log_warning("XUDP rejected UDP/443 traffic");
                    return Ok(Box::pin(crate::proxy::drop::DropStream::new()));
                }
                UdpMuxPool::Pool(pool) => {
                    let global_id = crate::proxy::vless::multiplex::xudp_global_id(session);
                    let child = pool
                        .open_udp(session.destination.clone(), global_id, || {
                            self.take_or_dial(session)
                        })
                        .await?;
                    return Ok(
                        crate::proxy::vless::multiplex::client_pool::packet_child_stream(
                            child,
                            session.destination.clone(),
                        ),
                    );
                }
                UdpMuxPool::None => {
                    if self.single_xudp(session) {
                        let child = self.open_single_xudp(session).await?;
                        return Ok(
                            crate::proxy::vless::multiplex::client_pool::packet_child_stream(
                                child,
                                session.destination.clone(),
                            ),
                        );
                    }
                }
            }
        }
        let stream = self.take_or_dial(session).await?;
        self.log_tunneling(session);
        let mut req = RequestHeader::new(self.user_id, command, session.destination.clone());
        let is_vision = matches!(
            self.flow.as_deref(),
            Some(FLOW_VISION) | Some(crate::proxy::vless::flow::FLOW_VISION_UDP443)
        );
        if let Some(ref flow) = self.flow {
            let wire_flow = flow.strip_suffix("-udp443").unwrap_or(flow.as_str());
            req.addons = Addons::new(wire_flow.to_string());
        }
        let vless: BoxStream = Box::pin(VlessStream::with_pending_header(
            stream,
            command == RequestCommand::Udp && !is_vision,
            req.encode_bytes(),
        ));
        Ok(if is_vision {
            Box::pin(VisionStream::new(
                vless,
                crate::proxy::vless::flow::VisionContext::new(
                    self.user_id.into_bytes().to_vec(),
                    true,
                ),
                false,
            ))
        } else {
            vless
        })
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        self.connect_packet_inner(session).await
    }
}

impl Client {
    /// Go `singleXUDP`: a UDP request without multiplex still uses XUDP
    /// framing (command Mux, session 0) when the flow is Vision or the
    /// port is neither 53 nor 443. Plain UDP command with
    /// length-prefixed packets is only for non-Vision 53/443.
    fn single_xudp(&self, session: &SessionContext) -> bool {
        session.destination.network == Network::Udp
            && (matches!(
                self.flow.as_deref(),
                Some(FLOW_VISION) | Some(crate::proxy::vless::flow::FLOW_VISION_UDP443)
            ) || (session.destination.port != 53 && session.destination.port != 443))
    }

    fn log_tunneling(&self, session: &SessionContext) {
        crate::common::errors::log_info(format!(
            "tunneling request to {} via {}",
            session.destination.go_string(),
            self.dial_params.server_addr.net_addr()
        ));
    }

    /// Opens a dedicated connection carrying one XUDP association,
    /// Go `process` with `singleXUDP`: Mux command header, then
    /// `xudp.PacketWriter`/`PacketReader` frames (inside Vision when
    /// the flow is Vision, via the carrier stream).
    async fn open_single_xudp(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        let stream = self.take_or_dial(session).await?;
        self.log_tunneling(session);
        let carrier = crate::proxy::vless::multiplex::establish_carrier(
            stream,
            self.user_id,
            self.flow.as_deref(),
        )
        .await?;
        let (reader, writer) = tokio::io::split(carrier);
        // Read in a task: select! cancellation in callers must not
        // drop a half-read XUDP frame.
        let (packet_tx, packet_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let mut reader = crate::common::xudp::PacketReader::new(reader);
            loop {
                let packet = reader.read_packet().await;
                let done = packet.is_err();
                if packet_tx.send(packet).await.is_err() || done {
                    break;
                }
            }
        });
        Ok(Arc::new(SingleXudpPacketConn {
            writer: tokio::sync::Mutex::new(crate::common::xudp::PacketWriter::new(
                writer,
                session.destination.clone(),
                crate::proxy::vless::multiplex::xudp_global_id(session),
            )),
            reader: tokio::sync::Mutex::new(packet_rx),
            target: session.destination.clone(),
            closed: AtomicBool::new(false),
        }))
    }

    /// Plain UDP command connection (non-Vision port 53/443):
    /// length-prefixed packets to the fixed target, Go `process`
    /// without `singleXUDP`.
    async fn open_plain_udp(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        let stream = self.take_or_dial(session).await?;
        self.log_tunneling(session);
        let mut req = RequestHeader::new(
            self.user_id,
            RequestCommand::Udp,
            session.destination.clone(),
        );
        if let Some(ref flow) = self.flow {
            let wire_flow = flow.strip_suffix("-udp443").unwrap_or(flow.as_str());
            req.addons = Addons::new(wire_flow.to_string());
        }
        let vless: BoxStream = Box::pin(VlessStream::with_pending_header(
            stream,
            true,
            req.encode_bytes(),
        ));
        let (mut reader, writer) = tokio::io::split(vless);
        // Read in a task: select! cancellation in callers must not
        // drop a half-read length-prefixed packet.
        let (packet_tx, packet_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                // VlessStream UDP reads return at most one packet.
                let mut buf = vec![0u8; 65535];
                let packet = match reader.read(&mut buf).await {
                    Ok(0) => Err(Error::Closed),
                    Ok(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Err(error) => Err(Error::Io(error)),
                };
                let done = packet.is_err();
                if packet_tx.send(packet).await.is_err() || done {
                    break;
                }
            }
        });
        Ok(Arc::new(PlainUdpPacketConn {
            writer: tokio::sync::Mutex::new(writer),
            reader: tokio::sync::Mutex::new(packet_rx),
            target: session.destination.clone(),
            closed: AtomicBool::new(false),
        }))
    }

    async fn connect_packet_inner(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(Error::Config("VLESS packet connector requires UDP".into()));
        }
        if self.flow.as_deref() == Some(FLOW_VISION) && session.destination.port == 443 {
            crate::common::errors::log_warning("XTLS rejected UDP/443 traffic");
            return Ok(crate::proxy::drop::DropPacketConn::new());
        }
        match self.udp_mux_pool(session) {
            UdpMuxPool::Pool(pool) => {
                let global_id = crate::proxy::vless::multiplex::xudp_global_id(session);
                pool.open_udp(session.destination.clone(), global_id, || {
                    self.take_or_dial(session)
                })
                .await
            }
            UdpMuxPool::Drop => {
                crate::common::errors::log_warning("XUDP rejected UDP/443 traffic");
                Ok(crate::proxy::drop::DropPacketConn::new())
            }
            UdpMuxPool::None => {
                if self.single_xudp(session) {
                    self.open_single_xudp(session).await
                } else {
                    self.open_plain_udp(session).await
                }
            }
        }
    }
}

/// One XUDP association on a dedicated Mux connection (session 0).
struct SingleXudpPacketConn {
    writer: tokio::sync::Mutex<crate::common::xudp::PacketWriter<tokio::io::WriteHalf<BoxStream>>>,
    reader: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<(Destination, Vec<u8>)>>>,
    target: Destination,
    closed: AtomicBool,
}

#[async_trait]
impl PacketConn for SingleXudpPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.target.clone()).await
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        self.writer
            .lock()
            .await
            .write_packet_to(payload, Some(destination), true)
            .await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let (dest, payload) = self
            .reader
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::Closed)??;
        // Keep frames without a destination belong to the target.
        let dest = if dest.port == 0 {
            self.target.clone()
        } else {
            dest
        };
        Ok((payload, dest))
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Plain VLESS UDP command packet connection, fixed target.
struct PlainUdpPacketConn {
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    reader: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<Vec<u8>>>>,
    target: Destination,
    closed: AtomicBool,
}

#[async_trait]
impl PacketConn for PlainUdpPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        let mut writer = self.writer.lock().await;
        writer.write_all(payload).await.map_err(Error::Io)?;
        writer.flush().await.map_err(Error::Io)
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        if destination.address != self.target.address || destination.port != self.target.port {
            return Err(Error::Unsupported(
                "plain VLESS UDP has a fixed destination".into(),
            ));
        }
        self.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        self.reader.lock().await.recv().await.ok_or(Error::Closed)?
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        Ok((self.recv().await?, self.target.clone()))
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

pub struct VlessStream {
    inner: BoxStream,
    header_parsed: bool,
    pending_buf: Vec<u8>,
    is_udp: bool,
    udp_pkt_remaining: usize,
    pending_header: Option<Vec<u8>>,
    pending_write: Vec<u8>,
    header_flush_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl VlessStream {
    pub fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header_parsed: false,
            pending_buf: Vec::with_capacity(512),
            is_udp: false,
            udp_pkt_remaining: 0,
            pending_header: None,
            pending_write: Vec::new(),
            header_flush_timer: None,
        }
    }
    pub fn with_pending_header(inner: BoxStream, is_udp: bool, header: Vec<u8>) -> Self {
        Self {
            inner,
            header_parsed: false,
            pending_buf: Vec::with_capacity(512),
            is_udp,
            udp_pkt_remaining: 0,
            pending_header: Some(header),
            pending_write: Vec::new(),
            header_flush_timer: None,
        }
    }
    fn flush_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.pending_write.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_write) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write buffered VLESS bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let d = n.min(self.pending_write.len());
                    self.pending_write.drain(..d);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
    fn promote_pending_header(&mut self) {
        if let Some(hdr) = self.pending_header.take() {
            self.header_flush_timer = None;
            if self.pending_write.is_empty() {
                self.pending_write = hdr;
            } else {
                let mut combined = hdr;
                combined.extend_from_slice(&self.pending_write);
                self.pending_write = combined;
            }
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pending_header.is_some()
            && self
                .header_flush_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(500))))
                .as_mut()
                .poll(cx)
                .is_ready()
        {
            self.promote_pending_header();
        }
        if !self.pending_write.is_empty()
            && let Poll::Ready(Err(e)) = self.flush_pending_write(cx)
        {
            return Poll::Ready(Err(e));
        }
        loop {
            if self.header_parsed {
                if self.is_udp {
                    if self.udp_pkt_remaining > 0 {
                        // One whole packet per read (see LengthPacketStream):
                        // partial inner reads accumulate first.
                        if self.pending_buf.len() >= self.udp_pkt_remaining
                            || self.pending_buf.len() >= buf.remaining()
                        {
                            let n = buf
                                .remaining()
                                .min(self.udp_pkt_remaining)
                                .min(self.pending_buf.len());
                            buf.put_slice(&self.pending_buf[..n]);
                            self.pending_buf.drain(..n);
                            self.udp_pkt_remaining -= n;
                            return Poll::Ready(Ok(()));
                        }
                    } else if self.pending_buf.len() >= 2 {
                        let pkt_len =
                            u16::from_be_bytes([self.pending_buf[0], self.pending_buf[1]]) as usize;
                        self.pending_buf.drain(..2);
                        self.udp_pkt_remaining = pkt_len;
                        continue;
                    }
                } else if !self.pending_buf.is_empty() {
                    let n = buf.remaining().min(self.pending_buf.len());
                    buf.put_slice(&self.pending_buf[..n]);
                    self.pending_buf.drain(..n);
                    return Poll::Ready(Ok(()));
                } else {
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
            }
            let mut temp_buf = [0u8; 2048];
            let mut temp_read_buf = ReadBuf::new(&mut temp_buf);
            match Pin::new(&mut self.inner).poll_read(cx, &mut temp_read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = temp_read_buf.filled();
                    if filled.is_empty() {
                        if !self.header_parsed
                            || (self.is_udp
                                && (self.udp_pkt_remaining > 0 || !self.pending_buf.is_empty()))
                        {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "VLESS stream closed mid-header or mid-UDP frame",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    self.pending_buf.extend_from_slice(filled);
                    if !self.header_parsed && self.pending_buf.len() >= 2 {
                        if self.pending_buf[0] != crate::proxy::vless::encoding::VLESS_VERSION {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!(
                                    "Unsupported VLESS response version: {}",
                                    self.pending_buf[0]
                                ),
                            )));
                        }
                        let header_len = 2 + self.pending_buf[1] as usize;
                        if self.pending_buf.len() >= header_len {
                            self.header_parsed = true;
                            self.pending_buf.drain(..header_len);
                        }
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.pending_write.is_empty() {
            match self.flush_pending_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let payload = if self.is_udp && buf.len() > u16::MAX as usize {
            &buf[..u16::MAX as usize]
        } else {
            buf
        };
        if self.is_udp && payload.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_header.is_none() && !self.is_udp {
            return Pin::new(&mut self.inner).poll_write(cx, payload);
        }
        let mut frame = Vec::with_capacity(
            self.pending_header.as_ref().map_or(0, Vec::len)
                + if self.is_udp { 2 } else { 0 }
                + payload.len(),
        );
        if let Some(ref hdr) = self.pending_header {
            frame.extend_from_slice(hdr);
        }
        if self.is_udp {
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        match Pin::new(&mut self.inner).poll_write(cx, &frame) {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(0)),
            Poll::Ready(Ok(written)) => {
                (self.pending_header, self.header_flush_timer) = (None, None);
                self.pending_write.extend_from_slice(&frame[written..]);
                Poll::Ready(Ok(payload.len()))
            }
            Poll::Pending if self.pending_header.is_some() => {
                (self.pending_header, self.header_flush_timer) = (None, None);
                self.pending_write = frame;
                Poll::Ready(Ok(payload.len()))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.promote_pending_header();
        match self.flush_pending_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.promote_pending_header();
        match self.flush_pending_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

pub use Client as VlessOutboundClient;
pub use Client as Handler;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn test_vless_stream_tcp_coalesce_and_strip_header() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let header = vec![0x00, 0x01, 0x02];
        let mut stream = VlessStream::with_pending_header(Box::pin(client_io), false, header);
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = server_io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\x00\x01\x02hello");
        server_io
            .write_all(&[0x00, 0x00, b'o', b'k'])
            .await
            .unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
    }
    #[tokio::test]
    async fn test_vless_stream_udp_length_framing() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let header = vec![0x00, 0xaa];
        let mut stream = VlessStream::with_pending_header(Box::pin(client_io), true, header);
        stream.write_all(b"ping1").await.unwrap();
        stream.write_all(b"ping22").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\x00\xaa\x00\x05ping1\x00\x06ping22");
        server_io
            .write_all(&[
                0x00, 0x00, 0x00, 0x03, b'a', b'c', b'k', 0x00, 0x02, b'o', b'k',
            ])
            .await
            .unwrap();
        let n1 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"ack");
        let n2 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"ok");
        // A packet larger than one inner read (or split across reads)
        // is delivered whole, not truncated at the first chunk.
        let large = vec![0x5au8; 4096];
        let mut frame = vec![0x10, 0x00];
        frame.extend_from_slice(&large);
        server_io.write_all(&frame[..100]).await.unwrap();
        let mut big = vec![0u8; 65535];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read(&mut big))
                .await
                .is_err(),
            "partial packet must not be returned"
        );
        server_io.write_all(&frame[100..]).await.unwrap();
        let n = stream.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], large.as_slice());
    }
    #[test]
    fn test_single_xudp_decision() {
        use crate::common::net::Address;
        use std::net::Ipv4Addr;
        let server = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), 443);
        let plain = Client::new("out", server.clone(), Uuid::nil(), None, None, None, None);
        let vision =
            Client::new("out", server, Uuid::nil(), None, None, None, None).with_flow(FLOW_VISION);
        let session = |port| {
            SessionContext::new(
                "in",
                Destination::udp(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), port),
            )
        };
        // Go: UDP && (Vision || port != 53 && port != 443).
        assert!(!plain.single_xudp(&session(53)));
        assert!(!plain.single_xudp(&session(443)));
        assert!(plain.single_xudp(&session(5353)));
        assert!(vision.single_xudp(&session(53)));
        assert!(vision.single_xudp(&session(443)));
        let tcp = SessionContext::new(
            "in",
            Destination::tcp(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 5353),
        );
        assert!(!plain.single_xudp(&tcp));
    }
    #[tokio::test]
    async fn test_vless_testpre_idle_auto_sleep_and_wake() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = accepted.clone();
        let accept_task = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _s = _sock;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        let dest = Destination::from_ip_port(addr.ip(), addr.port());
        let client =
            Client::new("proxy", dest, Uuid::nil(), None, None, None, None).with_testpre_idle(1, 1);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "worker must stay asleep while idle instead of redialing"
        );
        client.init_pre_conns().touch_activity();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "worker must wake and refill on new activity"
        );
        drop(client);
        accept_task.abort();
    }
    #[tokio::test]
    async fn udp443_rejection_drains_instead_of_refusing() {
        use crate::common::net::Address;
        let server = Destination::tcp(Address::Domain("example.com".into()), 443);
        let target = Destination::udp(Address::Domain("dns.example".into()), 443);
        let session = SessionContext::new("test", target);
        // XUDP reject policy: packet conn swallows, stream swallows.
        let client = Client::new("proxy", server.clone(), Uuid::nil(), None, None, None, None)
            .with_multiplex_xudp(2, "reject".into());
        let packet = client.connect_packet(&session).await.unwrap();
        packet.send(b"quic-initial").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), packet.recv())
                .await
                .is_err(),
            "no response while draining"
        );
        packet.close();
        assert!(packet.recv().await.is_err());
        let mut stream = client.connect(&session).await.unwrap();
        stream.write_all(b"quic-initial").await.unwrap();
        let mut buf = [0u8; 8];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf))
                .await
                .is_err(),
            "no response while draining"
        );
        // Vision flow without -udp443: same drain.
        let vision = Client::new("proxy", server, Uuid::nil(), None, None, None, None)
            .with_flow(FLOW_VISION);
        let mut stream = vision.connect(&session).await.unwrap();
        stream.write_all(b"quic-initial").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf))
                .await
                .is_err()
        );
    }
}
