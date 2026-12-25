use crate::app::bridge::{StreamPool, pool_key};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::protocol::{RequestCommand, SessionContext};
use crate::common::uuid::Uuid;
use crate::features::outbound::OutboundHandler;
use crate::proxy::vless::encoding::{Addons, RequestHeader};
use crate::proxy::vless::flow::{FLOW_VISION, VisionStream};
use crate::proxy::vless::multiplex::client_pool::ClientPool;
use crate::transport::internet::TlsClient;
use crate::transport::internet::reality::RealityClient;
use crate::transport::internet::websocket::DelayDialConn;
use async_trait::async_trait;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, Semaphore};

const DEFAULT_TESTPRE_IDLE_SECS: u32 = 45;

struct PrePool {
    pool: Arc<StreamPool>,
    key: u64,
    wake_refill: Arc<Notify>,
    refill_slots: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    epoch: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl PrePool {
    fn touch_activity(&self) {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
        self.wake_refill.notify_waiters();
    }
}

impl Drop for PrePool {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.refill_slots.close();
        self.wake_refill.notify_waiters();
    }
}

/// VLESS dial state: the shared `ClientTransport` carrier
/// (TCP/TLS/REALITY/fragment, ws/httpupgrade/grpc/kcp/xhttp/
/// tcp-header/httpcustom upgrade, SlowDNS/XDrive carrier,
/// finalmask, dialerProxy) plus the VLESS-only ML-KEM
/// encryption handshake above it.
#[derive(Clone)]
struct DialParams {
    owner: String,
    transport: crate::transport::internet::carrier::ClientTransport,
    encryption: Option<Arc<crate::proxy::vless::encryption::ClientInstance>>,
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

    fn ws_early_data(&self) -> usize {
        match self.transport.upgrade() {
            crate::transport::internet::carrier::ClientUpgrade::WebSocket {
                early_data, ..
            } => *early_data,
            _ => 0,
        }
    }

    async fn dial_and_handshake(&self, session: &SessionContext) -> Result<BoxStream> {
        self.dial_and_handshake_with_ed(session, None).await
    }

    async fn dial_and_handshake_with_ed(
        &self,
        session: &SessionContext,
        early_data: Option<&[u8]>,
    ) -> Result<BoxStream> {
        tokio::time::timeout(
            Duration::from_secs(15),
            self.transport
                .open_with_early_data(&self.owner, session, early_data),
        )
        .await
        .map_err(|_| Error::Protocol("VLESS outbound dial/handshake timed out (15s)".into()))?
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
    user_id: Uuid,
    flow: Option<String>,
    dial_params: DialParams,
    multiplex_concurrency: usize,
    multiplex_max_reuse_times: usize,
    multiplex_pool: OnceLock<Arc<ClientPool>>,
    multiplex_xudp_concurrency: usize,
    multiplex_xudp_max_reuse_times: usize,
    multiplex_xudp_udp443: String,
    multiplex_xudp_pool: OnceLock<Arc<ClientPool>>,
    testpre: u32,
    testpre_idle_secs: u32,
    pre_conns: OnceLock<PrePool>,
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
        self.dial_params.transport = self.dial_params.transport.with_proxy(tag);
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
        let tag = tag.into();
        let mut transport = crate::transport::internet::carrier::ClientTransport::new(
            server_addr,
            tls_client,
            tls_sni,
        );
        if let Some(path) = ws_path {
            // Preserve the historical host fallback (SNI/domain/
            // localhost) instead of the carrier's address fallback.
            let host = ws_host.or_else(|| Some(transport.effective_sni().to_string()));
            transport = transport.with_upgrade(
                crate::transport::internet::carrier::ClientUpgrade::websocket(
                    &path,
                    host,
                    HashMap::new(),
                    0,
                    None,
                ),
            );
        }
        Self {
            dial_params: DialParams {
                owner: tag.clone(),
                transport,
                encryption: None,
            },
            tag,
            reverse: None,
            intranet: std::sync::Mutex::new(None),
            level: 0,
            user_id,
            flow: None,
            multiplex_concurrency: 0,
            multiplex_max_reuse_times: 1024,
            multiplex_pool: OnceLock::new(),
            multiplex_xudp_concurrency: 0,
            multiplex_xudp_max_reuse_times: 1024,
            multiplex_xudp_udp443: String::new(),
            multiplex_xudp_pool: OnceLock::new(),
            testpre: 0,
            testpre_idle_secs: DEFAULT_TESTPRE_IDLE_SECS,
            pre_conns: OnceLock::new(),
        }
    }
    pub fn has_ws_early_data(&self) -> bool {
        self.dial_params.ws_early_data() > 0
    }
    pub fn with_ws_headers(mut self, headers: HashMap<String, String>) -> Self {
        if let crate::transport::internet::carrier::ClientUpgrade::WebSocket {
            headers: slot, ..
        } = self.dial_params.transport.upgrade_mut()
        {
            *slot = headers;
        }
        self
    }
    pub fn with_ws_raw_request(
        mut self,
        raw: Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>,
    ) -> Self {
        if let crate::transport::internet::carrier::ClientUpgrade::WebSocket {
            raw_request, ..
        } = self.dial_params.transport.upgrade_mut()
        {
            *raw_request = raw;
        }
        self
    }
    pub fn with_ws_heartbeat(mut self, secs: u32) -> Self {
        if let crate::transport::internet::carrier::ClientUpgrade::WebSocket { heartbeat, .. } =
            self.dial_params.transport.upgrade_mut()
        {
            *heartbeat = secs;
        }
        self
    }
    pub fn with_splithttp(mut self, cfg: crate::transport::internet::SplitHttpConfig) -> Self {
        self.dial_params.transport = self.dial_params.transport.with_upgrade(
            crate::transport::internet::carrier::ClientUpgrade::XHttp(cfg),
        );
        self
    }
    pub fn with_grpc(mut self, mut cfg: crate::transport::internet::grpc::GrpcConfig) -> Self {
        if cfg.authority.is_empty() {
            cfg.authority = self.dial_params.transport.effective_sni().to_string();
        }
        self.dial_params.transport = self.dial_params.transport.with_upgrade(
            crate::transport::internet::carrier::ClientUpgrade::Grpc(cfg),
        );
        self
    }
    pub fn with_kcp(mut self, cfg: crate::transport::internet::kcp::KcpConfig) -> Self {
        self.dial_params.transport = self
            .dial_params
            .transport
            .with_upgrade(crate::transport::internet::carrier::ClientUpgrade::Kcp(cfg));
        self
    }
    pub fn with_httpupgrade(
        mut self,
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
    ) -> Self {
        let host = host.or_else(|| Some(self.dial_params.transport.effective_sni().to_string()));
        self.dial_params.transport = self.dial_params.transport.with_upgrade(
            crate::transport::internet::carrier::ClientUpgrade::http_upgrade(
                path, host, headers, None,
            ),
        );
        self
    }
    pub fn with_httpupgrade_raw_request(
        mut self,
        raw_request: crate::transport::internet::httpupgrade::raw_request::RawRequest,
    ) -> Self {
        if let crate::transport::internet::carrier::ClientUpgrade::HttpUpgrade {
            raw_request: slot,
            ..
        } = self.dial_params.transport.upgrade_mut()
        {
            *slot = Some(raw_request);
        }
        self
    }
    pub fn with_fragment(
        mut self,
        cfg: crate::transport::internet::finalmask::fragment::Config,
    ) -> Self {
        self.dial_params.transport = self.dial_params.transport.with_fragment(cfg);
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.dial_params.transport = self.dial_params.transport.with_finalmask(finalmask);
        self
    }
    pub fn with_quic_params(
        mut self,
        quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    ) -> Self {
        self.dial_params.transport = self.dial_params.transport.with_quic_params(quic_params);
        self
    }
    pub fn with_carrier(
        mut self,
        carrier: Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.dial_params.transport = self.dial_params.transport.with_carrier(carrier);
        self
    }
    pub fn with_httpcustom(
        mut self,
        settings: crate::transport::internet::httpcustom::Settings,
    ) -> Result<Self> {
        self.dial_params.transport = self.dial_params.transport.with_httpcustom(settings)?;
        Ok(self)
    }
    pub fn with_tcp_header(
        mut self,
        config: crate::transport::internet::headers::http::Config,
    ) -> Self {
        self.dial_params.transport = self
            .dial_params
            .transport
            .with_upgrade(crate::transport::internet::carrier::ClientUpgrade::TcpHeader(config));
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
    pub fn with_multiplex_reuse(mut self, max_reuse_times: usize) -> Self {
        self.multiplex_max_reuse_times = max_reuse_times;
        self
    }
    pub fn with_multiplex_xudp(mut self, concurrency: usize, udp443_policy: String) -> Self {
        self.multiplex_xudp_concurrency = concurrency;
        self.multiplex_xudp_udp443 = udp443_policy;
        self
    }
    pub fn with_multiplex_xudp_reuse(mut self, max_reuse_times: usize) -> Self {
        self.multiplex_xudp_max_reuse_times = max_reuse_times;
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
            template.sniffing_request = Some(std::sync::Arc::new(sniffing));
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
            Arc::new(ClientPool::with_reuse(
                self.multiplex_concurrency,
                self.multiplex_max_reuse_times,
                self.user_id,
                self.flow.clone(),
            ))
        })
    }
    fn multiplex_xudp_pool(&self) -> &Arc<ClientPool> {
        self.multiplex_xudp_pool.get_or_init(|| {
            Arc::new(ClientPool::with_reuse(
                self.multiplex_xudp_concurrency,
                self.multiplex_xudp_max_reuse_times,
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
        self.dial_params.transport = self.dial_params.transport.with_reality(client);
        self
    }
    pub fn with_testpre(self, count: u32) -> Self {
        self.with_testpre_idle(count, DEFAULT_TESTPRE_IDLE_SECS)
    }
    pub fn with_testpre_idle(mut self, count: u32, idle_secs: u32) -> Self {
        self.testpre = count;
        self.testpre_idle_secs = idle_secs;
        if count > 0
            && !self.dial_params.transport.proxy_enabled()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let _ = self.init_pre_conns();
        }
        self
    }
    fn init_pre_conns(&self) -> &PrePool {
        self.pre_conns.get_or_init(|| {
            let cap = (self.testpre as usize).max(1);
            let ttl_secs = if self.testpre_idle_secs == 0 {
                120u64
            } else {
                self.testpre_idle_secs as u64
            };
            let idle_sleep_ms = (self.testpre_idle_secs as u64) * 1000;
            let pool = Arc::new(StreamPool::new(cap, Duration::from_secs(ttl_secs)));
            let key = pool_key(&format!(
                "{}:{}",
                self.tag,
                self.dial_params.transport.server()
            ));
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
            crate::common::errors::log_info_fmt(format_args!(
                "VLESS outbound '{}': starting testpre pool ({} workers, {}s TTL, {})",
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
                        let session = SessionContext::new(
                            params.owner.clone(),
                            params.transport.server().clone(),
                        );
                        match params.dial_and_handshake(&session).await {
                            Ok(conn) if !closed.load(Ordering::Relaxed) => {
                                pool.put_with_permit(key, conn, permit);
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            Ok(_) => break,
                            Err(e) => {
                                drop(permit);
                                crate::common::errors::log_warning_inner(e, "pre-connect failed");
                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                        }
                    }
                });
            }
            PrePool {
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
        if self.testpre > 0 && self.dial_params.transport.proxy_enabled() {
            return Err(Error::Unsupported("VLESS testpre with dialerProxy".into()));
        }
        let ws_ed = self.dial_params.ws_early_data();
        if ws_ed > 0 && self.testpre == 0 {
            let params = self.dial_params.clone();
            let session = session.clone();
            let dial_fn: crate::transport::internet::websocket::DialWsFn = Arc::new(move |ed| {
                let (p, session) = (params.clone(), session.clone());
                Box::pin(async move {
                    retry_dial(|| p.dial_and_handshake_with_ed(&session, ed.as_deref())).await
                })
            });
            return Ok(Box::pin(DelayDialConn::new(dial_fn, ws_ed)));
        }
        if self.testpre > 0 {
            let pre_pool = self.init_pre_conns();
            pre_pool.touch_activity();
            if let Some(conn) = pre_pool.pool.get(pre_pool.key) {
                return Ok(conn);
            }
        }
        retry_dial(|| self.dial_params.dial_and_handshake(session)).await
    }
}

#[derive(Clone)]
struct ReverseOpener {
    user_id: Uuid,
    flow: Option<String>,
    dial_params: DialParams,
    reverse_tag: String,
}

impl ReverseOpener {
    /// Dial the public endpoint and send the Rvs request, Go outbound
    /// `process(ctx, nil, dialer, RequestCommandRvs)`.
    async fn open(self) -> Result<BoxStream> {
        let session = SessionContext::new(
            self.reverse_tag.clone(),
            self.dial_params.transport.server().clone(),
        );
        let stream = retry_dial(|| {
            let this = self.clone();
            let session = session.clone();
            async move { this.dial_params.dial_and_handshake(&session).await }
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
        self.dial_params.transport.attach(manager);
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
        self.dial_params.transport.shutdown();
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
        crate::common::errors::log_info_fmt(format_args!(
            "tunneling request to {} via {}",
            session.destination.go_string(),
            self.dial_params.transport.server().net_addr()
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
