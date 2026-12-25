use crate::app::stats::Counter;
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::common::session::SniffingRequest;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::transport::internet::httpupgrade::HttpUpgradeStream;
use crate::transport::internet::reality::RealityServer;
use crate::transport::internet::splithttp::SplitHttpServer;
use crate::transport::internet::{TlsServer, WebSocketStream};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Source-oriented UDP admission/lifecycle from proxyman/inbound/worker.go.
/// Protocol handlers own authentication and routing; this worker owns the
/// packet pipe, receive activity and periodic source retirement.
#[derive(Default)]
pub(crate) struct UdpWorker {
    state: tokio::sync::Mutex<UdpWorkerState>,
}

#[derive(Default)]
struct UdpWorkerState {
    sources: std::collections::HashMap<(SocketAddr, SocketAddr), Arc<UdpSource>>,
    generation: u64,
    checker_running: bool,
}

pub(crate) struct UdpSource {
    counters: crate::app::stats::TrafficCounters,
    reader: crate::transport::pipe::Reader,
    writer: crate::transport::pipe::Writer,
    last_activity: std::sync::Mutex<tokio::time::Instant>,
    pub(crate) stopped: tokio_util::sync::CancellationToken,
}

impl UdpSource {
    fn update_activity(&self) {
        *self.last_activity.lock().unwrap() = tokio::time::Instant::now();
    }

    pub(crate) async fn read(&self) -> Result<crate::common::buf::MultiBuffer> {
        let packets = self.reader.read_multi_buffer().await?;
        self.update_activity();
        // udpConn counts bytes drained by the protocol, including its framing.
        // A packet discarded by the bounded pipe never reaches this point.
        if let Some(counter) = &self.counters.uplink {
            counter.add(packets.len() as i64);
        }
        Ok(packets)
    }

    pub(crate) async fn write(
        &self,
        socket: &dyn crate::common::net::DatagramSocket,
        remote: SocketAddr,
        packet: &[u8],
    ) -> Result<()> {
        let written = socket.send_to(packet, remote).await?;
        if let Some(counter) = &self.counters.downlink {
            counter.add(written as i64);
        }
        self.update_activity();
        Ok(())
    }
}

impl UdpWorker {
    pub(crate) async fn reset(&self) {
        let mut state = self.state.lock().await;
        for source in state.sources.values() {
            source.stopped.cancel();
        }
        state.sources.clear();
        state.generation += 1;
        state.checker_running = false;
    }
    /// Returns the new source only once; the caller starts its protocol task.
    pub(crate) async fn enqueue(
        self: &Arc<Self>,
        key: (SocketAddr, SocketAddr),
        packet: Vec<u8>,
        counters: &crate::app::stats::TrafficCounters,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<Option<Arc<UdpSource>>> {
        self.enqueue_buffer(
            key,
            crate::common::buf::Buffer::from_bytes(&packet),
            counters,
            shutdown,
        )
        .await
    }
    pub(crate) async fn enqueue_buffer(
        self: &Arc<Self>,
        key: (SocketAddr, SocketAddr),
        packet: crate::common::buf::Buffer,
        counters: &crate::app::stats::TrafficCounters,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<Option<Arc<UdpSource>>> {
        let mut state = self.state.lock().await;
        let existing = state
            .sources
            .get(&key)
            .filter(|source| !source.stopped.is_cancelled())
            .cloned();
        let (source, created) = if let Some(source) = existing {
            source.update_activity();
            (source, false)
        } else {
            let (reader, writer) = crate::transport::pipe::new_with_options(vec![
                crate::transport::pipe::discard_overflow(),
                crate::transport::pipe::with_size_limit(64 * 1024),
            ]);
            let source = Arc::new(UdpSource {
                counters: counters.clone(),
                reader,
                writer,
                last_activity: std::sync::Mutex::new(tokio::time::Instant::now()),
                stopped: shutdown.child_token(),
            });
            state.sources.insert(key, source.clone());
            (source, true)
        };
        source.writer.write_buffer(packet).await?;
        if !state.checker_running {
            state.checker_running = true;
            state.generation += 1;
            let generation = state.generation;
            let worker = Arc::downgrade(self);
            let first_check = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
            tokio::spawn(async move {
                let mut next_check = first_check;
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            if let Some(worker) = worker.upgrade() {
                                let mut state = worker.state.lock().await;
                                if state.generation == generation {
                                    state.sources.clear();
                                    state.checker_running = false;
                                }
                            }
                            break;
                        }
                        _ = tokio::time::sleep_until(next_check) => {},
                    }
                    let Some(worker) = worker.upgrade() else {
                        break;
                    };
                    if !worker.clean(generation).await {
                        break;
                    }
                    next_check = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                }
            });
        }
        Ok(created.then_some(source))
    }

    async fn clean(&self, generation: u64) -> bool {
        let mut state = self.state.lock().await;
        if state.generation != generation {
            return false;
        }
        // Upstream stops on a check that STARTS empty. The check which removes
        // the final source still schedules one more interval.
        if state.sources.is_empty() {
            state.checker_running = false;
            return false;
        }
        let now = tokio::time::Instant::now();
        state.sources.retain(|_, source| {
            let expired = now
                .duration_since(*source.last_activity.lock().unwrap())
                .as_secs()
                > 120;
            if expired {
                source.stopped.cancel();
            }
            !expired && !source.stopped.is_cancelled()
        });
        true
    }

    pub(crate) async fn remove(&self, key: (SocketAddr, SocketAddr), source: &Arc<UdpSource>) {
        source.stopped.cancel();
        let mut state = self.state.lock().await;
        if state
            .sources
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, source))
        {
            state.sources.remove(&key);
        }
    }
}

#[cfg(test)]
#[path = "worker_test.rs"]
mod udp_tests;

pub struct StreamInboundHandler {
    inner: Arc<dyn InboundHandler>,
    socket_options: Option<crate::transport::internet::SocketOptions>,
    slowdns: Option<crate::transport::internet::slowdns::server::Settings>,
    tls_server: Option<Arc<TlsServer>>,
    reality_server: Option<Arc<RealityServer>>,
    is_ws: bool,
    ws_heartbeat: u32,
    httpupgrade: Option<(Option<String>, Option<String>)>,
    splithttp_server: Option<Arc<SplitHttpServer>>,
    grpc_config: Option<crate::transport::internet::grpc::GrpcConfig>,
    kcp_config: Option<crate::transport::internet::kcp::KcpConfig>,
    xhttp_h3: bool,
    quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    sniffing_request: Option<SniffingRequest>,
    finalmask: Option<Arc<crate::transport::internet::finalmask::FinalMask>>,
    tcp_header: Option<crate::transport::internet::headers::http::Config>,
    /// HTTP Custom prelude hub (network httpcustom), any
    /// stream protocol: classifies the connection and
    /// answers the prelude inside TLS, below the protocol.
    httpcustom_hub: Option<crate::transport::internet::httpcustom::Hub>,
    accept_proxy_protocol: bool,
    pub uplink_counter: Arc<Counter>,
    pub downlink_counter: Arc<Counter>,
}

impl StreamInboundHandler {
    pub fn new(
        inner: Arc<dyn InboundHandler>,
        tls_server: Option<Arc<TlsServer>>,
        is_ws: bool,
        _ws_path: Option<String>,
        _ws_host: Option<String>,
    ) -> Self {
        Self {
            inner,
            socket_options: None,
            slowdns: None,
            tls_server,
            reality_server: None,
            is_ws,
            ws_heartbeat: 0,
            httpupgrade: None,
            splithttp_server: None,
            grpc_config: None,
            kcp_config: None,
            xhttp_h3: false,
            quic_params: None,
            sniffing_request: None,
            finalmask: None,
            tcp_header: None,
            httpcustom_hub: None,
            accept_proxy_protocol: false,
            uplink_counter: Arc::new(Counter::new()),
            downlink_counter: Arc::new(Counter::new()),
        }
    }
    pub fn with_socket_options(
        mut self,
        options: crate::transport::internet::SocketOptions,
    ) -> Self {
        self.socket_options = Some(options);
        self
    }
    pub fn with_ws_heartbeat(mut self, seconds: u32) -> Self {
        self.ws_heartbeat = seconds;
        self
    }
    pub fn with_slowdns(
        mut self,
        settings: crate::transport::internet::slowdns::server::Settings,
    ) -> Self {
        self.slowdns = Some(settings);
        self
    }
    pub fn with_reality(mut self, server: Arc<RealityServer>) -> Self {
        self.reality_server = Some(server);
        self
    }
    pub fn with_httpupgrade(mut self, path: Option<String>, host: Option<String>) -> Self {
        self.httpupgrade = Some((path, host));
        self
    }
    pub fn with_splithttp(mut self, server: Arc<SplitHttpServer>) -> Self {
        self.splithttp_server = Some(server);
        self
    }
    pub fn with_grpc(mut self, config: crate::transport::internet::grpc::GrpcConfig) -> Self {
        self.grpc_config = Some(config);
        self
    }
    pub fn with_kcp(mut self, config: crate::transport::internet::kcp::KcpConfig) -> Self {
        self.kcp_config = Some(config);
        self
    }
    pub fn with_xhttp_h3(
        mut self,
        quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    ) -> Self {
        self.xhttp_h3 = true;
        self.quic_params = quic_params;
        self
    }
    pub fn with_sniffing(mut self, sniffing: SniffingRequest) -> Self {
        self.sniffing_request = Some(sniffing);
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.finalmask = Some(finalmask);
        self
    }
    /// Go tcp hub header authenticator, applied inside TLS.
    pub fn with_tcp_header(
        mut self,
        config: crate::transport::internet::headers::http::Config,
    ) -> Self {
        self.tcp_header = Some(config);
        self
    }
    pub fn with_httpcustom_hub(mut self, custom_response: Vec<u8>, strip_prelude: bool) -> Self {
        self.httpcustom_hub = Some(
            crate::transport::internet::httpcustom::Hub::new(custom_response)
                .with_strip_prelude(strip_prelude)
                .with_trusted_x_forwarded_for(self.trusted_x_forwarded_for()),
        );
        self
    }
    /// Go hub acceptProxyProtocol (transport settings OR sockopt);
    /// the listener applies it outermost, below finalmask.
    pub fn with_accept_proxy_protocol(mut self, accept: bool) -> Self {
        self.accept_proxy_protocol = accept;
        self
    }
    fn trusted_x_forwarded_for(&self) -> Vec<String> {
        self.socket_options
            .as_ref()
            .map(|options| options.trusted_x_forwarded_for.clone())
            .unwrap_or_default()
    }
    async fn accept_stream(
        &self,
        mut stream: BoxStream,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> Result<(BoxStream, SocketAddr)> {
        // Go hub Listen wraps accepted conns with the finalmask manager
        // below TLS and the HTTP upgrade.
        if let Some(finalmask) = &self.finalmask
            && finalmask.has_tcp()
        {
            stream = finalmask.wrap_conn_server(stream, remote_addr, local_addr)?;
        }
        if let Some(ref reality) = self.reality_server {
            stream = reality
                .accept_with_addrs(stream, Some(remote_addr), Some(local_addr))
                .await?
                .ok_or(Error::Closed)?;
        } else if let Some(ref tls) = self.tls_server {
            stream = tls.accept(stream).await?;
        }
        if let Some(header) = &self.tcp_header {
            stream = crate::transport::internet::headers::http::new_authenticator(header.clone())
                .server_stream(stream);
        }
        if let Some(hub) = &self.httpcustom_hub {
            // HTTP Custom network: classify and answer the
            // prelude inside TLS; the remaining stream is the
            // protocol stream, whatever the protocol is.
            let accepted = hub
                .accept(&mut stream, remote_addr)
                .await
                .map_err(|error| Error::Protocol(format!("httpcustom hub failed: {error}")))?;
            let stream = Box::pin(crate::transport::internet::httpcustom::ClientStream::new(
                stream,
                accepted.prefix,
                accepted.request.connection_type,
            ));
            return Ok((stream, accepted.request.addr));
        }
        let trusted = self.trusted_x_forwarded_for();
        if let Some(ref xhttp) = self.splithttp_server {
            let (accepted, remote_addr) = xhttp
                .accept_stream_with_remote(stream, remote_addr, trusted)
                .await?
                .ok_or(Error::Closed)?;
            return Ok((accepted, remote_addr));
        } else if let Some((ref path, ref host)) = self.httpupgrade {
            let (accepted, remote_addr) = HttpUpgradeStream::server_handshake_with_remote(
                stream,
                host.as_deref(),
                path.as_deref(),
                remote_addr,
                &trusted,
            )
            .await?;
            return Ok((accepted, remote_addr));
        } else if self.is_ws {
            return WebSocketStream::server_handshake_with_trusted(
                stream,
                remote_addr,
                self.ws_heartbeat,
                &trusted,
            )
            .await;
        }
        Ok((stream, remote_addr))
    }
    async fn serve_connection_inner(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        if let Some(grpc) = &self.grpc_config {
            // Go grpc hub: FinalMask.Listen below REALITY/TLS, HTTP/2
            // hunk streams above; each stream is one connection.
            let mut stream = stream;
            if let Some(finalmask) = &self.finalmask
                && finalmask.has_tcp()
            {
                stream = finalmask.wrap_conn_server(
                    stream,
                    remote_addr,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )?;
            }
            if let Some(reality) = &self.reality_server {
                stream = reality
                    .accept_with_addrs(stream, Some(remote_addr), Some(local_addr))
                    .await?
                    .ok_or(Error::Closed)?;
            } else if let Some(tls) = &self.tls_server {
                stream = tls.accept(stream).await?;
            }
            let mut requests = crate::transport::internet::grpc::server_requests_resolved(
                stream,
                grpc.clone(),
                remote_addr,
                self.trusted_x_forwarded_for(),
            );
            while let Some(request) = requests.recv().await {
                let (stream, remote_addr) = match request {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let inner = self.inner.clone();
                let dispatcher = dispatcher.clone();
                let sniffing = self.sniffing_request.clone();
                tokio::spawn(async move {
                    if let Some(sniffing) = sniffing {
                        let _ = inner
                            .serve_connection_with_sniffing(
                                stream,
                                remote_addr,
                                dispatcher,
                                sniffing,
                            )
                            .await;
                    } else {
                        let _ = inner
                            .serve_connection(stream, remote_addr, dispatcher)
                            .await;
                    }
                });
            }
            return Ok(());
        }
        if let Some(xhttp) = &self.splithttp_server {
            let mut stream = stream;
            if let Some(finalmask) = &self.finalmask
                && finalmask.has_tcp()
            {
                stream = finalmask.wrap_conn_server(
                    stream,
                    remote_addr,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )?;
            }
            if let Some(reality) = &self.reality_server {
                stream = reality
                    .accept_with_addrs(stream, Some(remote_addr), Some(local_addr))
                    .await?
                    .ok_or(Error::Closed)?;
            } else if let Some(tls) = &self.tls_server {
                stream = tls.accept(stream).await?;
            }
            let mut requests =
                xhttp.requests_with_trusted(stream, remote_addr, self.trusted_x_forwarded_for());
            while let Some(request) = requests.recv_with_remote().await {
                let Some((stream, remote_addr)) = request else {
                    continue;
                };
                let inner = self.inner.clone();
                let dispatcher = dispatcher.clone();
                let sniffing = self.sniffing_request.clone();
                tokio::spawn(async move {
                    if let Some(sniffing) = sniffing {
                        let _ = inner
                            .serve_connection_with_sniffing(
                                stream,
                                remote_addr,
                                dispatcher,
                                sniffing,
                            )
                            .await;
                    } else {
                        let _ = inner
                            .serve_connection(stream, remote_addr, dispatcher)
                            .await;
                    }
                });
            }
            return Ok(());
        }
        let (stream, remote_addr) = self.accept_stream(stream, remote_addr, local_addr).await?;
        if let Some(sniffing) = &self.sniffing_request {
            self.inner
                .serve_connection_with_sniffing(stream, remote_addr, dispatcher, sniffing.clone())
                .await
        } else {
            self.inner
                .serve_connection(stream, remote_addr, dispatcher)
                .await
        }
    }
}

#[async_trait]
impl InboundHandler for StreamInboundHandler {
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        let mut options = self
            .socket_options
            .clone()
            .or_else(|| self.inner.socket_options());
        if self
            .inner
            .socket_options()
            .is_some_and(|o| o.receive_original_dest_address)
        {
            options
                .get_or_insert_with(Default::default)
                .receive_original_dest_address = true;
        }
        if self.accept_proxy_protocol
            || self
                .inner
                .socket_options()
                .is_some_and(|o| o.accept_proxy_protocol)
        {
            options
                .get_or_insert_with(Default::default)
                .accept_proxy_protocol = true;
        }
        options
    }
    fn slowdns_settings(&self) -> Option<crate::transport::internet::slowdns::server::Settings> {
        self.slowdns
            .clone()
            .or_else(|| self.inner.slowdns_settings())
    }
    fn masque_server(&self) -> Option<Arc<crate::proxy::masque::server::Server>> {
        self.inner.masque_server()
    }
    async fn start_with_dispatcher(
        &self,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<bool> {
        self.inner.start_with_dispatcher(dispatcher).await
    }
    fn hysteria_server(&self) -> Option<Arc<crate::proxy::hysteria::server::HysteriaServer>> {
        self.inner.hysteria_server()
    }
    async fn start_udp_stream_listener(
        &self,
        address: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(SocketAddr, tokio_util::sync::CancellationToken)>> {
        if self.kcp_config.is_none() && !self.xhttp_h3 {
            return self
                .inner
                .start_udp_stream_listener(address, dispatcher)
                .await;
        }
        let socket = Arc::new(
            crate::transport::internet::system_listener::SystemListener::listen_packet(
                address,
                self.socket_options.as_ref(),
            )
            .await?,
        );
        let bound = socket.local_addr()?;
        // Go kcp/splithttp hubs: FinalMask.ListenPacket below the
        // transport; replies go back through the same packet conn.
        let conn: crate::transport::internet::finalmask::BoxMaskPacketConn = match &self.finalmask {
            Some(finalmask) if finalmask.has_udp() => {
                finalmask.listen_packet(socket.clone(), bound).await?
            }
            _ => socket.clone(),
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        if let Some(kcp) = &self.kcp_config {
            let mut sessions = crate::transport::internet::kcp::server_sessions(conn, kcp.clone());
            let inner = self.inner.clone();
            let tls_server = self.tls_server.clone();
            let reality_server = self.reality_server.clone();
            let sniffing = self.sniffing_request.clone();
            let stop = cancel.clone();
            tokio::spawn(async move {
                loop {
                    let session = tokio::select! {
                        biased;
                        _ = stop.cancelled() => break,
                        session = sessions.recv() => session,
                    };
                    let Some((stream, remote)) = session else {
                        break;
                    };
                    let inner = inner.clone();
                    let dispatcher = dispatcher.clone();
                    let tls_server = tls_server.clone();
                    let reality_server = reality_server.clone();
                    let sniffing = sniffing.clone();
                    tokio::spawn(async move {
                        // Go kcp listener: TLS/REALITY above KCP.
                        let stream = if let Some(reality) = &reality_server {
                            match reality.accept(stream).await {
                                Ok(Some(stream)) => stream,
                                _ => return,
                            }
                        } else if let Some(tls) = &tls_server {
                            match tls.accept(stream).await {
                                Ok(stream) => stream,
                                Err(_) => return,
                            }
                        } else {
                            stream
                        };
                        if let Some(sniffing) = sniffing {
                            let _ = inner
                                .serve_connection_with_sniffing(
                                    stream, remote, dispatcher, sniffing,
                                )
                                .await;
                        } else {
                            let _ = inner.serve_connection(stream, remote, dispatcher).await;
                        }
                    });
                }
            });
            return Ok(Some((bound, cancel)));
        }
        // XHTTP HTTP/3: QUIC endpoint over the (masked) packet conn,
        // TLS ALPN h3 inside QUIC, sessions from the splithttp hub.
        let xhttp = self
            .splithttp_server
            .clone()
            .ok_or_else(|| Error::Config("xhttp h3 without splithttp server".into()))?;
        let tls = self
            .tls_server
            .clone()
            .ok_or_else(|| Error::Config("xhttp h3 requires tls".into()))?;
        let mut tls_config = tls.rustls_config().as_ref().clone();
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| Error::Protocol(format!("xhttp h3 quic tls: {e}")))?;
        // Go hub.go ListenXH quic.Config from quicParams
        // (windows/idle/maxIncomingStreams/congestion/GSO/
        // MTU discovery/disableStatelessReset).
        let params = crate::transport::internet::hysteria::congestion::utils::effective_params(
            self.quic_params.as_ref(),
        );
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server_config.transport_config(Arc::new(
            crate::transport::internet::splithttp::h3_conn::server_transport_config(&params)?,
        ));
        let mut endpoint_config = quinn::EndpointConfig::default();
        endpoint_config.disable_stateless_reset(params.disable_stateless_reset);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| Error::Protocol("no async runtime found".into()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config),
            crate::transport::internet::finalmask::quinn_socket(conn, bound),
            runtime,
        )?;
        let mut requests =
            xhttp.serve_h3_with_trusted(endpoint, bound, self.trusted_x_forwarded_for());
        let inner = self.inner.clone();
        let sniffing = self.sniffing_request.clone();
        let stop = cancel.clone();
        tokio::spawn(async move {
            loop {
                let request = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    request = requests.recv_with_remote() => request,
                };
                let Some(Some((stream, remote))) = request else {
                    if request.is_none() {
                        break;
                    }
                    continue;
                };
                let inner = inner.clone();
                let dispatcher = dispatcher.clone();
                let sniffing = sniffing.clone();
                tokio::spawn(async move {
                    if let Some(sniffing) = sniffing {
                        let _ = inner
                            .serve_connection_with_sniffing(stream, remote, dispatcher, sniffing)
                            .await;
                    } else {
                        let _ = inner.serve_connection(stream, remote, dispatcher).await;
                    }
                });
            }
        });
        Ok(Some((bound, cancel)))
    }
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        self.inner.user_manager()
    }
    fn supports_datagram(&self) -> bool {
        self.inner.supports_datagram()
    }
    fn finalmask(&self) -> Option<Arc<crate::transport::internet::finalmask::FinalMask>> {
        self.finalmask.clone().or_else(|| self.inner.finalmask())
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        if !self.inner.needs_destination_metadata() {
            return self
                .serve_connection_inner(stream, remote, local, dispatcher)
                .await;
        }
        let (stream, remote) = self.accept_stream(stream, remote, local).await?;
        self.inner
            .serve_connection_with_destination(stream, remote, local, original, dispatcher)
            .await
    }
    async fn serve_unix_connection(
        &self,
        stream: BoxStream,
        path: &str,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let source = SocketAddr::from(([0, 0, 0, 0], 0));
        let (stream, source) = self.accept_stream(stream, source, source).await?;
        if self.inner.needs_destination_metadata() {
            return self
                .inner
                .serve_unix_connection(stream, path, dispatcher)
                .await;
        }
        if let Some(sniffing) = &self.sniffing_request {
            self.inner
                .serve_connection_with_sniffing(stream, source, dispatcher, sniffing.clone())
                .await
        } else {
            self.inner
                .serve_connection(stream, source, dispatcher)
                .await
        }
    }
    fn needs_destination_metadata(&self) -> bool {
        self.inner.needs_destination_metadata()
    }
    fn supports_stream(&self) -> bool {
        self.inner.supports_stream()
    }
    fn supports_unix(&self) -> bool {
        self.inner.supports_unix()
    }
    async fn handle_datagram_with_destination(
        &self,
        packet: Vec<u8>,
        remote: SocketAddr,
        original: Option<crate::common::net::Destination>,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram_with_destination(packet, remote, original, socket, dispatcher)
            .await
    }
    async fn handle_datagram(
        &self,
        packet: Vec<u8>,
        remote_addr: SocketAddr,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram(packet, remote_addr, socket, dispatcher)
            .await
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        let (stream, remote_addr) = self
            .accept_stream(stream, remote_addr, SocketAddr::from(([0, 0, 0, 0], 0)))
            .await?;
        let mut res = self.inner.handle_connection(stream, remote_addr).await?;
        if res.session.sniffing_request.is_none() {
            res.session.sniffing_request = self.sniffing_request.clone();
        }
        Ok(res)
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve_connection_inner(
            stream,
            remote_addr,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            dispatcher,
        )
        .await
    }
    fn shutdown(&self) {
        self.inner.shutdown();
    }
    async fn start(&self) -> Result<()> {
        // Go tcp/grpc/splithttp hubs: DetectPostHandshakeRecordsLens
        // runs when the REALITY listener starts.
        if let Some(reality) = &self.reality_server {
            reality.detect_post_handshake_records();
        }
        self.inner.start().await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
}

pub struct InboundWorker {
    pub tag: String,
    pub listen: String,
    pub port: u16,
    pub running: AtomicBool,
    pub uplink_counter: Arc<Counter>,
    pub downlink_counter: Arc<Counter>,
}

impl InboundWorker {
    pub fn new(tag: impl Into<String>, listen: impl Into<String>, port: u16) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            running: AtomicBool::new(false),
            uplink_counter: Arc::new(Counter::new()),
            downlink_counter: Arc::new(Counter::new()),
        }
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
    pub fn start(&self) -> Result<()> {
        self.running.store(true, Ordering::Relaxed);
        Ok(())
    }
    pub fn close(&self) -> Result<()> {
        self.running.store(false, Ordering::Relaxed);
        Ok(())
    }
}
