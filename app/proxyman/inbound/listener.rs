//! Runtime listener ownership for dynamically managed inbound handlers.
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use crate::features::inbound::{InboundHandler, InboundResult};
use async_trait::async_trait;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::task::JoinHandle;

fn accepted_tcp(stream: tokio::net::TcpStream) -> BoxStream {
    #[cfg(target_os = "linux")]
    if crate::proxy::freedom::freedom::use_splice() {
        // Keep a typed socket for downlink splice after protocol negotiation.
        return Box::pin(stream);
    }
    Box::pin(stream)
}

/// Bytes read past the PROXY header, replayed before the stream.
struct PrefixStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Go system_listener proxyproto REQUIRE wrapper: outermost
/// layer, below finalmask/TLS. The header source becomes the
/// connection remote address; a missing/invalid header fails.
async fn accept_proxy_protocol(
    stream: BoxStream,
    remote: SocketAddr,
    local: SocketAddr,
) -> Result<(BoxStream, SocketAddr, SocketAddr)> {
    let mut conn = crate::transport::internet::finalmask::proxyprotocol::ProxyConn::new(
        stream,
        Some(local),
        Some(remote),
    );
    conn.proxy_header().await?;
    let remote = conn.remote_addr().unwrap_or(remote);
    let local = conn.local_addr().unwrap_or(local);
    let (stream, leftover) = conn.into_ready_parts().ok_or(Error::Closed)?;
    let stream: BoxStream = if leftover.is_empty() {
        stream
    } else {
        Box::pin(PrefixStream {
            prefix: leftover,
            pos: 0,
            inner: stream,
        })
    };
    Ok((stream, remote, local))
}

/// Go worker `connection ends` fires only when the inbound
/// Process returns an error; an outbound connect failure is
/// already logged by the outbound handler and closes the link
/// without failing Process.
fn log_connection_ends(error: Error) {
    if matches!(error, Error::Closed) {
        return;
    }
    let text = error.to_string();
    if text.contains("failed to open connection to") {
        return;
    }
    crate::common::errors::log_info_inner(error, "connection ends");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenEndpoint {
    Socket(SocketAddr),
    Group(Vec<SocketAddr>),
    Unix(String),
}

/// Preserve worker order and repeated ports. Descending ranges have no workers.
pub(crate) fn listen_addresses(
    ip: std::net::IpAddr,
    ports: &crate::core::wire::common::net::PortList,
) -> Result<Vec<SocketAddr>> {
    let mut addresses = Vec::new();
    for range in &ports.range {
        if range.to > u16::MAX as u32 || range.from > u16::MAX as u32 {
            return Err(Error::Config("invalid inbound port range".into()));
        }
        addresses.extend((range.from..=range.to).map(|port| SocketAddr::new(ip, port as u16)));
    }
    Ok(addresses)
}

struct ListenerTask {
    address: Option<SocketAddr>,
    unix_path: Option<String>,
    task: JoinHandle<()>,
    cancel: Option<tokio_util::sync::CancellationToken>,
}

pub struct ListeningInbound {
    endpoint: ListenEndpoint,
    inner: Arc<dyn InboundHandler>,
    dispatcher: Arc<DefaultDispatcher>,
    listener: Mutex<Option<ListenerTask>>,
}

impl ListeningInbound {
    pub fn new(
        address: SocketAddr,
        inner: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Self {
        Self::new_endpoint(ListenEndpoint::Socket(address), inner, dispatcher)
    }

    pub fn new_unix(
        path: impl Into<String>,
        inner: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Self {
        Self::new_endpoint(ListenEndpoint::Unix(path.into()), inner, dispatcher)
    }

    pub fn new_endpoint(
        endpoint: ListenEndpoint,
        inner: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Self {
        // Keep the same counter handles for the stream and any UDP association
        // derived from it. A separate listener can share the root dispatcher.
        let mut dispatcher = dispatcher;
        if let Some(stats) = dispatcher.system_counters() {
            let counters = stats.inbound(inner.tag());
            if counters.uplink.is_some() || counters.downlink.is_some() {
                let mut scoped = (*dispatcher).clone();
                scoped.inbound_counters = counters;
                dispatcher = Arc::new(scoped);
            }
        }
        Self {
            endpoint,
            inner,
            dispatcher,
            listener: Mutex::new(None),
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|listener| listener.address)
    }

    pub fn endpoint(&self) -> &ListenEndpoint {
        &self.endpoint
    }

    async fn bind_listener(&self) -> Result<()> {
        if let ListenEndpoint::Unix(path) = &self.endpoint {
            return self.bind_unix_listener(path).await;
        }
        let address = match &self.endpoint {
            ListenEndpoint::Socket(address) => *address,
            ListenEndpoint::Unix(_) => unreachable!(),
            ListenEndpoint::Group(_) => {
                return Err(Error::Config("port lists require a listener group".into()));
            }
        };
        crate::common::errors::log_debug_fmt(format_args!(
            "creating stream worker on {}:{}",
            address.ip(),
            address.port()
        ));
        if let Some(server) = self.inner.masque_server() {
            let dispatcher = Arc::new(self.dispatcher.with_inbound_local(address));
            let bound = server.start_listening(address, dispatcher).await?;
            let cancel = tokio_util::sync::CancellationToken::new();
            let stop = cancel.clone();
            let task = tokio::spawn(async move {
                stop.cancelled().await;
                server.close().await;
            });
            *self.listener.lock().unwrap() = Some(ListenerTask {
                address: Some(bound),
                unix_path: None,
                task,
                cancel: Some(cancel),
            });
            return Ok(());
        }
        if let Some(server) = self.inner.hysteria_server() {
            let dispatcher = Arc::new(self.dispatcher.with_inbound_local(address));
            let bound = server.start_listening(address, dispatcher).await?;
            let cancel = tokio_util::sync::CancellationToken::new();
            let stop = cancel.clone();
            let task = tokio::spawn(async move {
                stop.cancelled().await;
                server.close().await;
            });
            *self.listener.lock().unwrap() = Some(ListenerTask {
                address: Some(bound),
                unix_path: None,
                task,
                cancel: Some(cancel),
            });
            return Ok(());
        }
        if let Some((bound, cancel)) = self
            .inner
            .start_udp_stream_listener(
                address,
                Arc::new(self.dispatcher.with_inbound_local(address)),
            )
            .await?
        {
            let stop = cancel.clone();
            let task = tokio::spawn(async move {
                stop.cancelled().await;
            });
            *self.listener.lock().unwrap() = Some(ListenerTask {
                address: Some(bound),
                unix_path: None,
                task,
                cancel: Some(cancel),
            });
            return Ok(());
        }
        if let Some(settings) = self.inner.slowdns_settings() {
            let mut listener =
                crate::transport::internet::slowdns::server::Listener::bind(address, settings)
                    .await?;
            let address = listener.local_addr();
            let (handler, dispatcher) = (self.inner.clone(), self.dispatcher.clone());
            let counters = dispatcher.inbound_counters.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            let stop = cancel.clone();
            let task = tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _=stop.cancelled()=>break,
                        result=listener.accept()=>{
                            let stream=match result {Ok(stream)=>stream,Err(error)=>{crate::common::errors::log_warning_inner(error, "SlowDNS accept");break}};
                            let (handler,dispatcher)=(handler.clone(),dispatcher.clone());
                            // Online map / source IP shows the resolver that
                            // carried the queries, not the original client.
                            let remote=SocketAddr::new(stream.resolver_ip.unwrap_or(std::net::IpAddr::from([0,0,0,0])),0);
                            let stream = counters.wrap_inbound(Box::pin(stream));
                            connections.spawn(crate::common::ctx::scope_session_id(crate::common::session::new_id(), async move {
                                let dispatcher=Arc::new(dispatcher.with_inbound_local(address));
                                if let Err(error)=handler.serve_connection(stream,remote,dispatcher).await {
                                    log_connection_ends(error);
                                }
                            }));
                        },
                        _=connections.join_next(), if !connections.is_empty()=>{},
                    }
                }
                let _ = listener.close().await;
                connections.abort_all();
                while connections.join_next().await.is_some() {}
            });
            *self.listener.lock().unwrap() = Some(ListenerTask {
                address: Some(address),
                unix_path: None,
                task,
                cancel: Some(cancel),
            });
            return Ok(());
        }
        let socket_options = self.inner.socket_options();
        let listener = if self.inner.supports_stream() {
            Some(
                crate::transport::internet::system_listener::SystemListener::bind_tcp_socket(
                    address,
                    socket_options.as_ref(),
                )
                .map_err(|error| {
                    error
                        .context(format!(
                            "transport/internet/tcp: failed to listen tcp on {address}"
                        ))
                        .context(format!(
                            "transport/internet: failed to listen on address: {address}"
                        ))
                        .context(format!(
                            "app/proxyman/inbound: failed to listen TCP on {}",
                            address.port()
                        ))
                })?,
            )
        } else {
            None
        };
        let address = match &listener {
            Some(listener) => listener.local_addr()?,
            None => address,
        };
        if listener.is_some() {
            // Go transport/internet/tcp hub: listening tcp on ip:port
            crate::common::log::record(&crate::common::log::GeneralMessage::new(
                crate::common::log::Severity::Info,
                format!(
                    "transport/internet/tcp: listening tcp on {}:{}",
                    address.ip(),
                    address.port()
                ),
            ));
        }
        let accept_proxy = socket_options
            .as_ref()
            .is_some_and(|options| options.accept_proxy_protocol);
        if accept_proxy && listener.is_some() {
            // Go hub Listen: LogWarning "accepting PROXY protocol".
            crate::common::errors::log_warning("accepting PROXY protocol");
        }
        let packet_enabled = self.inner.supports_datagram();
        let udp_socket = if packet_enabled {
            Some(Arc::new(
                crate::transport::internet::system_listener::SystemListener::listen_packet(
                    address,
                    socket_options.as_ref(),
                )
                .await?,
            ))
        } else {
            None
        };
        let address = match &udp_socket {
            Some(socket) => socket.local_addr()?,
            None => address,
        };
        // Go hub ListenPacket wraps the UDP socket with the finalmask
        // manager; replies go back through the same packet conn.
        let mask_conn = match (&udp_socket, self.inner.finalmask()) {
            (Some(socket), Some(finalmask)) if finalmask.has_udp() => {
                Some(finalmask.listen_packet(socket.clone(), address).await?)
            }
            _ => None,
        };
        let (handler, dispatcher) = (self.inner.clone(), self.dispatcher.clone());
        let counters = dispatcher.inbound_counters.clone();
        let task = tokio::spawn(async move {
            if let Some(socket) = udp_socket {
                let reply_socket: Arc<dyn crate::common::net::DatagramSocket> = match &mask_conn {
                    Some(conn) => Arc::new(
                        crate::transport::internet::finalmask::MaskDatagramSocket(conn.clone()),
                    ),
                    None => socket.clone(),
                };
                let packet_dispatcher = Arc::new(dispatcher.with_inbound_local(address));
                // Go udpWorker: one session ID per source connection,
                // dropped after 2 minutes idle (checker interval 1m).
                let mut udp_sessions: std::collections::HashMap<
                    SocketAddr,
                    (u32, std::time::Instant),
                > = std::collections::HashMap::new();
                let mut udp_sessions_swept = std::time::Instant::now();
                let mut packet = vec![0u8; 8192];
                let mut control = vec![0u8; 256];
                loop {
                    tokio::select! {
                        accepted = async { listener.as_ref().unwrap().accept().await }, if listener.is_some() => {
                            let (stream, remote) = match accepted {
                                Ok(connection) => connection,
                                Err(error) => { crate::common::errors::log_warning_inner(error, format!("[{}] accept failed", handler.tag())); continue; }
                            };
                            let local=stream.local_addr().unwrap_or(address);
                    let original=original_tcp_destination(&stream,socket_options.as_ref());
                    let _ = stream.set_nodelay(true);
                            crate::transport::internet::sockopt_linux::apply_accepted_socket_options(&stream, socket_options.as_ref());
                            let (handler, dispatcher) = (handler.clone(), Arc::new(dispatcher.with_inbound_local(local).with_inbound_gateway(address)));
                            let counters = counters.clone();
                            tokio::spawn(crate::common::ctx::scope_session_id(crate::common::session::new_id(), async move {
                                let stream = accepted_tcp(stream);
                                let (stream, remote, local) = if accept_proxy {
                                    match accept_proxy_protocol(stream, remote, local).await {
                                        Ok(parts) => parts,
                                        Err(error) => { log_connection_ends(error); return; }
                                    }
                                } else {
                                    (stream, remote, local)
                                };
                                match handler.serve_connection_with_destination(counters.wrap_inbound(stream), remote, local, original, dispatcher).await {
                                    Ok(()) | Err(Error::Closed) => {}
                                    Err(error) => log_connection_ends(error),
                                }
                            }));
                        }
                        received = async {
                            match &mask_conn {
                                Some(conn) => {
                                    conn.recv_from(&mut packet).await
                                        .map(|(size, remote)| (size, remote, None))
                                        .map_err(|e| std::io::Error::other(e.to_string()))
                                }
                                None => read_datagram(&socket, &mut packet, &mut control).await,
                            }
                        } => {
                            let (size, remote, original) = match received { Ok(value) => value, Err(error) => { crate::common::errors::log_warning_inner(error, format!("[{}] UDP receive failed", handler.tag())); break; } };
                            if size == 0 { continue; }
                            // Headroom lets handlers that append a
                            // small trailer (dns-router EDNS stamp)
                            // avoid a reallocating copy per packet.
                            let mut payload = Vec::with_capacity(size + 32);
                            payload.extend_from_slice(&packet[..size]);
                            let now = std::time::Instant::now();
                            // Sweep idle sessions at most once a
                            // second; retaining on every packet is
                            // O(sessions) per packet and dominates
                            // CPU for packet inbounds like
                            // dns-router under resolver fan-in.
                            if now.duration_since(udp_sessions_swept).as_secs() >= 1 {
                                udp_sessions_swept = now;
                                udp_sessions.retain(|_, (_, seen)| now.duration_since(*seen).as_secs() <= 120);
                            }
                            let session_id = udp_sessions.entry(remote).or_insert_with(|| (crate::common::session::new_id(), now));
                            session_id.1 = now;
                            let session_id = session_id.0;
                            // Handlers enqueue packets without waiting for
                            // outbound dialing. Preserve receive order so the
                            // first authenticated packet owns the source ray.
                            let result = crate::common::ctx::scope_session_id(session_id, handler.handle_datagram_with_destination(payload, remote, original, reply_socket.clone(), packet_dispatcher.clone())).await;
                            if let Err(error) = result
                                && !matches!(error, Error::Closed) { log_connection_ends(error); }
                        }
                    }
                }
            } else if let Some(listener) = listener {
                loop {
                    let (stream, remote) = match listener.accept().await {
                        Ok(connection) => connection,
                        Err(error) => {
                            crate::common::errors::log_warning_inner(
                                error,
                                format!("[{}] accept failed", handler.tag()),
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let local = stream.local_addr().unwrap_or(address);
                    let original = original_tcp_destination(&stream, socket_options.as_ref());
                    let _ = stream.set_nodelay(true);
                    crate::transport::internet::sockopt_linux::apply_accepted_socket_options(
                        &stream,
                        socket_options.as_ref(),
                    );
                    let (handler, dispatcher) = (
                        handler.clone(),
                        Arc::new(
                            dispatcher
                                .with_inbound_local(local)
                                .with_inbound_gateway(address),
                        ),
                    );
                    let counters = counters.clone();
                    tokio::spawn(crate::common::ctx::scope_session_id(
                        crate::common::session::new_id(),
                        async move {
                            let stream = accepted_tcp(stream);
                            let (stream, remote, local) = if accept_proxy {
                                match accept_proxy_protocol(stream, remote, local).await {
                                    Ok(parts) => parts,
                                    Err(error) => {
                                        log_connection_ends(error);
                                        return;
                                    }
                                }
                            } else {
                                (stream, remote, local)
                            };
                            match handler
                                .serve_connection_with_destination(
                                    counters.wrap_inbound(stream),
                                    remote,
                                    local,
                                    original,
                                    dispatcher,
                                )
                                .await
                            {
                                Ok(()) | Err(Error::Closed) => {}
                                Err(error) => log_connection_ends(error),
                            }
                        },
                    ));
                }
            }
        });
        *self.listener.lock().unwrap() = Some(ListenerTask {
            address: Some(address),
            unix_path: None,
            task,
            cancel: None,
        });
        Ok(())
    }

    #[cfg(unix)]
    async fn bind_unix_listener(&self, path: &str) -> Result<()> {
        if self.inner.slowdns_settings().is_some() {
            return Err(Error::Unsupported(
                "SlowDNS cannot use a Unix-domain inbound listener".into(),
            ));
        }
        if !self.inner.supports_unix() {
            return Err(Error::Unsupported(
                "inbound protocol does not support Unix-domain listeners".into(),
            ));
        }
        let listener =
            crate::transport::internet::system_listener::SystemListener::bind_unix(path)?;
        let path_for_task = path.to_owned();
        let accept_proxy = self
            .inner
            .socket_options()
            .is_some_and(|options| options.accept_proxy_protocol);
        if accept_proxy {
            crate::common::errors::log_warning("accepting PROXY protocol");
        }
        let (handler, dispatcher) = (self.inner.clone(), self.dispatcher.clone());
        let counters = dispatcher.inbound_counters.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        crate::common::errors::log_warning_inner(
                            error,
                            format!("[{}] Unix accept failed", handler.tag()),
                        );
                        break;
                    }
                };
                let (handler, dispatcher) = (handler.clone(), dispatcher.clone());
                let path = path_for_task.clone();
                let counters = counters.clone();
                tokio::spawn(crate::common::ctx::scope_session_id(
                    crate::common::session::new_id(),
                    async move {
                        let stream: BoxStream = Box::pin(stream);
                        let stream = if accept_proxy {
                            let zero = SocketAddr::from(([0, 0, 0, 0], 0));
                            match accept_proxy_protocol(stream, zero, zero).await {
                                Ok((stream, _, _)) => stream,
                                Err(error) => {
                                    log_connection_ends(error);
                                    return;
                                }
                            }
                        } else {
                            stream
                        };
                        match handler
                            .serve_unix_connection(counters.wrap_inbound(stream), &path, dispatcher)
                            .await
                        {
                            Ok(()) | Err(Error::Closed) => {}
                            Err(error) => log_connection_ends(error),
                        }
                    },
                ));
            }
            // UnixListener does not unlink pathname sockets on drop. Keep the
            // cleanup in the task so both close() and cancellation release it.
            if !path_for_task.starts_with('@') {
                let _ = std::fs::remove_file(&path_for_task);
            }
        });
        *self.listener.lock().unwrap() = Some(ListenerTask {
            address: None,
            unix_path: Some(path.to_owned()),
            task,
            cancel: None,
        });
        Ok(())
    }

    #[cfg(not(unix))]
    async fn bind_unix_listener(&self, _path: &str) -> Result<()> {
        Err(Error::Unsupported(
            "Unix inbound listeners are unavailable on this platform".into(),
        ))
    }

    fn take_task(&self) -> Option<ListenerTask> {
        self.listener.lock().unwrap().take()
    }

    fn cleanup_unix_path(task: &ListenerTask) {
        if let Some(path) = &task.unix_path
            && !path.starts_with('@')
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for ListeningInbound {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.get_mut().unwrap().take() {
            Self::cleanup_unix_path(&listener);
            if let Some(cancel) = &listener.cancel {
                cancel.cancel();
            } else {
                listener.task.abort();
            }
        }
    }
}

#[async_trait]
impl InboundHandler for ListeningInbound {
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        self.inner.socket_options()
    }
    fn slowdns_settings(&self) -> Option<crate::transport::internet::slowdns::server::Settings> {
        self.inner.slowdns_settings()
    }
    fn masque_server(&self) -> Option<Arc<crate::proxy::masque::server::Server>> {
        self.inner.masque_server()
    }
    fn hysteria_server(&self) -> Option<Arc<crate::proxy::hysteria::server::HysteriaServer>> {
        self.inner.hysteria_server()
    }
    async fn start_with_dispatcher(&self, dispatcher: Arc<DefaultDispatcher>) -> Result<bool> {
        self.inner.start_with_dispatcher(dispatcher).await
    }
    async fn start_udp_stream_listener(
        &self,
        address: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(SocketAddr, tokio_util::sync::CancellationToken)>> {
        self.inner
            .start_udp_stream_listener(address, dispatcher)
            .await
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
    fn finalmask(
        &self,
    ) -> Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>> {
        self.inner.finalmask()
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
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
        self.inner
            .serve_unix_connection(stream, path, dispatcher)
            .await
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
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram(packet, remote_addr, socket, dispatcher)
            .await
    }
    fn receiver_settings(&self) -> Option<Vec<u8>> {
        self.inner.receiver_settings()
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.inner.proxy_settings()
    }

    async fn start(&self) -> Result<()> {
        // Manager serializes start/close/add/remove. Bind once and keep the same
        // socket for accept, including when the OS chooses an ephemeral port.
        if self
            .listener
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|listener| !listener.task.is_finished())
        {
            return Ok(());
        }
        self.inner.start().await?;
        self.bind_listener().await
    }

    async fn close(&self) -> Result<()> {
        if let Some(listener) = self.take_task() {
            Self::cleanup_unix_path(&listener);
            if let Some(cancel) = &listener.cancel {
                cancel.cancel();
            } else {
                listener.task.abort();
            }
            // Await cancellation so the port is released before API success.
            let _ = listener.task.await;
        }
        self.inner.shutdown();
        self.inner.close().await
    }

    fn shutdown(&self) {
        if let Some(listener) = self.take_task() {
            Self::cleanup_unix_path(&listener);
            if let Some(cancel) = &listener.cancel {
                cancel.cancel();
            } else {
                listener.task.abort();
            }
        }
        self.inner.shutdown();
    }

    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<InboundResult> {
        self.inner.handle_connection(stream, remote).await
    }

    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_connection(stream, remote, dispatcher)
            .await
    }
}

/// One handler may own all ports from an Xray ReceiverConfig port list.
pub struct ListeningGroup {
    inner: Arc<dyn InboundHandler>,
    listeners: Vec<ListeningInbound>,
    dispatcher: Arc<DefaultDispatcher>,
}
impl ListeningGroup {
    pub fn new(
        addresses: Vec<SocketAddr>,
        inner: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Self {
        Self {
            listeners: addresses
                .into_iter()
                .map(|address| ListeningInbound::new(address, inner.clone(), dispatcher.clone()))
                .collect(),
            inner,
            dispatcher,
        }
    }
}
#[async_trait]
impl InboundHandler for ListeningGroup {
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        self.inner.socket_options()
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
    fn finalmask(
        &self,
    ) -> Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>> {
        self.inner.finalmask()
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_connection_with_destination(stream, remote, local, original, dispatcher)
            .await
    }
    fn needs_destination_metadata(&self) -> bool {
        self.inner.needs_destination_metadata()
    }
    fn supports_stream(&self) -> bool {
        self.inner.supports_stream()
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
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram(packet, remote_addr, socket, dispatcher)
            .await
    }
    fn receiver_settings(&self) -> Option<Vec<u8>> {
        self.inner.receiver_settings()
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.inner.proxy_settings()
    }
    async fn start_with_dispatcher(&self, dispatcher: Arc<DefaultDispatcher>) -> Result<bool> {
        self.inner.start_with_dispatcher(dispatcher).await
    }
    async fn start(&self) -> Result<()> {
        // Device inbounds (TUN) have no listening socket; the
        // handler starts its device with this dispatcher.
        self.inner
            .start_with_dispatcher(self.dispatcher.clone())
            .await?;
        self.inner.start().await?;
        for listener in &self.listeners {
            if listener.local_addr().is_some() {
                continue;
            }
            if matches!(&listener.endpoint,ListenEndpoint::Socket(addr) if addr.port()==0)
                && self.inner.supports_stream()
            {
                return Err(Error::Message(
                    "transport/internet: port 0 is not allowed for listening on TCP".into(),
                )
                .context("app/proxyman/inbound: failed to listen TCP on 0"));
            }
            listener.bind_listener().await?;
        }
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        let mut first_error = None;
        for listener in &self.listeners {
            if let Some(task) = listener.take_task() {
                ListeningInbound::cleanup_unix_path(&task);
                if let Some(cancel) = &task.cancel {
                    cancel.cancel();
                } else {
                    task.task.abort();
                }
                let _ = task.task.await;
            }
        }
        self.inner.shutdown();
        if let Err(error) = self.inner.close().await {
            first_error = Some(error);
        }
        first_error.map_or(Ok(()), Err)
    }
    fn shutdown(&self) {
        for listener in &self.listeners {
            if let Some(task) = listener.take_task() {
                ListeningInbound::cleanup_unix_path(&task);
                if let Some(cancel) = &task.cancel {
                    cancel.cancel();
                } else {
                    task.task.abort();
                }
            }
        }
        self.inner.shutdown();
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<InboundResult> {
        self.inner.handle_connection(stream, remote).await
    }

    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_connection(stream, remote, dispatcher)
            .await
    }
}

async fn read_datagram(
    socket: &tokio::net::UdpSocket,
    payload: &mut [u8],
    control: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<crate::common::net::Destination>)> {
    #[cfg(target_os = "linux")]
    {
        use crate::transport::internet::udp::hub_linux;
        let (size, noob, _, remote) = hub_linux::read_udp_msg(socket, payload, control).await?;
        let remote = remote.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "missing UDP source")
        })?;
        Ok((
            size,
            remote,
            hub_linux::retrieve_original_dest(&control[..noob]),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = control;
        let (size, remote) = socket.recv_from(payload).await?;
        Ok((size, remote, None))
    }
}

fn original_tcp_destination(
    stream: &tokio::net::TcpStream,
    opts: Option<&crate::transport::internet::SocketOptions>,
) -> Option<crate::common::net::Destination> {
    #[cfg(target_os = "linux")]
    if opts.is_some_and(|o| o.receive_original_dest_address) {
        let ipv6 = stream.peer_addr().ok()?.is_ipv6();
        return socket2::SockRef::from(stream)
            .original_destination(ipv6)
            .ok()?
            .as_socket()
            .map(|a| crate::common::net::Destination::tcp(a.ip().into(), a.port()));
    }
    let _ = (stream, opts);
    None
}
