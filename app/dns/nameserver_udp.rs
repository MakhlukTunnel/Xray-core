use super::nameserver::{NameServer, QueryBatch};
use super::nameserver_doh::DohRoutingCtx;
use crate::common::errors::{Error, Result, log_error, log_error_inner, log_info_fmt};
use crate::common::net::{Address, Destination};
use crate::common::protocol::SessionContext;
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
#[allow(unused_imports)]
use tokio::net::UdpSocket;

pub struct UdpNameServer {
    pub server_addr: SocketAddr,
    pub timeout: Duration,
    tag: Option<String>,
    routing: Option<Arc<OnceLock<DohRoutingCtx>>>,
    client_ip: Option<IpAddr>,
    state: Arc<UdpState>,
}

impl UdpNameServer {
    pub fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            timeout: Duration::from_secs(5),
            tag: None,
            routing: None,
            client_ip: None,
            state: Arc::new(UdpState::default()),
        }
    }
    pub fn new_local_with_ecs(server_addr: SocketAddr, client_ip: Option<IpAddr>) -> Self {
        log_info_fmt(format_args!(
            "DNS: created UDP client initialized for {server_addr}"
        ));
        let mut s = Self::new(server_addr);
        s.client_ip = client_ip;
        s
    }
    pub fn new_routed(
        server_addr: SocketAddr,
        tag: Option<String>,
        routing: Arc<OnceLock<DohRoutingCtx>>,
        client_ip: Option<IpAddr>,
    ) -> Self {
        log_info_fmt(format_args!(
            "DNS: created UDP client initialized for {server_addr}"
        ));
        Self {
            server_addr,
            timeout: Duration::from_secs(5),
            tag,
            routing: Some(routing),
            client_ip,
            state: Arc::new(UdpState::default()),
        }
    }
    pub fn with_timeout(server_addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            server_addr,
            timeout,
            tag: None,
            routing: None,
            client_ip: None,
            state: Arc::new(UdpState::default()),
        }
    }
    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }
}

impl UdpNameServer {
    async fn connection(&self) -> Result<Arc<UdpConnection>> {
        let mut slot = self.state.connection.lock().await;
        if self.state.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        if let Some(connection) = slot
            .as_ref()
            .filter(|connection| !connection.closed.is_cancelled())
        {
            return Ok(connection.clone());
        }
        let packets: BoxPacketConn = if let Some(routing) = &self.routing {
            let dispatcher = routing
                .get()
                .ok_or_else(|| Error::Config("DNS dispatcher not initialized".into()))?
                .dispatcher()?;
            let dest =
                Destination::udp(Address::ip(self.server_addr.ip()), self.server_addr.port());
            let session = SessionContext::new(self.tag.as_deref().unwrap_or(""), dest);
            dispatcher.connect_packet(session).await?
        } else {
            #[cfg(any(target_os = "windows", target_os = "android"))]
            let socket = {
                let iface = crate::proxy::tun::DEFAULT_OUTBOUND_INTERFACE.read().await;
                crate::proxy::tun::socket_helpers::new_udp_socket(
                    None,
                    iface.as_ref(),
                    Some(self.server_addr),
                )
                .await?
            };
            #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
            let socket = UdpSocket::bind(if self.server_addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            })
            .await?;
            socket.connect(self.server_addr).await?;
            Arc::new(ConnectedUdp::new(socket))
        };
        let connection = Arc::new(UdpConnection {
            packets,
            closed: CancellationToken::new(),
        });
        *slot = Some(connection.clone());
        tokio::spawn(self.state.clone().receive(connection.clone()));
        Ok(connection)
    }

    async fn query_qtype(&self, clean: &str, qtype: u16, batch: &QueryBatch) -> Result<IPRecord> {
        let id = self.state.next_id();
        let message = build_query(clean, qtype, id, self.client_ip, 0).inspect_err(|error| {
            batch.log_once("build", || {
                log_error_inner(
                    error,
                    format!(
                        "failed to build dns query for {}",
                        super::dnscommon::fqdn(clean)
                    ),
                )
            });
        })?;
        let operation = async {
            let connection = self.connection().await?;
            let (reply, receive) = oneshot::channel();
            self.state.add_pending(
                id,
                PendingRequest {
                    reply,
                    message: message.clone(),
                    expires: tokio::time::Instant::now() + Duration::from_secs(8),
                },
            );
            if let Err(error) = connection.packets.send(&message).await {
                self.state.pending.lock().unwrap().remove(&id);
                connection.close();
                return Err(error);
            }
            receive.await.map_err(|_| Error::Closed)?
        };
        tokio::select! {
            biased;
            _ = self.state.shutdown.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout_at(batch.deadline, operation) => result.map_err(|_| Error::Timeout)?,
        }
    }
}

impl Drop for UdpNameServer {
    fn drop(&mut self) {
        self.state.shutdown.cancel();
    }
}

#[async_trait]
impl NameServer for UdpNameServer {
    async fn query_record(&self, domain: &str, qtype: u16) -> Result<super::dnscommon::IPRecord> {
        let batch = QueryBatch::new(tokio::time::Instant::now() + self.timeout);
        self.query_batch_record(domain, qtype, &batch).await
    }
    async fn query_batch_record(
        &self,
        domain: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        batch.log_once("querying", || {
            log_info_fmt(format_args!(
                "{} querying DNS for: {}",
                self.name(),
                super::dnscommon::fqdn(domain)
            ))
        });
        self.query_qtype(domain.trim_end_matches('.'), qtype, batch)
            .await
    }
    fn name(&self) -> &str {
        "udp"
    }
    fn routes_via_proxy(&self) -> bool {
        self.routing.is_some()
    }
    fn shutdown(&self) {
        self.state.shutdown.cancel();
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_ip_with_opt(domain, true, false)
            .await
            .map(|(ips, _)| ips)
    }
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let clean = domain.trim_end_matches('.');
        let batch = QueryBatch::new(tokio::time::Instant::now() + self.timeout);
        let family = async |enabled: bool, qtype| {
            if enabled {
                Some(
                    self.query_batch_record(clean, qtype, &batch)
                        .await
                        .and_then(|record| record.into_result()),
                )
            } else {
                None
            }
        };
        let (v4, v6) = tokio::join!(family(ipv4, 1), family(ipv6, 28));
        let (mut ips, mut ttl, mut last_err) = (Vec::new(), u32::MAX, None);
        for result in [v4, v6].into_iter().flatten() {
            match result {
                Ok((addresses, time)) => {
                    ips.extend(addresses);
                    ttl = ttl.min(time);
                }
                Err(error) => last_err = Some(error),
            }
        }
        if !ips.is_empty() {
            Ok((ips, if ttl == u32::MAX { 60 } else { ttl }))
        } else {
            Err(last_err.unwrap_or_else(|| Error::NotFound(format!("No IP found for {}", clean))))
        }
    }
}
use super::dnscommon::{IPRecord, build_query, parse_response, retry_with_edns};
use crate::common::net::{BoxPacketConn, ConnectedUdp};
use std::collections::HashMap;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio_util::sync::CancellationToken;

struct PendingRequest {
    reply: oneshot::Sender<Result<IPRecord>>,
    message: Vec<u8>,
    expires: tokio::time::Instant,
}

struct UdpConnection {
    packets: BoxPacketConn,
    closed: CancellationToken,
}

impl UdpConnection {
    fn close(&self) {
        self.closed.cancel();
        self.packets.close();
    }
}

#[derive(Default)]
struct UdpState {
    next_id: AtomicU32,
    pending: Mutex<HashMap<u16, PendingRequest>>,
    connection: AsyncMutex<Option<Arc<UdpConnection>>>,
    shutdown: CancellationToken,
    cleanup_running: AtomicBool,
}

impl UdpState {
    fn add_pending(self: &Arc<Self>, id: u16, request: PendingRequest) {
        let mut pending = self.pending.lock().unwrap();
        pending.insert(id, request);
        if self.cleanup_running.swap(true, Ordering::SeqCst) {
            return;
        }
        drop(pending);
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = state.shutdown.cancelled() => {
                        state.pending.lock().unwrap().clear();
                        state.cleanup_running.store(false, Ordering::SeqCst);
                        return;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {},
                }
                let now = tokio::time::Instant::now();
                let mut pending = state.pending.lock().unwrap();
                pending.retain(|_, request| request.expires >= now);
                if pending.is_empty() {
                    state.cleanup_running.store(false, Ordering::SeqCst);
                    return;
                }
            }
        });
    }
    fn next_id(&self) -> u16 {
        self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u16
    }

    async fn receive(self: Arc<Self>, connection: Arc<UdpConnection>) {
        // transport/internet/udp/dispatcher.go retires an idle ray one minute
        // after the last received payload. RequestsCleanup runs every minute.
        let mut idle = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let payload = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => break,
                _ = connection.closed.cancelled() => break,
                _ = tokio::time::sleep_until(idle) => break,
                payload = connection.packets.recv() => match payload { Ok(payload) => payload, Err(_) => break },
            };
            idle = tokio::time::Instant::now() + Duration::from_secs(60);
            let record = match parse_response(&payload) {
                Ok(record) => record,
                Err(error) => {
                    log_error_inner(&error, "udp fail to parse responded DNS udp");
                    continue;
                }
            };
            let Some(mut request) = self.pending.lock().unwrap().remove(&record.req_id) else {
                log_error("udp cannot find the pending request");
                continue;
            };
            if record.truncated && request.message[10..12] == [0, 0] {
                let id = self.next_id();
                if let Err(error) = retry_with_edns(&mut request.message, id) {
                    let _ = request.reply.send(Err(error));
                    continue;
                }
                request.expires = tokio::time::Instant::now() + Duration::from_secs(8);
                let message = request.message.clone();
                self.add_pending(id, request);
                let result = tokio::select! {
                    biased;
                    _ = self.shutdown.cancelled() => break,
                    _ = connection.closed.cancelled() => break,
                    result = connection.packets.send(&message) => result,
                };
                if result.is_err() {
                    break;
                }
            } else {
                let _ = request.reply.send(Ok(record));
            }
        }
        connection.close();
        if self.shutdown.is_cancelled() {
            self.pending.lock().unwrap().clear();
        }
    }
}

#[cfg(test)]
mod request_cleanup_test {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn expired_requests_are_cleaned_even_after_the_ray_has_retired() {
        let state = Arc::new(UdpState::default());
        let (reply, mut receiver) = oneshot::channel();
        state.add_pending(
            1,
            PendingRequest {
                reply,
                message: build_query("test.invalid", 1, 1, None, 0).unwrap(),
                expires: tokio::time::Instant::now() + Duration::from_secs(8),
            },
        );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert!(state.pending.lock().unwrap().is_empty());
        assert!(!state.cleanup_running.load(Ordering::SeqCst));
        assert!(matches!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        let (reply, _receiver) = oneshot::channel();
        state.add_pending(
            2,
            PendingRequest {
                reply,
                message: build_query("test.invalid", 1, 2, None, 0).unwrap(),
                expires: tokio::time::Instant::now() + Duration::from_secs(8),
            },
        );
        assert!(state.cleanup_running.load(Ordering::SeqCst));
        state.shutdown.cancel();
        tokio::task::yield_now().await;
        assert!(state.pending.lock().unwrap().is_empty());
    }
}
