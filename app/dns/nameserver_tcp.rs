use super::nameserver::{NameServer, QueryBatch};
use super::nameserver_doh::DohRoutingCtx;
use crate::common::errors::{Error, Result, log_error_inner, log_info};
use crate::common::net::{BoxStream, Destination};
use crate::common::protocol::SessionContext;
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[allow(unused_imports)]
use tokio::net::TcpStream;

pub struct TcpNameServer {
    pub server_addr: SocketAddr,
    pub timeout: Duration,
    tag: Option<String>,
    routing: Option<Arc<OnceLock<DohRoutingCtx>>>,
    client_ip: Option<IpAddr>,
    req_id: AtomicU32,
}

impl TcpNameServer {
    pub fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            timeout: Duration::from_secs(5),
            tag: None,
            routing: None,
            client_ip: None,
            req_id: AtomicU32::new(0),
        }
    }
    pub fn new_local_with_ecs(server_addr: SocketAddr, client_ip: Option<IpAddr>) -> Self {
        log_info(format!(
            "DNS: created Local TCP client initialized for tcp+local://{server_addr}"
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
        log_info(format!(
            "DNS: created TCP client initialized for tcp://{server_addr}"
        ));
        Self {
            server_addr,
            timeout: Duration::from_secs(5),
            tag,
            routing: Some(routing),
            client_ip,
            req_id: AtomicU32::new(0),
        }
    }
    pub fn with_timeout(server_addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            server_addr,
            timeout,
            tag: None,
            routing: None,
            client_ip: None,
            req_id: AtomicU32::new(0),
        }
    }
    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }
}

impl TcpNameServer {
    async fn query_qtype(
        &self,
        clean: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        tokio::time::timeout_at(batch.deadline, self.exchange(clean, qtype, batch))
            .await
            .map_err(|_| Error::Timeout)?
    }
    async fn exchange(
        &self,
        clean: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        let query = super::dnscommon::build_query(
            clean,
            qtype,
            self.req_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u16,
            self.client_ip,
            0,
        )
        .map_err(|error| {
            batch.log_once("build", || {
                log_error_inner(
                    &error,
                    format!(
                        "failed to build dns query for {}",
                        super::dnscommon::fqdn(clean)
                    ),
                )
            });
            error
        })?;
        let dial: Result<BoxStream> = async {
            if let Some(routing) = &self.routing {
                let dispatcher = routing
                    .get()
                    .ok_or_else(|| Error::Config("DNS dispatcher not initialized".into()))?
                    .dispatcher()?;
                let dest =
                    Destination::from_ip_port(self.server_addr.ip(), self.server_addr.port());
                let mut session = SessionContext::new(self.tag.as_deref().unwrap_or(""), dest);
                session.sniffed_protocol = Some("dns".into());
                session.skip_dns_resolve = true;
                Ok(dispatcher.dispatch_link(session))
            } else {
                pingora_timeout::timeout(
                    self.timeout,
                    crate::app::pingora_bridge::PingoraCoreConnector::dial_tcp(self.server_addr),
                )
                .await
                .map_err(|_| Error::Timeout)?
            }
        }
        .await;
        let mut stream: BoxStream = dial.map_err(|error| {
            log_error_inner(&error, "failed to dial namesever");
            error
        })?;
        pingora_timeout::timeout(self.timeout, async {
            stream
                .write_all(&(query.len() as u16).to_be_bytes())
                .await?;
            stream.write_all(&query).await
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| {
            log_error_inner(&error, "failed to send query");
            error
        })?;
        let mut resp_len_buf = [0u8; 2];
        pingora_timeout::timeout(self.timeout, stream.read_exact(&mut resp_len_buf))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|error| {
                log_error_inner(&error, "failed to read response length");
                error
            })?;
        let mut resp = vec![0u8; u16::from_be_bytes(resp_len_buf) as usize];
        pingora_timeout::timeout(self.timeout, stream.read_exact(&mut resp))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|error| {
                log_error_inner(&error, "failed to read response length");
                error
            })?;
        super::dnscommon::parse_response(&resp).map_err(|error| {
            log_error_inner(&error, "failed to parse DNS over TCP response");
            error
        })
    }
}

#[async_trait]
impl NameServer for TcpNameServer {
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
            log_info(format!(
                "{} querying DNS for: {}",
                self.name(),
                super::dnscommon::fqdn(domain)
            ))
        });
        self.query_qtype(domain.trim_end_matches('.'), qtype, batch)
            .await
    }
    fn name(&self) -> &str {
        "tcp"
    }
    fn routes_via_proxy(&self) -> bool {
        self.routing.is_some()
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
