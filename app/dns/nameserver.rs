use crate::common::errors::Result;
use async_trait::async_trait;
use std::net::IpAddr;

use tokio::time::Instant;

/// One DNS fetch can issue both A and AAAA. They share the caller's deadline
/// and the EDNS option block generated for that fetch.
pub struct QueryBatch {
    pub deadline: Instant,
    pub(super) doh_padding: std::sync::OnceLock<usize>,
    logged: std::sync::Mutex<std::collections::HashSet<&'static str>>,
}

impl QueryBatch {
    pub fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            doh_padding: Default::default(),
            logged: Default::default(),
        }
    }
    /// Go sendQuery logs once per domain, while Rust fetches A and AAAA
    /// as separate batch records; emit each keyed line only once.
    pub(super) fn log_once(&self, key: &'static str, log: impl FnOnce()) {
        let first = self.logged.lock().unwrap().insert(key);
        if first {
            log();
        }
    }
}

#[async_trait]
pub trait NameServer: Send + Sync {
    fn uses_system_resolver(&self) -> bool {
        false
    }
    fn name(&self) -> &str;
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>>;
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        _ipv4: bool,
        _ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        self.query_ip(domain).await.map(|ips| (ips, 300))
    }
    async fn query_ip_until(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        deadline: Instant,
    ) -> Result<(Vec<IpAddr>, u32)> {
        tokio::time::timeout_at(deadline, self.query_ip_with_opt(domain, ipv4, ipv6))
            .await
            .map_err(|_| crate::common::errors::Error::Timeout)?
    }
    async fn query_batch_record(
        &self,
        domain: &str,
        qtype: u16,
        _batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        self.query_record(domain, qtype).await
    }
    async fn query_record(&self, domain: &str, qtype: u16) -> Result<super::dnscommon::IPRecord> {
        let (ips, ttl) = self
            .query_ip_with_opt(domain, qtype == 1, qtype == 28)
            .await?;
        Ok(super::dnscommon::IPRecord::new(
            0,
            ips,
            std::time::Duration::from_secs(ttl.into()),
            0,
        ))
    }
    fn cached_ips(&self, _domain: &str, _ipv4: bool, _ipv6: bool) -> Option<Vec<IpAddr>> {
        None
    }
    fn is_disable_cache(&self) -> bool {
        false
    }
    fn routes_via_proxy(&self) -> bool {
        false
    }
    fn shutdown(&self) {}
}

// Keep compatibility exports while implementations live in their upstream
// counterpart files; do not maintain a second DNS codec or connection path here.
pub use super::nameserver_fakedns::FakeDnsNameServer;
pub use super::nameserver_local::LocalNameServer;
pub use super::nameserver_tcp::TcpNameServer;
pub use super::nameserver_udp::UdpNameServer;

pub fn build_dns_query(domain: &str) -> Vec<u8> {
    build_dns_query_typed(domain, 1)
}

pub fn build_dns_query_typed(domain: &str, qtype: u16) -> Vec<u8> {
    build_dns_query_with_ecs(domain, qtype, None)
}

pub fn build_dns_query_with_ecs(domain: &str, qtype: u16, client_ip: Option<IpAddr>) -> Vec<u8> {
    super::dnscommon::build_query(domain, qtype, rand::random(), client_ip, 0).unwrap_or_default()
}

pub fn parse_dns_response(resp: &[u8], domain: &str) -> Result<Vec<IpAddr>> {
    parse_dns_response_with_ttl(resp, domain).map(|(ips, _)| ips)
}

pub fn parse_dns_response_with_ttl(resp: &[u8], _domain: &str) -> Result<(Vec<IpAddr>, u32)> {
    super::dnscommon::parse_response(resp)?.into_result()
}
