use super::nameserver::NameServer;
use crate::common::{
    errors::{Result, log_info, log_info_fmt},
    log::{DnsLog, record},
};
use crate::features::dns::{DnsClient, IPOption, LocalDnsClient};
use async_trait::async_trait;
use std::{net::IpAddr, time::Instant};

#[derive(Default)]
pub struct LocalNameServer {
    client: LocalDnsClient,
}

impl LocalNameServer {
    pub fn new() -> Self {
        log_info("DNS: created localhost client");
        Self::default()
    }
}

#[async_trait]
impl NameServer for LocalNameServer {
    fn uses_system_resolver(&self) -> bool {
        true
    }
    fn name(&self) -> &str {
        "localhost"
    }
    fn is_disable_cache(&self) -> bool {
        true
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_ip_with_opt(domain, true, true)
            .await
            .map(|answer| answer.0)
    }
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        ipv4_enable: bool,
        ipv6_enable: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let start = Instant::now();
        let answer = self
            .client
            .lookup_ip_with_option(
                domain,
                IPOption {
                    ipv4_enable,
                    ipv6_enable,
                    fake_enable: false,
                },
            )
            .await?;
        if !answer.0.is_empty() {
            let ips: Vec<String> = answer.0.iter().map(ToString::to_string).collect();
            log_info_fmt(format_args!(
                "Localhost got answer: {domain} -> [{}]",
                ips.join(" ")
            ));
        }
        if crate::common::log::dns_log_enabled() {
            let mut log = DnsLog::new(self.name(), domain);
            log.result = answer.0.clone();
            log.elapsed = start.elapsed();
            record(&log);
        }
        Ok(answer)
    }
}
