use super::fakedns::FakeDnsHolder;
use super::nameserver::NameServer;
use crate::common::errors::{Result, log_info_fmt};
use async_trait::async_trait;
use std::net::IpAddr;
use std::sync::Arc;

pub struct FakeDnsNameServer {
    holder: Arc<FakeDnsHolder>,
}

impl FakeDnsNameServer {
    pub fn new(holder: Arc<FakeDnsHolder>) -> Self {
        Self { holder }
    }
}

#[async_trait]
impl NameServer for FakeDnsNameServer {
    fn name(&self) -> &str {
        "fakedns"
    }
    fn is_disable_cache(&self) -> bool {
        true
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        let ip = self.holder.get_fake_ip_for_domain(domain);
        log_info_fmt(format_args!(
            "{} got answer: {domain} -> [{ip}]",
            self.name()
        ));
        Ok(vec![IpAddr::V4(ip)])
    }
}
