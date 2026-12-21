pub use crate::common::protocol::SessionContext as Session;

use crate::common::net::Destination;
use crate::common::protocol::MemoryUser;
use std::collections::HashMap;

/// Go `session.NewID`: random u32, never 0.
pub fn new_id() -> crate::common::ctx::ID {
    loop {
        let id: u32 = rand::random();
        if id != 0 {
            return id;
        }
    }
}

pub fn new_session_id() -> u32 {
    new_id()
}

#[derive(Debug, Clone, Default)]
pub struct Inbound {
    pub source: Option<Destination>,
    pub local: Option<Destination>,
    pub tag: String,
    pub name: String,
    pub user: Option<MemoryUser>,
    pub can_splice_copy: i32,
}

#[derive(Debug, Clone, Default)]
pub struct Outbound {
    pub original_target: Option<Destination>,
    pub target: Option<Destination>,
    pub route_target: Option<Destination>,
    pub tag: String,
    pub name: String,
    pub can_splice_copy: i32,
}

/// Go `session.SniffingRequest`: the excluded lists are compiled
/// geodata matchers (registry-backed, so geosite/geoip reloads apply),
/// not raw rule strings.
#[derive(Debug, Clone, Default)]
pub struct SniffingRequest {
    pub enabled: bool,
    pub metadata_only: bool,
    pub route_only: bool,
    pub exclude_for_domain:
        Option<std::sync::Arc<crate::common::geodata::domain_registry::DynamicDomainMatcher>>,
    pub exclude_for_ip:
        Option<std::sync::Arc<crate::common::geodata::ip_registry::DynamicIpMatcher>>,
    pub override_destination_for_protocol: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Content {
    pub protocol: String,
    pub sniffing_request: SniffingRequest,
    pub attributes: HashMap<String, String>,
    pub skip_dns_resolve: bool,
}

impl Content {
    pub fn set_attribute(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.attributes.insert(key.into(), value.into());
    }
    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone, Default)]
pub struct Sockopt {
    pub mark: i32,
}
