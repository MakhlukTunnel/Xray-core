pub mod account;
pub mod address;
pub mod bittorrent;
pub mod context;
pub mod dns;
pub mod headers;
pub mod http;
pub mod id;
pub mod payload;
pub mod protocol;
pub mod quic;
pub mod server_spec;
pub mod time;
pub mod tls;
pub mod udp;
pub mod user;
#[path = "user.pb.rs"]
pub mod user_pb;

#[cfg(test)]
pub mod address_test;
#[cfg(test)]
pub mod id_test;
#[cfg(test)]
pub mod time_test;

use crate::common::net::Destination;
use std::net::SocketAddr;

pub use account::{Account, AsAccount};
pub use address::AddressParser;
pub use bittorrent::BittorrentSniffer;
pub use context::ProtocolContext;
pub use headers::{RequestCommand, RequestHeader};
pub use id::Id;
pub use payload::{AddressType, TransferType};
pub use server_spec::ServerSpec;
pub use time::Timestamp;
pub use udp::UdpPacket;
pub use user::{MemoryUser, SecurityType, User};

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub inbound_tag: String,
    /// Protocol identity set by the authenticated inbound, independently of tag.
    pub inbound_name: Option<String>,
    /// Command carried by protocols that can multiplex several logical
    /// requests over one inbound stream.
    pub request_command: Option<RequestCommand>,
    /// Outbound redirection path; guards cycles before recursive handler calls.
    pub dialer_proxy_path: Vec<String>,
    pub destination: Destination,
    pub source: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub vless_route: u16,
    pub attributes: std::collections::HashMap<String, String>,
    pub outbound_tag: Option<String>,
    pub user: Option<User>,
    pub sniffing_request: Option<std::sync::Arc<crate::common::session::SniffingRequest>>,
    /// Internal routing outcome (was attributes HashMap entries):
    /// 1 forced detour, 2 rule hit, 0 default route.
    pub pick_route: u8,
    pub rule_tag: Option<String>,
    /// Access-log destination override (HTTP request URL).
    pub access_to: Option<String>,
    pub route_target: Option<Destination>,
    pub original_destination: Option<Destination>,
    pub forced_outbound_tag: Option<String>,
    pub sniffed_protocol: Option<String>,
    pub sniffed_domain: Option<String>,
    pub skip_dns_resolve: bool,
    pub mitm_server_name: Option<String>,
    pub mitm_alpn_11: bool,
    pub buffer_policy: Option<i32>,
}

impl SessionContext {
    pub fn new(inbound_tag: impl Into<String>, destination: Destination) -> Self {
        Self {
            inbound_tag: inbound_tag.into(),
            inbound_name: None,
            request_command: None,
            dialer_proxy_path: Vec::new(),
            original_destination: Some(destination.clone()),
            destination,
            source: None,
            local: None,
            vless_route: 0,
            attributes: std::collections::HashMap::new(),
            outbound_tag: None,
            user: None,
            sniffing_request: None,
            pick_route: 0,
            rule_tag: None,
            access_to: None,
            route_target: None,
            forced_outbound_tag: None,
            sniffed_protocol: None,
            sniffed_domain: None,
            skip_dns_resolve: false,
            mitm_server_name: None,
            mitm_alpn_11: false,
            buffer_policy: None,
        }
    }
    pub fn with_sniffing(mut self, req: crate::common::session::SniffingRequest) -> Self {
        self.sniffing_request = Some(std::sync::Arc::new(req));
        self
    }
    pub fn with_inbound_name(mut self, name: impl Into<String>) -> Self {
        self.inbound_name = Some(name.into());
        self
    }
    pub fn with_request_command(mut self, command: RequestCommand) -> Self {
        self.request_command = Some(command);
        self
    }
    pub fn with_forced_outbound(mut self, tag: impl Into<String>) -> Self {
        self.forced_outbound_tag = Some(tag.into());
        self
    }
    pub fn with_buffer_policy(mut self, limit: i32) -> Self {
        self.buffer_policy = Some(limit);
        self
    }
    pub fn with_user(mut self, user: User) -> Self {
        self.user = Some(user);
        self
    }
}
#[cfg(test)]
mod protocol_test;
