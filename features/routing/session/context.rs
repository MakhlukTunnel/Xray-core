use crate::common::net::Network;
use crate::common::protocol::SessionContext;
use crate::features::routing::context::RoutingContext;
use std::collections::HashMap;
use std::net::IpAddr;

/// Borrowing view: routing evaluates many rules per connection,
/// so no SessionContext/attributes clone per rule.
pub struct SessionRouteContext<'a> {
    pub session: &'a SessionContext,
}

impl<'a> SessionRouteContext<'a> {
    pub fn new(session: &'a SessionContext) -> Self {
        Self { session }
    }
}

impl RoutingContext for SessionRouteContext<'_> {
    fn get_inbound_tag(&self) -> &str {
        &self.session.inbound_tag
    }
    fn get_source_ips(&self) -> Vec<IpAddr> {
        self.session
            .source
            .map(|s| vec![s.ip()])
            .unwrap_or_default()
    }
    fn get_source_port(&self) -> u16 {
        self.session.source.map(|s| s.port()).unwrap_or(0)
    }
    fn get_target_ips(&self) -> Vec<IpAddr> {
        if let Some(target) = &self.session.route_target
            && let Some(ip) = target.address.to_ip()
        {
            return vec![ip];
        }
        self.session
            .destination
            .address
            .to_ip()
            .map(|ip| vec![ip])
            .unwrap_or_default()
    }
    fn get_target_port(&self) -> u16 {
        if let Some(target) = &self.session.route_target {
            target.port
        } else {
            self.session.destination.port
        }
    }
    fn get_original_target(&self) -> Option<(IpAddr, u16)> {
        let dst = self
            .session
            .original_destination
            .as_ref()
            .unwrap_or(&self.session.destination);
        dst.address.to_ip().map(|ip| (ip, dst.port))
    }
    fn get_local_ips(&self) -> Vec<IpAddr> {
        self.session.local.map(|s| vec![s.ip()]).unwrap_or_default()
    }
    fn get_local_port(&self) -> u16 {
        self.session.local.map(|s| s.port()).unwrap_or(0)
    }
    fn get_vless_route(&self) -> u16 {
        self.session.vless_route
    }
    fn get_target_domain(&self) -> Option<&str> {
        if let Some(d) = self.session.sniffed_domain.as_deref() {
            return Some(d);
        }
        if let Some(target) = &self.session.route_target
            && let Some(d) = target.address.domain_name()
        {
            return Some(d);
        }
        self.session.destination.address.domain_name()
    }
    fn get_network(&self) -> Network {
        self.session.destination.network
    }
    fn get_protocol(&self) -> Option<&str> {
        self.session.sniffed_protocol.as_deref()
    }
    fn get_user(&self) -> Option<&str> {
        self.session.user.as_ref().map(|u| u.email.as_str())
    }
    fn get_attributes(&self) -> &HashMap<String, String> {
        &self.session.attributes
    }
    fn get_skip_dns_resolve(&self) -> bool {
        self.session.skip_dns_resolve
    }
    fn get_source_ip(&self) -> Option<IpAddr> {
        self.session.source.map(|s| s.ip())
    }
    fn get_local_ip(&self) -> Option<IpAddr> {
        self.session.local.map(|s| s.ip())
    }
}
