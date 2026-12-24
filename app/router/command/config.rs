use crate::common::net::{Address, Destination, Network};
use crate::common::protocol::{SessionContext, User};
use crate::common::uuid::Uuid;
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub struct CommandRoutingContext {
    pub inbound_tag: String,
    pub source_ip: Option<IpAddr>,
    pub source_port: u16,
    pub target_ip: Option<IpAddr>,
    pub target_domain: Option<String>,
    pub target_port: u16,
    pub network: Network,
    pub user: Option<String>,
}

impl CommandRoutingContext {
    pub fn to_session_context(&self) -> SessionContext {
        let addr = self
            .target_domain
            .as_ref()
            .map(|d| Address::Domain(d.clone()))
            .or_else(|| self.target_ip.map(Address::from))
            .unwrap_or_else(|| Address::Domain("localhost".into()));
        let mut session =
            SessionContext::new(&self.inbound_tag, Destination::new(addr, self.target_port));
        session.user = self.user.as_ref().map(|e| User {
            id: Uuid::nil(),
            email: e.clone(),
            level: 0,
        });
        session
    }
}

/// Borrow the complete protobuf context; malformed IP bytes remain intact on
/// projection, while only valid IP addresses participate in IP matching.
pub struct ProtobufRoutingContext<'a>(pub &'a super::command_pb::RoutingContext);

fn parse_ips(values: &[Vec<u8>]) -> Vec<IpAddr> {
    values
        .iter()
        .filter_map(|value| match value.as_slice() {
            [a, b, c, d] => Some(IpAddr::V4([*a, *b, *c, *d].into())),
            bytes => <[u8; 16]>::try_from(bytes).ok().map(|bytes| {
                let ip = std::net::Ipv6Addr::from(bytes);
                ip.to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(ip))
            }),
        })
        .collect()
}

impl crate::features::routing::RoutingContext for ProtobufRoutingContext<'_> {
    fn get_inbound_tag(&self) -> &str {
        &self.0.inbound_tag
    }
    fn get_source_ips(&self) -> Vec<IpAddr> {
        parse_ips(&self.0.source_i_ps)
    }
    fn get_target_ips(&self) -> Vec<IpAddr> {
        parse_ips(&self.0.target_i_ps)
    }
    fn get_local_ips(&self) -> Vec<IpAddr> {
        parse_ips(&self.0.local_i_ps)
    }
    fn get_source_port(&self) -> u16 {
        self.0.source_port as u16
    }
    fn get_target_port(&self) -> u16 {
        self.0.target_port as u16
    }
    fn get_local_port(&self) -> u16 {
        self.0.local_port as u16
    }
    fn get_vless_route(&self) -> u16 {
        self.0.vless_route as u16
    }
    fn get_target_domain(&self) -> Option<&str> {
        Some(&self.0.target_domain)
    }
    fn get_network(&self) -> Network {
        if self.0.network == 2 {
            Network::Tcp
        } else {
            Network::Udp
        }
    }
    fn get_network_value(&self) -> i32 {
        self.0.network
    }
    fn get_protocol(&self) -> Option<&str> {
        Some(&self.0.protocol)
    }
    fn get_user(&self) -> Option<&str> {
        Some(&self.0.user)
    }
    fn get_attributes(&self) -> &std::collections::HashMap<String, String> {
        &self.0.attributes
    }
}

pub fn as_protobuf_message(
    original: &super::command_pb::RoutingContext,
    outbound: String,
    resolved: Option<Vec<IpAddr>>,
    selectors: &[String],
) -> super::command_pb::RoutingContext {
    use super::command_pb::RoutingContext;
    let selected =
        |field: &str| selectors.is_empty() || selectors.iter().any(|s| field.starts_with(s));
    let mut result = RoutingContext::default();
    if selected("inbound") {
        result.inbound_tag = original.inbound_tag.clone();
    }
    if selected("network") {
        result.network = original.network;
    }
    if selected("ip_source") {
        result.source_i_ps = original.source_i_ps.clone();
    }
    if selected("ip_target") {
        result.target_i_ps = resolved
            .map(|ips| {
                ips.into_iter()
                    .map(|ip| match ip {
                        IpAddr::V4(ip) => ip.octets().to_vec(),
                        IpAddr::V6(ip) => ip.octets().to_vec(),
                    })
                    .collect()
            })
            .unwrap_or_else(|| original.target_i_ps.clone());
    }
    if selected("ip_local") {
        result.local_i_ps = original.local_i_ps.clone();
    }
    if selected("port_source") {
        result.source_port = original.source_port as u16 as u32;
    }
    if selected("port_target") {
        result.target_port = original.target_port as u16 as u32;
    }
    if selected("port_local") {
        result.local_port = original.local_port as u16 as u32;
    }
    if selected("domain") {
        result.target_domain = original.target_domain.clone();
    }
    if selected("protocol") {
        result.protocol = original.protocol.clone();
    }
    if selected("user") {
        result.user = original.user.clone();
    }
    if selected("attributes") {
        result.attributes = original.attributes.clone();
    }
    if selected("outbound") {
        result.outbound_tag = outbound;
    }
    if selected("outbound_group") {
        result.outbound_group_tags = original.outbound_group_tags.clone();
    }
    // VlessRoute is absent from the primary fieldMap, including select-all.
    result
}
