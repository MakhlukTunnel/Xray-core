use crate::common::ipnet::{IpNet, Ipv4Net, Ipv6Net};
use crate::common::session::SniffingRequest;

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub enable: bool,
    pub inbound_tag: String,
    pub settings: super::config_pb::Config,
    pub name: String,
    pub device_id: String,
    pub route_all: bool,
    pub routes: Vec<IpNet>,
    pub gateway: Ipv4Net,
    pub gateway_v6: Option<Ipv6Net>,
    pub mtu: usize,
    pub so_mark: Option<u32>,
    pub dns_hijack: bool,
    pub sniffing: Option<SniffingRequest>,
}

fn default_gateway() -> Ipv4Net {
    "172.19.0.1/30".parse().unwrap()
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: true,
            inbound_tag: "tun".into(),
            settings: Default::default(),
            name: "tun0".into(),
            device_id: "tun0".into(),
            route_all: false,
            routes: Vec::new(),
            gateway: default_gateway(),
            gateway_v6: None,
            mtu: 1500,
            so_mark: None,
            dns_hijack: false,
            sniffing: None,
        }
    }
}

impl TunConfig {
    /// Runtime config from the protobuf `xray.proxy.tun.Config`,
    /// shared by the JSON inbound build and the proxyman builder
    /// (protobuf config / AddInbound) so both derive gateway,
    /// routes and MTU identically. Go TUN inbounds have no
    /// listen port; the device name/gateway carry the endpoint.
    pub fn from_proto(
        tag: impl Into<String>,
        settings: super::config_pb::Config,
        sniffing: Option<SniffingRequest>,
    ) -> Self {
        let gateway_v4 = settings
            .gateway
            .iter()
            .find_map(|v| v.parse::<Ipv4Net>().ok())
            .unwrap_or_else(|| "172.18.0.1/30".parse().unwrap());
        let gateway_v6 = settings
            .gateway
            .iter()
            .find_map(|v| v.parse::<Ipv6Net>().ok());
        let (mut route_all, mut routes) = (false, Vec::new());
        for value in &settings.auto_system_routing_table {
            if value == "0.0.0.0/0" || value == "::/0" {
                route_all = true;
            } else if let Ok(net) = value.parse::<IpNet>() {
                routes.push(net);
            }
        }
        Self {
            enable: true,
            name: settings.name.clone(),
            device_id: settings.name.clone(),
            inbound_tag: tag.into(),
            mtu: if settings.mtu == 0 {
                1500
            } else {
                settings.mtu as usize
            },
            settings,
            route_all,
            routes,
            gateway: gateway_v4,
            gateway_v6,
            so_mark: None,
            dns_hijack: false,
            sniffing,
        }
    }

    pub fn new(name: impl Into<String>, mtu: usize) -> Self {
        let name_str = name.into();
        Self {
            device_id: name_str.clone(),
            name: name_str,
            mtu,
            ..Default::default()
        }
    }
}
