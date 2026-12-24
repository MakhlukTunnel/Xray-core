use crate::{
    common::errors::{Error, Result},
    proxy::tun::{config_pb::Config, wfp_block},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TunConfig {
    pub name: String,
    pub desc: String,
    pub guid: String,
    #[serde(alias = "MTU")]
    pub mtu: Option<usize>,
    pub gateway: Vec<String>,
    #[serde(alias = "DNS")]
    pub dns: Vec<String>,
    pub user_level: u32,
    pub auto_system_routing_table: Vec<String>,
    pub auto_outbounds_interface: Option<String>,
    #[serde(alias = "autoSystemDNSToGateway")]
    pub auto_system_dns_to_gateway: bool,
    pub auto_system_wfp_block_leak: Vec<String>,
}

impl TunConfig {
    pub fn build(self) -> Result<Config> {
        if !self.guid.is_empty()
            && (self.guid.len() != 36 || uuid::Uuid::parse_str(&self.guid).is_err())
        {
            return Err(Error::Config(format!(
                "invalid guid: {}, want xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                self.guid
            )));
        }
        let leaks = wfp_block::expand_wfp_block_leak(&self.auto_system_wfp_block_leak)?;
        if cfg!(windows) {
            if !leaks.is_empty() && self.auto_system_routing_table.is_empty() {
                return Err(Error::Config(
                    "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set".into(),
                ));
            }
            if wfp_block::blocks_system_dns(&leaks) && self.dns.is_empty() {
                return Err(Error::Config(r#"autoSystemWfpBlockLeak "all", "allexceptlan", "dns", "windnsclient", or TCP or UDP port 53, needs dns to be set"#.into()));
            }
        }
        if cfg!(any(target_os = "linux", target_os = "freebsd"))
            && self.auto_system_dns_to_gateway
            && self.gateway.is_empty()
        {
            return Err(Error::Config(
                "autoSystemDnsToGateway needs gateway to be set".into(),
            ));
        }
        let automatic = !self.auto_system_routing_table.is_empty();
        Ok(Config {
            name: if self.name.is_empty() {
                available_tun_name()?
            } else {
                self.name
            },
            desc: if self.desc.is_empty() {
                "Wintun".into()
            } else {
                self.desc
            },
            guid: self.guid.to_ascii_lowercase(),
            mtu: self
                .mtu
                .filter(|v| *v != 0)
                .unwrap_or(1500)
                .try_into()
                .map_err(|_| Error::Config("invalid tun mtu".into()))?,
            gateway: self.gateway,
            dns: self.dns,
            user_level: self.user_level,
            auto_system_routing_table: self.auto_system_routing_table,
            auto_outbounds_interface: self.auto_outbounds_interface.unwrap_or_else(|| {
                if automatic {
                    "auto".into()
                } else {
                    String::new()
                }
            }),
            auto_system_dns_to_gateway: self.auto_system_dns_to_gateway,
            auto_system_wfp_block_leak: leaks,
        })
    }
}

fn available_tun_name() -> Result<String> {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    use rand::RngExt;
    let interfaces = NetworkInterface::show()
        .map_err(|e| Error::Config(format!("fail to get system interface information: {e}")))?;
    let start = rand::rng().random_range(0..1015);
    for offset in 0..1015 {
        let name = format!("utun{}", 10 + (start + offset) % 1015);
        if !interfaces.iter().any(|iface| iface.name == name) {
            return Ok(name);
        }
    }
    Err(Error::Config(
        "no available TUN interface name in range utun10-utun1024".into(),
    ))
}
