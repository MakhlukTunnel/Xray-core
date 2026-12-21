use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};

pub static DEFAULT_OUTBOUND_INTERFACE: LazyLock<
    Arc<tokio::sync::RwLock<Option<OutboundInterface>>>,
> = LazyLock::new(Default::default);

pub static TUN_SOMARK: LazyLock<tokio::sync::RwLock<Option<u32>>> = LazyLock::new(Default::default);

pub async fn init_net_config(tun_somark: Option<u32>) {
    *DEFAULT_OUTBOUND_INTERFACE.write().await = get_outbound_interface();
    *TUN_SOMARK.write().await = tun_somark;
}

#[derive(Debug, Clone)]
pub struct OutboundInterface {
    pub name: String,
    pub addr_v4: Option<Ipv4Addr>,
    pub netmask_v4: Option<Ipv4Addr>,
    pub broadcast_v4: Option<Ipv4Addr>,
    pub addr_v6: Option<Ipv6Addr>,
    pub netmask_v6: Option<Ipv6Addr>,
    pub broadcast_v6: Option<Ipv6Addr>,
    pub index: u32,
    pub mac_addr: Option<String>,
}

impl From<NetworkInterface> for OutboundInterface {
    fn from(iface: NetworkInterface) -> Self {
        let (mut v4, mut v6) = (None, None);
        for addr in &iface.addr {
            if v4.is_some() && v6.is_some() {
                break;
            }
            match addr {
                network_interface::Addr::V4(a)
                    if !a.ip.is_loopback() && !a.ip.is_link_local() && !a.ip.is_unspecified() =>
                {
                    v4 = Some(*a)
                }
                network_interface::Addr::V6(a)
                    if a.ip.is_unique_local()
                        || (!a.ip.is_loopback() && !a.ip.is_unspecified()) =>
                {
                    v6 = Some(*a)
                }
                _ => {}
            }
        }
        OutboundInterface {
            name: iface.name,
            index: iface.index,
            mac_addr: iface.mac_addr,
            addr_v4: v4.map(|x| x.ip),
            netmask_v4: v4.and_then(|x| x.netmask),
            broadcast_v4: v4.and_then(|x| x.broadcast),
            addr_v6: v6.map(|x| x.ip),
            netmask_v6: v6.and_then(|x| x.netmask),
            broadcast_v6: v6.and_then(|x| x.broadcast),
        }
    }
}

pub fn get_interface_by_name(name: &str) -> Option<OutboundInterface> {
    network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .find(|iface| iface.name == name)
        .map(Into::into)
}

/// Go `InterfaceUpdater` + the dialer controller registered in
/// `Handler.Start` when `autoOutboundsInterface` is set: every
/// outbound socket is bound to the physical interface so it does
/// not loop back into the TUN. The controller is registered once;
/// the interface name is swapped by each TUN start, like Go's
/// package-global `updater`.
static OUTBOUND_BIND_INTERFACE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);
static REGISTER_BIND_CONTROLLER: std::sync::Once = std::sync::Once::new();

pub fn set_outbound_bind_interface(name: Option<String>) {
    REGISTER_BIND_CONTROLLER.call_once(|| {
        crate::transport::internet::register_dialer_controller(Arc::new(
            |_network, address, socket| {
                let iface = OUTBOUND_BIND_INTERFACE.read().unwrap().clone();
                let Some(iface) = iface else {
                    crate::common::errors::log_info("[tun] falied to set interface > iface == nil");
                    return Err(crate::common::errors::Error::Other(
                        "iface not found".into(),
                    ));
                };
                let lower = address.to_ascii_lowercase();
                if lower.starts_with("localhost:")
                    || address
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|addr| addr.ip().is_loopback())
                {
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                socket.bind_device(Some(iface.as_bytes())).map_err(|e| {
                    crate::common::errors::Error::Other(format!(
                        "[tun] falied to set interface > {e}"
                    ))
                })?;
                #[cfg(not(target_os = "linux"))]
                let _ = (socket, &iface);
                Ok(())
            },
        ));
    });
    *OUTBOUND_BIND_INTERFACE.write().unwrap() = name;
}

/// Go `findOutboundInterface`: a fixed name must exist and must not
/// be the TUN itself; empty (from "auto") picks the interface of
/// the lowest-metric default route that is not the TUN.
pub fn find_outbound_interface(
    tun_name: &str,
    fixed_name: &str,
) -> crate::common::errors::Result<String> {
    use crate::common::errors::Error;
    if !fixed_name.is_empty() {
        if fixed_name == tun_name {
            return Err(Error::Config(
                "outbound interface cannot be the TUN interface".into(),
            ));
        }
        if get_interface_by_name(fixed_name).is_none() {
            return Err(Error::Config(format!(
                "outbound interface {fixed_name} not found"
            )));
        }
        return Ok(fixed_name.to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        if let Some(name) = default_route_interface(&v4, tun_name) {
            return Ok(name);
        }
        let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        if let Some(name) = default_route_interface_v6(&v6, tun_name) {
            return Ok(name);
        }
    }
    Err(Error::Config("no usable outbound interface found".into()))
}

/// Lowest-metric default route in `/proc/net/route` content whose
/// interface is neither loopback nor the TUN.
#[cfg(target_os = "linux")]
pub(crate) fn default_route_interface(route: &str, tun_name: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in route.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let iface = f[0];
        if iface == "lo" || iface == tun_name {
            continue;
        }
        let metric: u32 = f[6].parse().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

/// Same for `/proc/net/ipv6_route`: dest and mask are 32 hex chars,
/// then gateway, metric (hex), refcnt, use, flags, iface.
#[cfg(target_os = "linux")]
pub(crate) fn default_route_interface_v6(route: &str, tun_name: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in route.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !f[0].trim_start_matches('0').is_empty() || f[1] != "00" {
            continue;
        }
        let iface = f[9];
        if iface == "lo" || iface == tun_name {
            continue;
        }
        let metric = u32::from_str_radix(f[5], 16).unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

pub fn get_outbound_interface() -> Option<OutboundInterface> {
    let mut outbounds: Vec<OutboundInterface> = network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .map(Into::into)
        .filter(|i: &OutboundInterface| {
            !i.name.contains("tun") && (i.addr_v4.is_some() || i.addr_v6.is_some())
        })
        .collect();
    let prio: &[&str] = if cfg!(target_os = "windows") {
        &["Ethernet", "Wi-Fi", "Tailscale"]
    } else if cfg!(target_os = "linux") {
        &["eth", "wlp", "en", "Tailscale"]
    } else if cfg!(target_os = "macos") {
        &["en", "pdp_ip", "Tailscale"]
    } else {
        &["eth", "en", "wlp"]
    };
    outbounds.sort_by_key(|i| {
        prio.iter()
            .position(|x| i.name.contains(x))
            .unwrap_or(usize::MAX)
    });
    outbounds.into_iter().next()
}
