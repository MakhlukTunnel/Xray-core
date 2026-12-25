use crate::common::ipnet::IpNet;
use std::{io, net::SocketAddr};

use super::super::config::TunConfig;
use super::super::net::OutboundInterface;

fn to_window_net(dest: &IpNet) -> ipnet::IpNet {
    ipnet::IpNet::new(dest.addr(), dest.prefix_len())
        .expect("prefix length already validated by common::ipnet")
}

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Warning,
        "proxy/tun",
        None,
        &format_args!("adding route to destination {} via {}", dest, via.name),
    );
    let next_hop: SocketAddr = if dest.addr().is_ipv4() {
        (
            via.addr_v4
                .ok_or_else(|| io::Error::other("tun interface has no ipv4 address"))?,
            0,
        )
            .into()
    } else {
        (
            via.addr_v6
                .ok_or_else(|| io::Error::other("tun interface has no ipv6 address"))?,
            0,
        )
            .into()
    };
    match xray_rs_window::add_ip_forward_entry(via.index, &to_window_net(dest), next_hop, 0) {
        Ok(true) => crate::common::errors::do_log_package(
            crate::common::log::Severity::Info,
            "proxy/tun",
            None,
            &format_args!(
                "successfully added route to destination {} via {}",
                dest, via.name
            ),
        ),
        Ok(false) => crate::common::errors::do_log_package(
            crate::common::log::Severity::Warning,
            "proxy/tun",
            None,
            &format_args!(
                "route to destination {} via {} already exists",
                dest, via.name
            ),
        ),
        Err(e) => {
            crate::common::errors::do_log_package(
                crate::common::log::Severity::Error,
                "proxy/tun",
                None,
                &format_args!(
                    "failed to add route to destination {} via {}: {}",
                    dest, via.name, e
                ),
            );
            return Err(e);
        }
    }
    Ok(())
}

pub fn delete_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Warning,
        "proxy/tun",
        None,
        &format_args!("deleting route to destination {} via {}", dest, via.name),
    );
    let next_hop: SocketAddr = if dest.addr().is_ipv4() {
        let Some(v4) = via.addr_v4 else {
            return Ok(());
        };
        (v4, 0).into()
    } else {
        let Some(v6) = via.addr_v6 else {
            return Ok(());
        };
        (v6, 0).into()
    };
    if let Err(e) =
        xray_rs_window::delete_ip_forward_entry(via.index, &to_window_net(dest), next_hop)
    {
        crate::common::errors::do_log_package(
            crate::common::log::Severity::Debug,
            "proxy/tun",
            None,
            &format_args!(
                "delete route to destination {} via {}: {}",
                dest, via.name, e
            ),
        );
    }
    Ok(())
}

#[allow(dead_code)]
pub fn add_address(iface: &OutboundInterface, addr_net: IpNet) -> io::Result<()> {
    xray_rs_window::add_unicast_ip_address(iface.index, to_window_net(&addr_net))
}

pub fn maybe_routes_clean_up(cfg: &TunConfig, tun_name: &str) -> io::Result<()> {
    if let Some(via) = super::super::net::get_interface_by_name(tun_name) {
        if cfg.route_all {
            for r in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = delete_route(&via, &r.parse().unwrap());
            }
            if via.addr_v6.is_some() {
                for r in ["::/1", "8000::/1"] {
                    let _ = delete_route(&via, &r.parse().unwrap());
                }
            }
        }
        for r in &cfg.routes {
            let _ = delete_route(&via, r);
        }
    }
    Ok(())
}
