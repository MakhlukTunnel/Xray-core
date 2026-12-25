use super::super::config::TunConfig;
use super::super::net::OutboundInterface;
use crate::common::ipnet::IpNet;

#[allow(dead_code)]
pub fn add_route(_: &OutboundInterface, _: &IpNet) -> std::io::Result<()> {
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Warning,
        "proxy/tun",
        None,
        &format_args!("add_route is not implemented on {}", std::env::consts::OS),
    );
    Ok(())
}

pub fn maybe_routes_clean_up(_: &TunConfig, _tun_name: &str) -> std::io::Result<()> {
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Warning,
        "proxy/tun",
        None,
        &format_args!(
            "maybe_routes_clean_up is not implemented on {}",
            std::env::consts::OS
        ),
    );
    Ok(())
}
