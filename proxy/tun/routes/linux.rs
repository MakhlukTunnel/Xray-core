use super::super::config::TunConfig;
use super::super::net::OutboundInterface;
use crate::common::ipnet::IpNet;

pub fn check_ip_command_installed() -> std::io::Result<()> {
    std::process::Command::new("ip")
        .arg("route")
        .output()
        .and_then(|output| {
            if output.status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other("ip command not found"))
            }
        })
}

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let cmd = std::process::Command::new("ip")
        .args(["route", "add", &dest.to_string(), "dev", &via.name])
        .output()?;
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Warning,
        "proxy/tun",
        None,
        &format_args!("executing: ip route add {} dev {}", dest, via.name),
    );
    if !cmd.status.success() {
        return Err(std::io::Error::other(format!(
            "add route failed: {}",
            String::from_utf8_lossy(&cmd.stderr)
        )));
    }
    Ok(())
}

/// Go `setSystemRoutes`: every `autoSystemRoutingTable` entry is
/// added as-is (masked) via the TUN with priority/metric 1, and a
/// failure rolls back the entries already added.
pub fn setup_policy_routing(cfg: &TunConfig, via: &OutboundInterface) -> std::io::Result<()> {
    let entries = system_route_entries(cfg)?;
    let mut added: Vec<IpNet> = Vec::new();
    for entry in &entries {
        let cmd = std::process::Command::new("ip")
            .args([
                "route",
                "add",
                &entry.to_string(),
                "dev",
                &via.name,
                "metric",
                "1",
            ])
            .output()?;
        if !cmd.status.success() {
            for done in &added {
                let _ = delete_system_route(done, &via.name);
            }
            return Err(std::io::Error::other(format!(
                "failed to add system route {entry}: {}",
                String::from_utf8_lossy(&cmd.stderr).trim()
            )));
        }
        added.push(*entry);
    }
    Ok(())
}

fn delete_system_route(entry: &IpNet, tun_name: &str) -> std::io::Result<()> {
    let cmd = std::process::Command::new("ip")
        .args([
            "route",
            "del",
            &entry.to_string(),
            "dev",
            tun_name,
            "metric",
            "1",
        ])
        .output()?;
    if !cmd.status.success() {
        return Err(std::io::Error::other(format!(
            "failed to delete system route {entry}: {}",
            String::from_utf8_lossy(&cmd.stderr).trim()
        )));
    }
    Ok(())
}

/// Go `unsetSystemRoutes`: delete exactly the configured entries.
/// Errors are collected, not fatal to shutdown.
pub fn maybe_routes_clean_up(cfg: &TunConfig, tun_name: &str) -> std::io::Result<()> {
    let entries = system_route_entries(cfg)?;
    let mut first_err = None;
    for entry in &entries {
        if let Err(e) = delete_system_route(entry, tun_name) {
            first_err.get_or_insert(e);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn system_route_entries(cfg: &TunConfig) -> std::io::Result<Vec<IpNet>> {
    cfg.settings
        .auto_system_routing_table
        .iter()
        .map(|cidr| {
            cidr.parse::<IpNet>()
                .map(|net| net.trunc())
                .map_err(|_| std::io::Error::other(format!("invalid system route {cidr}")))
        })
        .collect()
}
