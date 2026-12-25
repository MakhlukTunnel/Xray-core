pub use super::tun_windows::WindowsTunDevice as LinuxTunDevice;

#[cfg(target_os = "linux")]
mod system_dns {
    use super::super::config_pb::Config;
    use crate::common::errors::{Error, Result, combine};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    pub(crate) fn system_dns_addrs(gateways: &[String]) -> Option<(IpAddr, IpAddr)> {
        let source = gateways
            .iter()
            .filter_map(|v| v.parse::<crate::common::ipnet::IpNet>().ok())
            .map(|net| net.addr())
            .min_by_key(IpAddr::is_ipv6)?;
        let next = match source {
            IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip).checked_add(1)?)),
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip).checked_add(1)?)),
        };
        Some((source, next))
    }

    pub(crate) fn command(program: &str, args: &[&str]) -> Result<()> {
        let output = std::process::Command::new(program).args(args).output()?;
        if !output.status.success() {
            return Err(Error::Message(format!(
                "{program} {} failed ({}) {}",
                args[0],
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    #[derive(Default)]
    pub(crate) struct SystemDns {
        active: bool,
        dirty: bool,
    }
    impl SystemDns {
        pub(crate) fn configure(
            &mut self,
            cfg: &Config,
            iface: &str,
            verify: impl FnOnce(IpAddr, IpAddr) -> Result<()>,
            mut run: impl FnMut(&str, &[&str]) -> Result<()>,
        ) -> Result<()> {
            if !cfg.auto_system_dns_to_gateway || self.active {
                return Ok(());
            }
            if self.dirty {
                self.unset(iface, &mut run)
                    .map_err(|e| e.context("previous system DNS revert still failing"))?;
            }
            let (source, address) = system_dns_addrs(&cfg.gateway).ok_or_else(|| {
                Error::Config("no gateway, cannot derive a system DNS address".into())
            })?;
            if iface.is_empty() {
                return Err(Error::Config("interface not available".into()));
            }
            verify(source, address)
                .map_err(|e| e.context(format!("no DNS path at {address}:53")))?;
            run("resolvectl", &["dns", iface, &address.to_string()])
                .map_err(|e| e.context("resolvectl dns failed"))?;
            self.dirty = true;
            for (action, value) in [("domain", "~."), ("default-route", "true")] {
                if let Err(err) = run("resolvectl", &[action, iface, value]) {
                    let cause = err.context(format!("resolvectl {action} failed"));
                    return match self.unset(iface, &mut run) {
                        Ok(()) => Err(cause),
                        Err(rollback) => Err(Error::Multi(
                            combine(vec![Some(rollback), Some(cause)]).unwrap(),
                        )
                        .context("revert failed, per-link DNS settings may remain")),
                    };
                }
            }
            self.active = true;
            self.dirty = false;
            crate::common::errors::log_info_fmt(format_args!(
                "[tun] system DNS set to {address} on {iface}"
            ));
            Ok(())
        }
        pub(crate) fn unset(
            &mut self,
            iface: &str,
            mut run: impl FnMut(&str, &[&str]) -> Result<()>,
        ) -> Result<()> {
            if !self.active && !self.dirty {
                return Ok(());
            }
            self.active = false;
            self.dirty = !iface.is_empty();
            if self.dirty {
                run("resolvectl", &["revert", iface])
                    .map_err(|e| e.context("resolvectl revert failed"))?;
                self.dirty = false;
            }
            Ok(())
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use system_dns::*;
