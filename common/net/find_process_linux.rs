pub use super::find_process_windows::find_process_name_by_pid;

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub mod linux_impl {
    //! Mirror of the baseline `common/net/find_process_linux.go`: locate the
    //! socket inode in `/proc/net/{tcp,udp}{,6}`, then the owning process
    //! through `/proc/<pid>/fd` socket links.
    use crate::common::errors::{Error, Result};
    use std::{fs, net::IpAddr};

    fn format_proc_net_address(bytes: &[u8], port: u16) -> String {
        let mut out = String::with_capacity(bytes.len() * 2 + 5);
        for chunk in bytes.chunks_exact(4) {
            out.push_str(&format!(
                "{:08X}",
                u32::from_ne_bytes(chunk.try_into().unwrap())
            ));
        }
        out.push_str(&format!(":{port:04X}"));
        out
    }

    fn find_inode(
        files: &[&str],
        targets: &[String],
        port_fallback: Option<&str>,
    ) -> Result<Option<String>> {
        let mut only_matched_port = None;
        for (index, path) in files.iter().enumerate() {
            let content = match fs::read_to_string(path) {
                Ok(content) => content,
                Err(err) if index > 0 && err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            for line in content.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 10 {
                    continue;
                }
                let local = fields[1];
                if targets.iter().any(|target| target == local) {
                    return Ok(Some(fields[9].to_owned()));
                }
                if let Some(fallback) = port_fallback
                    && let Some(wildcard) = local.strip_suffix(fallback)
                    && (wildcard.len() == 8 || wildcard.len() == 32)
                    && wildcard.trim_matches('0').is_empty()
                {
                    only_matched_port = Some(fields[9].to_owned());
                }
            }
        }
        Ok(only_matched_port)
    }

    fn find_pid_by_inode(inode: &str) -> Result<Option<u32>> {
        let target = format!("socket:[{inode}]");
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if fs::read_link(fd.path()).is_ok_and(|link| link.to_string_lossy() == target) {
                    return Ok(Some(pid));
                }
            }
        }
        Ok(None)
    }

    pub fn find_process(
        network: &str,
        src_ip: &str,
        src_port: u16,
        _dest_ip: &str,
        _dest_port: u16,
    ) -> Result<(u32, String, String)> {
        // Baseline order: IsLocal(net.ParseIP(srcIP)) first, so an
        // unparsable source is reported as not local.
        let parsed: Option<IpAddr> = src_ip.parse().ok();
        let is_local = match parsed {
            Some(ip) => super::super::net::is_local(ip).map_err(|err| {
                Error::Message(format!("failed to determine if address is local: {err}"))
            })?,
            None => false,
        };
        if !is_local {
            return Err(Error::Message(super::super::net::ERR_NOT_LOCAL.into()));
        }
        if network != "tcp" && network != "udp" {
            panic!("Unsupported network type for process lookup.");
        }
        let ip = parsed.expect("local source parsed above");
        let v4 = match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
        let files: Vec<&str> = match (network, v4.is_some()) {
            ("tcp", true) => vec!["/proc/net/tcp", "/proc/net/tcp6"],
            ("tcp", false) => vec!["/proc/net/tcp6"],
            ("udp", true) => vec!["/proc/net/udp", "/proc/net/udp6"],
            ("udp", false) => vec!["/proc/net/udp6", "/proc/net/udp"],
            _ => panic!("Unsupported network type for process lookup."),
        };
        let mapped = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        let mut targets = vec![format_proc_net_address(&mapped.octets(), src_port)];
        if let Some(v4) = v4 {
            targets.push(format_proc_net_address(&v4.octets(), src_port));
        }
        let fallback = (network == "udp").then(|| format!(":{src_port:04X}"));
        let inode = find_inode(&files, &targets, fallback.as_deref())
            .map_err(|err| err.context(format!("could not search in {}", files.join(" and "))))?
            .ok_or_else(|| {
                Error::Message(format!(
                    "connection for {src_ip}:{src_port} not found in {}",
                    files.join(" or ")
                ))
            })?;
        let pid = find_pid_by_inode(&inode)
            .map_err(|err| err.context(format!("could not find PID for inode {inode}")))?
            .ok_or_else(|| Error::Message(format!("no process found for inode {inode}")))?;
        let path = fs::read_link(format!("/proc/{pid}/exe"))
            .map_err(|err| {
                Error::from(err).context(format!("could not get process name for PID {pid}"))
            })?
            .to_string_lossy()
            .into_owned();
        let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
        Ok((pid, name, path))
    }
}
