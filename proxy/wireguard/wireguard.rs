use super::config::WireGuardConfig;
use crate::common::errors::{Error, Result};
use std::net::IpAddr;
use std::str::FromStr;

pub const PROTOCOL_NAME: &str = "wireguard";
pub const DEFAULT_MTU: u32 = 1420;

pub fn parse_endpoints(endpoints: &[String]) -> Result<(Vec<IpAddr>, bool, bool)> {
    let (mut addrs, mut has_v4, mut has_v6) = (Vec::with_capacity(endpoints.len()), false, false);
    for s in endpoints {
        let (ip_str, prefix_opt) = s
            .split_once('/')
            .map_or((s.as_str(), None), |(i, p)| (i, Some(p)));
        let addr =
            IpAddr::from_str(ip_str).map_err(|e| Error::Config(format!("invalid IP: {}", e)))?;
        if let Some(p_str) = prefix_opt {
            let prefix: u8 = p_str
                .parse()
                .map_err(|_| Error::Config("invalid subnet prefix".into()))?;
            match addr {
                IpAddr::V4(_) if prefix != 32 => {
                    return Err(Error::Config(
                        "interface address subnet should be /32 for IPv4".into(),
                    ));
                }
                IpAddr::V6(_) if prefix != 128 => {
                    return Err(Error::Config(
                        "interface address subnet should be /128 for IPv6".into(),
                    ));
                }
                _ => {}
            }
        }
        has_v4 |= addr.is_ipv4();
        has_v6 |= addr.is_ipv6();
        addrs.push(addr);
    }
    Ok((addrs, has_v4, has_v6))
}

pub fn create_ipc_request(
    conf: &WireGuardConfig,
    is_client: bool,
    listen_port: Option<u16>,
) -> String {
    use std::fmt::Write;
    let mut req = format!(
        "private_key={}\n",
        crate::common::hex::encode(conf.secret_key)
    );
    if !is_client {
        let _ = writeln!(req, "listen_port={}", listen_port.unwrap_or(1337));
    }
    for peer in &conf.peers {
        if peer.public_key != [0; 32] {
            let _ = writeln!(
                req,
                "public_key={}",
                crate::common::hex::encode(peer.public_key)
            );
        }
        if peer.preshared_key != [0; 32] {
            let _ = writeln!(
                req,
                "preshared_key={}",
                crate::common::hex::encode(peer.preshared_key)
            );
        }
        if !peer.endpoint.is_empty() {
            let _ = writeln!(req, "endpoint={}", peer.endpoint);
        }
        if peer.keep_alive != 0 {
            let _ = writeln!(req, "persistent_keepalive_interval={}", peer.keep_alive);
        }
    }
    req
}

#[cfg(test)]
mod tests {
    use super::super::config::WireGuardPeer;
    use super::*;
    #[test]
    fn test_parse_endpoints() {
        let eps = vec![
            "10.0.0.2/32".to_string(),
            "fd00::2/128".to_string(),
            "1.1.1.1".to_string(),
        ];
        let (parsed, has_v4, has_v6) = parse_endpoints(&eps).expect("valid endpoints");
        assert_eq!(parsed.len(), 3);
        assert!(has_v4);
        assert!(has_v6);
        let bad = vec!["10.0.0.2/24".to_string()];
        assert!(parse_endpoints(&bad).is_err());
    }
    #[test]
    fn test_create_ipc_request() {
        let conf = WireGuardConfig {
            secret_key: [1; 32],
            address: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![WireGuardPeer {
                public_key: [2; 32],
                endpoint: "198.51.100.1:51820".to_string(),
                keep_alive: 25,
                ..Default::default()
            }],
            mtu: 1420,
            ..Default::default()
        };
        let ipc = create_ipc_request(&conf, true, None);
        assert!(ipc.contains(&format!("private_key={}", "01".repeat(32))));
        assert!(ipc.contains(&format!("public_key={}", "02".repeat(32))));
        assert!(ipc.contains("endpoint=198.51.100.1:51820"));
        assert!(ipc.contains("persistent_keepalive_interval=25"));
        assert!(!ipc.contains("listen_port="));
        let server_ipc = create_ipc_request(&conf, false, Some(51820));
        assert!(server_ipc.contains("listen_port=51820"));
    }
}
