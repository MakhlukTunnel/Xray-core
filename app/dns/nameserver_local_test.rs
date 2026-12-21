#[cfg(test)]
mod tests {
    use super::super::nameserver::NameServer;
    use super::super::nameserver_local::LocalNameServer;

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn application_local_fallback_matches_explicit_server() {
        use crate::app::dns::{DnsClient, DnsServerConfig};
        use crate::features::dns::IPOption;
        let mut client = DnsClient::new();
        for explicit in [false, true] {
            if explicit {
                client
                    .add_server(DnsServerConfig {
                        address: "localhost".into(),
                        ..Default::default()
                    })
                    .unwrap();
            }
            assert!(client.may_use_system_resolver());
            for (host, v4) in [
                ("localhost", true),
                ("localhost", false),
                ("::ffff:127.0.0.1", true),
            ] {
                let option = IPOption {
                    ipv4_enable: v4,
                    ipv6_enable: !v4,
                    fake_enable: false,
                };
                let (ips, ttl) = client.lookup_ip_with_option(host, option).await.unwrap();
                assert_eq!(ttl, 300);
                assert!(
                    !ips.is_empty() && ips.iter().all(|ip| ip.is_loopback() && ip.is_ipv4() == v4)
                );
                assert!(client.lookup_cached_or_hosts(host).is_empty());
            }
            let v6 = IPOption {
                ipv4_enable: false,
                ..Default::default()
            };
            assert!(
                client
                    .lookup_ip_with_option("::ffff:127.0.0.1", v6)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn test_local_nameserver_resolution() {
        let ns = LocalNameServer::new();
        assert_eq!(ns.name(), "localhost");

        let res = ns.query_ip("localhost").await;
        assert!(res.is_ok());
        let ips = res.unwrap();
        assert!(!ips.is_empty());
    }
}
