#[cfg(test)]
mod tests {
    use crate::app::dns::DnsClient;
    use crate::common::net::{Address, Destination, Network};
    use crate::common::protocol::SessionContext;
    use crate::features::outbound::OutboundHandler;
    use crate::proxy::dns::DnsOutbound;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_dns_proxy_outbound_response() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "example.com".to_string(),
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()],
        );
        let client = Arc::new(DnsClient::with_hosts(hosts));

        let dns_outbound = DnsOutbound::new("dns_out".into(), client);

        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];

        let target = Destination::udp(Address::Ipv4("8.8.8.8".parse().unwrap()), 53);
        assert_eq!(target.network, Network::Udp);
        let packet = dns_outbound
            .connect_packet(&SessionContext::new("dns_in", target))
            .await
            .unwrap();
        packet.send(&query).await.unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), packet.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(response.len() > 12);
        assert_eq!(response[0], 0x12);
        assert_eq!(response[1], 0x34);
        assert_ne!(response[2] & 0x80, 0);
        assert!(
            response
                .windows(4)
                .any(|window| window == [93, 184, 216, 34])
        );
        packet.close();
    }
}
