#[cfg(test)]
mod tests {
    use super::super::nameserver_doh::DohNameServer;

    #[test]
    fn test_doh_nameserver_creation() {
        let doh = DohNameServer::new("https://1.1.1.1/dns-query");
        assert_eq!(doh.url(), "https://1.1.1.1/dns-query");
    }

    #[test]
    fn test_edns0_client_subnet_encoding() {
        use super::super::nameserver::{build_dns_query_typed, build_dns_query_with_ecs};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let plain = build_dns_query_typed("example.com", 1);
        assert_eq!(&plain[10..12], &[0x00, 0x00]);

        let v4 = build_dns_query_with_ecs(
            "example.com",
            1,
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
        );
        assert_eq!(&v4[10..12], &[0x00, 0x01]);
        assert_eq!(v4.len(), plain.len() + 22);
        assert_eq!(&v4[v4.len() - 3..], &[1, 2, 3]);

        let v6 = build_dns_query_with_ecs(
            "example.com",
            28,
            Some(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0x1234, 0x5600, 0, 0, 0, 1,
            ))),
        );
        assert_eq!(&v6[10..12], &[0x00, 0x01]);
        assert_eq!(v6.len(), plain.len() + 31);
        assert_eq!(
            &v6[v6.len() - 12..],
            &[0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0, 0, 0, 0, 0]
        );
    }
}

#[tokio::test]
async fn h2c_shutdown_interrupts_pending_stream_and_prevents_redial() {
    use super::{DohNameServer, NameServer};
    use crate::common::errors::Error;
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = DohNameServer::new(format!("h2c+local://{}", peer.local_addr().unwrap()));
    assert_eq!(
        server.name(),
        format!("DOHL//{}", peer.local_addr().unwrap())
    );
    let query = server.query_ip("pending.example");
    let shutdown = async {
        let (mut socket, _) = peer.accept().await.unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        server.shutdown();
        socket.read_to_end(&mut Vec::new()).await.unwrap();
    };
    timeout(Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(query, shutdown);
        assert!(matches!(result, Err(Error::Closed)));
        assert!(matches!(
            server.query_ip("next.example").await,
            Err(Error::Closed)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2c_routed_self_resolution_is_rejected_before_dispatch() {
    use super::{DohNameServer, NameServer};
    use crate::common::errors::Error;
    let server = DohNameServer::new_routed(
        "H2C://resolver.example/dns-query",
        None,
        Default::default(),
        None,
    );
    assert_eq!(server.name(), "DOH//resolver.example");
    assert_eq!(server.url(), "https://resolver.example/dns-query");
    assert!(matches!(
        server.query_ip("resolver.example.").await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        server.query_ip("other.example").await,
        Err(Error::Config(_))
    ));
}
