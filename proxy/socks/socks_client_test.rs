#[cfg(test)]
mod tests {
    use crate::common::net::{Address, Destination, Network};
    use crate::features::inbound::InboundHandler;
    use crate::proxy::socks::protocol::SocksProtocol;
    use crate::proxy::socks::{Server, Settings};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn udp_association_keeps_control_until_close_and_uses_wildcard_relay_port() {
        use crate::common::protocol::SessionContext;
        use crate::features::outbound::OutboundHandler;
        use crate::proxy::socks::Client;
        use tokio::net::{TcpListener, UdpSocket};
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = Client::new("test", listener.local_addr().unwrap().into());
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = Destination::udp(Address::domain("echo.test"), 53);
            let session = SessionContext::new("in", target);
            let peer = async {
                let (mut control, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                control.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                control.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                control.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut reply = [0; 22];
                reply[0] = 5;
                reply[3] = 4;
                reply[20..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&reply).await.unwrap();
                let mut buf = [0; 128];
                let (n, source) = relay.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"\0\0\0\x03\x09echo.test\0\x35hi");
                assert_eq!(
                    control.try_read(&mut buf).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                relay
                    .send_to(b"\0\0\0\x01\x7f\0\0\x01\0\x35ok", source)
                    .await
                    .unwrap();
                assert_eq!(control.read(&mut buf).await.unwrap(), 0);
            };
            let exchange = async {
                let conn = client.connect_packet(&session).await.unwrap();
                conn.send(b"hi").await.unwrap();
                let (reply, source) = conn.recv_from().await.unwrap();
                assert_eq!(reply, b"ok");
                assert_eq!(
                    source,
                    Destination::udp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 53)
                );
                conn.close();
                assert!(conn.recv().await.is_err());
                conn
            };
            let (_, _still_referenced) = tokio::join!(peer, exchange);
        })
        .await
        .expect("UDP association or TCP close stalled");
    }

    #[tokio::test]
    async fn test_socks5_client_and_server_handshake() {
        let server = Server::new("socks-in");
        let (client_stream, server_stream) = tokio::io::duplex(256);

        let target = Destination {
            network: Network::Tcp,
            address: Address::Domain("www.example.com".to_string()),
            port: 443,
        };

        let server_task = tokio::spawn(async move {
            let fake_remote: SocketAddr = "127.0.0.1:54321".parse().unwrap();
            let res = server
                .handle_connection(Box::pin(server_stream), fake_remote)
                .await
                .unwrap();
            assert_eq!(res.session.destination.port, 443);
            assert_eq!(
                res.session.destination.address,
                Address::Domain("www.example.com".to_string())
            );

            let mut stream = res.stream;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });

        let mut client = client_stream;
        SocksProtocol::client_handshake(&mut client, &target)
            .await
            .unwrap();

        client.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_client_authenticates_to_password_server_and_rejects_bad_credentials() {
        let settings = Settings {
            auth: Some("password".into()),
            accounts: HashMap::from([("alice".into(), "secret".into())]),
            ..Default::default()
        };
        let server = Server::with_settings("socks-auth", settings.clone()).unwrap();
        let target = Destination::tcp(Address::domain("example.test"), 443);
        let (mut client, server_stream) = tokio::io::duplex(256);
        let server_task = tokio::spawn(async move {
            let remote: SocketAddr = "127.0.0.1:54321".parse().unwrap();
            server
                .handle_connection(Box::pin(server_stream), remote)
                .await
        });
        SocksProtocol::client_handshake_with_auth(&mut client, &target, Some(("alice", "secret")))
            .await
            .unwrap();
        let accepted = server_task.await.unwrap().unwrap();
        assert_eq!(accepted.session.user.unwrap().email, "alice");

        let server = Server::with_settings("socks-auth-bad", settings).unwrap();
        let (mut client, server_stream) = tokio::io::duplex(256);
        let server_task = tokio::spawn(async move {
            let remote: SocketAddr = "127.0.0.1:54321".parse().unwrap();
            server
                .handle_connection(Box::pin(server_stream), remote)
                .await
        });
        let error = SocksProtocol::client_handshake_with_auth(
            &mut client,
            &target,
            Some(("alice", "wrong")),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("rejected credentials"));
        assert!(server_task.await.unwrap().is_err());
    }
}
