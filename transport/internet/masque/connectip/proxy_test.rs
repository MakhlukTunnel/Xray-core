//! Increment 170: HTTP/3 client <-> proxy loopback over the vendored
//! h3/h3-quinn, mirroring Go `proxy_test.go`, plus interop with the
//! independent Go client in `testing/interop/masque/h3client`.
//!
//! Requires UDP; in the Muse sandbox this fails with EPERM and is
//! proven on the VPS instead.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use super::Prefix;
use super::client::ClientConn;
use super::conn::DatagramRouter;
use super::proxy::{Proxy, parse_proxy_request_h3};
use super::request::new_request;

fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(64 * 1024));
    transport
}

struct TestServer {
    addr: std::net::SocketAddr,
    endpoint: quinn::Endpoint,
}

fn test_server() -> TestServer {
    // Present the cert_test leaf like Go's tlsConf.
    let server_tls = super::cert_test::tls_conf();
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_config.transport_config(Arc::new(transport_config()));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    TestServer { addr, endpoint }
}

async fn accept_proxy_conn(endpoint: quinn::Endpoint) -> Arc<super::conn::Conn> {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let router = DatagramRouter::new(h3_quinn::Connection::new(conn.clone()).datagram_handle());
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let mut h3_conn = builder
        .build(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    // Drive the connection in the background.
    let (resolver_tx, resolver_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let resolver = h3_conn.accept().await.unwrap().unwrap();
        let _ = resolver_tx.send(resolver);
        // Keep driving until the connection closes.
        loop {
            match h3_conn.accept().await {
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    });
    let resolver = resolver_rx.await.unwrap();
    let (req, stream) = resolver.resolve_request().await.unwrap();
    parse_proxy_request_h3(&req).unwrap();
    Proxy::proxy_h3(stream, router).await.unwrap()
}

async fn dial_client(
    server: &TestServer,
) -> (
    Arc<super::conn::Conn>,
    tokio::task::JoinHandle<()>,
    quinn::Endpoint,
    ClientConn,
) {
    // Verify against the cert_test CA pool, ServerName "localhost"
    // like Go's dialHTTP3.
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(super::cert_test::cert_pool())
    .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    client_config.transport_config(Arc::new(transport_config()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect(server.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let datagrams = h3_quinn::Connection::new(conn.clone()).datagram_handle();
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let (mut driver, send_request) = builder
        .build(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let client = ClientConn::new(send_request, datagrams);
    let req = new_request("https://example.com/.well-known/masque/ip/*/*/").unwrap();
    let (conn, response) = client.dial(&req).await.unwrap();
    assert_eq!(response.status(), 200);
    (conn, driver, endpoint, client)
}

fn prefix(addr: [u8; 4], bits: u8) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::from(addr)), bits)
}

#[tokio::test]
async fn h3_client_proxy_address_route_and_packet() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let server = test_server();
        let server_task = tokio::spawn({
            let endpoint = server.endpoint.clone();
            async move {
                let conn = accept_proxy_conn(endpoint).await;
                let request = conn.receive_address_request().await.unwrap();
                request
                    .respond(&[Some(prefix([192, 0, 2, 2], 32))], &[])
                    .await
                    .unwrap();
                conn.advertise_route(vec![super::capsule::IpRoute {
                    start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                    ip_protocol: 0,
                }])
                .await
                .unwrap();
                let mut buf = [0u8; 2048];
                let n = conn.read_packet(&mut buf).await.unwrap();
                assert_eq!(&buf[12..16], &[192, 0, 2, 2]);
                assert_eq!(buf[8], 63);
                let mut echo = buf[..n].to_vec();
                // Swap src/dst for the reply.
                echo[12..16].copy_from_slice(&[198, 51, 100, 1]);
                echo[16..20].copy_from_slice(&[192, 0, 2, 2]);
                echo[8] = 64;
                conn.write_packet(&mut echo).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                conn.close().await.unwrap();
            }
        });
        let (client, driver, _endpoint, _client_conn) = dial_client(&server).await;
        assert!(client.max_packet_size() > 1000);
        client
            .request_addresses(&[prefix([0, 0, 0, 0], 32)])
            .await
            .unwrap();
        let assigned = client.receive_address_assignment().await.unwrap();
        assert_eq!(assigned[0].ip_prefix, prefix([192, 0, 2, 2], 32));
        let routes = client.routes().await.unwrap();
        assert_eq!(routes.len(), 1);
        let mut packet = super::conn_test::ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        assert!(client.write_packet(&mut packet).await.unwrap().is_none());
        let mut buf = [0u8; 2048];
        let n = client.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[12..16], &[198, 51, 100, 1]);
        assert_eq!(buf[8], 63);
        // Let the server finish its close first: closing the client
        // here races the server's read/write and flakes as a remote
        // stream reset on slower runners.
        server_task.await.unwrap();
        client.close().await.unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}

/// Interop: official Go connectip client (quic-go HTTP/3) against
/// the Rust proxy. Ignored unless `XRAY_MASQUE_H3CLIENT_GO` points at
/// the built driver; needs UDP, so proven on the VPS.
#[tokio::test]
#[ignore = "needs XRAY_MASQUE_H3CLIENT_GO driver and UDP"]
async fn independent_go_h3_client() {
    let driver_path = std::env::var("XRAY_MASQUE_H3CLIENT_GO").expect("XRAY_MASQUE_H3CLIENT_GO");
    tokio::time::timeout(Duration::from_secs(25), async {
        let server = test_server();
        let cert_b64 = {
            use crate::common::base64::Engine as _;
            // The driver verifies the leaf against this CA.
            crate::common::base64::engine::general_purpose::STANDARD
                .encode(super::cert_test::test_certs().ca_der.as_ref())
        };
        let mut child = tokio::process::Command::new(&driver_path)
            .arg(server.addr.to_string())
            .arg(cert_b64)
            .spawn()
            .unwrap();
        let conn = accept_proxy_conn(server.endpoint.clone()).await;
        let request = conn.receive_address_request().await.unwrap();
        request
            .respond(&[Some(prefix([192, 0, 2, 2], 32))], &[])
            .await
            .unwrap();
        conn.advertise_route(vec![super::capsule::IpRoute {
            start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        }])
        .await
        .unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[12..16], &[192, 0, 2, 2]);
        let mut echo = buf[..n].to_vec();
        echo[12..16].copy_from_slice(&[198, 51, 100, 1]);
        echo[16..20].copy_from_slice(&[192, 0, 2, 2]);
        echo[8] = 64;
        conn.write_packet(&mut echo).await.unwrap();
        assert!(child.wait().await.unwrap().success());
        conn.close().await.unwrap();
    })
    .await
    .unwrap();
}
