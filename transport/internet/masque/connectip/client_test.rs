//! Increment 169: HTTP/3 prerequisite proof for the MASQUE runtime.
//! Loopback client/server over the vendored h3 + h3-quinn: Extended
//! CONNECT (`connect-ip`), peer SETTINGS inspection including the
//! datagram-draft-00 additional setting, capsule exchange on the
//! request stream, and QUIC datagrams framed with the quarter stream
//! ID (RFC 9297). Mirrors the shape of Go `connectip/client_test.go`;
//! the full client/proxy binding follows in a later increment.
//!
//! Requires UDP; in the Muse sandbox this fails with EPERM and is
//! proven on the VPS instead.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};

use super::capsule::parse_capsule_frame;
use super::capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AddressRequestId, AssignedAddress,
    CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST,
};
use super::{Prefix, append_quic_varint, parse_quic_varint};

const SETTING_DATAGRAM_DRAFT_00: u64 = 0x276;

fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(64 * 1024));
    transport
}

async fn recv_capsule<S, B>(stream: &mut S, buf: &mut Vec<u8>) -> (u64, Vec<u8>)
where
    S: CapsuleRecv<B>,
    B: Buf,
{
    loop {
        if let Some(frame) = parse_capsule_frame(buf) {
            buf.drain(..frame.consumed);
            return (frame.capsule_type, frame.payload);
        }
        let chunk = stream.recv_chunk().await.expect("capsule chunk");
        buf.extend_from_slice(&chunk);
    }
}

trait CapsuleRecv<B: Buf> {
    async fn recv_chunk(&mut self) -> Option<Vec<u8>>;
}

impl<T, B> CapsuleRecv<B> for h3::client::RequestStream<T, B>
where
    T: h3::quic::BidiStream<B>,
    B: Buf,
{
    async fn recv_chunk(&mut self) -> Option<Vec<u8>> {
        self.recv_data()
            .await
            .expect("recv_data")
            .map(|mut data| data.copy_to_bytes(data.remaining()).to_vec())
    }
}

impl<T, B> CapsuleRecv<B> for h3::server::RequestStream<T, B>
where
    T: h3::quic::BidiStream<B>,
    B: Buf,
{
    async fn recv_chunk(&mut self) -> Option<Vec<u8>> {
        self.recv_data()
            .await
            .expect("recv_data")
            .map(|mut data| data.copy_to_bytes(data.remaining()).to_vec())
    }
}

#[tokio::test]
async fn h3_extended_connect_ip_capsule_and_datagram() {
    tokio::time::timeout(Duration::from_secs(20), async {
        // Server endpoint, presenting the cert_test leaf like Go's
        // tlsConf.
        let server_tls = super::cert_test::tls_conf();
        let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::new(transport_config()));
        let server_endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let conn = server_endpoint.accept().await.unwrap().await.unwrap();
            let datagrams = h3_quinn::Connection::new(conn.clone()).datagram_handle();
            let mut builder = h3::server::builder();
            builder
                .enable_extended_connect(true)
                .enable_datagram(true)
                .additional_setting(SETTING_DATAGRAM_DRAFT_00, 1);
            let mut h3_conn = builder
                .build(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            let resolver = h3_conn.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(req.method(), http::Method::CONNECT);
            assert_eq!(
                req.extensions().get::<h3::ext::Protocol>().copied(),
                Some(h3::ext::Protocol::CONNECT_IP)
            );
            let stream_id = stream.id().into_inner();
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();

            // Capsule: ADDRESS_REQUEST in, ADDRESS_ASSIGN out.
            let (capsule_type, payload) = recv_capsule(&mut stream, &mut Vec::new()).await;
            assert_eq!(capsule_type, CAPSULE_TYPE_ADDRESS_REQUEST);
            let request = AddressRequestCapsule::parse(&payload).unwrap();
            assert_eq!(request.request_ids, vec![AddressRequestId(1)]);
            let assign = AddressAssignCapsule {
                assigned_addresses: vec![AssignedAddress {
                    request_id: AddressRequestId(1),
                    ip_prefix: Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 32),
                }],
            };
            stream
                .send_data(Bytes::from(assign.encode()))
                .await
                .unwrap();

            // Datagram: quarter-stream-id framed IP packet, echoed back.
            let datagram = datagrams.recv_datagram().await.unwrap();
            let (quarter_id, consumed) = parse_quic_varint(&datagram).unwrap();
            assert_eq!(quarter_id * 4, stream_id);
            assert_eq!(&datagram[consumed..], b"ip-packet");
            datagrams.send_datagram(datagram).unwrap();
            assert!(datagrams.max_datagram_size().is_some());
            // Keep the connection alive until the client is done.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        // Client endpoint, verifying against the cert_test CA pool
        // with ServerName "localhost" like Go's dialHTTP3.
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
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_config);
        let conn = client_endpoint
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let datagrams = h3_quinn::Connection::new(conn.clone()).datagram_handle();

        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (mut driver, mut send_request) = builder
            .build(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver = tokio::spawn(async move { driver.wait_idle().await });

        // Peer SETTINGS, like Go connectip.Client.Dial checks.
        let settings = send_request.wait_peer_settings().await.unwrap();
        assert!(settings.enable_extended_connect());
        assert!(settings.enable_datagram());
        assert_eq!(
            settings.additional_setting(SETTING_DATAGRAM_DRAFT_00),
            Some(1)
        );

        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://example.com/.well-known/masque/ip/*/*/")
            .header("capsule-protocol", "?1")
            .body(())
            .unwrap();
        req.extensions_mut().insert(h3::ext::Protocol::CONNECT_IP);
        let mut stream = send_request.send_request(req).await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), 200);
        let stream_id = stream.id().into_inner();

        let request = AddressRequestCapsule {
            request_ids: vec![AddressRequestId(1)],
            prefixes: vec![Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
        };
        stream
            .send_data(Bytes::from(request.encode()))
            .await
            .unwrap();
        let (capsule_type, payload) = recv_capsule(&mut stream, &mut Vec::new()).await;
        assert_eq!(capsule_type, CAPSULE_TYPE_ADDRESS_ASSIGN);
        let assign = AddressAssignCapsule::parse(&payload).unwrap();
        assert_eq!(assign.assigned_addresses.len(), 1);
        assert_eq!(
            assign.assigned_addresses[0].ip_prefix,
            Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 32)
        );

        let mut datagram = Vec::new();
        append_quic_varint(&mut datagram, stream_id / 4);
        datagram.extend_from_slice(b"ip-packet");
        datagrams.send_datagram(Bytes::from(datagram)).unwrap();
        let echoed = datagrams.recv_datagram().await.unwrap();
        let (quarter_id, consumed) = parse_quic_varint(&echoed).unwrap();
        assert_eq!(quarter_id * 4, stream_id);
        assert_eq!(&echoed[consumed..], b"ip-packet");

        server.await.unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}

/// Interop against the independent Go peer in
/// `testing/interop/masque/h3` (official Xray-core connectip proxy
/// over quic-go HTTP/3). Ignored unless `XRAY_MASQUE_H3_GO` points at
/// the built driver; needs UDP, so proven on the VPS.
#[tokio::test]
#[ignore = "needs XRAY_MASQUE_H3_GO driver and UDP"]
async fn independent_go_h3_connect_ip() {
    let driver_path = std::env::var("XRAY_MASQUE_H3_GO").expect("XRAY_MASQUE_H3_GO");
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut child = tokio::process::Command::new(&driver_path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut stdout, &mut line)
            .await
            .unwrap();
        let mut parts = line.split_whitespace();
        let server_addr: std::net::SocketAddr = parts.next().unwrap().parse().unwrap();
        let cert_der = base64_decode(parts.next().unwrap());

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(Arc::new(transport_config()));
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_config);
        let conn = client_endpoint
            .connect(server_addr, "127.0.0.1")
            .unwrap()
            .await
            .unwrap();
        let datagrams = h3_quinn::Connection::new(conn.clone()).datagram_handle();

        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (mut driver, mut send_request) = builder
            .build(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver = tokio::spawn(async move { driver.wait_idle().await });

        let settings = send_request.wait_peer_settings().await.unwrap();
        assert!(settings.enable_extended_connect());
        assert!(settings.enable_datagram());

        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://example.com/.well-known/masque/ip/*/*/")
            .header("capsule-protocol", "?1")
            .body(())
            .unwrap();
        req.extensions_mut().insert(h3::ext::Protocol::CONNECT_IP);
        let mut stream = send_request.send_request(req).await.unwrap();
        let stream_id = stream.id().into_inner();

        // Send the ADDRESS_REQUEST capsule before reading the response:
        // the Go proxy flushes response headers with its first capsule.
        let request = AddressRequestCapsule {
            request_ids: vec![AddressRequestId(1)],
            prefixes: vec![Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
        };
        stream
            .send_data(Bytes::from(request.encode()))
            .await
            .unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
        // The Go proxy advertises its route first (flushing headers).
        let mut capsule_buf = Vec::new();
        let (capsule_type, payload) = loop {
            let (capsule_type, payload) = recv_capsule(&mut stream, &mut capsule_buf).await;
            if capsule_type == CAPSULE_TYPE_ADDRESS_ASSIGN {
                break (capsule_type, payload);
            }
        };
        assert_eq!(capsule_type, CAPSULE_TYPE_ADDRESS_ASSIGN);
        let assign = AddressAssignCapsule::parse(&payload).unwrap();
        assert_eq!(
            assign.assigned_addresses[0].ip_prefix,
            Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 32)
        );

        // IP packet datagram: quarter stream ID + context ID 0 + packet.
        let packet: [u8; 20] = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 198, 51, 100, 1,
        ];
        let mut datagram = Vec::new();
        append_quic_varint(&mut datagram, stream_id / 4);
        append_quic_varint(&mut datagram, 0);
        datagram.extend_from_slice(&packet);
        datagrams.send_datagram(Bytes::from(datagram)).unwrap();
        let echoed = datagrams.recv_datagram().await.unwrap();
        let (quarter_id, consumed) = parse_quic_varint(&echoed).unwrap();
        assert_eq!(quarter_id * 4, stream_id);
        let (context_id, consumed2) = parse_quic_varint(&echoed[consumed..]).unwrap();
        assert_eq!(context_id, 0);
        // Go WritePacket decrements TTL and fixes the IPv4 checksum.
        let echoed_packet = &echoed[consumed + consumed2..];
        assert_eq!(echoed_packet.len(), packet.len());
        assert_eq!(echoed_packet[8], packet[8] - 1);
        assert_eq!(&echoed_packet[12..16], &packet[16..20]);
        assert_eq!(&echoed_packet[16..20], &packet[12..16]);

        assert!(child.wait().await.unwrap().success());
        driver.abort();
    })
    .await
    .unwrap();
}

fn base64_decode(input: &str) -> Vec<u8> {
    use crate::common::base64::Engine as _;
    crate::common::base64::engine::general_purpose::STANDARD
        .decode(input)
        .unwrap()
}

/// Increment 170: same Go proxy peer, but through the real
/// `ClientConn::dial` + `Conn` runtime instead of raw h3 calls.
#[tokio::test]
#[ignore = "needs XRAY_MASQUE_H3_GO driver and UDP"]
async fn independent_go_h3_connect_ip_client_conn() {
    let driver_path = std::env::var("XRAY_MASQUE_H3_GO").expect("XRAY_MASQUE_H3_GO");
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut child = tokio::process::Command::new(&driver_path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut stdout, &mut line)
            .await
            .unwrap();
        let mut parts = line.split_whitespace();
        let server_addr: std::net::SocketAddr = parts.next().unwrap().parse().unwrap();
        let cert_der = base64_decode(parts.next().unwrap());

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(Arc::new(transport_config()));
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_config);
        let conn = client_endpoint
            .connect(server_addr, "127.0.0.1")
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
        let driver = tokio::spawn(async move { driver.wait_idle().await });

        let client = super::client::ClientConn::new(send_request, datagrams);
        let req =
            super::request::new_request("https://example.com/.well-known/masque/ip/*/*/").unwrap();
        let (conn, response) = client.dial(&req).await.unwrap();
        assert_eq!(response.status(), 200);
        conn.request_addresses(&[Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)])
            .await
            .unwrap();
        let assigned = conn.receive_address_assignment().await.unwrap();
        assert_eq!(
            assigned[0].ip_prefix,
            Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 32)
        );
        let routes = conn.routes().await.unwrap();
        assert_eq!(routes.len(), 1);
        let mut packet = super::conn_test::ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        assert!(conn.write_packet(&mut packet).await.unwrap().is_none());
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(buf[8], 63); // reply TTL decremented by Go write
        assert!(child.wait().await.unwrap().success());
        conn.close().await.unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}
