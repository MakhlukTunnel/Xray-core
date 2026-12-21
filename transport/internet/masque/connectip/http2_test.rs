//! Increment 170: CONNECT-IP over HTTP/2 loopback (vendored h2),
//! mirroring Go `http2_test.go`, plus StreamBuffer behavior.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bytes::Bytes;

use super::Prefix;
use super::http2::{Http2ClientConn, StreamBuffer};
use super::proxy::{Proxy, parse_proxy_request_h2};
use super::request::new_request;

fn prefix(addr: [u8; 4], bits: u8) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::from(addr)), bits)
}

#[tokio::test]
async fn http2_client_proxy_address_route_and_packet() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake::<_, Bytes>(tcp).await.unwrap();
            let (req, respond) = connection.accept().await.unwrap().unwrap();
            parse_proxy_request_h2(&req).unwrap();
            let conn = Proxy::proxy_h2(respond, req.into_body(), false).unwrap();
            // Drive the h2 connection in the background.
            tokio::spawn(async move {
                while let Some(result) = connection.accept().await {
                    if result.is_err() {
                        break;
                    }
                }
            });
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
            echo[12..16].copy_from_slice(&[198, 51, 100, 1]);
            echo[16..20].copy_from_slice(&[192, 0, 2, 2]);
            echo[8] = 64;
            conn.write_packet(&mut echo).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            conn.close().await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (send_request, connection) = h2::client::handshake(tcp).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let client = Http2ClientConn::new(send_request);
        let req = new_request("https://example.com/.well-known/masque/ip/*/*/").unwrap();
        let (conn, response) = client.dial(&req).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(conn.max_packet_size(), super::conn::MAX_CAPSULE_PACKET_SIZE);
        conn.request_addresses(&[prefix([0, 0, 0, 0], 32)])
            .await
            .unwrap();
        let assigned = conn.receive_address_assignment().await.unwrap();
        assert_eq!(assigned[0].ip_prefix, prefix([192, 0, 2, 2], 32));
        assert_eq!(conn.routes().await.unwrap().len(), 1);
        let mut packet = super::conn_test::ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        conn.write_packet(&mut packet).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[12..16], &[198, 51, 100, 1]);
        conn.close().await.unwrap();
        server_task.await.unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_buffer_blocks_and_closes() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let buffer = StreamBuffer::new();
        buffer.write(b"hello").await.unwrap();
        let mut out = [0u8; 3];
        assert_eq!(buffer.read(&mut out).await.unwrap(), 3);
        assert_eq!(&out, b"hel");
        // Fill beyond the bound: the next write blocks until a read.
        let big = vec![7u8; super::http2::MAX_STREAM_BUFFER];
        buffer.write(&big).await.unwrap();
        let writer = tokio::spawn({
            let buffer = buffer.clone();
            async move { buffer.write(b"x").await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!writer.is_finished());
        let mut drain = vec![0u8; super::http2::MAX_STREAM_BUFFER + 2];
        let n = buffer.read(&mut drain).await.unwrap();
        assert!(n >= 2);
        writer.await.unwrap().unwrap();
        buffer.close();
        // Drain the rest, then EOF.
        loop {
            let n = buffer.read(&mut drain).await.unwrap();
            if n == 0 {
                break;
            }
        }
        // Write after close fails.
        assert!(buffer.write(b"y").await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_buffer_close_with_error_and_deadline() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let buffer = StreamBuffer::new();
        buffer.write(b"data").await.unwrap();
        buffer.close_with_error("boom");
        let mut out = [0u8; 8];
        assert!(buffer.read(&mut out).await.is_err());
        assert!(buffer.write(b"x").await.is_err());

        let buffer = StreamBuffer::new();
        let big = vec![7u8; super::http2::MAX_STREAM_BUFFER];
        buffer.write(&big).await.unwrap();
        buffer.set_write_deadline(Some(std::time::Instant::now() + Duration::from_millis(50)));
        assert!(buffer.write(b"x").await.is_err());
    })
    .await
    .unwrap();
}
