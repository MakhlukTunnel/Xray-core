//! Increment 171: MASQUE HTTP/2 client connection, mirroring Go
//! `http2_test.go` behavior over the vendored h2 crate (single
//! stream, Extended CONNECT settings, ping answers).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use super::conn::HttpConn;
use super::http2::Http2ClientConn;

#[tokio::test]
async fn http2_client_single_stream_and_settings() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake::<_, Bytes>(tcp).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), http::Method::CONNECT);
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            send.send_data(Bytes::from_static(b"hello"), true).unwrap();
            tokio::spawn(async move {
                while let Some(result) = connection.accept().await {
                    if result.is_err() {
                        break;
                    }
                }
            });
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let local = tcp.local_addr().ok();
        let conn = Http2ClientConn::new(Box::pin(tcp), local, Some(addr), Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(conn.remote_addr(), Some(addr));
        let mut send_request = conn.take_send_request().unwrap();
        // Second stream use fails like Go errHTTP2StreamUsed.
        assert!(conn.take_send_request().is_err());
        // Wait for peer SETTINGS: Extended CONNECT enabled.
        for _ in 0..50 {
            if conn.extended_connect_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(conn.extended_connect_enabled());
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://example.com/.well-known/masque/ip/*/*/")
            .body(())
            .unwrap();
        let (response, _send) = send_request.send_request(request, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        conn.close();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_client_keepalive_ping() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake::<_, Bytes>(tcp).await.unwrap();
            // Drive the connection so pings are answered.
            tokio::spawn(async move {
                while let Some(result) = connection.accept().await {
                    if result.is_err() {
                        break;
                    }
                }
            });
            tokio::time::sleep(Duration::from_millis(600)).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let conn =
            Http2ClientConn::new(Box::pin(tcp), None, Some(addr), Duration::from_millis(100))
                .await
                .unwrap();
        tokio::time::sleep(Duration::from_millis(450)).await;
        // Still usable after keepalive pings.
        assert!(conn.take_send_request().is_ok());
        conn.close();
        server.await.unwrap();
        let _ = Arc::new(());
    })
    .await
    .unwrap();
}
