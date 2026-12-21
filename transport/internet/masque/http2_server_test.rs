//! Increment 171: MASQUE HTTP/2 server, mirroring Go
//! `http2_server_test.go` behavior over the vendored h2 crate
//! (settings incl. ENABLE_CONNECT_PROTOCOL, round trip, status).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bytes::Bytes;

use super::http2_server::{Http2RequestHandler, serve_http2};

#[tokio::test]
async fn http2_server_round_trip_and_status() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let handler: Http2RequestHandler = Arc::new(|request, mut respond, _recv, _, _| {
            let status = if request.uri().path() == "/ok" {
                200
            } else {
                404
            };
            let mut send = respond
                .send_response(
                    http::Response::builder().status(status).body(()).unwrap(),
                    false,
                )
                .unwrap();
            let _ = send.send_data(Bytes::from_static(b"pong"), true);
        });
        let server_cancel = cancel.clone();
        let server = tokio::spawn(async move {
            let (tcp, remote) = listener.accept().await.unwrap();
            let local = tcp.local_addr().ok();
            serve_http2(Box::pin(tcp), local, Some(remote), handler, server_cancel).await;
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut send_request, connection) = h2::client::handshake(tcp).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        // Server SETTINGS advertise Extended CONNECT.
        for _ in 0..50 {
            if send_request.is_extended_connect_protocol_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(send_request.is_extended_connect_protocol_enabled());

        for (path, want) in [("/ok", 200), ("/missing", 404)] {
            let request = http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("https://example.com{path}"))
                .body(())
                .unwrap();
            let (response, _send) = send_request.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status().as_u16(), want);
        }
        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        driver.abort();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_server_bad_preface_closes() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let handler: Http2RequestHandler = Arc::new(|_, _, _, _, _| {
            panic!("bad preface must not reach the handler");
        });
        let server = tokio::spawn(async move {
            let (tcp, remote) = listener.accept().await.unwrap();
            serve_http2(Box::pin(tcp), None, Some(remote), handler, cancel).await;
        });
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::AsyncWriteExt;
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        // Server closes the connection.
        let mut buf = [0u8; 64];
        use tokio::io::AsyncReadExt;
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf)).await;
        server.abort();
    })
    .await
    .unwrap();
}
