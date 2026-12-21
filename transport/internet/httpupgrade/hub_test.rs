use super::{httpupgrade::HttpUpgradeStream, hub::accept_stream};
use crate::common::net::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn head(peer: &mut tokio::io::DuplexStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(peer.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}
const PATCH: &[u8] = b"PATCH /tunnel%3Fx=1 HTTP/1.1\r\nHost: SERVER.EXAMPLE:443\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
const MARKER: &[u8] = b"HTTP/ 200 OK\r\n\r\n";

#[tokio::test]
async fn enhanced_small_buffers_cannot_deadlock_and_preserve_application_bytes() {
    let (mut peer, stream) = tokio::io::duplex(1);
    let server = tokio::spawn(async move {
        let mut stream =
            accept_stream(Box::pin(stream), Some("server.example"), Some("tunnel?x=1"))
                .await
                .unwrap();
        let mut data = [0; 6];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"abcdef");
        stream.write_all(&data).await.unwrap();
    });
    peer.write_all(b"GET / HTTP/1.1\r\nHost: front.example\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        head(&mut peer).await,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    );
    peer.write_all(PATCH).await.unwrap();
    peer.write_all(MARKER).await.unwrap();
    assert!(
        head(&mut peer)
            .await
            .starts_with("HTTP/1.1 101 Switching Protocols\r\n")
    );
    peer.write_all(b"abcdef").await.unwrap();
    let mut data = [0; 6];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"abcdef");
    server.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn markerless_partial_and_coalesced_prefixes_follow_peek_rules() {
    for (prefix, fail) in [
        (b"".as_slice(), false),
        (b"HTTP/ ", true),
        (b"HTTP", false),
        (b"ordinary application bytes", false),
        (b"HTTP/ 200 OK\r\n\r\npayload", false),
    ] {
        let (mut peer, stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            accept_stream(
                Box::pin(stream),
                Some("server.example"),
                Some("/tunnel?x=1"),
            )
            .await
        });
        peer.write_all(PATCH).await.unwrap();
        peer.write_all(prefix).await.unwrap();
        assert!(head(&mut peer).await.starts_with("HTTP/1.1 101 "));
        let result = server.await.unwrap();
        if fail {
            assert!(result.is_err());
        } else {
            let mut stream = result.unwrap();
            let expected = prefix.strip_prefix(MARKER).unwrap_or(prefix);
            let mut data = vec![0; expected.len()];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(data, expected);
            // The peek timeout ceases after handshake; later data is unaffected.
            tokio::time::sleep(std::time::Duration::from_secs(20)).await;
            peer.write_all(b"later").await.unwrap();
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"later");
        }
    }
}

#[tokio::test]
async fn rejects_bodies_duplicate_host_and_non_get_camouflage() {
    for request in [
        "GET /tunnel HTTP/1.1\r\nHost: server.example\r\nContent-Length: 1\r\n\r\nx",
        "GET /tunnel HTTP/1.1\r\nHost: server.example\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET /tunnel HTTP/1.1\r\nHost: server.example\r\nHost: other\r\n\r\n",
        "PATCH /wrong HTTP/1.1\r\nHost: server.example\r\n\r\n",
        "GET /%XX HTTP/1.1\r\nHost: server.example\r\n\r\n",
    ] {
        let (mut peer, stream) = tokio::io::duplex(4096);
        peer.write_all(request.as_bytes()).await.unwrap();
        assert!(
            accept_stream(Box::pin(stream), Some("server.example"), Some("/tunnel"))
                .await
                .is_err(),
            "{request}"
        );
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
}

#[tokio::test(start_paused = true)]
async fn camouflage_limit_and_total_deadline_release_stream() {
    let (mut peer, stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move { accept_stream(Box::pin(stream), None, None).await });
    for _ in 0..8 {
        peer.write_all(b"GET /wrong HTTP/1.1\r\nHost: front\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut peer).await.starts_with("HTTP/1.1 200 OK"));
    }
    assert!(server.await.unwrap().is_err());
    let (mut peer, stream) = tokio::io::duplex(1);
    let result = accept_stream(Box::pin(stream), None, None).await;
    assert!(result.is_err());
    assert_eq!(
        peer.read_u8().await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn ordinary_upgrade_matches_primary_accept_key_and_exact_headers() {
    let (mut peer, stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        HttpUpgradeStream::server_handshake(
            Box::pin(stream),
            Some("server.example"),
            Some("/tunnel"),
        )
        .await
        .unwrap()
    });
    // Substring host and Connection token lists are camouflage, never upgrades.
    for headers in [
        "Host: server.example.evil\r\nConnection: Upgrade",
        "Host: server.example\r\nConnection: keep-alive, Upgrade",
    ] {
        peer.write_all(
            format!("GET /tunnel HTTP/1.1\r\n{headers}\r\nUpgrade: websocket\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        assert!(head(&mut peer).await.starts_with("HTTP/1.1 200 OK"));
    }
    peer.write_all(b"GET /tunnel?query=ignored HTTP/1.1\r\nHost: server.example\r\nConnection: uPgRaDe\r\nUpgrade: WebSocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\nfirst").await.unwrap();
    assert!(
        head(&mut peer)
            .await
            .contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n")
    );
    let mut stream: BoxStream = server.await.unwrap();
    let mut data = [0; 5];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"first");
}
