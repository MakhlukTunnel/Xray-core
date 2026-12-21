use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(template: &str) -> Config {
    Config::new(
        serde_json::from_value(serde_json::json!({
            "host":"ssh.example", "path":"/tunnel", "rawRequest":template
        }))
        .unwrap(),
        "2001:db8::1".into(),
        22,
        "tls.example".into(),
    )
    .unwrap()
}

async fn response(bytes: &[u8]) -> Result<Vec<u8>> {
    let (socket, mut peer) = tokio::io::duplex(128);
    let bytes = bytes.to_vec();
    let server = tokio::spawn(async move {
        let mut payload = [0; 4];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"PAYL");
        let _ = peer.write_all(&bytes).await;
    });
    let result = match config("PAYL").connect(Box::pin(socket)).await {
        Ok(mut stream) => {
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await?;
            Ok(bytes)
        }
        Err(error) => Err(error),
    };
    server.await.unwrap();
    result
}

#[test]
fn renders_markers_and_preserves_rotation_state_across_clones() {
    let config = config(
        "[METHOD] [SSH] [PROTOCOL][CRLF]Host: [HOST][CRLF]SNI: [sni][crlf]IP: [ip][crlf]Port: [port][crlf]Path: [path][crlf]Choice: [rotate=a;b][crlf*2]",
    );
    for (config, choice) in [(&config, "a"), (&config.clone(), "b"), (&config, "a")] {
        assert_eq!(
            config.render(),
            format!(
                "CONNECT [2001:db8::1]:22 HTTP/1.1\r\nHost: ssh.example\r\nSNI: tls.example\r\nIP: 2001:db8::1\r\nPort: 22\r\nPath: /tunnel\r\nChoice: {choice}\r\n\r\n"
            )
        );
    }
    assert!(!format!("{:?}", config.settings).contains("Choice"));
    let mut config = config.clone();
    config.settings.host = None;
    config.settings.raw_request = Some(RawRequest::Text(
        "[host] [random=a;b] [auth][proxy_auth][real_raw][unknown]".into(),
    ));
    assert!(matches!(
        config.render().as_str(),
        "tls.example a \r\n\r\n[unknown]" | "tls.example b \r\n\r\n[unknown]"
    ));
}

#[tokio::test]
async fn sends_exact_payload_and_unframed_ssh_after_101() {
    let (socket, mut peer) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let expected = b"GET /tunnel HTTP/1.1\r\nHost: ssh.example\r\n\r\n";
        let mut bytes = vec![0; expected.len()];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, expected);
        peer.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\nSSH-2.0-test\r\n")
            .await
            .unwrap();
        let mut raw = [0; 3];
        peer.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw");
    });
    let mut stream = config("GET [path] [protocol][crlf]Host: [host][crlf*2]")
        .connect(Box::pin(socket))
        .await
        .unwrap();
    let mut banner = [0; 14];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-test\r\n");
    stream.write_all(b"raw").await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn consumes_chained_statuses_and_bodies_and_preserves_banner() {
    for prefix in [
        "",
        "HTTP/1.1 200 Connection Established\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nbody",
        "HTTP/1.1 407 Authentication Required\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 301 Redirect\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=value\r\nbody\r\n0\r\nTrailer: value\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n",
    ] {
        let bytes = format!("{prefix}SSH-2.0-test\r\n");
        assert_eq!(
            response(bytes.as_bytes()).await.unwrap(),
            b"SSH-2.0-test\r\n"
        );
    }
    let bytes = format!(
        "{}SSH-2.0-test\r\n",
        "HTTP/1.1 100 Continue\r\n\r\n".repeat(4)
    );
    assert_eq!(
        response(bytes.as_bytes()).await.unwrap(),
        b"SSH-2.0-test\r\n"
    );
    assert_eq!(
        response(b"HTTP/1.1 200 OK\r\n\r\nnotice\r\nSSH-2.0-test\r\n")
            .await
            .unwrap(),
        b"notice\r\nSSH-2.0-test\r\n"
    );
}

#[tokio::test]
async fn rejects_malformed_truncated_or_oversized_responses() {
    for bytes in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 32769\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody!\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8001\r\n",
        b"HTTP/1.1 nope\r\n\r\n",
    ] {
        assert!(response(bytes).await.is_err());
    }
    let bytes = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(16384));
    assert!(response(bytes.as_bytes()).await.is_err());
}

#[tokio::test]
async fn payload_only_mode_preserves_partial_requests_and_banner() {
    let (socket, mut peer) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let expected = b"GET / HTTP/1.1\r\n\r\nPATCH / HTTP/1.1\r\n";
        let mut request = vec![0; expected.len()];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, expected);
        peer.write_all(b"SSH-2.0-test\r\n").await.unwrap();
    });
    let mut config = config("GET / HTTP/1.1[crlf*2][split]PATCH / HTTP/1.1[crlf]");
    config.settings.read_response = false;
    let mut stream = config.connect(Box::pin(socket)).await.unwrap();
    let mut banner = Vec::new();
    stream.read_to_end(&mut banner).await.unwrap();
    assert_eq!(banner, b"SSH-2.0-test\r\n");
    server.await.unwrap();
}

#[test]
fn rejects_invalid_settings_and_split_delays_without_echoing_payload() {
    for marker in [
        "[split_delay]",
        "[delay_split=1]",
        "[split_delay=-1]",
        "[split_delay=2001]",
        "[split_delay=+1]",
        "[split_delay=1",
        "[split_delay=]",
    ] {
        let settings: Settings =
            serde_json::from_value(serde_json::json!({"rawRequest":format!("secret{marker}tail")}))
                .unwrap();
        let error = settings.validate().unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }
    assert_eq!(
        split_parts("A[split_delay=60]B[split]C[SPLIT_DELAY=0]D").unwrap(),
        [("A", 60), ("B", 0), ("C", 0), ("D", 0)]
    );
}

#[tokio::test]
async fn deadline_covers_payload_delays_and_response_wait() {
    for (template, read_response, expected, phase) in [
        ("A[split_delay=2000]B", false, &b"A"[..], "payload write"),
        ("PAYL", true, &b"PAYL"[..], "response read"),
    ] {
        let (socket, mut peer) = tokio::io::duplex(1024);
        let mut settings = config(template).settings;
        settings.raw_request = Some(RawRequest::Options(RequestOptions {
            template: template.into(),
            response_timeout_ms: 100,
        }));
        settings.read_response = read_response;
        let config = Config::new(settings, "host".into(), 22, String::new()).unwrap();
        let error = config.connect(Box::pin(socket)).await.err().unwrap();
        assert!(error.to_string().contains(phase), "{error}");
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(&bytes, expected);
    }
}
