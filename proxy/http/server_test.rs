//! Runtime checks for selected Xray HTTP proxy request/relay behavior.
//!
//! The configured listener path is exercised end-to-end. A focused adapter
//! case also verifies that bytes already read after a CONNECT header are
//! replayed to the routed stream. Plain HTTP validates response headers and
//! maps malformed origin responses to the baseline's 503 response.

use crate::{core::Instance, infra::conf::Config};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn http_connect_replays_body_buffered_with_request_headers() {
    use crate::{
        app::pingora_bridge::PingoraHttpInbound, common::net::BoxStream,
        features::inbound::InboundHandler,
    };

    let (mut client, server) = tokio::io::duplex(8192);
    let destination = "127.0.0.1:43210";
    let payload: Vec<u8> = (0..2048).map(|i| (i * 17 + 3) as u8).collect();
    let mut request = format!(
        "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(&payload);
    client.write_all(&request).await.unwrap();

    let handler = PingoraHttpInbound::new("http-in");
    let result = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await
        .unwrap();

    let mut response = Vec::new();
    loop {
        let mut byte = [0];
        client.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(
            response.len() < 4096,
            "CONNECT response header is too large"
        );
    }
    assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");

    let mut relayed = vec![0; payload.len()];
    let mut stream = result.stream;
    stream.read_exact(&mut relayed).await.unwrap();
    assert_eq!(relayed, payload);
}

#[tokio::test]
async fn http_basic_auth_returns_407_and_accepts_configured_credentials() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let origin_task = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });

    let config: Config = serde_json::from_value(json!({
        "inbounds": [{
            "tag":"http-in",
            "listen":"127.0.0.1",
            "port":proxy_port,
            "protocol":"http",
            "settings":{"accounts":{"alice":"secret"},"userLevel":7}
        }],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for authorization in [None, Some("Basic YWxpY2U6d3Jvbmc=")] {
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
                .await
                .unwrap();
            let mut request = format!(
                "CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n"
            );
            if let Some(authorization) = authorization {
                request.push_str(&format!("Proxy-Authorization: {authorization}\r\n"));
            }
            request.push_str("\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(
                response.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"),
                "unexpected unauthenticated response: {response:?}"
            );
            assert!(response.windows(b"Proxy-Authenticate: Basic realm=\"proxy\"".len()).any(
                |window| window.eq_ignore_ascii_case(b"Proxy-Authenticate: Basic realm=\"proxy\"")
            ));
        }

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..1024).map(|index| (index * 31 + 5) as u8).collect();
        let mut request = format!(
            "CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
        )
        .into_bytes();
        request.extend_from_slice(&payload);
        client.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        loop {
            let mut byte = [0];
            client.read_exact(&mut byte).await.unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(response.len() < 4096, "CONNECT response header is too large");
        }
        assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");
        let mut echoed = vec![0; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        client.shutdown().await.unwrap();
    })
    .await;

    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    match result {
        Ok(()) => origin_task.await.unwrap(),
        Err(_) => {
            origin_task.abort();
            let _ = origin_task.await;
            panic!("HTTP Basic authentication relay timed out");
        }
    }
}

#[tokio::test]
async fn http_basic_auth_records_authenticated_user_and_level() {
    use crate::{
        app::pingora_bridge::PingoraHttpInbound, common::net::BoxStream,
        features::inbound::InboundHandler, proxy::http::config::ServerConfig,
    };
    use std::collections::HashMap;

    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
        )
        .await
        .unwrap();
    let handler = PingoraHttpInbound::with_settings(
        "http-in",
        ServerConfig {
            accounts: HashMap::from([("alice".to_owned(), "secret".to_owned())]),
            user_level: 7,
            ..Default::default()
        },
    );
    let result = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await
        .unwrap();
    let user = result.session.user.unwrap();
    assert_eq!(user.email, "alice");
    assert_eq!(user.level, 7);
}

#[tokio::test]
async fn http_basic_auth_header_is_not_forwarded_to_origin() {
    use crate::{
        app::pingora_bridge::PingoraHttpInbound, common::net::BoxStream,
        features::inbound::InboundHandler, proxy::http::config::ServerConfig,
    };
    use std::collections::HashMap;

    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(
            b"GET http://example.com/resource HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let handler = PingoraHttpInbound::with_settings(
        "http-in",
        ServerConfig {
            accounts: HashMap::from([("alice".to_owned(), "secret".to_owned())]),
            ..Default::default()
        },
    );
    let mut result = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(result.session.user.as_ref().unwrap().email, "alice");
    let mut forwarded = Vec::new();
    result.stream.read_to_end(&mut forwarded).await.unwrap();
    assert!(
        !forwarded
            .windows(b"Proxy-Authorization".len())
            .any(|window| window.eq_ignore_ascii_case(b"Proxy-Authorization"))
    );
}

#[tokio::test]
async fn http_allow_transparent_controls_origin_form_requests() {
    use crate::{
        app::pingora_bridge::PingoraHttpInbound, common::net::BoxStream,
        features::inbound::InboundHandler, proxy::http::config::ServerConfig,
    };

    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET /private?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let handler = PingoraHttpInbound::new("http-in");
    let rejected = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await;
    assert!(rejected.is_err());
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));

    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET /private?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let handler = PingoraHttpInbound::with_settings(
        "http-in",
        ServerConfig {
            allow_transparent: true,
            ..Default::default()
        },
    );
    let mut routed = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(routed.session.destination.to_string(), "example.com:80");
    let mut forwarded = Vec::new();
    routed.stream.read_to_end(&mut forwarded).await.unwrap();
    assert!(forwarded.starts_with(b"GET /private?q=1 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn http_absolute_form_routes_without_host_header_and_rewrites_origin_form() {
    use crate::{
        app::pingora_bridge::PingoraHttpInbound, common::net::BoxStream,
        features::inbound::InboundHandler,
    };

    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET http://example.com:8080/path?q=2 HTTP/1.1\r\nHost: spoof.example\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let handler = PingoraHttpInbound::new("http-in");
    let mut routed = handler
        .handle_connection(
            Box::pin(server) as BoxStream,
            "127.0.0.1:12345".parse().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(routed.session.destination.to_string(), "example.com:8080");
    let mut forwarded = Vec::new();
    routed.stream.read_to_end(&mut forwarded).await.unwrap();
    assert!(forwarded.starts_with(b"GET /path?q=2 HTTP/1.1\r\n"));
    assert!(
        forwarded
            .windows(b"Host: example.com:8080".len())
            .any(|window| window == b"Host: example.com:8080")
    );
    assert!(
        !forwarded
            .windows(b"spoof.example".len())
            .any(|window| window == b"spoof.example")
    );
}

#[tokio::test]
async fn configured_http_proxy_forwards_100_continue_then_final_response() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let origin_task = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut request = Vec::new();
        loop {
            let mut line = Vec::new();
            assert_ne!(reader.read_until(b'\n', &mut line).await.unwrap(), 0);
            let end = line == b"\r\n";
            request.extend_from_slice(&line);
            if end {
                break;
            }
        }
        assert!(
            request
                .windows(b"Expect: 100-continue".len())
                .any(|w| w.eq_ignore_ascii_case(b"Expect: 100-continue"))
        );

        // Fragment the interim response to exercise partial network reads.
        for byte in b"HTTP/1.1 100 Continue\r\n\r\n" {
            write.write_all(&[*byte]).await.unwrap();
            write.flush().await.unwrap();
        }

        let mut body = [0; 4];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"data");
        write
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close, X-Internal\r\nX-Internal: secret\r\n\r\nhello",
            )
            .await
            .unwrap();
        write.shutdown().await.unwrap();
    });

    let config: Config = serde_json::from_value(json!({
        "inbounds": [{"tag":"http-in","listen":"127.0.0.1","port":proxy_port,"protocol":"http"}],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let request = format!(
            "POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let (read, mut write) = client.into_split();
        let mut reader = BufReader::new(read);
        let mut interim = Vec::new();
        loop {
            let mut line = Vec::new();
            assert_ne!(reader.read_until(b'\n', &mut line).await.unwrap(), 0);
            let end = line == b"\r\n";
            interim.extend_from_slice(&line);
            if end {
                break;
            }
        }
        assert!(interim.starts_with(b"HTTP/1.1 100 Continue\r\n"));
        write.write_all(b"data").await.unwrap();
        write.flush().await.unwrap();

        let mut final_response = Vec::new();
        reader.read_to_end(&mut final_response).await.unwrap();
        // Go: readTransfer deletes Connection: close before
        // RemoveHopByHopHeaders runs, so the Connection-named
        // X-Internal survives; CL >= 0 gets keep-alive headers.
        assert_eq!(
            final_response,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\nX-Internal: secret\r\n\r\nhello"
        );
    })
    .await;

    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    match result {
        Ok(()) => origin_task.await.unwrap(),
        Err(_) => {
            origin_task.abort();
            let _ = origin_task.await;
            panic!("HTTP 100 Continue relay timed out");
        }
    }
}

#[tokio::test]
async fn configured_http_proxy_maps_malformed_origin_response_to_503() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let origin_task = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        loop {
            let mut line = Vec::new();
            assert_ne!(reader.read_until(b'\n', &mut line).await.unwrap(), 0);
            if line == b"\r\n" {
                break;
            }
        }
        write
            .write_all(b"not-an-http-response\r\n\r\n")
            .await
            .unwrap();
        write.shutdown().await.unwrap();
    });

    let config: Config = serde_json::from_value(json!({
        "inbounds": [{"tag":"http-in","listen":"127.0.0.1","port":proxy_port,"protocol":"http"}],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let request = format!(
            "GET http://127.0.0.1:{origin_port}/bad-response HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response,
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
    })
    .await;

    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    match result {
        Ok(()) => origin_task.await.unwrap(),
        Err(_) => {
            origin_task.abort();
            let _ = origin_task.await;
            panic!("HTTP malformed-response mapping timed out");
        }
    }
}

#[tokio::test]
async fn configured_http_connect_preserves_payload_pipelined_with_request() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let origin_task = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });

    let config: Config = serde_json::from_value(json!({
        "inbounds": [{"tag":"http-in","listen":"127.0.0.1","port":proxy_port,"protocol":"http"}],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..2048).map(|i| (i * 29 + 11) as u8).collect();
        let mut request = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            origin_addr, origin_addr
        )
        .into_bytes();
        request.extend_from_slice(&payload);
        client.write_all(&request).await.unwrap();
        client.flush().await.unwrap();

        let mut response = Vec::new();
        loop {
            let mut byte = [0];
            client.read_exact(&mut byte).await.unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(
                response.len() < 4096,
                "CONNECT response header is too large"
            );
        }
        assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");

        let mut echoed = vec![0; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
    })
    .await;

    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    match result {
        Ok(()) => origin_task.await.unwrap(),
        Err(_) => {
            origin_task.abort();
            let _ = origin_task.await;
            panic!("HTTP CONNECT pipelined payload relay timed out");
        }
    }
}

/// One configured plain-HTTP exchange against a scripted origin.
/// Returns (bytes the client received, bytes the origin received).
async fn plain_exchange(
    origin_response: &'static [u8],
    request_template: &str,
) -> (Vec<u8>, Vec<u8>) {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        // Read the request header and any body that follows.
        loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(300),
                stream.read(&mut buffer),
            )
            .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    request.extend_from_slice(&buffer[..n]);
                    if request.windows(4).any(|w| w == b"\r\n\r\n")
                        && !request
                            .windows(b"chunked".len())
                            .any(|w| w.eq_ignore_ascii_case(b"chunked"))
                        && !request
                            .windows(b"Content-Length:".len())
                            .any(|w| w.eq_ignore_ascii_case(b"Content-Length:"))
                    {
                        break;
                    }
                    if request.ends_with(b"0\r\n\r\n") || request.ends_with(b"\r\n\r\nbody") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        if !origin_response.is_empty() {
            let _ = stream.write_all(origin_response).await;
            let _ = stream.flush().await;
        }
        let _ = stream.shutdown().await;
        request
    });
    let config: Config = serde_json::from_value(json!({
        "inbounds": [{"tag":"http-in","listen":"127.0.0.1","port":proxy_port,
                      "protocol":"http","settings":{"allowTransparent":true}}],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();
    let request = request_template.replace("{port}", &origin_port.to_string());
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .expect("plain HTTP exchange timed out");
    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    let origin_request = origin_task.await.unwrap();
    (response, origin_request)
}

#[tokio::test]
async fn plain_http_cl_response_sorted_and_extra_bytes_discarded() {
    let (response, origin_request) = plain_exchange(
        b"HTTP/1.1 200 OK\r\nX-B: 2\r\nContent-Type: text/plain\r\nConnection: keep-alive, Foo\r\nFoo: bar\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhelloEXTRA",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Req: 1\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\nX-A: 1\r\nX-B: 2\r\n\r\nhello"
    );
    let origin_text = String::from_utf8_lossy(&origin_request).into_owned();
    let host = origin_text
        .lines()
        .find(|line| line.starts_with("Host:"))
        .unwrap()
        .trim_start_matches("Host: ");
    assert_eq!(
        origin_text,
        format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nX-Req: 1\r\n\r\n")
    );
}

#[tokio::test]
async fn plain_http_chunked_response_rechunked_with_trailer() {
    let (response, _) = plain_exchange(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Checksum: abc\r\nX-Undeclared: nope\r\n\r\n",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nContent-Type: text/plain\r\n\r\nb\r\nhello world\r\n0\r\nX-Checksum: abc\r\nX-Undeclared: nope\r\n\r\n"
    );
}

#[tokio::test]
async fn plain_http_close_delimited_and_no_body_statuses() {
    let (response, _) = plain_exchange(
        b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello world",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nhello world"
    );

    let (response, _) = plain_exchange(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhello",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\nX-A: 1\r\n\r\n"
    );

    let (response, _) = plain_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
        "HEAD http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
}

#[tokio::test]
async fn plain_http_malformed_origin_responses_map_to_exact_503() {
    for origin_response in [
        &b"GARBAGE\r\n\r\n"[..],
        b"HTTP/1.1 ABC OK\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBadHeaderLine\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"",
    ] {
        let (response, _) = plain_exchange(
            origin_response,
            "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        )
        .await;
        assert_eq!(
            response,
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
            "origin response {origin_response:?}"
        );
    }
}

#[tokio::test]
async fn plain_http_truncated_body_forwards_partial_then_closes() {
    let (response, _) = plain_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n",
    )
    .await;
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\r\nshort"
    );
}

#[tokio::test]
async fn plain_http_request_normalized_like_go() {
    let (response, origin_request) = plain_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "POST http://127.0.0.1:{port}/submit HTTP/1.1\r\nHost: wrong.example\r\nUser-Agent: MyUA/1.0\r\nContent-Type: text/plain\r\nConnection: keep-alive, X-Foo\r\nX-Foo: drop\r\nProxy-Authorization: Basic eA==\r\nContent-Length: 4\r\nX-Custom: v\r\n\r\nbody",
    )
    .await;
    let origin_text = String::from_utf8_lossy(&origin_request).into_owned();
    let host = origin_text
        .lines()
        .find(|line| line.starts_with("Host:"))
        .unwrap()
        .trim_start_matches("Host: ");
    assert_eq!(
        origin_text,
        format!(
            "POST /submit HTTP/1.1\r\nHost: {host}\r\nUser-Agent: MyUA/1.0\r\nContent-Length: 4\r\nConnection: close\r\nContent-Type: text/plain\r\nX-Custom: v\r\n\r\nbody"
        )
    );
    // POST with CL 0: Content-Length right after the status line.
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
}

#[tokio::test]
async fn plain_http_keep_alive_reroutes_second_request() {
    let origin_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = origin_a.local_addr().unwrap().port();
    let origin_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = origin_b.local_addr().unwrap().port();
    let proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let serve_origin = |listener: tokio::net::TcpListener, body: &'static [u8]| {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let mut request = Vec::new();
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buffer).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..n]);
            }
            stream
                .write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(body).await.unwrap();
            stream.flush().await.unwrap();
            // Keep the origin socket open: the proxy must not
            // depend on origin close for a CL response.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            request
        })
    };
    let task_a = serve_origin(origin_a, b"first");
    let task_b = serve_origin(origin_b, b"second!");
    let config: Config = serde_json::from_value(json!({
        "inbounds": [{"tag":"http-in","listen":"127.0.0.1","port":proxy_port,
                      "protocol":"http"}],
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{
            "firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]
        }}]
    }))
    .unwrap();
    let instance = Instance::from_config(config).unwrap();
    instance.start().await.unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port_a}/a HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\nProxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let first = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\r\nfirst";
        let mut got = vec![0u8; first.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, first);
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port_b}/b HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(
            rest,
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\r\nsecond!"
        );
    })
    .await;
    instance.inbound_manager.close().await.unwrap();
    instance.close().unwrap();
    result.expect("keep-alive reroute timed out");
    assert!(String::from_utf8_lossy(&task_a.await.unwrap()).starts_with("GET /a "));
    assert!(String::from_utf8_lossy(&task_b.await.unwrap()).starts_with("GET /b "));
}
