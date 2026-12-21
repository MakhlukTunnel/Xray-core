//! Raw WebSocket handshakes follow the client Rust baseline. Enhanced PATCH
//! intentionally consumes the real HTTP response without RFC6455 validation.
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use crate::transport::internet::httpupgrade::{
    UpgradedStream,
    raw_request::{
        RawRequest, parse_response, read_camouflage_response, read_head, render, write_parts,
    },
};
use base64::Engine;
use std::collections::HashMap;
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::{HeaderName, HeaderValue},
    protocol::Role,
};

pub(crate) fn validate_headers(headers: &HashMap<String, String>) -> Result<()> {
    for (name, value) in headers {
        if [
            "connection",
            "upgrade",
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-extensions",
            "x-raw-request",
        ]
        .iter()
        .any(|owned| name.eq_ignore_ascii_case(owned))
        {
            return Err(Error::Config(format!(
                "WebSocket rawRequest duplicate/removed header: {name}"
            )));
        }
        HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::Config("invalid WebSocket header name".into()))?;
        HeaderValue::from_str(value)
            .map_err(|_| Error::Config("invalid WebSocket header value".into()))?;
    }
    Ok(())
}

pub async fn client_handshake(
    url: &str,
    host: Option<&str>,
    headers: Option<&HashMap<String, String>>,
    mut stream: BoxStream,
    heartbeat: u32,
    early_data: Option<&[u8]>,
    raw: &RawRequest,
) -> Result<BoxStream> {
    raw.validate()?;
    let mut request = url
        .into_client_request()
        .map_err(|_| Error::Protocol("invalid WebSocket URL".into()))?;
    if let Some(headers) = headers {
        validate_headers(headers)?;
        for (name, value) in headers {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
    }
    if let Some(host) = host {
        request.headers_mut().insert(
            "host",
            HeaderValue::from_str(host)
                .map_err(|_| Error::Config("invalid WebSocket host".into()))?,
        );
    }
    if let Some(ed) = early_data {
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed))
                .unwrap(),
        );
    }
    let key = request.headers()["sec-websocket-key"].to_str().unwrap();
    let host = request.headers()["host"]
        .to_str()
        .map_err(|_| Error::Config("invalid WebSocket host".into()))?;
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let rendered = render(&raw.template, host, path, key);
    let mut phase = "request preparation";
    let exchange = async {
        let mut pending = Vec::new();
        if let Some((opening, rest)) = rendered.split_once("\r\n\r\n")
            && rest.starts_with("PATCH ")
        {
            let (patch, suffix) = rest
                .split_once("\r\n\r\n")
                .ok_or_else(|| Error::Protocol("unterminated enhanced PATCH".into()))?;
            let mut normalized = String::new();
            for (i, line) in patch.split("\r\n").enumerate() {
                let name = line.split_once(':').map(|(n, _)| n).unwrap_or_default();
                if i > 0
                    && [
                        "connection",
                        "sec-websocket-key",
                        "sec-websocket-version",
                        "sec-websocket-protocol",
                    ]
                    .iter()
                    .any(|n| name.eq_ignore_ascii_case(n))
                {
                    continue;
                }
                normalized.push_str(line);
                normalized.push_str("\r\n");
            }
            normalized.push_str(&format!(
                "Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            ));
            if let Some(ed) = early_data {
                normalized.push_str(&format!(
                    "Sec-WebSocket-Protocol: {}\r\n",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed)
                ));
            }
            normalized.push_str("\r\n");
            normalized.push_str(&suffix.replace("[split]", ""));
            phase = "enhanced camouflage request write";
            write_parts(&mut stream, &format!("{opening}\r\n\r\n")).await?;
            phase = "enhanced camouflage response read";
            read_camouflage_response(&mut stream, &mut pending, false).await?;
            phase = "enhanced PATCH and suffix write";
            write_parts(&mut stream, &normalized).await?;
            phase = "enhanced PATCH response read";
            read_camouflage_response(&mut stream, &mut pending, false).await?;
            return Ok::<_, Error>(pending);
        }
        phase = "raw request write";
        write_parts(&mut stream, &rendered).await?;
        phase = "raw response read";
        read_camouflage_response(&mut stream, &mut pending, false).await?;
        phase = "RFC 6455 GET write";
        let mut get = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (name, value) in request.headers() {
            if name != "host" {
                get.push_str(&format!(
                    "{name}: {}\r\n",
                    value
                        .to_str()
                        .map_err(|_| Error::Config("invalid WebSocket header".into()))?
                ));
            }
        }
        get.push_str("\r\n");
        stream.write_all(get.as_bytes()).await?;
        stream.flush().await?;
        phase = "RFC 6455 response read";
        for response in 0..4 {
            let (head, end) = read_head(&mut stream, &mut pending).await?;
            let (code, headers) = parse_response(&head)?;
            let accept = headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("sec-websocket-accept"))
                .map(|(_, v)| v.as_str());
            if ((100..400).contains(&code) && code != 101) || (code == 101 && accept.is_none()) {
                if response == 3 {
                    return Err(Error::Protocol("too many raw request responses".into()));
                }
                read_camouflage_response(&mut stream, &mut pending, false).await?;
                continue;
            }
            super::ws::validate_response(code, &headers, key)?;
            pending.drain(..end);
            return Ok(pending);
        }
        unreachable!()
    };
    let pending = tokio::time::timeout(std::time::Duration::from_secs(8), exchange)
        .await
        .map_err(|_| {
            Error::Protocol(format!(
                "WebSocket rawRequest {phase}: handshake timed out after 8 seconds"
            ))
        })?
        .map_err(|error| Error::Protocol(format!("WebSocket rawRequest {phase}: {error}")))?;
    let stream: BoxStream = Box::pin(UpgradedStream::new(stream, pending));
    let websocket =
        tokio_tungstenite::WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    Ok(super::connection::bridge_ws_stream(websocket, heartbeat))
}
