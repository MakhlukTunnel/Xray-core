//! Port of Go `realm/http.go`: realm signaling HTTP client
//! (register/heartbeat/connect/events) and punch metadata.

use crate::common::errors::{Error, Result};
use crate::common::http_body::{BodyExt, Full};
use crate::common::hyper_rt::TokioIo;
use bytes::Bytes;
use hyper::body::Incoming;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_ERROR_BODY_SIZE: usize = 64 * 1024;

pub const PUNCH_NONCE_SIZE: usize = 16;
pub const PUNCH_OBFS_KEY_SIZE: usize = 32;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterResponse {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub ttl: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    #[serde(default)]
    pub ttl: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PunchMetadata {
    pub nonce: String,
    pub obfs: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectResponse {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PunchEvent {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub punch_metadata: PunchMetadata,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ErrorResponse {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct StatusError {
    pub status_code: u16,
    pub response: ErrorResponse,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.response.error.is_empty() || !self.response.message.is_empty() {
            write!(
                f,
                "realm server returned {}: {}: {}",
                self.status_code, self.response.error, self.response.message
            )
        } else {
            write!(f, "realm server returned {}", self.status_code)
        }
    }
}

impl std::error::Error for StatusError {}

pub fn new_punch_metadata() -> Result<PunchMetadata> {
    Ok(PunchMetadata {
        nonce: rand_hex(PUNCH_NONCE_SIZE),
        obfs: rand_hex(PUNCH_OBFS_KEY_SIZE),
    })
}

fn rand_hex(size: usize) -> String {
    let mut b = vec![0u8; size];
    rand::rng().fill_bytes(&mut b);
    crate::common::hex::encode(b)
}

#[derive(Clone)]
pub struct Client {
    scheme: String,
    host: String,
    port: String,
    hostport: String,
    token: String,
    tls_config: Option<crate::transport::internet::tls::config_pb::Config>,
}

impl Client {
    pub fn new(
        scheme: &str,
        host: &str,
        port: &str,
        token: &str,
        tls_config: Option<crate::transport::internet::tls::config_pb::Config>,
    ) -> Self {
        Self {
            scheme: scheme.to_string(),
            host: host.to_string(),
            port: port.to_string(),
            hostport: join_host_port(host, port),
            token: token.to_string(),
            tls_config,
        }
    }

    pub async fn register(
        &self,
        realm_id: &str,
        addresses: Vec<String>,
    ) -> Result<RegisterResponse> {
        self.do_json(
            "POST",
            realm_id,
            "",
            &self.token.clone(),
            Some(serde_json::json!({"addresses": addresses})),
            200,
        )
        .await
    }

    pub async fn deregister(&self, realm_id: &str, session_id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .do_json("DELETE", realm_id, "", session_id, None, 204)
            .await?;
        Ok(())
    }

    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        req: HeartbeatRequest,
    ) -> Result<HeartbeatResponse> {
        self.do_json(
            "POST",
            realm_id,
            "heartbeat",
            session_id,
            Some(serde_json::to_value(req).map_err(json_err)?),
            200,
        )
        .await
    }

    pub async fn connect(&self, realm_id: &str, req: ConnectRequest) -> Result<ConnectResponse> {
        self.do_json(
            "POST",
            realm_id,
            "connect",
            &self.token.clone(),
            Some(serde_json::to_value(req).map_err(json_err)?),
            200,
        )
        .await
    }

    pub async fn connect_response(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: Vec<String>,
    ) -> Result<()> {
        let sub_path = format!("connects/{}", path_escape(nonce));
        let _: serde_json::Value = self
            .do_json(
                "POST",
                realm_id,
                &sub_path,
                session_id,
                Some(serde_json::json!({"addresses": addresses})),
                204,
            )
            .await?;
        Ok(())
    }

    pub async fn events(&self, realm_id: &str, session_id: &str) -> Result<EventStream> {
        let resp = self
            .request("GET", realm_id, "events", session_id, None)
            .await?;
        if resp.status().as_u16() != 200 {
            return Err(decode_status_error(resp).await);
        }
        Ok(EventStream {
            body: resp.into_body(),
            buf: Vec::new(),
            done: false,
        })
    }

    async fn do_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        realm_id: &str,
        sub_path: &str,
        token: &str,
        input: Option<serde_json::Value>,
        expected_status: u16,
    ) -> Result<T> {
        let resp = self
            .request(method, realm_id, sub_path, token, input)
            .await?;
        if resp.status().as_u16() != expected_status {
            return Err(decode_status_error(resp).await);
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Message(e.to_string()))?
            .to_bytes();
        if body.is_empty() {
            return serde_json::from_value(serde_json::Value::Null).map_err(json_err);
        }
        serde_json::from_slice(&body).map_err(json_err)
    }

    async fn request(
        &self,
        method: &str,
        realm_id: &str,
        sub_path: &str,
        token: &str,
        input: Option<serde_json::Value>,
    ) -> Result<hyper::Response<Incoming>> {
        let path = join_url_path(&["v1", &path_escape(realm_id), sub_path]);
        let uri = path;
        let body_bytes = match &input {
            Some(v) => serde_json::to_vec(v).map_err(json_err)?,
            None => Vec::new(),
        };
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(&uri)
            .header("host", &self.hostport);
        if input.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        if !token.is_empty() {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let req = builder
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| Error::Message(e.to_string()))?;

        let stream = tokio::net::TcpStream::connect((self.host.as_str(), self.port_number()))
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        if self.scheme == "https" {
            let tls_stream = self.tls_connect(stream).await?;
            send_http1(tls_stream, req).await
        } else {
            send_http1(stream, req).await
        }
    }

    fn port_number(&self) -> u16 {
        self.port
            .parse()
            .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }

    async fn tls_connect(
        &self,
        stream: tokio::net::TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = self
            .tls_config
            .as_ref()
            .map(|c| c.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.host.clone());
        let name = rustls::pki_types::ServerName::try_from(server_name)
            .map_err(|e| Error::Message(e.to_string()))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        connector
            .connect(name, stream)
            .await
            .map_err(|e| Error::Message(e.to_string()))
    }
}

async fn send_http1<S>(
    stream: S,
    req: hyper::Request<Full<Bytes>>,
) -> Result<hyper::Response<Incoming>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| Error::Message(e.to_string()))
}

async fn decode_status_error(resp: hyper::Response<Incoming>) -> Error {
    let status_code = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let limited = &body[..body.len().min(MAX_ERROR_BODY_SIZE)];
    let response: ErrorResponse = serde_json::from_slice(limited).unwrap_or_default();
    Error::Message(
        StatusError {
            status_code,
            response,
        }
        .to_string(),
    )
}

/// Extract the HTTP status code from an error produced by this
/// client, mirroring Go's `errors.As(err, &statusErr)` checks.
pub fn status_code_of(err: &Error) -> Option<u16> {
    let msg = err.to_string();
    let rest = msg.strip_prefix("realm server returned ")?;
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn json_err(e: serde_json::Error) -> Error {
    Error::Message(e.to_string())
}

pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn join_url_path(parts: &[&str]) -> String {
    let joined: Vec<&str> = parts
        .iter()
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
        .collect();
    format!("/{}", joined.join("/"))
}

/// Go `url.PathEscape`.
pub fn path_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// SSE event stream, Go `EventStream.Next`: only `event: punch`
/// blocks are returned; comments and other events are skipped.
pub struct EventStream {
    body: Incoming,
    buf: Vec<u8>,
    done: bool,
}

impl EventStream {
    pub async fn next(&mut self) -> Result<Option<PunchEvent>> {
        let mut event_name = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.next_line().await? else {
                return Ok(None);
            };
            if line.is_empty() {
                if event_name.is_empty() && data.is_empty() {
                    continue;
                }
                if event_name != "punch" {
                    event_name.clear();
                    data.clear();
                    continue;
                }
                let ev: PunchEvent = serde_json::from_str(&data).map_err(json_err)?;
                return Ok(Some(ev));
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event_name = value.to_string(),
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(value);
                }
                _ => {}
            }
        }
    }

    async fn next_line(&mut self) -> Result<Option<String>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            if self.done {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let line = std::mem::take(&mut self.buf);
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        if self.buf.len() + data.len() > 1024 * 1024 {
                            return Err(Error::Message("bufio.Scanner: token too long".into()));
                        }
                        self.buf.extend_from_slice(data);
                    }
                }
                Some(Err(e)) => return Err(Error::Message(e.to_string())),
                None => self.done = true,
            }
        }
    }
}
