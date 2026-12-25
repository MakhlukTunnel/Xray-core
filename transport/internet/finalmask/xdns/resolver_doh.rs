//! Port of Go `xdns/resolver_doh.go`: DNS-over-HTTPS resolver
//! (POST application/dns-message), HTTP/2 or HTTP/3 when the TLS
//! config ALPN is exactly ["h3"], 429 Retry-After cooldown.
//! Differences: connections are per-worker instead of a shared
//! http.Client pool, Retry-After HTTP-date form is not parsed,
//! and quic congestion (bbr/brutal) is not applied (quinn cubic).

use super::config_pb::ResolverProto;
use super::resolver::Resolver;
use crate::common::errors::{Error, Result};
use crate::common::http_body::{BodyExt, Full};
use crate::common::hyper_rt::TokioIo;
use bytes::{Buf, Bytes};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

struct DohConfig {
    host: String,
    port: u16,
    path: String,
    url: String,
    server_name: String,
    alpn: Vec<Vec<u8>>,
    use_h3: bool,
    quic: Option<super::config_pb::QuicParams>,
}

fn parse_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::Message("unsupported protocol scheme \"\"".to_string()))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, rest) = stripped
            .split_once(']')
            .ok_or_else(|| Error::Message("missing ']' in host".into()))?;
        let port = rest
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|e| Error::Message(e.to_string()))?
            .unwrap_or(443);
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|e| Error::Message(e.to_string()))?,
        )
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err(Error::Message("no Host in request URL".into()));
    }
    Ok((host, port, path.to_string()))
}

fn tls_config(cfg: &DohConfig) -> rustls::ClientConfig {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = cfg.alpn.clone();
    config
}

enum Conn {
    H1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    H3 {
        send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        _endpoint: quinn::Endpoint,
        _conn: quinn::Connection,
    },
}

async fn connect(cfg: &DohConfig, addr: &Arc<Mutex<Option<SocketAddr>>>) -> Result<Conn> {
    let dest = super::resolver::resolve_addr(&format!("{}:{}", cfg.host, cfg.port)).await?;
    *addr.lock().unwrap() = Some(dest);
    if cfg.use_h3 {
        let mut tls = tls_config(cfg);
        tls.enable_early_data = false;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| Error::Message(e.to_string()))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        if let Some(q) = &cfg.quic {
            if q.init_stream_receive_window > 0 {
                transport.stream_receive_window((q.init_stream_receive_window as u32).into());
            }
            if q.init_conn_receive_window > 0 {
                transport.receive_window((q.init_conn_receive_window as u32).into());
            }
            if q.max_idle_timeout > 0 {
                transport.max_idle_timeout(Some(
                    Duration::from_secs(q.max_idle_timeout as u64)
                        .try_into()
                        .unwrap(),
                ));
            }
            if q.keep_alive_period > 0 {
                transport
                    .keep_alive_interval(Some(Duration::from_secs(q.keep_alive_period as u64)));
            }
            if q.disable_path_mtu_discovery {
                transport.mtu_discovery_config(None);
            }
        }
        client_config.transport_config(Arc::new(transport));
        let bind: SocketAddr = if dest.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let mut endpoint =
            super::super::quinn_client_endpoint(bind).map_err(|e| Error::Message(e.to_string()))?;
        endpoint.set_default_client_config(client_config);
        let conn = endpoint
            .connect(dest, &cfg.server_name)
            .map_err(|e| Error::Message(e.to_string()))?
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        let (mut driver, send) = h3::client::builder()
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        return Ok(Conn::H3 {
            send,
            _endpoint: endpoint,
            _conn: conn,
        });
    }
    let stream = tokio::net::TcpStream::connect(dest)
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let name = rustls::pki_types::ServerName::try_from(cfg.server_name.clone())
        .map_err(|e| Error::Message(e.to_string()))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config(cfg)));
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    if is_h2 {
        let (sender, connection) = hyper::client::conn::http2::handshake(
            crate::common::hyper_rt::TokioExecutor::new(),
            TokioIo::new(tls_stream),
        )
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Conn::H2(sender))
    } else {
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Conn::H1(sender))
    }
}

struct DohState {
    cfg: DohConfig,
    cooldown_until: Mutex<Option<Instant>>,
    addr: Arc<Mutex<Option<SocketAddr>>>,
}

impl DohState {
    fn cooling_down(&self) -> bool {
        self.cooldown_until
            .lock()
            .unwrap()
            .is_some_and(|t| Instant::now() < t)
    }
    fn set_cooldown(&self, t: Instant) {
        let mut slot = self.cooldown_until.lock().unwrap();
        if slot.is_none_or(|cur| t > cur) {
            *slot = Some(t);
        }
    }

    async fn do_one(&self, conn: &mut Option<Conn>, p: &[u8]) -> Result<Vec<u8>> {
        if conn.is_none() {
            *conn = Some(connect(&self.cfg, &self.addr).await?);
        }
        let req = hyper::Request::builder()
            .method("POST")
            .uri(&self.cfg.url)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(p)))
            .map_err(|e| Error::Message(e.to_string()))?;
        let (status, headers, body) = match conn.as_mut().unwrap() {
            Conn::H1(sender) => {
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                let (parts, body) = resp.into_parts();
                let bytes = body
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                (parts.status.as_u16(), parts.headers, bytes)
            }
            Conn::H2(sender) => {
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                let (parts, body) = resp.into_parts();
                let bytes = body
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                (parts.status.as_u16(), parts.headers, bytes)
            }
            Conn::H3 { send, .. } => {
                let (parts, _) = req.into_parts();
                let req = hyper::Request::from_parts(parts, ());
                let mut stream = send
                    .send_request(req)
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                stream
                    .send_data(Bytes::copy_from_slice(p))
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                stream
                    .finish()
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                let resp = stream
                    .recv_response()
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?;
                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let mut body = Vec::new();
                while let Some(chunk) = stream
                    .recv_data()
                    .await
                    .map_err(|e| Error::Message(e.to_string()))?
                {
                    body.extend_from_slice(chunk.chunk());
                    if body.len() >= 4096 {
                        break;
                    }
                }
                (status, headers, Bytes::from(body))
            }
        };
        match status {
            200 => Ok(body[..body.len().min(4096)].to_vec()),
            429 => {
                if let Some(value) = headers.get("retry-after").and_then(|v| v.to_str().ok())
                    && let Ok(secs) = value.parse::<u64>()
                {
                    self.set_cooldown(Instant::now() + Duration::from_secs(secs));
                }
                Err(Error::Message(format!("code {status} header {headers:?}")))
            }
            _ => Err(Error::Message(format!("code {status} header {headers:?}"))),
        }
    }
}

pub async fn new_doh_resolver(config: &ResolverProto) -> Result<Resolver> {
    if config.worker < 1 {
        return Err(Error::Message("invalid worker".into()));
    }
    let tls = config
        .tls_config
        .as_ref()
        .ok_or_else(|| Error::Message("empty tls config".into()))?;
    let (host, port, path) = parse_url(&config.addr)?;
    let use_h3 = tls.next_protocol.len() == 1 && tls.next_protocol[0] == "h3";
    let alpn: Vec<Vec<u8>> = if use_h3 {
        vec![b"h3".to_vec()]
    } else if tls.next_protocol.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        tls.next_protocol
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect()
    };
    let server_name = if tls.server_name.is_empty() {
        host.clone()
    } else {
        tls.server_name.clone()
    };
    let addr = Arc::new(Mutex::new(Some("0.0.0.0:0".parse().unwrap())));
    let state = Arc::new(DohState {
        cfg: DohConfig {
            host,
            port,
            path: path.clone(),
            url: config.addr.clone(),
            server_name,
            alpn,
            use_h3,
            quic: config.quic_config.clone(),
        },
        cooldown_until: Mutex::new(None),
        addr: addr.clone(),
    });
    let _ = &state.cfg.path;
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(128);
    let (send_tx, send_rx) = mpsc::channel::<Vec<u8>>(128);
    let send_rx = Arc::new(tokio::sync::Mutex::new(send_rx));
    let mut handles = Vec::new();
    for _ in 0..config.worker {
        let state = state.clone();
        let send_rx = send_rx.clone();
        let read_tx = read_tx.clone();
        handles.push(tokio::spawn(async move {
            let mut conn: Option<Conn> = None;
            loop {
                let p = {
                    let mut rx = send_rx.lock().await;
                    match rx.recv().await {
                        Some(p) => p,
                        None => return,
                    }
                };
                if state.cooling_down() {
                    continue;
                }
                match state.do_one(&mut conn, &p).await {
                    Ok(resp) => {
                        if read_tx.send(resp).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        crate::common::errors::log_error_inner(&e, "do err");
                        conn = None;
                    }
                }
            }
        }));
    }
    Ok(Resolver::new(
        addr,
        read_rx,
        Box::new(move |p: &[u8]| {
            let _ = send_tx.try_send(p.to_vec());
        }),
        Box::new(move || {
            for h in handles {
                h.abort();
            }
        }),
    ))
}
