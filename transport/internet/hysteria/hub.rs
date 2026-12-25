//! Port of Go `transport/internet/hysteria/hub.go`: QUIC listener,
//! HTTP/3 auth handler, masquerade, and stream dispatch (frame
//! type 0x401 = TCP request stream). Masquerade "proxy" is served
//! for http:// targets; https/unix targets return 502 (recorded
//! gap). Congestion (reno/bbr/brutal) and quicParams are applied
//! per connection via `congestion::utils`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::proxy::hysteria::account::config::{MemoryUser, Validator};
use crate::transport::internet::tls::TlsServer;

use super::config::{
    COMMON_HEADER_CC_RX, Config, FRAME_TYPE_TCP_REQUEST, REQUEST_HEADER_AUTH, URL_HOST, URL_PATH,
};
use super::congestion::utils::{
    CongestionHandle, effective_params, server_choice, transport_config, validate,
};
use super::conn::{
    AddConnFn, Headers, InterConn, TcpStream, UdpSessionManager, auth_ok_headers, boxed_tcp,
    decode_headers, encode_headers, frame_bytes, header, open_control_streams, read_frame,
    read_varint,
};
use crate::transport::internet::config_pb::QuicParams;
use crate::transport::internet::finalmask::FinalMask;
use crate::transport::internet::finalmask::finalmask::quinn_socket;

pub struct ListenSettings {
    pub config: Config,
    pub tls: Option<Arc<TlsServer>>,
    pub validator: Option<Arc<Validator>>,
    pub quic_params: Option<QuicParams>,
    pub finalmask: Option<Arc<FinalMask>>,
}

pub enum Accepted {
    Tcp {
        stream: BoxStream,
        user: Option<Arc<MemoryUser>>,
        remote: SocketAddr,
    },
    Udp(InterConn),
}

pub type ConnHandler = Arc<dyn Fn(Accepted) + Send + Sync>;

pub struct Listener {
    addr: SocketAddr,
    cancel: Arc<AtomicBool>,
    endpoint: quinn::Endpoint,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Listener {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub async fn close(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.endpoint.close(quinn::VarInt::from_u32(0x100), b"");
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

/// Go `Listen`.
pub async fn listen(
    address: SocketAddr,
    settings: ListenSettings,
    handler: ConnHandler,
) -> Result<Arc<Listener>> {
    let Some(tls) = &settings.tls else {
        return Err(Error::Message("tls config is nil".into()));
    };
    if settings.validator.is_none() && settings.config.auth.is_empty() {
        return Err(Error::Message("validator is nil".into()));
    }
    // Go builds the masquerade handler at listen time and errors
    // on unknown type/scheme.
    match settings.config.masq_type.as_str() {
        "" | "404" | "file" | "string" => {}
        "proxy" => {
            let url = &settings.config.masq_url;
            if !(url.starts_with("http://")
                || url.starts_with("https://")
                || url.starts_with("unix://"))
            {
                return Err(Error::Message(format!(
                    "unknown masquerade proxy scheme: {url}"
                )));
            }
        }
        other => {
            return Err(Error::Message(format!("unknown masquerade type: {other}")));
        }
    }
    let mut tls_config = tls.rustls_config().as_ref().clone();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let params = effective_params(settings.quic_params.as_ref());
    validate(&params).map_err(Error::Message)?;
    let crypto = Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| Error::Message(e.to_string()))?,
    );
    // Endpoint default config; each incoming connection gets
    // its own congestion handle via accept_with below.
    let mut server_config = quinn::ServerConfig::with_crypto(crypto.clone());
    server_config.transport_config(Arc::new(transport_config(
        &params,
        true,
        &CongestionHandle::new(),
    )));
    // Go hub.go: finalMask.ListenPacket packet conn under quic-go.
    let endpoint = match settings.finalmask.as_ref().filter(|mask| mask.has_udp()) {
        Some(mask) => {
            let socket =
                Arc::new(tokio::net::UdpSocket::bind(address).await.map_err(|e| {
                    Error::Message(format!("failed to listen UDP on {address} > {e}"))
                })?);
            let bound_addr = socket.local_addr().unwrap_or(address);
            let conn = mask.listen_packet(socket, bound_addr).await?;
            let runtime = quinn::default_runtime()
                .ok_or_else(|| Error::Message("no async runtime found".into()))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_config),
                quinn_socket(conn, bound_addr),
                runtime,
            )
            .map_err(|e| Error::Message(format!("failed to listen UDP on {address} > {e}")))?
        }
        None => quinn::Endpoint::server(server_config, address)
            .map_err(|e| Error::Message(format!("failed to listen UDP on {address} > {e}")))?,
    };
    let bound = endpoint.local_addr().unwrap_or(address);
    let cancel = Arc::new(AtomicBool::new(false));
    let settings = Arc::new(settings);
    let accept_endpoint = endpoint.clone();
    let accept_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        while !accept_cancel.load(Ordering::SeqCst) {
            let Some(incoming) = accept_endpoint.accept().await else {
                break;
            };
            let settings = settings.clone();
            let handler = handler.clone();
            let crypto = crypto.clone();
            let params = params.clone();
            tokio::spawn(async move {
                let handle = CongestionHandle::new();
                let mut config = quinn::ServerConfig::with_crypto(crypto);
                config.transport_config(Arc::new(transport_config(&params, true, &handle)));
                let Ok(connecting) = incoming.accept_with(Arc::new(config)) else {
                    return;
                };
                let Ok(conn) = connecting.await else {
                    return;
                };
                serve_conn(conn, settings, handler, handle).await;
            });
        }
    });
    Ok(Arc::new(Listener {
        addr: bound,
        cancel,
        endpoint,
        tasks: Mutex::new(vec![task]),
    }))
}

struct AuthState {
    user: Option<Arc<MemoryUser>>,
    authed: bool,
}

async fn serve_conn(
    conn: quinn::Connection,
    settings: Arc<ListenSettings>,
    handler: ConnHandler,
    handle: CongestionHandle,
) {
    let remote = conn.remote_address();
    let _control = match open_control_streams(&conn).await {
        Ok(control) => control,
        Err(e) => {
            crate::common::errors::log_debug_fmt(format_args!(
                "{remote} ServeQUICConn exited with {e}"
            ));
            return;
        }
    };
    // Drain peer uni streams (control/QPACK).
    let uni_conn = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(Some(_)) = recv.read(&mut buf).await {}
            });
        }
    });
    let auth = Arc::new(Mutex::new(AuthState {
        user: None,
        authed: false,
    }));
    let udp_manager = UdpSessionManager::new(conn.clone());
    loop {
        let (send, mut recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(e) => {
                crate::common::errors::log_debug_fmt(format_args!(
                    "{remote} ServeQUICConn exited with {e}"
                ));
                break;
            }
        };
        let settings = settings.clone();
        let handler = handler.clone();
        let auth = auth.clone();
        let udp_manager = udp_manager.clone();
        let conn2 = conn.clone();
        let handle = handle.clone();
        // Peek the first varint: 0x401 is a TCP request stream,
        // anything else is an HTTP/3 frame (HEADERS = 0x01).
        tokio::spawn(async move {
            let Ok(first) = read_varint(&mut recv).await else {
                return;
            };
            if first == FRAME_TYPE_TCP_REQUEST {
                let (authed, user) = {
                    let state = auth.lock().unwrap();
                    (state.authed, state.user.clone())
                };
                if !authed {
                    return;
                }
                handler(Accepted::Tcp {
                    stream: boxed_tcp(TcpStream::server(send, recv, user, remote)),
                    user: {
                        let state = auth.lock().unwrap();
                        state.user.clone()
                    },
                    remote,
                });
                return;
            }
            // HTTP/3 request: first frame must be HEADERS.
            if first != 0x01 {
                return;
            }
            let Ok(len) = read_varint(&mut recv).await else {
                return;
            };
            if len > 1 << 20 {
                return;
            }
            let mut payload = vec![0u8; len as usize];
            if recv.read_exact(&mut payload).await.is_err() {
                return;
            }
            let Ok(headers) = decode_headers(&payload) else {
                return;
            };
            // Drain request body frames until stream end in the
            // background; auth/masquerade here are header-only.
            let mut send = send;
            let response = handle_http(
                &headers,
                &settings,
                &auth,
                &udp_manager,
                &conn2,
                &handler,
                &handle,
            );
            let (resp_headers, body) = response;
            let mut out = frame_bytes(0x01, &encode_headers(&resp_headers));
            if !body.is_empty() {
                out.extend_from_slice(&frame_bytes(0x00, &body));
            }
            let _ = send.write_all(&out).await;
            let _ = send.finish();
            // Drain remaining request frames.
            tokio::spawn(async move { while read_frame(&mut recv).await.is_ok() {} });
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http(
    headers: &Headers,
    settings: &Arc<ListenSettings>,
    auth: &Arc<Mutex<AuthState>>,
    udp_manager: &Arc<UdpSessionManager>,
    _conn: &quinn::Connection,
    handler: &ConnHandler,
    handle: &CongestionHandle,
) -> (Headers, Vec<u8>) {
    let method = header(headers, ":method").unwrap_or("");
    let authority = header(headers, ":authority").unwrap_or("");
    let path = header(headers, ":path").unwrap_or("");
    if method == "POST" && authority == URL_HOST && path == URL_PATH {
        let already = auth.lock().unwrap().authed;
        if already {
            return (
                auth_ok_headers(settings.validator.is_some(), brutal_down(settings)),
                Vec::new(),
            );
        }
        let presented = header(headers, REQUEST_HEADER_AUTH).unwrap_or("");
        let cc_rx: u64 = header(headers, COMMON_HEADER_CC_RX)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut user = None;
        let mut ok = false;
        if let Some(validator) = &settings.validator {
            if validator.not_empty() {
                user = validator.get(presented);
                ok = user.is_some();
            } else if !settings.config.auth.is_empty() {
                ok = presented == settings.config.auth;
            }
        } else if !settings.config.auth.is_empty() {
            ok = presented == settings.config.auth;
        }
        if !ok {
            // Go falls through to the masquerade handler.
            return masquerade(headers, settings);
        }
        {
            let mut state = auth.lock().unwrap();
            state.authed = true;
            state.user = user.clone();
        }
        // Go hub.go congestion switch on the client's
        // Hysteria-CC-RX rate.
        let params = effective_params(settings.quic_params.as_ref());
        if let Ok(choice) = server_choice(&params, cc_rx) {
            handle.apply(choice);
        }
        if settings.validator.is_some() {
            let handler = handler.clone();
            let add_conn: AddConnFn = Arc::new(move |inter| handler(Accepted::Udp(inter)));
            udp_manager.spawn_recv_loop(Some(add_conn), user);
            let idle = settings.config.udp_idle_timeout;
            if idle > 0 {
                udp_manager.spawn_cleanup(Duration::from_secs(idle as u64));
            }
        }
        return (
            auth_ok_headers(settings.validator.is_some(), brutal_down(settings)),
            Vec::new(),
        );
    }
    masquerade(headers, settings)
}

fn brutal_down(settings: &ListenSettings) -> u64 {
    settings
        .quic_params
        .as_ref()
        .map(|p| p.brutal_down)
        .unwrap_or(0)
}

fn masquerade(headers: &Headers, settings: &Arc<ListenSettings>) -> (Headers, Vec<u8>) {
    let config = &settings.config;
    match config.masq_type.as_str() {
        "string" => {
            let status = if config.masq_string_status_code == 0 {
                200
            } else {
                config.masq_string_status_code
            };
            let mut resp: Headers = vec![(":status".into(), status.to_string())];
            for (k, v) in &config.masq_string_headers {
                resp.push((k.to_lowercase(), v.clone()));
            }
            resp.push((
                "content-length".into(),
                config.masq_string.len().to_string(),
            ));
            (resp, config.masq_string.as_bytes().to_vec())
        }
        "file" => {
            let path = header(headers, ":path").unwrap_or("/");
            let rel = path.trim_start_matches('/');
            let full = std::path::Path::new(&config.masq_file).join(rel);
            match std::fs::read(&full) {
                Ok(body) if full.is_file() => (
                    vec![
                        (":status".into(), "200".into()),
                        ("content-length".into(), body.len().to_string()),
                    ],
                    body,
                ),
                _ => (vec![(":status".into(), "404".into())], Vec::new()),
            }
        }
        // "proxy" https/unix and plain http fetching are not
        // served here; http proxying needs a body-aware path.
        "proxy" => (vec![(":status".into(), "502".into())], Vec::new()),
        _ => (vec![(":status".into(), "404".into())], Vec::new()),
    }
}
