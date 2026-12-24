use super::config::GrpcConfig;
use super::encoding::{
    GrpcHunkStream, GrpcPeerContext, GrpcStreamSide, HunkConnection, MultiConnection,
    remote_addr_from_context,
};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::transport::internet::SocketOptions;
use bytes::Bytes;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};

/// Serve one accepted byte stream (plain TCP, TLS, REALITY,
/// finalmask — the caller owns that layer) as an HTTP/2 gRPC
/// server connection, yielding each Tun/TunMulti stream as a
/// byte stream of hunk payloads. Counterpart of Go
/// `grpc.Listen` + `encoding.RegisterGRPCServiceServerX`: both
/// stream names from the config are registered regardless of
/// `multi_mode`, response headers (`200`,
/// `content-type: application/grpc`) are sent as soon as a
/// stream is accepted, and unknown services/methods get a
/// trailers-only `grpc-status: 12` response, like grpc-go.
///
/// `remote` is the peer address. Forwarded client-IP headers
/// are believed only from a loopback peer here (this entry
/// point takes no trusted-marker list); the resolved address
/// is discarded, so callers needing it should use
/// [`server_requests_resolved`].
///
/// The receiver closes when the connection ends; a handshake or
/// connection failure is delivered once as an `Err` item.
pub fn server_requests(
    stream: BoxStream,
    config: GrpcConfig,
    remote: SocketAddr,
) -> mpsc::Receiver<Result<BoxStream>> {
    let (tx, rx) = mpsc::channel(64);
    let mut inner = server_requests_resolved(stream, config, remote, Vec::new());
    tokio::spawn(async move {
        while let Some(item) = inner.recv().await {
            if tx.send(item.map(|(stream, _remote)| stream)).await.is_err() {
                break;
            }
        }
    });
    rx
}

/// Like [`server_requests`], but each stream carries its remote
/// address resolved through the trusted `X-Forwarded-For`
/// markers, as Go `remoteAddrFromContext` does.
pub fn server_requests_resolved(
    stream: BoxStream,
    config: GrpcConfig,
    remote: SocketAddr,
    trusted_x_forwarded_for: Vec<String>,
) -> mpsc::Receiver<Result<(BoxStream, SocketAddr)>> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut connection = match h2::server::handshake(stream).await {
            Ok(connection) => connection,
            Err(e) => {
                let _ = tx
                    .send(Err(Error::Protocol(format!(
                        "gRPC HTTP/2 server handshake failed: {e}"
                    ))))
                    .await;
                return;
            }
        };
        let tun_path = config.stream_path(false);
        let multi_path = config.stream_path(true);
        loop {
            let accepted = connection.accept().await;
            let (request, mut respond) = match accepted {
                Some(Ok(pair)) => pair,
                Some(Err(e)) => {
                    let _ = tx
                        .send(Err(Error::Protocol(format!(
                            "gRPC HTTP/2 connection failed: {e}"
                        ))))
                        .await;
                    return;
                }
                None => return,
            };
            let path = request.uri().path().to_string();
            let multi = if path == tun_path && path == multi_path {
                // Custom path with a single ending names both
                // streams alike; Hunk/MultiHunk single-entry
                // frames are wire-identical, so either decoding
                // works — follow the configured mode.
                Some(config.multi_mode)
            } else if path == tun_path {
                Some(false)
            } else if path == multi_path {
                Some(true)
            } else {
                None
            };
            let content_type_ok = request
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v == "application/grpc"
                        || v.starts_with("application/grpc+")
                        || v.starts_with("application/grpc;")
                });
            let Some(multi) =
                multi.filter(|_| request.method() == http::Method::POST && content_type_ok)
            else {
                // grpc-go unknown service/method: trailers-only
                // HTTP 200 with grpc-status 12 (UNIMPLEMENTED) in
                // the single END_STREAM headers frame.
                let service = path
                    .trim_start_matches('/')
                    .split('/')
                    .next()
                    .unwrap_or_default();
                let mut response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12");
                if let Ok(message) =
                    http::HeaderValue::from_str(&format!("unknown service {service}"))
                {
                    response = response.header("grpc-message", message);
                }
                let _ = respond.send_response(response.body(()).unwrap(), true);
                continue;
            };
            // Resolve the remote address exactly like Go: peer
            // address, overridden only by a trusted
            // X-Forwarded-For marker (none via the public API,
            // which logs and ignores the header).
            let mut metadata: Vec<(String, String)> = Vec::new();
            for name in crate::common::protocol::http::CLIENT_IP_HEADERS {
                for value in request.headers().get_all(name).iter() {
                    if let Ok(value) = value.to_str() {
                        metadata.push((name.to_string(), value.to_string()));
                    }
                }
            }
            // Marker headers other than X-Forwarded-For itself
            // must also be visible to the trusted check.
            for marker in &trusted_x_forwarded_for {
                if marker.eq_ignore_ascii_case("x-forwarded-for") {
                    continue;
                }
                for value in request.headers().get_all(marker.as_str()).iter() {
                    if let Ok(value) = value.to_str() {
                        metadata.push((marker.clone(), value.to_string()));
                    }
                }
            }
            let ctx = GrpcPeerContext::new(Some(remote), None, metadata);
            let resolved_remote = remote_addr_from_context(&ctx, &trusted_x_forwarded_for);
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let send: h2::SendStream<Bytes> = match respond.send_response(response, false) {
                Ok(send) => send,
                Err(_) => continue,
            };
            let stream: BoxStream = Box::pin(GrpcHunkStream::new(
                send,
                request.into_body(),
                multi,
                GrpcStreamSide::Server,
            ));
            if tx.send(Ok((stream, resolved_remote))).await.is_err() {
                return;
            }
        }
    });
    rx
}

/// Counterpart of Go `grpc.Listener`: carries the
/// `sockopt.trustedXForwardedFor` marker list from the stream
/// socket settings into the Tun/TunMulti connection constructors,
/// and accepts real HTTP/2 gRPC streams (one byte stream per
/// Tun/TunMulti stream, multiplexed connections included).
pub struct GrpcListener {
    config: GrpcConfig,
    local_addr: SocketAddr,
    trusted_x_forwarded_for: Vec<String>,
    incoming: Mutex<mpsc::Receiver<Result<(BoxStream, SocketAddr)>>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Drop for GrpcListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl GrpcListener {
    pub async fn bind(addr: SocketAddr, config: GrpcConfig) -> Result<Self> {
        Self::bind_with_socket_options(addr, config, None).await
    }

    pub async fn bind_with_socket_options(
        addr: SocketAddr,
        config: GrpcConfig,
        socket_options: Option<&SocketOptions>,
    ) -> Result<Self> {
        let listener: TcpListener =
            match crate::transport::internet::system_listener::SystemListener::bind_tcp_socket(
                addr,
                socket_options,
            ) {
                Ok(listener) => listener,
                Err(e) => {
                    crate::common::errors::log_error_inner(
                        &e,
                        format!("failed to listen on {}:{}", addr.ip(), addr.port()),
                    );
                    return Err(e);
                }
            };
        crate::common::errors::log_debug(format!(
            "gRPC listen for service name `{}` tun `{}` multi tun `{}`",
            config.get_service_name(),
            config.get_tun_stream_name(),
            config.get_tun_multi_stream_name()
        ));
        let local_addr = listener.local_addr()?;
        let trusted_x_forwarded_for = socket_options
            .map(|options| options.trusted_x_forwarded_for.clone())
            .unwrap_or_default();
        let (tx, rx) = mpsc::channel(64);
        let accept_config = config.clone();
        let accept_trusted = trusted_x_forwarded_for.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, remote) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        crate::common::errors::log_info_inner(&e, "Listener for gRPC ended");
                        return;
                    }
                };
                let tx = tx.clone();
                let mut requests = server_requests_resolved(
                    Box::pin(stream),
                    accept_config.clone(),
                    remote,
                    accept_trusted.clone(),
                );
                tokio::spawn(async move {
                    while let Some(item) = requests.recv().await {
                        // A failed connection is logged by the
                        // carrier error path, not surfaced as an
                        // accept failure (Go Serve just ends).
                        if let Ok(pair) = item
                            && tx.send(Ok(pair)).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        Ok(Self {
            config,
            local_addr,
            trusted_x_forwarded_for,
            incoming: Mutex::new(rx),
            accept_task,
        })
    }

    pub fn config(&self) -> &GrpcConfig {
        &self.config
    }

    pub fn trusted_x_forwarded_for(&self) -> &[String] {
        &self.trusted_x_forwarded_for
    }

    /// Go `Listener.Tun`: build the hunk connection for one stream,
    /// resolving its addresses from the stream context.
    pub fn tun(&self, ctx: &GrpcPeerContext) -> HunkConnection {
        HunkConnection::new(ctx, &self.trusted_x_forwarded_for)
    }

    /// Go `Listener.TunMulti`: same for a multi-hunk stream.
    pub fn tun_multi(&self, ctx: &GrpcPeerContext) -> MultiConnection {
        MultiConnection::new(ctx, &self.trusted_x_forwarded_for)
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    /// Accept the next Tun/TunMulti stream and its resolved
    /// remote address.
    pub async fn accept(&self) -> Result<(BoxStream, SocketAddr)> {
        let mut incoming = self.incoming.lock().await;
        match incoming.recv().await {
            Some(item) => item,
            None => Err(Error::Closed),
        }
    }
}
