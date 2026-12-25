use super::config::GrpcConfig;
use super::encoding::GrpcHunkStream;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Destination};
use crate::common::utils::browser::{chrome_ua, firefox_ua, msedge_ua};
use crate::transport::internet::dialer::Dialer;
use crate::transport::internet::system_dialer::SystemDialer;
use async_trait::async_trait;

/// Go dial.go user-agent mapping: `chrome`/empty -> ChromeUA,
/// `firefox` -> FirefoxUA, `edge` -> MSEdgeUA (ChromeUA with the
/// `Edg/` suffix appended verbatim, as in Go), `golang` -> no
/// user-agent header at all, anything else is sent as-is.
pub fn resolve_user_agent(config: &GrpcConfig) -> Option<String> {
    match config.user_agent.as_str() {
        "chrome" | "" => Some(chrome_ua()),
        "firefox" => Some(firefox_ua()),
        "edge" => Some(msedge_ua()),
        "golang" => None,
        other => Some(other.to_string()),
    }
}

/// Open one Tun/TunMulti stream over an already-connected byte
/// stream (plain TCP, TLS, REALITY, finalmask — the caller owns
/// that layer, like Go's context dialer) and return it as a byte
/// stream of hunk payloads.
///
/// Sends the gRPC request (`POST /{service}/{Tun|TunMulti}`,
/// `content-type: application/grpc`, `te: trailers`, user-agent
/// per config) and returns the stream without waiting for
/// response headers, like grpc-go `NewStream`: a grpc-go server
/// sends headers only on its first write, so waiting would
/// deadlock against a handler that reads first. Headers (HTTP
/// 200, `application/grpc`, trailers-only `grpc-status`) are
/// validated on the first read instead, so an unknown service
/// surfaces as a read error, not a dial error. `authority`
/// is the `:authority` to send; empty falls back to
/// `config.authority`, then `localhost` (Go derives it from
/// authority/TLS server name/destination — that choice is the
/// caller's, mirroring dial.go `getGrpcClient`).
///
/// One HTTP/2 connection per stream: unlike Go's
/// `globalDialerMap`, streams are not multiplexed onto a shared
/// ClientConn, and keepalive/health-check pings
/// (`idle_timeout`/`health_check_timeout`/`permit_without_stream`)
/// are not sent. `initial_windows_size > 0` sets the h2 initial
/// stream+connection windows (Go `WithInitialWindowSize`).
pub async fn client_stream(
    stream: BoxStream,
    config: &GrpcConfig,
    authority: &str,
) -> Result<BoxStream> {
    let mut builder = h2::client::Builder::new();
    builder.enable_push(false);
    if config.initial_windows_size > 0 {
        let window = (config.initial_windows_size as u32).min((1 << 31) - 1);
        builder
            .initial_window_size(window)
            .initial_connection_window_size(window);
    }
    let (mut sender, connection) = builder
        .handshake(stream)
        .await
        .map_err(|e| Error::Protocol(format!("gRPC HTTP/2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    std::future::poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(|e| Error::Protocol(format!("gRPC connection not ready: {e}")))?;

    let authority = if !authority.is_empty() {
        authority
    } else if !config.authority.is_empty() {
        &config.authority
    } else {
        "localhost"
    };
    if config.multi_mode {
        crate::common::errors::log_debug_fmt(format_args!(
            "using gRPC multi mode service name: `{}` stream name: `{}`",
            config.get_service_name(),
            config.get_tun_multi_stream_name()
        ));
    } else {
        crate::common::errors::log_debug_fmt(format_args!(
            "using gRPC tun mode service name: `{}` stream name: `{}`",
            config.get_service_name(),
            config.get_tun_stream_name()
        ));
    }
    let path = config.stream_path(config.multi_mode);
    let uri = http::Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query(path.as_str())
        .build()
        .map_err(|e| {
            Error::Config(format!(
                "invalid gRPC authority/path {authority}{path}: {e}"
            ))
        })?;
    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers");
    if let Some(user_agent) = resolve_user_agent(config) {
        request = request.header(http::header::USER_AGENT, user_agent);
    }
    let request = request
        .body(())
        .map_err(|e| Error::Config(format!("invalid gRPC request: {e}")))?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(|e| Error::Protocol(format!("failed to send gRPC request: {e}")))?;
    // Headers are validated lazily on first read (see
    // GrpcHunkStream::new_client): a grpc-go server only sends
    // them on its first write, so waiting here would deadlock
    // against a handler that reads before writing.
    Ok(Box::pin(GrpcHunkStream::new_client(
        send,
        response,
        config.multi_mode,
    )))
}

pub struct GrpcDialer {
    pub config: GrpcConfig,
}

impl GrpcDialer {
    pub fn new(config: GrpcConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Dialer for GrpcDialer {
    async fn dial(&self, dest: &Destination) -> Result<BoxStream> {
        crate::common::errors::log_info_fmt(format_args!(
            "creating connection to {}",
            dest.go_string()
        ));
        let stream = SystemDialer::dial_tcp(dest).await?;
        let authority = if !self.config.authority.is_empty() {
            self.config.authority.clone()
        } else {
            dest.address.to_string()
        };
        client_stream(Box::pin(stream), &self.config, &authority).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::hub::server_requests;
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn echo_server(listener: TcpListener, config: GrpcConfig) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (stream, remote) = listener.accept().await.unwrap();
            let mut requests = server_requests(Box::pin(stream), config, remote);
            while let Some(request) = requests.recv().await {
                let mut stream = request.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        })
    }

    async fn run_echo(multi_mode: bool, service_name: &str) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = GrpcConfig::new(service_name);
        config.multi_mode = multi_mode;
        let server = echo_server(listener, config.clone()).await;

        let tcp = TcpStream::connect(addr).await.unwrap();
        let client = client_stream(Box::pin(tcp), &config, "example.com")
            .await
            .unwrap();
        let payload: Vec<u8> = (0..70000u32).map(|i| (i % 251) as u8).collect();
        let (mut read_half, mut write_half) = tokio::io::split(client);
        let expected = payload.clone();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read_half.read_to_end(&mut got).await.unwrap();
            got
        });
        // Two writes: one larger than the 64 KiB h2 window, one small.
        write_half.write_all(&payload).await.unwrap();
        write_half.write_all(b"tail").await.unwrap();
        write_half.shutdown().await.unwrap();
        let got = reader.await.unwrap();
        let mut want = expected;
        want.extend_from_slice(b"tail");
        assert_eq!(got, want);
        drop(write_half);
        server.abort();
    }

    #[tokio::test]
    async fn loopback_echo_tun() {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            run_echo(false, "GunService"),
        )
        .await
        .expect("echo timed out");
    }

    #[tokio::test]
    async fn loopback_echo_tun_multi() {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            run_echo(true, "GunService"),
        )
        .await
        .expect("echo timed out");
    }

    #[tokio::test]
    async fn loopback_echo_custom_service_name() {
        // Server side carries both stream names; client multi uses
        // the single-ending form of the same custom path.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server_config = GrpcConfig::new("/a/b/tun|multi");
        server_config.multi_mode = true;
        let server = echo_server(listener, server_config).await;
        let mut client_config = GrpcConfig::new("/a/b/multi");
        client_config.multi_mode = true;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = client_stream(Box::pin(tcp), &client_config, "example.com")
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.abort();
    }

    #[tokio::test]
    async fn unknown_service_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = echo_server(listener, GrpcConfig::new("GunService")).await;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = client_stream(
            Box::pin(tcp),
            &GrpcConfig::new("OtherService"),
            "example.com",
        )
        .await
        .unwrap();
        // Like grpc-go, the unknown-service status surfaces on
        // the first read, not at stream creation.
        let mut buf = [0u8; 1];
        let error = tokio::time::timeout(std::time::Duration::from_secs(10), client.read(&mut buf))
            .await
            .expect("read timed out")
            .expect_err("unknown service must fail");
        assert!(
            error.to_string().contains("12"),
            "expected grpc-status 12, got: {error}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn request_headers_match_go_client() {
        // Raw h2 server capturing the request line/headers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            // The connection must keep being polled to drive IO
            // while the stream is used.
            let (tx, rx) = tokio::sync::oneshot::channel();
            let mut tx = Some(tx);
            let driver = tokio::spawn(async move {
                while let Some(accepted) = connection.accept().await {
                    if let (Ok(pair), Some(tx)) = (accepted, tx.take()) {
                        let _ = tx.send(pair);
                    }
                }
            });
            let (request, mut respond) = rx.await.unwrap();
            let captured = (
                request.method().clone(),
                request.uri().path().to_string(),
                request.uri().authority().map(|a| a.to_string()),
                request
                    .headers()
                    .get("content-type")
                    .map(|v| v.to_str().unwrap().to_string()),
                request
                    .headers()
                    .get("te")
                    .map(|v| v.to_str().unwrap().to_string()),
                request
                    .headers()
                    .get("user-agent")
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let send = respond.send_response(response, false).unwrap();
            let mut stream = GrpcHunkStream::new(
                send,
                request.into_body(),
                false,
                crate::transport::internet::grpc::encoding::GrpcStreamSide::Server,
            );
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            // Ends when the client drops its connection.
            let _ = driver.await;
            captured
        });
        let mut config = GrpcConfig::new("GunService");
        config.user_agent = "firefox".into();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = client_stream(Box::pin(tcp), &config, "example.com:443")
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");
        drop(client);
        let (method, path, authority, content_type, te, user_agent) = server.await.unwrap();
        assert_eq!(method, http::Method::POST);
        assert_eq!(path, "/GunService/Tun");
        assert_eq!(authority.as_deref(), Some("example.com:443"));
        assert_eq!(content_type.as_deref(), Some("application/grpc"));
        assert_eq!(te.as_deref(), Some("trailers"));
        assert_eq!(user_agent.as_deref(), Some(firefox_ua().as_str()));
    }

    /// Interop against a Go grpc-go echo server (baseline
    /// `encoding.RegisterGRPCServiceServerX`): set
    /// `GRPC_INTEROP_ADDR=127.0.0.1:PORT` and optionally
    /// `GRPC_INTEROP_MULTI=1`.
    #[tokio::test]
    #[ignore = "requires a Go gRPC echo server; see GRPC_INTEROP_ADDR"]
    async fn interop_go_server_echo() {
        let addr = std::env::var("GRPC_INTEROP_ADDR").unwrap();
        let mut config = GrpcConfig::new("GunService");
        config.multi_mode = std::env::var("GRPC_INTEROP_MULTI").is_ok_and(|v| v == "1");
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_stream(Box::pin(tcp), &config, "example.com"),
        )
        .await
        .expect("client_stream timed out")
        .unwrap();
        let payload: Vec<u8> = (0..70000u32).map(|i| (i % 251) as u8).collect();
        let (mut read_half, mut write_half) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read_half.read_to_end(&mut got).await.unwrap();
            got
        });
        write_half.write_all(&payload).await.unwrap();
        write_half.shutdown().await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), reader)
            .await
            .expect("echo timed out")
            .unwrap();
        assert_eq!(got, payload);
        drop(write_half);
    }

    /// Interop server for a Go grpc-go client: set
    /// `GRPC_INTEROP_ADDR=127.0.0.1:PORT`; echoes until the
    /// client half-closes, then ends the stream.
    #[tokio::test]
    #[ignore = "requires a Go gRPC client; see GRPC_INTEROP_ADDR"]
    async fn interop_go_client_echo() {
        let addr: SocketAddr = std::env::var("GRPC_INTEROP_ADDR").unwrap().parse().unwrap();
        let listener = TcpListener::bind(addr).await.unwrap();
        eprintln!("rust grpc echo listening on {addr}");
        let (stream, remote) = listener.accept().await.unwrap();
        let mut requests = server_requests(Box::pin(stream), GrpcConfig::new("GunService"), remote);
        let mut stream = requests.recv().await.unwrap().unwrap();
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => stream.write_all(&buf[..n]).await.unwrap(),
                Err(e) => panic!("read failed: {e}"),
            }
        }
        stream.shutdown().await.unwrap();
    }

    #[test]
    fn user_agent_mapping() {
        let mut config = GrpcConfig::default();
        assert_eq!(
            resolve_user_agent(&config).as_deref(),
            Some(chrome_ua().as_str())
        );
        config.user_agent = "chrome".into();
        assert_eq!(
            resolve_user_agent(&config).as_deref(),
            Some(chrome_ua().as_str())
        );
        config.user_agent = "golang".into();
        assert_eq!(resolve_user_agent(&config), None);
        config.user_agent = "custom-agent".into();
        assert_eq!(resolve_user_agent(&config).as_deref(), Some("custom-agent"));
    }
}
