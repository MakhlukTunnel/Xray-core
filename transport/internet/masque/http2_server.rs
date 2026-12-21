//! MASQUE HTTP/2 server, mirroring Go
//! `transport/internet/masque/http2_server.go`. Go hand-rolls
//! HTTP/2 for Extended CONNECT; the vendored h2 crate provides it,
//! so this keeps the same SETTINGS (100 concurrent streams, 6MiB
//! stream window, 15MiB connection window, 256KiB header list,
//! ENABLE_CONNECT_PROTOCOL) and keepalive behavior over h2.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;

use super::http2::{
    HTTP2_CONNECTION_WINDOW, HTTP2_IDLE_TIMEOUT, HTTP2_MAX_FRAME_SIZE, HTTP2_MAX_HEADER_LIST_SIZE,
    HTTP2_STREAM_WINDOW,
};
use crate::common::net::BoxStream;

pub const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 100;
pub const HTTP2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const HTTP2_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(10);

/// One accepted HTTP/2 request stream, handed to the hub.
pub type Http2RequestHandler = Arc<
    dyn Fn(
            http::Request<()>,
            h2::server::SendResponse<Bytes>,
            h2::RecvStream,
            Option<SocketAddr>,
            Option<SocketAddr>,
        ) + Send
        + Sync,
>;

/// Go `serveHTTP2`: serve one HTTP/2 connection until it closes or
/// `cancel` is set. The handshake (client preface + SETTINGS) must
/// complete within [`HTTP2_HANDSHAKE_TIMEOUT`].
pub async fn serve_http2(
    stream: BoxStream,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    handler: Http2RequestHandler,
    cancel: Arc<AtomicBool>,
) {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .initial_window_size(HTTP2_STREAM_WINDOW)
        .initial_connection_window_size(HTTP2_CONNECTION_WINDOW)
        .max_frame_size(HTTP2_MAX_FRAME_SIZE)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
        .enable_connect_protocol();
    let handshake = builder.handshake::<_, Bytes>(stream);
    let mut connection = match tokio::time::timeout(HTTP2_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(connection)) => connection,
        _ => return, // bad preface / handshake failure, like Go
    };
    let mut ping_pong = connection.ping_pong();
    let keep_alive_cancel = cancel.clone();
    let keep_alive = tokio::spawn(async move {
        let cancel = keep_alive_cancel;
        let Some(mut ping_pong) = ping_pong.take() else {
            return;
        };
        let mut ticker = tokio::time::interval(HTTP2_KEEP_ALIVE_PERIOD);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            // Go pings when idle for a keepalive period and fails
            // the connection after the idle timeout; an unanswered
            // ping within that bound ends the connection here.
            if tokio::time::timeout(HTTP2_IDLE_TIMEOUT, ping_pong.ping(h2::Ping::opaque()))
                .await
                .is_err()
            {
                cancel.store(true, Ordering::SeqCst);
                return;
            }
        }
    });
    loop {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let accepted = tokio::select! {
            accepted = connection.accept() => accepted,
            () = async {
                while !cancel.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            } => break,
        };
        match accepted {
            Some(Ok((request, respond))) => {
                let (parts, recv) = request.into_parts();
                let request = http::Request::from_parts(parts, ());
                handler(request, respond, recv, local, remote);
            }
            Some(Err(_)) => break,
            None => break,
        }
    }
    keep_alive.abort();
    connection.abrupt_shutdown(h2::Reason::NO_ERROR);
}
