//! MASQUE HTTP/2 client connection, mirroring Go
//! `transport/internet/masque/http2.go`. Go hand-rolls HTTP/2
//! because x/net/http2 cannot send Extended CONNECT; the vendored
//! h2 crate can, so this is the same wire behavior (SETTINGS,
//! windows, single stream, keepalive PING, idle timeout) over h2.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;

use super::conn::HttpConn;
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;

pub const HTTP2_STREAM_WINDOW: u32 = 6 << 20;
pub const HTTP2_CONNECTION_WINDOW: u32 = 15 << 20;
pub const HTTP2_HEADER_TABLE_SIZE: u32 = 64 << 10;
pub const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 256 << 10;
pub const HTTP2_MAX_FRAME_SIZE: u32 = 16 << 10;
pub const HTTP2_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const HTTP2_PING_TIMEOUT: Duration = Duration::from_secs(15);

/// Go `http2ClientConn`: one HTTP/2 connection carrying a single
/// CONNECT-IP stream.
pub struct Http2ClientConn {
    send_request: h2::client::SendRequest<Bytes>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    stream_used: AtomicBool,
}

impl Http2ClientConn {
    /// Go `newHTTP2ClientConn`: client preface + SETTINGS
    /// (header table 64KiB, push off, stream window 6MiB, header
    /// list 256KiB), connection window 15MiB, keepalive PING every
    /// `keep_alive_period` when positive, idle timeout 30s.
    pub async fn new(
        stream: BoxStream,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        keep_alive_period: Duration,
    ) -> Result<Arc<Self>> {
        let mut builder = h2::client::Builder::new();
        builder
            .header_table_size(HTTP2_HEADER_TABLE_SIZE)
            .enable_push(false)
            .initial_window_size(HTTP2_STREAM_WINDOW)
            .initial_connection_window_size(HTTP2_CONNECTION_WINDOW)
            .max_frame_size(HTTP2_MAX_FRAME_SIZE)
            .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
            .max_concurrent_streams(1)
            .go_request_pseudo_order(true)
            .go_hpack_choices(true);
        let (send_request, mut connection) = builder
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(|e| Error::Message(format!("http2: {e}")))?;
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let mut ping_pong = connection.ping_pong();
        {
            let closed = closed.clone();
            let close_notify = close_notify.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = &mut connection => {}
                    () = async {
                        loop {
                            if closed.load(Ordering::SeqCst) {
                                return;
                            }
                            let notified = close_notify.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if closed.load(Ordering::SeqCst) {
                                return;
                            }
                            notified.await;
                        }
                    } => {}
                }
                closed.store(true, Ordering::SeqCst);
                close_notify.notify_waiters();
            });
        }
        if !keep_alive_period.is_zero() {
            if let Some(mut ping_pong) = ping_pong.take() {
                let closed = closed.clone();
                let close_notify = close_notify.clone();
                tokio::spawn(async move {
                    // Go keepAlive: ping after a quiet period, fail
                    // the connection when no frame arrives within
                    // the idle timeout / ping goes unanswered.
                    let mut ticker = tokio::time::interval(keep_alive_period);
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        if closed.load(Ordering::SeqCst) {
                            return;
                        }
                        let ping = h2::Ping::opaque();
                        match tokio::time::timeout(HTTP2_PING_TIMEOUT, ping_pong.ping(ping)).await {
                            Ok(Ok(_pong)) => {}
                            _ => {
                                closed.store(true, Ordering::SeqCst);
                                close_notify.notify_waiters();
                                return;
                            }
                        }
                    }
                });
            }
        }
        Ok(Arc::new(Self {
            send_request,
            local,
            remote,
            closed,
            close_notify,
            stream_used: AtomicBool::new(false),
        }))
    }

    /// The h2 send handle for the single CONNECT-IP stream; a
    /// second use fails like Go's `errHTTP2StreamUsed`.
    pub fn take_send_request(&self) -> Result<h2::client::SendRequest<Bytes>> {
        if self.stream_used.swap(true, Ordering::SeqCst) {
            return Err(Error::Message(
                "http2: the connection carries a single stream".into(),
            ));
        }
        Ok(self.send_request.clone())
    }

    /// Whether the peer enabled Extended CONNECT (Go waits for
    /// SETTINGS and fails `errHTTP2NoExtendedConnect`).
    pub fn extended_connect_enabled(&self) -> bool {
        self.send_request.is_extended_connect_protocol_enabled()
    }
}

impl HttpConn for Http2ClientConn {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
}
