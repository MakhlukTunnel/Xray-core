/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/http2.go in Xray-core.
 */

//! CONNECT-IP over HTTP/2, mirroring Go `connectip.HTTP2ClientConn`
//! and `StreamBuffer`: Extended CONNECT with `:protocol connect-ip`
//! (or the Cloudflare header variant), DATAGRAM capsules on the
//! request stream.

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use bytes::Bytes;
use tokio::sync::{Mutex, Notify};

use super::client::CLOUDFLARE_PROTOCOL;
use super::conn::{BoxFuture, CapsuleRecvStream, CapsuleSendStream, Conn, DatagramIo};
use super::request::{CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE, Request};
use crate::common::errors::{Error, Result};

pub const MAX_STREAM_BUFFER: usize = 32 << 10;

/// HTTP/2 send half as a capsule stream.
pub struct H2SendStream(pub h2::SendStream<Bytes>);

impl CapsuleSendStream for H2SendStream {
    fn send_data<'a>(&'a mut self, data: Bytes) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut remaining = data;
            while !remaining.is_empty() {
                self.0.reserve_capacity(remaining.len());
                let capacity = futures::future::poll_fn(|cx| self.0.poll_capacity(cx))
                    .await
                    .ok_or_else(|| Error::Message("connect-ip: http2 stream closed".into()))?
                    .map_err(|e| Error::Message(e.to_string()))?;
                let chunk_len = capacity.min(remaining.len());
                if chunk_len == 0 {
                    continue;
                }
                let chunk = remaining.split_to(chunk_len);
                self.0
                    .send_data(chunk, false)
                    .map_err(|e| Error::Message(e.to_string()))?;
            }
            Ok(())
        })
    }

    fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.0
                .send_data(Bytes::new(), true)
                .map_err(|e| Error::Message(e.to_string()))
        })
    }

    fn cancel_write(&mut self, _code: h3::error::Code) {
        self.0.send_reset(h2::Reason::CANCEL);
    }
}

/// HTTP/2 receive half as a capsule stream.
pub struct H2RecvStream(pub h2::RecvStream);

impl CapsuleRecvStream for H2RecvStream {
    fn recv_data<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<Bytes>>> {
        Box::pin(async move {
            match self.0.data().await {
                Some(Ok(data)) => {
                    let len = data.len();
                    let _ = self.0.flow_control().release_capacity(len);
                    Ok(Some(data))
                }
                Some(Err(e)) => Err(Error::Message(e.to_string())),
                None => Ok(None),
            }
        })
    }

    fn cancel_read(&mut self, _code: h3::error::Code) {
        // h2 RecvStream has no explicit cancel; dropping it (when the
        // reader task exits) resets the stream.
    }
}

/// Go `connectip.HTTP2ClientConn`. The h2 connection driver must be
/// polled concurrently by the caller.
pub struct Http2ClientConn {
    send_request: Mutex<h2::client::SendRequest<Bytes>>,
    cloudflare: bool,
}

impl Http2ClientConn {
    pub fn new(send_request: h2::client::SendRequest<Bytes>) -> Self {
        Self {
            send_request: Mutex::new(send_request),
            cloudflare: false,
        }
    }

    pub fn new_cloudflare(send_request: h2::client::SendRequest<Bytes>) -> Self {
        Self {
            send_request: Mutex::new(send_request),
            cloudflare: true,
        }
    }

    /// Go `HTTP2ClientConn.Dial`.
    pub async fn dial(&self, req: &Request) -> Result<(Arc<Conn>, http::Response<()>)> {
        if req.host.is_empty() {
            return Err(Error::Message("connect-ip: request needs a host".into()));
        }
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(&req.url);
        if self.cloudflare {
            builder = builder
                .header("Cf-Connect-Proto", CLOUDFLARE_PROTOCOL)
                .header("Pq-Enabled", "false");
        } else {
            builder = builder.header(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE);
        }
        for (name, value) in &req.headers {
            if self.cloudflare && name.eq_ignore_ascii_case(CAPSULE_PROTOCOL_HEADER) {
                continue;
            }
            builder = builder.header(name, value);
        }
        let mut http_req = builder
            .body(())
            .map_err(|e| Error::Message(format!("connect-ip: failed to create request: {e}")))?;
        if !self.cloudflare {
            http_req
                .extensions_mut()
                .insert(h2::ext::Protocol::from_static("connect-ip"));
        }
        let mut send_request = self.send_request.lock().await;
        let (response_future, send_stream) = send_request
            .send_request(http_req, false)
            .map_err(|e| Error::Message(format!("connect-ip: failed to send request: {e}")))?;
        let response = response_future
            .await
            .map_err(|e| Error::Message(format!("connect-ip: failed to send request: {e}")))?;
        if !(200..=299).contains(&response.status().as_u16()) {
            let status = response.status().as_u16();
            return Err(Error::Message(format!(
                "connect-ip: server responded with {status}"
            )));
        }
        let (parts, recv_stream) = response.into_parts();
        let response = http::Response::from_parts(parts, ());
        let conn = Conn::new(
            H2SendStream(send_stream),
            H2RecvStream(recv_stream),
            DatagramIo::Capsule,
            self.cloudflare,
        );
        Ok((conn, response))
    }
}

/// Go `connectip.StreamBuffer`: a bounded in-memory stream used as an
/// HTTP/2 request body by the MASQUE HTTP/2 server. Writes block
/// while more than [`MAX_STREAM_BUFFER`] bytes are buffered.
pub struct StreamBuffer {
    state: StdMutex<StreamBufferState>,
    notify: Notify,
}

#[derive(Default)]
struct StreamBufferState {
    buf: Vec<u8>,
    closed: bool,
    error: Option<String>,
    write_deadline: Option<Instant>,
}

impl StreamBuffer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(StreamBufferState::default()),
            notify: Notify::new(),
        })
    }

    pub async fn read(&self, out: &mut [u8]) -> Result<usize> {
        loop {
            {
                let mut state = self.state.lock().unwrap();
                if let Some(error) = &state.error {
                    return Err(Error::Message(error.clone()));
                }
                if !state.buf.is_empty() {
                    let n = out.len().min(state.buf.len());
                    out[..n].copy_from_slice(&state.buf[..n]);
                    state.buf.drain(..n);
                    drop(state);
                    self.notify.notify_waiters();
                    return Ok(n);
                }
                if state.closed {
                    return Ok(0);
                }
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            notified.await;
        }
    }

    pub async fn write(&self, data: &[u8]) -> Result<usize> {
        loop {
            {
                let mut state = self.state.lock().unwrap();
                if let Some(error) = &state.error {
                    return Err(Error::Message(error.clone()));
                }
                if state.closed {
                    return Err(Error::Io(std::io::Error::from(
                        std::io::ErrorKind::BrokenPipe,
                    )));
                }
                if let Some(deadline) = state.write_deadline {
                    if Instant::now() >= deadline {
                        return Err(Error::Io(std::io::Error::from(
                            std::io::ErrorKind::TimedOut,
                        )));
                    }
                }
                if state.buf.len() < MAX_STREAM_BUFFER {
                    state.buf.extend_from_slice(data);
                    drop(state);
                    self.notify.notify_waiters();
                    return Ok(data.len());
                }
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // Wake at the deadline too, like Go's AfterFunc.
            let deadline = self.state.lock().unwrap().write_deadline;
            match deadline {
                Some(deadline) => {
                    let _ = tokio::time::timeout_at(deadline.into(), notified).await;
                }
                None => notified.await,
            }
        }
    }

    pub fn close(&self) {
        self.state.lock().unwrap().closed = true;
        self.notify.notify_waiters();
    }

    pub fn close_with_error(&self, error: impl Into<String>) {
        let mut state = self.state.lock().unwrap();
        if state.error.is_none() {
            state.error = Some(error.into());
            state.buf.clear();
        }
        drop(state);
        self.notify.notify_waiters();
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        self.state.lock().unwrap().write_deadline = deadline;
        self.notify.notify_waiters();
    }
}
