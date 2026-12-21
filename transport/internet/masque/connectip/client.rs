/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/client.go in Xray-core.
 */

//! CONNECT-IP client over HTTP/3, mirroring Go
//! `connectip.ClientConn.Dial`: wait for peer SETTINGS, require
//! Extended CONNECT and datagrams (or the Cloudflare draft-00
//! variant), then Extended CONNECT with `:protocol connect-ip`
//! (or `cf-connect-ip` for WARP).

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::Mutex;

use super::conn::{Conn, DatagramIo, DatagramRouter};
use super::request::{CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE, Request};
use crate::common::errors::{Error, Result};

pub const CLOUDFLARE_PROTOCOL: &str = "cf-connect-ip";
pub const SETTING_DATAGRAM_DRAFT_00: u64 = 0x276;

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Go `connectip.ClientConn`. The h3 connection driver must be
/// polled concurrently by the caller (the MASQUE dialer owns it).
pub struct ClientConn {
    send_request: Mutex<SendRequest>,
    router: Arc<DatagramRouter>,
    cloudflare: bool,
}

impl ClientConn {
    pub fn new(send_request: SendRequest, datagrams: h3_quinn::DatagramHandle) -> Self {
        Self {
            send_request: Mutex::new(send_request),
            router: DatagramRouter::new(datagrams),
            cloudflare: false,
        }
    }

    /// Go `NewCloudflareClientConn`: WARP mode, `cf-connect-ip`
    /// protocol token and draft-00 datagrams when the server does
    /// not enable RFC 9297 datagrams.
    pub fn new_cloudflare(send_request: SendRequest, datagrams: h3_quinn::DatagramHandle) -> Self {
        Self {
            send_request: Mutex::new(send_request),
            router: DatagramRouter::new(datagrams),
            cloudflare: true,
        }
    }

    pub fn datagram_router(&self) -> Arc<DatagramRouter> {
        self.router.clone()
    }

    /// Go `ClientConn.Dial`.
    pub async fn dial(&self, req: &Request) -> Result<(Arc<Conn>, http::Response<()>)> {
        if req.host.is_empty() {
            return Err(Error::Message("connect-ip: request needs a host".into()));
        }
        let mut send_request = self.send_request.lock().await;
        let settings = send_request.wait_peer_settings().await.ok_or_else(|| {
            Error::Message("connect-ip: connection closed before SETTINGS".into())
        })?;
        if !settings.enable_extended_connect() && !self.cloudflare {
            return Err(Error::Message(
                "connect-ip: server didn't enable Extended CONNECT".into(),
            ));
        }
        let draft_datagrams = self.cloudflare
            && !settings.enable_datagram()
            && settings.additional_setting(SETTING_DATAGRAM_DRAFT_00) == Some(1);
        if !settings.enable_datagram() && !draft_datagrams {
            return Err(Error::Message(
                "connect-ip: server didn't enable datagrams".into(),
            ));
        }

        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(&req.url)
            .header(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE);
        for (name, value) in &req.headers {
            builder = builder.header(name, value);
        }
        let mut http_req = builder
            .body(())
            .map_err(|e| Error::Message(format!("connect-ip: failed to create request: {e}")))?;
        http_req.extensions_mut().insert(if self.cloudflare {
            h3::ext::Protocol::CF_CONNECT_IP
        } else {
            h3::ext::Protocol::CONNECT_IP
        });

        let mut stream = send_request.send_request(http_req).await.map_err(|e| {
            Error::Message(format!("connect-ip: failed to open request stream: {e}"))
        })?;
        let response = stream.recv_response().await.map_err(|e| {
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            stream.stop_stream(h3::error::Code::H3_NO_ERROR);
            Error::Message(format!("connect-ip: failed to read response: {e}"))
        })?;
        if !(200..=299).contains(&response.status().as_u16()) {
            let status = response.status().as_u16();
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            stream.stop_stream(h3::error::Code::H3_NO_ERROR);
            return Err(Error::Message(format!(
                "connect-ip: server responded with {status}"
            )));
        }
        let stream_id = stream.id().into_inner();
        let (send, recv) = stream.split();
        let conn = Conn::new(
            send,
            recv,
            DatagramIo::Quic {
                router: self.router.clone(),
                stream_id,
            },
            false,
        );
        Ok((conn, response))
    }
}
