/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/proxy.go in Xray-core.
 */

//! CONNECT-IP proxy (server) side, mirroring Go `connectip.Proxy`:
//! answer 200 with the Capsule-Protocol header and hand back a
//! [`Conn`] over the request stream. Request validation is
//! [`super::request::parse_proxy_request`], called by the hub before
//! accepting, like Go.

use std::sync::Arc;

use bytes::Bytes;

use super::conn::{Conn, DatagramIo, DatagramRouter};
use super::http2::{H2RecvStream, H2SendStream};
use super::request::{
    CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE, ProxyRequestParseError,
    parse_proxy_request,
};
use crate::common::errors::{Error, Result};

/// Validate an incoming HTTP/3 request like Go `ParseProxyRequest`
/// (protocol token from the `:protocol` pseudo-header).
pub fn parse_proxy_request_h3<T>(
    req: &http::Request<T>,
) -> std::result::Result<(), ProxyRequestParseError> {
    let protocol = req
        .extensions()
        .get::<h3::ext::Protocol>()
        .map(|p| p.as_str())
        .unwrap_or_default();
    let capsule_values: Option<Vec<String>> = {
        let values: Vec<String> = req
            .headers()
            .get_all(CAPSULE_PROTOCOL_HEADER)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        if req.headers().contains_key(CAPSULE_PROTOCOL_HEADER) {
            Some(values)
        } else {
            None
        }
    };
    parse_proxy_request(
        req.method().as_str(),
        3,
        protocol,
        capsule_values.as_deref(),
    )
}

/// Validate an incoming HTTP/2 request like Go `ParseProxyRequest`
/// (`:protocol` pseudo-header via the h2 extension).
pub fn parse_proxy_request_h2<T>(
    req: &http::Request<T>,
) -> std::result::Result<(), ProxyRequestParseError> {
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| String::from_utf8_lossy(p.as_ref()).into_owned())
        .unwrap_or_default();
    let capsule_values: Option<Vec<String>> = {
        let values: Vec<String> = req
            .headers()
            .get_all(CAPSULE_PROTOCOL_HEADER)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        if req.headers().contains_key(CAPSULE_PROTOCOL_HEADER) {
            Some(values)
        } else {
            None
        }
    };
    parse_proxy_request(
        req.method().as_str(),
        2,
        &protocol,
        capsule_values.as_deref(),
    )
}

/// Go `connectip.Proxy`.
pub struct Proxy;

impl Proxy {
    /// Accept an HTTP/3 CONNECT-IP stream: send 200 +
    /// Capsule-Protocol and start the connection. The datagram
    /// router must be the one for this QUIC connection.
    pub async fn proxy_h3(
        stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        router: Arc<DatagramRouter>,
    ) -> Result<Arc<Conn>> {
        let stream_id = stream.id().into_inner();
        let (mut send, recv) = stream.split();
        let response = http::Response::builder()
            .status(200)
            .header(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE)
            .body(())
            .unwrap();
        send.send_response(response)
            .await
            .map_err(|e| Error::Message(format!("connect-ip: failed to send response: {e}")))?;
        Ok(Conn::new(
            send,
            recv,
            DatagramIo::Quic { router, stream_id },
            false,
        ))
    }

    /// Accept an HTTP/2 CONNECT-IP stream: send 200 +
    /// Capsule-Protocol and start the connection in DATAGRAM
    /// capsule mode. `bare` is the Cloudflare mode without
    /// context IDs.
    pub fn proxy_h2(
        mut send_response: h2::server::SendResponse<Bytes>,
        recv: h2::RecvStream,
        bare: bool,
    ) -> Result<Arc<Conn>> {
        let response = http::Response::builder()
            .status(200)
            .header(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_HEADER_VALUE)
            .body(())
            .unwrap();
        let send = send_response
            .send_response(response, false)
            .map_err(|e| Error::Message(format!("connect-ip: failed to send response: {e}")))?;
        Ok(Conn::new(
            H2SendStream(send),
            H2RecvStream(recv),
            DatagramIo::Capsule,
            bare,
        ))
    }
}
