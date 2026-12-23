/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/request.go in Xray-core.
 */

//! CONNECT-IP request construction and proxy-side request validation
//! (RFC 9484 §3). The HTTP/2 and HTTP/3 stream bindings consume these
//! in later increments.

use crate::common::errors::{Error, Result};

pub const REQUEST_PROTOCOL: &str = "connect-ip";
pub const CAPSULE_PROTOCOL_HEADER: &str = "Capsule-Protocol";
pub const CAPSULE_PROTOCOL_HEADER_VALUE: &str = "?1";

/// A validated client CONNECT-IP request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub host: String,
    pub path: String,
    /// Extra headers, mirroring Go `Request.Header()` mutation by the
    /// dialer (config headers, user agent). The Capsule-Protocol
    /// header is added by the bindings unless overridden here.
    pub headers: Vec<(String, String)>,
}

/// Go `NewRequest`: rejects URI templates (IP flow forwarding is not
/// supported) and anything but an absolute https URL with host and path.
pub fn new_request(raw_url: &str) -> Result<Request> {
    if raw_url.contains('{') || raw_url.contains('}') {
        return Err(Error::Message(
            "connect-ip: IP flow forwarding not supported: URL contains a URI Template expression"
                .into(),
        ));
    }
    // Go's url.Parse keeps an empty host for "https:///path"; the url
    // crate would promote the first path segment to host instead.
    let after_scheme = raw_url
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
        .map(|(_, rest)| rest);
    if after_scheme.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
        return Err(Error::Message(format!(
            "connect-ip: invalid proxy URL {raw_url:?}: expected an absolute https URL with a host and a path"
        )));
    }
    let parsed = crate::common::url::Url::parse(raw_url)
        .map_err(|e| Error::Message(format!("connect-ip: failed to create request: {e}")))?;
    let host = parsed.host_str().unwrap_or_default();
    if parsed.scheme() != "https" || host.is_empty() || !parsed.path().starts_with('/') {
        return Err(Error::Message(format!(
            "connect-ip: invalid proxy URL {raw_url:?}: expected an absolute https URL with a host and a path"
        )));
    }
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let path = match parsed.query() {
        Some(query) => format!("{}?{}", parsed.path(), query),
        None => parsed.path().to_string(),
    };
    Ok(Request {
        url: raw_url.to_string(),
        host: authority,
        path,
        headers: Vec::new(),
    })
}

/// Go `ProxyRequestParseError`: carries the HTTP status to answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRequestParseError {
    pub http_status: u16,
    pub message: String,
}

impl std::fmt::Display for ProxyRequestParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProxyRequestParseError {}

/// Validate an incoming proxy request like Go `ParseProxyRequest`.
/// `protocol` is the `:protocol` pseudo-header on HTTP/2 and the
/// request protocol token on HTTP/3; `capsule_header_values` is `None`
/// when the Capsule-Protocol header is absent.
pub fn parse_proxy_request(
    method: &str,
    proto_major: u8,
    protocol: &str,
    capsule_header_values: Option<&[String]>,
) -> std::result::Result<(), ProxyRequestParseError> {
    if method != "CONNECT" {
        return Err(ProxyRequestParseError {
            http_status: 405,
            message: format!("expected CONNECT request, got {method}"),
        });
    }
    if protocol != REQUEST_PROTOCOL {
        return Err(ProxyRequestParseError {
            http_status: 501,
            message: format!("unexpected protocol: {protocol}"),
        });
    }
    let _ = proto_major;
    let Some(values) = capsule_header_values else {
        return Err(ProxyRequestParseError {
            http_status: 400,
            message: "missing Capsule-Protocol header".into(),
        });
    };
    if !is_capsule_protocol_enabled(values) {
        return Err(ProxyRequestParseError {
            http_status: 400,
            message: format!("invalid capsule header value: [{}]", values.join(" ")),
        });
    }
    Ok(())
}

pub fn is_capsule_protocol_enabled(values: &[String]) -> bool {
    let joined = values.join(",");
    let value = joined.trim_matches(' ');
    value == CAPSULE_PROTOCOL_HEADER_VALUE
        || value.starts_with(&format!("{CAPSULE_PROTOCOL_HEADER_VALUE};"))
}
