//! Port of Go `transport/internet/grpc/encoding/remoteaddr.go`.
//!
//! Go reads the peer address and incoming metadata from the gRPC
//! stream context (`peer.FromContext` /
//! `metadata.FromIncomingContext`). The Rust transport has no tonic
//! context on this path, so the same inputs are carried explicitly
//! in [`GrpcPeerContext`]: peer remote/local socket addresses plus
//! the incoming metadata pairs in wire order. Metadata keys are
//! matched case-insensitively, like grpc-go `metadata.MD.Get`,
//! which lowercases the lookup key (incoming keys arrive already
//! lowercased on the wire).

use crate::common::net::Address;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Inputs Go pulls from the stream context: `peer.Peer` addresses
/// and incoming metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcPeerContext {
    pub remote_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    /// Incoming metadata pairs in wire order; duplicate keys keep
    /// their relative order, like grpc-go `metadata.MD` values.
    pub metadata: Vec<(String, String)>,
}

impl GrpcPeerContext {
    pub fn new(
        remote_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        metadata: Vec<(String, String)>,
    ) -> Self {
        Self {
            remote_addr,
            local_addr,
            metadata,
        }
    }

    /// grpc-go `metadata.MD.Get`: all values for the key, matched
    /// case-insensitively, in order.
    pub fn metadata_values(&self, key: &str) -> Vec<&str> {
        self.metadata
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

fn any_tcp_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

/// Go `remoteAddrFromContext`, extended with the shared
/// client-IP resolution: the peer address, overridden (port 0)
/// by CF-Connecting-IP / X-Real-IP / X-Forwarded-For when a
/// configured trusted marker is present, or — with no marker
/// list configured — when the peer is loopback (localhost
/// listen behind a proxy/CDN tunnel). Without a peer the
/// address is `0.0.0.0:0`.
pub fn remote_addr_from_context(ctx: &GrpcPeerContext, trusted: &[String]) -> SocketAddr {
    let remote_addr = ctx.remote_addr.unwrap_or_else(any_tcp_addr);
    let headers: Vec<(&str, &str)> = ctx
        .metadata
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    crate::common::protocol::http::resolve_client_addr(&headers, trusted, remote_addr)
}

/// Go `parseTrustedXForwardedFor` shape: the resolved client
/// address as an `Address`, or `None` when no forwarded header
/// is believed (untrusted headers are logged and ignored).
pub fn parse_trusted_x_forwarded_for(
    ctx: &GrpcPeerContext,
    trusted: &[String],
    remote_addr: SocketAddr,
) -> Option<Address> {
    let resolved = remote_addr_from_context(
        &GrpcPeerContext::new(Some(remote_addr), ctx.local_addr, ctx.metadata.clone()),
        trusted,
    );
    if resolved == remote_addr {
        None
    } else {
        Some(Address::from(resolved.ip()))
    }
}

/// Go `localAddrFromContext`: the peer local address, or
/// `0.0.0.0:0` when the context carries none.
pub fn local_addr_from_context(ctx: &GrpcPeerContext) -> SocketAddr {
    ctx.local_addr.unwrap_or_else(any_tcp_addr)
}

/// Go `common/net.ParseAddress` exactly: brackets are stripped
/// only when they wrap the whole string, whitespace is trimmed
/// only when an end byte is not alphanumeric, an IP parse wins
/// (IPv4-mapped IPv6 becomes IPv4), anything else is a domain
/// kept verbatim. This differs from `Address::from_str`, which
/// trims first and would accept `" [2001:db8::1] "` as an IP
/// where Go yields a domain.
pub fn parse_address_go(addr: &str) -> Address {
    let mut addr = addr;
    if !addr.is_empty() && addr.starts_with('[') && addr.ends_with(']') {
        addr = &addr[1..addr.len() - 1];
    }
    if !addr.is_empty() {
        let bytes = addr.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            addr = addr.trim();
        }
    }
    match addr.parse::<IpAddr>() {
        Ok(ip) => Address::ip(ip),
        Err(_) => Address::Domain(addr.to_string()),
    }
}
