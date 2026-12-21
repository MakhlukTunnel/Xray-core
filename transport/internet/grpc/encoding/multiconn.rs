use super::remoteaddr::{GrpcPeerContext, local_addr_from_context, remote_addr_from_context};
use std::net::SocketAddr;

/// Counterpart of Go `encoding.NewMultiHunkConn`: like
/// `NewHunkConn`, remote/local addresses are resolved from the
/// stream context at construction, honoring trusted
/// `X-Forwarded-For` markers.
pub struct MultiConnection {
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
}

impl MultiConnection {
    pub fn new(ctx: &GrpcPeerContext, trusted_x_forwarded_for: &[String]) -> Self {
        Self {
            remote_addr: remote_addr_from_context(ctx, trusted_x_forwarded_for),
            local_addr: local_addr_from_context(ctx),
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Default for MultiConnection {
    fn default() -> Self {
        Self::new(&GrpcPeerContext::default(), &[])
    }
}
