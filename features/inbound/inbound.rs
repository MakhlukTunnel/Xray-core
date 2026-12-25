use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use crate::features::feature::TYPE_INBOUND_MANAGER;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;

pub struct InboundResult {
    pub stream: BoxStream,
    pub session: SessionContext,
}

#[async_trait]
pub trait InboundHandler: Send + Sync {
    fn tag(&self) -> &str;
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        None
    }
    fn slowdns_settings(&self) -> Option<crate::transport::internet::slowdns::server::Settings> {
        None
    }
    /// MASQUE inbound owns a hub listener (H3+H2) instead of a
    /// byte-stream listener, like SlowDNS owns its DNS listener.
    fn masque_server(&self) -> Option<Arc<crate::proxy::masque::server::Server>> {
        None
    }
    /// Hysteria inbound owns a QUIC hub listener instead of a
    /// byte-stream listener, like MASQUE.
    fn hysteria_server(&self) -> Option<Arc<crate::proxy::hysteria::server::HysteriaServer>> {
        None
    }
    /// KCP / XHTTP-HTTP3 inbounds own a UDP packet listener that yields
    /// byte streams (Go kcp listener / splithttp ListenXH H3 branch).
    /// Returns the bound address and a token that stops the listener.
    async fn start_udp_stream_listener(
        &self,
        _address: SocketAddr,
        _dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(SocketAddr, tokio_util::sync::CancellationToken)>> {
        Ok(None)
    }
    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        None
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    /// Inbounds that own a device instead of a listening socket
    /// (TUN: Go proxy/tun Handler.Start) start here, where the
    /// listener group can hand over the dispatcher. Returns true
    /// when the handler consumed the start.
    async fn start_with_dispatcher(
        &self,
        _dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<bool> {
        Ok(false)
    }
    async fn close(&self) -> Result<()> {
        Ok(())
    }
    fn receiver_settings(&self) -> Option<Vec<u8>> {
        None
    }
    fn needs_destination_metadata(&self) -> bool {
        false
    }
    fn supports_stream(&self) -> bool {
        true
    }
    /// Whether this protocol implements the baseline's Unix-domain inbound
    /// network. Protocols opt in only when their baseline exposes that network.
    fn supports_unix(&self) -> bool {
        false
    }
    /// Preserve kernel destination metadata through transport/config wrappers.
    async fn handle_datagram_with_destination(
        &self,
        packet: Vec<u8>,
        remote_addr: SocketAddr,
        original_destination: Option<crate::common::net::Destination>,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let _ = original_destination;
        self.handle_datagram(packet, remote_addr, socket, dispatcher)
            .await
    }
    /// Whether this inbound owns a UDP listener in addition to its byte-stream listener.
    fn supports_datagram(&self) -> bool {
        false
    }
    /// streamSettings finalmask manager for this inbound, if configured.
    fn finalmask(
        &self,
    ) -> Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>> {
        None
    }
    /// Process one protocol-framed UDP datagram and schedule its reply through `socket`.
    async fn handle_datagram(
        &self,
        _packet: Vec<u8>,
        _remote_addr: SocketAddr,
        _socket: std::sync::Arc<dyn crate::common::net::DatagramSocket>,
        _dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        Err(crate::common::errors::Error::Unsupported(
            "inbound has no datagram handler".into(),
        ))
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        None
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult>;
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let _ = (local, original);
        self.serve_connection(stream, remote, dispatcher).await
    }
    /// Handle a stream accepted from a Unix-domain listener. Protocols that
    /// care about endpoint metadata can override this instead of receiving a
    /// fabricated IP source address.
    async fn serve_unix_connection(
        &self,
        stream: BoxStream,
        _path: &str,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve_connection(stream, SocketAddr::from(([0, 0, 0, 0], 0)), dispatcher)
            .await
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let result = self.handle_connection(stream, remote_addr).await?;
        dispatcher.dispatch(result.stream, result.session).await
    }
    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: SniffingRequest,
    ) -> Result<()> {
        let mut result = self.handle_connection(stream, remote_addr).await?;
        if result.session.sniffing_request.is_none() {
            result.session.sniffing_request = Some(std::sync::Arc::new(sniffing));
        }
        dispatcher.dispatch(result.stream, result.session).await
    }
    fn shutdown(&self) {}
}

#[async_trait]
pub trait InboundManager: Send + Sync {
    async fn get_handler(&self, tag: &str) -> Result<Arc<dyn InboundHandler>>;
    async fn add_handler(&self, handler: Arc<dyn InboundHandler>) -> Result<()>;
    async fn remove_handler(&self, tag: &str) -> Result<()>;
    async fn list_handlers(&self) -> Vec<Arc<dyn InboundHandler>>;
}

pub fn manager_type() -> &'static str {
    TYPE_INBOUND_MANAGER
}
