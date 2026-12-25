use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::features::feature::TYPE_OUTBOUND_MANAGER;
use async_trait::async_trait;
use std::sync::Arc;

/// Policy follows the upstream that established this stream, including fallback.
pub struct DispatchConnection {
    pub stream: BoxStream,
    pub policy_level: Option<u32>,
    pub splice: bool,
}

impl From<BoxStream> for DispatchConnection {
    fn from(stream: BoxStream) -> Self {
        Self {
            stream,
            policy_level: None,
            splice: false,
        }
    }
}

#[async_trait]
pub trait OutboundHandler: Send + Sync {
    fn tag(&self) -> &str;
    fn attach_outbound_manager(&self, _manager: std::sync::Weak<dyn OutboundManager>) {}
    /// Reverse outbounds dispatch intranet children through routing, like
    /// Go handlers holding the dispatcher feature.
    fn attach_dispatcher(
        &self,
        _dispatcher: std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>,
    ) {
    }
    /// Concrete-type access for handlers registered dynamically under a
    /// tag owned by another feature (VLESS reverse public endpoints).
    fn as_any(&self) -> &dyn std::any::Any {
        &()
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        Ok(())
    }
    fn shutdown(&self) {}
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream>;
    fn policy_level(&self) -> Option<u32> {
        None
    }
    /// Forward the initial bytes exactly once. Protocols that need them during
    /// setup may extend the buffer from inbound before opening the stream.
    /// Keep the buffer intact for traffic accounting and upstream fallback.
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        _inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        let mut stream = self.connect(session).await?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, initial).await?;
        Ok(DispatchConnection {
            stream,
            policy_level: self.policy_level(),
            splice: false,
        })
    }
    async fn connect_packet(
        &self,
        _session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        Err(crate::common::errors::Error::Unsupported(format!(
            "Outbound '{}' has no packet connector",
            self.tag()
        )))
    }
    fn sender_settings(&self) -> Option<Vec<u8>> {
        None
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        None
    }
}

pub trait HandlerSelector: Send + Sync {
    fn select(&self, tags: &[String]) -> Vec<String>;
}

#[async_trait]
pub trait OutboundManager: Send + Sync {
    fn get_handler_sync(&self, _tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        None
    }
    fn shutdown(&self) {}
    async fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>>;
    async fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>>;
    async fn add_handler(&self, handler: Arc<dyn OutboundHandler>) -> Result<()>;
    /// Register without becoming the default outbound; reverse public
    /// endpoints must never capture unrouted traffic.
    async fn add_handler_non_default(&self, handler: Arc<dyn OutboundHandler>) -> Result<()> {
        self.add_handler(handler).await
    }
    async fn remove_handler(&self, tag: &str) -> Result<()>;
    async fn list_handlers(&self) -> Vec<Arc<dyn OutboundHandler>>;
}

pub fn manager_type() -> &'static str {
    TYPE_OUTBOUND_MANAGER
}

/// Go `SenderConfig.Via`/`ViaCidr` (JSON `sendThrough`): the source
/// address outbound sockets bind. `origin` is the inbound local
/// address, `srcip` the inbound source address, a CIDR picks a
/// random address in the subnet per connection (ParseRandomIP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendThrough {
    Ip(std::net::IpAddr),
    ViaCidr(std::net::IpAddr, String),
    Origin,
    SrcIp,
}

impl SendThrough {
    /// Go infra/conf OutboundDetourConfig.Build sendThrough parsing:
    /// `addr[/prefix]`; a domain other than origin/srcip is
    /// "unable to send through: <addr>" (a CIDR skips that check).
    pub fn parse(value: &str) -> crate::common::errors::Result<Self> {
        let (addr, cidr) = match value.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix.to_owned())),
            None => (value, None),
        };
        if let Some(prefix) = cidr {
            // ParseSendThough keeps the address half; a domain half
            // reaches ParseRandomIP, whose ParseCIDR fails in Go.
            let ip = addr.parse().map_err(|_| {
                crate::common::errors::Error::Config(format!("unable to send through: {addr}"))
            })?;
            return Ok(Self::ViaCidr(ip, prefix));
        }
        match addr {
            "origin" => Ok(Self::Origin),
            "srcip" => Ok(Self::SrcIp),
            _ => addr.parse().map(Self::Ip).map_err(|_| {
                crate::common::errors::Error::Config(format!("unable to send through: {addr}"))
            }),
        }
    }

    /// Go `Handler.SetOutboundGateway` for one session.
    pub fn gateway(&self, session: &SessionContext) -> Option<std::net::IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::ViaCidr(ip, prefix) => Some(
                crate::transport::internet::system_dialer::parse_random_ip(*ip, prefix),
            ),
            Self::Origin => session.local.map(|addr| {
                crate::common::errors::log_debug_fmt(format_args!(
                    "use inbound local ip as sendthrough: {}",
                    addr.ip()
                ));
                addr.ip()
            }),
            Self::SrcIp => session.source.map(|addr| {
                crate::common::errors::log_debug_fmt(format_args!(
                    "use inbound source ip as sendthrough: {}",
                    addr.ip()
                ));
                addr.ip()
            }),
        }
    }
}

/// Outbound wrapper installing the sendThrough gateway for the
/// duration of each connect, like Go's session outbound gateway.
/// With dialerProxy configured Go skips the gateway entirely, so
/// `active` is false then and the wrapper is transparent.
pub struct SendThroughHandler {
    inner: Arc<dyn OutboundHandler>,
    send_through: SendThrough,
    active: bool,
}

impl SendThroughHandler {
    pub fn wrap(
        inner: Arc<dyn OutboundHandler>,
        send_through: Option<SendThrough>,
        has_dialer_proxy: bool,
    ) -> Arc<dyn OutboundHandler> {
        match send_through {
            Some(send_through) => Arc::new(Self {
                inner,
                send_through,
                active: !has_dialer_proxy,
            }),
            None => inner,
        }
    }

    fn gateway(&self, session: &SessionContext) -> Option<std::net::IpAddr> {
        self.active
            .then(|| self.send_through.gateway(session))
            .flatten()
    }
}

#[async_trait]
impl OutboundHandler for SendThroughHandler {
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn attach_outbound_manager(&self, manager: std::sync::Weak<dyn OutboundManager>) {
        self.inner.attach_outbound_manager(manager);
    }
    fn attach_dispatcher(
        &self,
        dispatcher: std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>,
    ) {
        self.inner.attach_dispatcher(dispatcher);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self.inner.as_any()
    }
    async fn start(&self) -> Result<()> {
        self.inner.start().await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
    fn shutdown(&self) {
        self.inner.shutdown();
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        let gateway = self.gateway(session);
        crate::transport::internet::system_dialer::with_outbound_gateway(
            gateway,
            self.inner.connect(session),
        )
        .await
    }
    fn policy_level(&self) -> Option<u32> {
        self.inner.policy_level()
    }
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        let gateway = self.gateway(session);
        crate::transport::internet::system_dialer::with_outbound_gateway(
            gateway,
            self.inner.connect_for_dispatch(session, inbound, initial),
        )
        .await
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        let gateway = self.gateway(session);
        crate::transport::internet::system_dialer::with_outbound_gateway(
            gateway,
            self.inner.connect_packet(session),
        )
        .await
    }
    fn sender_settings(&self) -> Option<Vec<u8>> {
        self.inner.sender_settings()
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.inner.proxy_settings()
    }
}
