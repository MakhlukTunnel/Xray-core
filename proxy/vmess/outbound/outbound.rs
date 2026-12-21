use crate::common::errors::Result;
use crate::common::net::{BoxStream, Destination, Network};
use crate::common::protocol::{RequestCommand, SessionContext};
use crate::features::outbound::OutboundHandler;
use crate::proxy::vmess::encoding::{RequestHeader, stream::wrap_client};
use crate::transport::internet::TlsClient;
use async_trait::async_trait;
use std::sync::Arc;
use uuid::Uuid;

pub struct Client {
    tag: String,
    level: u32,
    transport: crate::transport::internet::carrier::ClientTransport,
    server: Destination,
    user_id: Uuid,
    security: u8,
}

impl Client {
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    pub fn with_upgrade(
        mut self,
        upgrade: crate::transport::internet::carrier::ClientUpgrade,
    ) -> Self {
        self.transport = self.transport.with_upgrade(upgrade);
        self
    }

    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.transport = self.transport.with_proxy(tag);
        self
    }

    pub fn new(
        tag: impl Into<String>,
        server_addr: Destination,
        user_id: Uuid,
        tls_client: Option<TlsClient>,
        tls_sni: Option<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            level: 0,
            transport: crate::transport::internet::carrier::ClientTransport::new(
                server_addr.clone(),
                tls_client,
                tls_sni,
            ),
            server: server_addr,
            user_id,
            security: 3,
        }
    }

    /// VMess body security nibble: 3 = AES-128-GCM, 4 = ChaCha20-Poly1305.
    pub fn with_security(mut self, security: u8) -> Self {
        self.security = security;
        self
    }
    pub fn with_carrier(
        mut self,
        carrier: Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.transport = self.transport.with_carrier(carrier);
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: std::sync::Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.transport = self.transport.with_finalmask(finalmask);
        self
    }
    pub fn with_quic_params(
        mut self,
        quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    ) -> Self {
        self.transport = self.transport.with_quic_params(quic_params);
        self
    }
}

#[async_trait]
impl OutboundHandler for Client {
    fn policy_level(&self) -> Option<u32> {
        Some(self.level)
    }

    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.transport.attach(manager);
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn shutdown(&self) {
        self.transport.shutdown();
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        // Go vmess outbound dials under retry.ExponentialBackoff(5, 200).
        let mut stream = crate::common::retry::exponential_backoff(5, 200)
            .on_async(|| self.transport.open(&self.tag, session))
            .await
            .map_err(|err| {
                err.context("proxy/vmess/outbound: failed to find an available destination")
            })?;
        crate::common::errors::log_info(format!(
            "tunneling request to {} via {}",
            session.destination.go_string(),
            self.server.net_addr()
        ));
        let cmd = if session.destination.network == Network::Udp {
            RequestCommand::Udp
        } else {
            RequestCommand::Tcp
        };
        let mut header = RequestHeader::new(self.user_id, cmd, session.destination.clone());
        header.security = self.security;
        header.encode_secure(&mut stream).await?;
        Ok(wrap_client(stream, header))
    }
}

pub use Client as VmessOutboundClient;
