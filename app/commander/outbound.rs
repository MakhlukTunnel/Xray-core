use crate::app::commander::Commander;
use crate::app::commander::grpc::{ApiServices, serve_stream};
use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use async_trait::async_trait;
use std::sync::Arc;

/// Routed Commander outbound (Go `commander.Outbound`): connections
/// routed to the api tag feed the gRPC server directly.
pub struct CommanderOutbound {
    tag: String,
    commander: Option<Arc<Commander>>,
    services: Option<ApiServices>,
    stop: tokio_util::sync::CancellationToken,
}

impl CommanderOutbound {
    pub fn new(tag: impl Into<String>, commander: Arc<Commander>) -> Self {
        Self {
            tag: tag.into(),
            commander: Some(commander),
            services: None,
            stop: tokio_util::sync::CancellationToken::new(),
        }
    }
    pub fn with_services(tag: impl Into<String>, services: ApiServices) -> Self {
        Self {
            tag: tag.into(),
            commander: None,
            services: Some(services),
            stop: tokio_util::sync::CancellationToken::new(),
        }
    }
    pub fn commander(&self) -> Option<&Arc<Commander>> {
        self.commander.as_ref()
    }
}

#[async_trait]
impl OutboundHandler for CommanderOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn connect(&self, _session: &SessionContext) -> Result<BoxStream> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        if let Some(services) = &self.services {
            tokio::spawn(serve_stream(server, services.clone(), self.stop.clone()));
        }
        Ok(Box::pin(client))
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        self.stop.cancel();
        Ok(())
    }
    fn shutdown(&self) {
        self.stop.cancel();
    }
}
