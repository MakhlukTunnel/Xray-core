pub(crate) mod builder;
pub mod command;
#[path = "command_grpc.pb.rs"]
pub mod command_grpc_pb;
#[path = "command.pb.rs"]
pub mod command_pb;
#[cfg(all(test, not(feature = "client-only")))]
mod extension_test;
mod runtime;

pub mod doc;
pub mod handler;
#[cfg(test)]
mod protobuf_test;
#[cfg(all(test, not(feature = "client-only")))]
mod user_test;

#[cfg(test)]
pub mod command_test;

#[cfg(not(feature = "client-only"))]
use crate::app::commander::Service;
use crate::app::proxyman::inbound::DefaultInboundManager;
use crate::app::proxyman::outbound::DefaultOutboundManager;
use crate::common::errors::Result;
use crate::features::inbound::InboundManager;
use crate::features::outbound::OutboundManager;
use std::sync::Arc;

pub use command::ProxymanCommandService;

pub struct HandlerService {
    dispatcher: Option<Arc<crate::app::dispatcher::DefaultDispatcher>>,
    inbound_manager: Option<Arc<DefaultInboundManager>>,
    outbound_manager: Option<Arc<DefaultOutboundManager>>,
}

impl HandlerService {
    pub fn new(
        inbound_manager: Option<Arc<DefaultInboundManager>>,
        outbound_manager: Option<Arc<DefaultOutboundManager>>,
    ) -> Self {
        Self {
            dispatcher: None,
            inbound_manager,
            outbound_manager,
        }
    }
    pub fn with_dispatcher(
        mut self,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }
    pub async fn remove_inbound(&self, tag: &str) -> Result<bool> {
        if let Some(im) = &self.inbound_manager {
            match im.remove_handler(tag).await {
                Ok(_) => {
                    if let Some(dispatcher) = &self.dispatcher {
                        let registry = dispatcher.connection_registry();
                        registry.close_by_inbound(tag);
                        registry.clear_removed_inbound(tag);
                    }
                    Ok(true)
                }
                Err(_) => Ok(false),
            }
        } else {
            Ok(false)
        }
    }
    pub async fn remove_outbound(&self, tag: &str) -> Result<bool> {
        if let Some(om) = &self.outbound_manager {
            match om.remove_handler(tag).await {
                Ok(_) => Ok(true),
                Err(_) => Ok(false),
            }
        } else {
            Ok(false)
        }
    }
}

#[cfg(not(feature = "client-only"))]
impl Service for HandlerService {
    fn service_name(&self) -> &str {
        "xray.core.app.proxyman.command.HandlerService"
    }
}
