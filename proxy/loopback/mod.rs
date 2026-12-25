//! Go `proxy/loopback`: outbound that re-dispatches the connection
//! through routing with a replaced inbound tag and its own sniffing
//! request (sniffing after routing / TUN pattern). The dispatcher
//! feature is attached after construction, like Go RequireFeatures.

pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;

use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use std::sync::{Arc, RwLock, Weak};

pub struct LoopbackOutbound {
    tag: String,
    pub inbound_tag: String,
    sniffing: Option<SniffingRequest>,
    dispatcher: RwLock<Option<Weak<DefaultDispatcher>>>,
}

impl LoopbackOutbound {
    pub fn new(
        tag: impl Into<String>,
        inbound_tag: String,
        sniffing: Option<SniffingRequest>,
    ) -> Self {
        Self {
            tag: tag.into(),
            inbound_tag,
            sniffing,
            dispatcher: RwLock::new(None),
        }
    }

    fn dispatcher(&self) -> Result<Arc<DefaultDispatcher>> {
        self.dispatcher
            .read()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::Message("loopback: dispatcher not attached".into()))
    }

    /// Go Process: shallow-copy the inbound session, replace only
    /// the tag, install a fresh content with this handler's
    /// sniffing request and the caller's SkipDNSResolve, then
    /// DispatchLink to the original target.
    fn loop_session(&self, session: &SessionContext) -> SessionContext {
        let mut loop_session = session.clone();
        loop_session.inbound_tag = self.inbound_tag.clone();
        loop_session.sniffing_request = self.sniffing.clone().map(std::sync::Arc::new);
        loop_session.sniffed_protocol = None;
        loop_session.sniffed_domain = None;
        loop_session.route_target = None;
        loop_session.forced_outbound_tag = None;
        loop_session.outbound_tag = None;
        loop_session
    }
}

#[async_trait::async_trait]
impl crate::features::outbound::OutboundHandler for LoopbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn attach_dispatcher(&self, dispatcher: Weak<DefaultDispatcher>) {
        *self.dispatcher.write().unwrap() = Some(dispatcher);
    }
    async fn connect(&self, session: &SessionContext) -> Result<crate::common::net::BoxStream> {
        crate::common::errors::log_info_fmt(format_args!(
            "opening connection to {}",
            session.destination.go_string()
        ));
        let dispatcher = self.dispatcher()?;
        let loop_session = self.loop_session(session);
        if session.destination.network == crate::common::net::Network::Udp {
            // A byte duplex would coalesce/split datagrams between
            // the two dispatch copies; bridge packet by packet so
            // sniffing and the outbound still see one chunk each.
            let (client, client_in, mut client_out) = crate::common::net::PacketStream::channel(16);
            let (server, server_in, mut server_out) = crate::common::net::PacketStream::channel(16);
            tokio::spawn(async move {
                while let Some(packet) = client_out.recv().await {
                    if server_in.send(Ok(packet)).await.is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(packet) = server_out.recv().await {
                    if client_in.send(Ok(packet)).await.is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                if let Err(error) = dispatcher.dispatch(Box::pin(server), loop_session).await {
                    crate::common::errors::log_error_fmt(format_args!(
                        "failed to process loopback connection > {error}"
                    ));
                }
            });
            return Ok(Box::pin(client));
        }
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if let Err(error) = dispatcher.dispatch(Box::pin(server), loop_session).await {
                crate::common::errors::log_error_fmt(format_args!(
                    "failed to process loopback connection > {error}"
                ));
            }
        });
        Ok(Box::pin(client))
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        crate::common::errors::log_info_fmt(format_args!(
            "opening connection to {}",
            session.destination.go_string()
        ));
        let dispatcher = self.dispatcher()?;
        dispatcher
            .connect_packet(self.loop_session(session))
            .await
            .map_err(|error| {
                Error::Message(format!("failed to process loopback connection > {error}"))
            })
    }
}
#[cfg(test)]
mod loopback_dns_test;
#[cfg(test)]
mod loopback_test;
