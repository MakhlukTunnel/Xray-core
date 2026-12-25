//! Outbound-handler redirection below protocol handshakes (DialSystem equivalent).
use crate::{
    common::{
        errors::{Error, Result},
        net::{BoxPacketConn, BoxStream, Destination},
        protocol::SessionContext,
    },
    features::outbound::{OutboundHandler, OutboundManager},
};
use std::sync::{Arc, RwLock, Weak};

#[derive(Default)]
pub struct DialerProxy {
    tag: String,
    manager: RwLock<Option<Weak<dyn OutboundManager>>>,
}
impl DialerProxy {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            ..Default::default()
        }
    }
    pub fn enabled(&self) -> bool {
        !self.tag.is_empty()
    }
    pub fn attach(&self, manager: Weak<dyn OutboundManager>) {
        *self.manager.write().unwrap() = Some(manager);
    }
    async fn target(
        &self,
        owner: &str,
        session: &SessionContext,
        destination: &Destination,
    ) -> Result<(Arc<dyn OutboundHandler>, SessionContext)> {
        crate::common::errors::log_info_fmt(format_args!(
            "redirecting request {} to {}",
            destination.go_string(),
            self.tag
        ));
        let manager = self
            .manager
            .read()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| {
                Error::NotFound("there is no outbound manager for dialerProxy".into())
            })?;
        let handler = manager.get_handler(&self.tag).await.ok_or_else(|| {
            Error::NotFound("there is no outbound handler for dialerProxy".into())
        })?;
        if self.tag == owner || session.dialer_proxy_path.contains(&self.tag) {
            return Err(Error::Config("dialerProxy cycle".into()));
        }
        let mut next = session.clone();
        next.destination = destination.clone();
        next.original_destination = None;
        next.outbound_tag = Some(self.tag.clone());
        next.dialer_proxy_path.push(owner.to_owned());
        Ok((handler, next))
    }
    pub async fn dial(
        &self,
        owner: &str,
        session: &SessionContext,
        destination: &Destination,
    ) -> Result<BoxStream> {
        if !self.enabled() {
            return super::TcpDialer::dial(destination).await;
        }
        let (handler, next) = self.target(owner, session, destination).await?;
        handler.connect(&next).await
    }
    pub async fn packet(
        &self,
        owner: &str,
        session: &SessionContext,
        destination: &Destination,
    ) -> Result<BoxPacketConn> {
        let (handler, next) = self.target(owner, session, destination).await?;
        handler.connect_packet(&next).await
    }
}
