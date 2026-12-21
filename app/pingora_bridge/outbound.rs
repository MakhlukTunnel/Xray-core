use super::pool::{PingoraStreamPool, PingoraUpstreamBalancer, pool_key};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::features::outbound::DispatchConnection;
use crate::features::outbound::OutboundHandler;
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

pub struct PingoraPooledOutbound {
    tag: String,
    pool: Arc<PingoraStreamPool>,
    upstreams: Vec<Arc<dyn OutboundHandler>>,
    balancer: Option<Arc<PingoraUpstreamBalancer>>,
}

impl PingoraPooledOutbound {
    pub fn new(
        tag: impl Into<String>,
        upstreams: Vec<Arc<dyn OutboundHandler>>,
        balancer: Option<Arc<PingoraUpstreamBalancer>>,
        pool_capacity: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            pool: Arc::new(PingoraStreamPool::new(pool_capacity, idle_timeout)),
            upstreams,
            balancer,
        }
    }
    pub fn pool(&self) -> &Arc<PingoraStreamPool> {
        &self.pool
    }
    fn pick_upstream_index(&self, key: &[u8]) -> usize {
        if self.upstreams.len() <= 1 {
            return 0;
        }
        if let Some(lb) = &self.balancer
            && let Some(idx) = lb.select_index_for_key(key)
            && idx < self.upstreams.len()
        {
            return idx;
        }
        0
    }
}

#[async_trait]
impl OutboundHandler for PingoraPooledOutbound {
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        for upstream in &self.upstreams {
            upstream.attach_outbound_manager(manager.clone());
        }
    }
    fn attach_dispatcher(
        &self,
        dispatcher: std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>,
    ) {
        for upstream in &self.upstreams {
            upstream.attach_dispatcher(dispatcher.clone());
        }
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn start(&self) -> Result<()> {
        for upstream in &self.upstreams {
            upstream.start().await?;
        }
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        let mut first_error = None;
        for upstream in &self.upstreams {
            if let Err(error) = upstream.close().await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    fn shutdown(&self) {
        for upstream in &self.upstreams {
            upstream.shutdown();
        }
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if self.upstreams.is_empty() {
            return Err(Error::NotFound(format!(
                "Outbound '{}' has no packet upstreams",
                self.tag
            )));
        }
        let key = session
            .sniffed_domain
            .clone()
            .unwrap_or_else(|| session.destination.address.to_string());
        let start = self.pick_upstream_index(key.as_bytes());
        let mut last = None;
        for offset in 0..self.upstreams.len() {
            match self.upstreams[(start + offset) % self.upstreams.len()]
                .connect_packet(session)
                .await
            {
                Ok(connection) => return Ok(connection),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or(Error::Closed))
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        Ok(self.open_stream(session, None).await?.stream)
    }
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        self.open_stream(session, Some((inbound, initial))).await
    }
}

impl PingoraPooledOutbound {
    async fn open_stream(
        &self,
        session: &SessionContext,
        mut dispatch: Option<(&mut BoxStream, &mut Vec<u8>)>,
    ) -> Result<DispatchConnection> {
        let key = pool_key(&format!("{}:{}", self.tag, session.destination));
        if let Some(mut reused) = self.pool.get(key) {
            if let Some((_, initial)) = dispatch {
                tokio::io::AsyncWriteExt::write_all(&mut reused, initial).await?;
            }
            return Ok(reused.into());
        }
        if self.upstreams.is_empty() {
            return Err(Error::NotFound(format!(
                "PingoraPooledOutbound '{}' has no upstreams",
                self.tag
            )));
        }
        let target_key = session
            .sniffed_domain
            .clone()
            .unwrap_or_else(|| session.destination.address.to_string());
        let start = self.pick_upstream_index(target_key.as_bytes());
        let mut last_err = None;
        for offset in 0..self.upstreams.len() {
            let upstream = &self.upstreams[(start + offset) % self.upstreams.len()];
            let result = match &mut dispatch {
                Some((inbound, initial)) => {
                    upstream
                        .connect_for_dispatch(session, inbound, initial)
                        .await
                }
                None => upstream.connect(session).await.map(Into::into),
            };
            match result {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(Error::Closed))
    }
}
