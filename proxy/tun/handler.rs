use super::config::TunConfig;
use super::packet::{PROTO_TCP, PROTO_UDP, parse_packet};
use super::runner::TunRunner;
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::task::JoinHandle;

pub struct TunHandler {
    pub config: TunConfig,
    pub dispatcher: Arc<DefaultDispatcher>,
}

impl TunHandler {
    pub fn new(config: TunConfig, dispatcher: Arc<DefaultDispatcher>) -> Self {
        Self { config, dispatcher }
    }
    pub fn parse_ip_packet(packet: &[u8]) -> Result<(IpAddr, IpAddr, u8, &'static str, u16, u16)> {
        let p =
            parse_packet(packet, 0).ok_or_else(|| Error::Protocol("invalid IP packet".into()))?;
        let (sp, dp, net) = match p.proto {
            PROTO_TCP | PROTO_UDP if p.payload.len() >= 4 => (
                u16::from_be_bytes([p.payload[0], p.payload[1]]),
                u16::from_be_bytes([p.payload[2], p.payload[3]]),
                if p.proto == PROTO_TCP { "tcp" } else { "udp" },
            ),
            _ => (0, 0, "other"),
        };
        Ok((p.src, p.dst, p.proto, net, sp, dp))
    }
    pub async fn start_device(&self, device: Arc<TunRunner>) -> Result<JoinHandle<()>> {
        device.start(self.dispatcher.clone()).await
    }
}

/// Protobuf/API TUN inbound (Go proxy/tun Handler): owns the TUN
/// device instead of a listening socket, so the receiver carries
/// no port list. The listener group hands over the dispatcher via
/// `start_with_dispatcher`; `start` alone cannot create the device.
pub struct TunInboundHandler {
    tag: String,
    runner: Arc<TunRunner>,
    task: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl TunInboundHandler {
    pub fn new(tag: impl Into<String>, config: TunConfig) -> Self {
        Self {
            tag: tag.into(),
            runner: Arc::new(TunRunner::new(config)),
            task: std::sync::Mutex::new(None),
        }
    }

    pub fn runner(&self) -> &Arc<TunRunner> {
        &self.runner
    }
    /// Go `Handler.SetFlowAdmission` (#7528).
    pub fn set_flow_admission(&self, admission: Option<super::runner::FlowAdmission>) {
        self.runner.set_flow_admission(admission);
    }
}

#[async_trait::async_trait]
impl crate::features::inbound::InboundHandler for TunInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_stream(&self) -> bool {
        false
    }
    async fn start_with_dispatcher(&self, dispatcher: Arc<DefaultDispatcher>) -> Result<bool> {
        if self
            .task
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return Ok(true);
        }
        let task = self.runner.start(dispatcher).await?;
        *self.task.lock().unwrap() = Some(task);
        Ok(true)
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            let _ = task.await;
        }
        Ok(())
    }
    fn shutdown(&self) {
        self.runner.shutdown();
        if let Some(task) = self.task.lock().unwrap().as_ref() {
            task.abort();
        }
    }
    async fn handle_connection(
        &self,
        _stream: crate::common::net::BoxStream,
        _remote_addr: std::net::SocketAddr,
    ) -> Result<crate::features::inbound::InboundResult> {
        Err(Error::Unsupported(
            "TUN inbound does not accept stream connections".into(),
        ))
    }
}
