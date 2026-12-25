//! WireGuard inbound server (Go proxy/wireguard/server.go):
//! device over finalmask UDP + user-space IP stack, accepted
//! flows dispatched with the peer user resolved by allowed IPs.

use super::config::DeviceConfig;
use super::device::Device;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination, Network};
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::tun::ipstack::{IpStack, IpStackConfig, IpStackStream, PacketDeviceHandle};
use crate::transport::internet::finalmask::{BoxMaskPacketConn, FinalMask};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

pub struct WireGuardServer {
    tag: String,
    config: DeviceConfig,
    finalmask: Option<Arc<FinalMask>>,
    sniffing: Option<SniffingRequest>,
    device: Mutex<Option<Arc<Device>>>,
    cancel: Mutex<Option<tokio_util::sync::CancellationToken>>,
}

impl WireGuardServer {
    pub fn new(tag: impl Into<String>, config: DeviceConfig) -> Self {
        Self {
            tag: tag.into(),
            config,
            finalmask: None,
            sniffing: None,
            device: Mutex::new(None),
            cancel: Mutex::new(None),
        }
    }
    pub fn with_finalmask(mut self, manager: Arc<FinalMask>) -> Self {
        self.finalmask = Some(manager);
        self
    }
    pub fn with_sniffing(mut self, sniffing: Option<SniffingRequest>) -> Self {
        self.sniffing = sniffing;
        self
    }
    pub fn config(&self) -> &DeviceConfig {
        &self.config
    }
}

#[async_trait]
impl InboundHandler for WireGuardServer {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_stream(&self) -> bool {
        false
    }
    fn finalmask(&self) -> Option<Arc<FinalMask>> {
        self.finalmask.clone()
    }
    async fn start_udp_stream_listener(
        &self,
        address: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(SocketAddr, tokio_util::sync::CancellationToken)>> {
        let socket = Arc::new(UdpSocket::bind(address).await?);
        let bound = socket.local_addr()?;
        let conn: BoxMaskPacketConn = match &self.finalmask {
            Some(manager) => manager.listen_packet(socket, bound).await?,
            None => socket,
        };
        let mut stack_config = IpStackConfig::default();
        stack_config.mtu_unchecked(self.config.mtu.max(576) as u16);
        stack_config.accept_enabled = true;
        let (stack, handle) = IpStack::new_packet_device(stack_config);
        let PacketDeviceHandle {
            inject,
            mut packets,
        } = handle;
        let device = Device::new(&self.config, conn, inject)?;
        device.spawn();
        let pump_device = device.clone();
        tokio::spawn(async move {
            while let Some(packet) = packets.recv().await {
                let _ = pump_device.send_ip(&packet).await;
            }
        });
        *self.device.lock().unwrap() = Some(device.clone());
        let cancel = tokio_util::sync::CancellationToken::new();
        *self.cancel.lock().unwrap() = Some(cancel.clone());
        let stack = Arc::new(stack);
        let tag = self.tag.clone();
        let sniffing = self.sniffing.clone();
        let stop = cancel.clone();
        tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    _ = stop.cancelled() => break,
                    stream = stack.accept() => match stream {
                        Ok(stream) => stream,
                        Err(_) => break,
                    },
                };
                let dispatcher = dispatcher.clone();
                let device = device.clone();
                let tag = tag.clone();
                let sniffing = sniffing.clone();
                tokio::spawn(async move {
                    handle_flow(stream, dispatcher, device, tag, sniffing).await;
                });
            }
        });
        Ok(Some((bound, cancel)))
    }
    async fn close(&self) -> Result<()> {
        if let Some(cancel) = self.cancel.lock().unwrap().take() {
            cancel.cancel();
        }
        if let Some(device) = self.device.lock().unwrap().take() {
            device.close();
        }
        Ok(())
    }
    async fn handle_connection(
        &self,
        _stream: BoxStream,
        _remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Err(Error::Unsupported(
            "wireguard inbound has no stream listener".into(),
        ))
    }
}

async fn handle_flow(
    stream: IpStackStream,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    device: Arc<Device>,
    tag: String,
    sniffing: Option<SniffingRequest>,
) {
    let local = stream.local_addr();
    let peer = stream.peer_addr();
    let network = match &stream {
        IpStackStream::Tcp(_) => Network::Tcp,
        IpStackStream::Udp(_) => Network::Udp,
        _ => return,
    };
    let Some(wg_peer) = device.peer_by_allowed(local.ip()) else {
        crate::common::errors::log_info_fmt(format_args!(
            "wireguard: no peer for source {}",
            local.ip()
        ));
        return;
    };
    let mut session = SessionContext::new(
        tag,
        Destination {
            network,
            address: Address::ip(peer.ip()),
            port: peer.port(),
        },
    );
    session.inbound_name = Some("wireguard".into());
    session.source = Some(local);
    session.user = Some(crate::common::protocol::User {
        id: crate::common::uuid::Uuid::nil(),
        email: wg_peer.email.clone(),
        level: wg_peer.level,
    });
    session.sniffing_request = sniffing.map(std::sync::Arc::new);
    let result = match stream {
        IpStackStream::Tcp(stream) => dispatcher.dispatch(Box::pin(stream), session).await,
        IpStackStream::Udp(stream) => {
            let timeouts = dispatcher.packet_timeouts(&session);
            match tokio::time::timeout(
                timeouts.handshake,
                dispatcher.connect_packet(session.clone()),
            )
            .await
            {
                Ok(Ok(outbound)) => {
                    crate::common::net::packet::relay_packets(
                        stream.into_packet_conn(),
                        outbound,
                        if timeouts.connection_idle.is_zero() {
                            std::time::Duration::from_secs(300)
                        } else {
                            timeouts.connection_idle
                        },
                    )
                    .await
                }
                Ok(Err(Error::Unsupported(_))) => {
                    dispatcher.dispatch(Box::pin(stream), session).await
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(Error::Timeout),
            }
        }
        _ => Ok(()),
    };
    if let Err(e) = result {
        crate::common::errors::log_debug_fmt(format_args!("wireguard flow closed: {e}"));
    }
}
