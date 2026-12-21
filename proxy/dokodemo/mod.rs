pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod dokodemo;
pub mod fakeudp_linux;
pub mod fakeudp_openbsd;
pub mod fakeudp_other;

pub use config::DokodemoConfig;
pub use dokodemo::DokodemoHandler;

use crate::{
    common::{
        errors::{Error, Result},
        net::{Address, BoxStream, Destination, Network},
        protocol::{SessionContext, User},
    },
    features::inbound::{InboundHandler, InboundResult},
};
use async_trait::async_trait;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

pub struct Server {
    tag: String,
    config: config_pb::Config,
    worker: Arc<crate::app::proxyman::inbound::worker::UdpWorker>,
    shutdown: Mutex<CancellationToken>,
}

impl Server {
    pub fn new(tag: impl Into<String>, destination: Destination, network: Network) -> Self {
        let address = match destination.address {
            Address::Ipv4(ip) => {
                crate::core::wire::common::net::ip_or_domain::Address::Ip(ip.octets().to_vec())
            }
            Address::Ipv6(ip) => {
                crate::core::wire::common::net::ip_or_domain::Address::Ip(ip.octets().to_vec())
            }
            Address::Domain(d) => crate::core::wire::common::net::ip_or_domain::Address::Domain(d),
        };
        Self::from_protobuf(
            tag,
            config_pb::Config {
                rewrite_address: Some(crate::core::wire::common::net::IpOrDomain {
                    address: Some(address),
                }),
                rewrite_port: destination.port.into(),
                allowed_networks: vec![if network == Network::Udp { 3 } else { 2 }],
                ..Default::default()
            },
        )
        .expect("valid legacy dokodemo destination")
    }
    pub fn from_protobuf(tag: impl Into<String>, config: config_pb::Config) -> Result<Self> {
        if config.allowed_networks.is_empty() {
            return Err(Error::Config("no network specified".into()));
        }
        if config
            .allowed_networks
            .iter()
            .any(|n| !matches!(n, 2 | 3 | 4))
        {
            return Err(Error::Unsupported(
                "dokodemo listener network beyond TCP/UDP/UNIX".into(),
            ));
        }
        for value in config.port_map.values() {
            crate::infra::conf::dokodemo::split_host_port(value)?;
        }
        Ok(Self {
            tag: tag.into(),
            config,
            worker: Default::default(),
            shutdown: Mutex::new(CancellationToken::new()),
        })
    }
    fn configured_address(&self) -> Option<Address> {
        use crate::core::wire::common::net::ip_or_domain::Address as A;
        match self.config.rewrite_address.as_ref()?.address.as_ref()? {
            A::Ip(bytes) => crate::common::net::address::ip_address_from_bytes(bytes),
            A::Domain(d) => Some(Address::Domain(d.clone())),
        }
    }
    fn destination(
        &self,
        network: Network,
        local: SocketAddr,
        original: Option<Destination>,
    ) -> Result<(Destination, bool)> {
        if self.config.follow_redirect {
            if let Some(original) = original {
                return Ok((original, true));
            }
            return self
                .configured_address()
                .map(|address| {
                    (
                        Destination {
                            address,
                            port: self.config.rewrite_port as u16,
                            network,
                        },
                        false,
                    )
                })
                .ok_or_else(|| Error::Protocol("unable to get destination".into()));
        }
        let address = self.configured_address().unwrap_or_else(|| {
            Address::from(if local.is_ipv4() {
                std::net::IpAddr::from([127, 0, 0, 1])
            } else {
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            })
        });
        let mut dest = Destination {
            address,
            port: if self.config.rewrite_port == 0 {
                local.port()
            } else {
                self.config.rewrite_port as u16
            },
            network,
        };
        if let Some(value) = self
            .config
            .port_map
            .get(&local.port().to_string())
            .filter(|v| !v.is_empty())
        {
            let (host, port) = crate::infra::conf::dokodemo::split_host_port(value)?;
            if !host.is_empty() {
                dest.address = host.parse()?;
            }
            if !port.is_empty() {
                dest.port = port
                    .parse::<i64>()
                    .map_err(|e| Error::Config(format!("invalid portMap port: {e}")))?
                    as u16;
            }
        }
        Ok((dest, false))
    }
    fn unix_destination(&self) -> Result<Destination> {
        let mut destination = if self.config.follow_redirect {
            Destination {
                address: self
                    .configured_address()
                    .ok_or_else(|| Error::Protocol("unable to get destination".into()))?,
                port: self.config.rewrite_port as u16,
                network: Network::Tcp,
            }
        } else {
            Destination {
                // net.SplitHostPort on Go's UnixAddr fails, so Dokodemo uses
                // localhost when no rewrite address is configured.
                address: self
                    .configured_address()
                    .unwrap_or_else(|| Address::Domain("localhost".into())),
                port: self.config.rewrite_port as u16,
                network: Network::Tcp,
            }
        };
        if !self.config.follow_redirect
            && let Some(value) = self
                .config
                .port_map
                .get("")
                .filter(|value| !value.is_empty())
        {
            let (host, port) = crate::infra::conf::dokodemo::split_host_port(value)?;
            if !host.is_empty() {
                destination.address = host.parse()?;
            }
            if !port.is_empty() {
                destination.port = port
                    .parse::<i64>()
                    .map_err(|error| Error::Config(format!("invalid portMap port: {error}")))?
                    as u16;
            }
        }
        Ok(destination)
    }
    fn session(&self, destination: Destination, remote: Option<SocketAddr>) -> SessionContext {
        let mut session =
            SessionContext::new(&self.tag, destination).with_inbound_name("dokodemo-door");
        session.source = remote;
        session.user = Some(User::with_email(
            uuid::Uuid::nil(),
            "",
            self.config.user_level,
        ));
        session
    }
}

fn log_processing(remote: SocketAddr) {
    crate::common::errors::log_info(format!("received request for {remote}"));
}

#[async_trait]
impl InboundHandler for Server {
    fn needs_destination_metadata(&self) -> bool {
        true
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_stream(&self) -> bool {
        self.config
            .allowed_networks
            .iter()
            .any(|network| *network == 2)
    }
    fn supports_unix(&self) -> bool {
        self.config
            .allowed_networks
            .iter()
            .any(|network| *network == 2 || *network == 4)
    }
    fn supports_datagram(&self) -> bool {
        self.config.allowed_networks.contains(&3)
    }
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        self.config
            .follow_redirect
            .then(|| crate::transport::internet::SocketOptions {
                receive_original_dest_address: true,
                ..Default::default()
            })
    }
    async fn start(&self) -> Result<()> {
        let restart = {
            let mut token = self.shutdown.lock().unwrap();
            if token.is_cancelled() {
                *token = CancellationToken::new();
                true
            } else {
                false
            }
        };
        if restart {
            self.worker.reset().await;
        }
        Ok(())
    }
    fn shutdown(&self) {
        self.shutdown.lock().unwrap().cancel();
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<InboundResult> {
        crate::common::errors::log_debug(format!("processing connection from: {remote}"));
        let local = SocketAddr::from(([127, 0, 0, 1], self.config.rewrite_port as u16));
        let (dest, _) = self.destination(Network::Tcp, local, None)?;
        log_processing(remote);
        Ok(InboundResult {
            stream,
            session: self.session(dest, Some(remote)),
        })
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        crate::common::errors::log_debug(format!("processing connection from: {remote}"));
        let (dest, _) = self.destination(Network::Tcp, local, original)?;
        log_processing(remote);
        dispatcher
            .dispatch(stream, self.session(dest, Some(remote)))
            .await
    }
    async fn serve_unix_connection(
        &self,
        stream: BoxStream,
        path: &str,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let destination = self.unix_destination()?;
        crate::common::errors::log_debug(format!("processing connection from: {path}"));
        crate::common::errors::log_info(format!("received request for {path}"));
        dispatcher
            .dispatch(
                stream,
                self.session(destination, Some(SocketAddr::from(([0, 0, 0, 0], 0)))),
            )
            .await
    }
    async fn handle_datagram_with_destination(
        &self,
        packet: Vec<u8>,
        remote: SocketAddr,
        original: Option<Destination>,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let local = socket.local_addr()?;
        let (destination, overridden) = self.destination(Network::Udp, local, original.clone())?;
        let key = (local, remote);
        let mut buffer = crate::common::buf::Buffer::from_bytes(&packet);
        buffer.udp = original;
        let shutdown = self.shutdown.lock().unwrap().clone();
        let Some(source) = self
            .worker
            .enqueue_buffer(key, buffer, &dispatcher.inbound_counters, shutdown)
            .await?
        else {
            return Ok(());
        };
        crate::common::errors::log_debug(format!("processing connection from: {remote}"));
        log_processing(remote);
        let session = self.session(destination.clone(), Some(remote));
        let worker = self.worker.clone();
        let mark = socket.mark();
        tokio::spawn(async move {
            let processing = serve_udp(
                source.clone(),
                destination,
                overridden,
                mark,
                remote,
                socket,
                dispatcher,
                session,
            );
            tokio::select! {biased;_ = source.stopped.cancelled()=>{},result=processing=>{if let Err(e)=result {crate::common::errors::log_debug(format!("dokodemo UDP: {e}"));}}}
            worker.remove(key, &source).await;
        });
        Ok(())
    }
}

async fn serve_udp(
    source: Arc<crate::app::proxyman::inbound::worker::UdpSource>,
    destination: Destination,
    overridden: bool,
    mark: u32,
    remote: SocketAddr,
    socket: Arc<dyn crate::common::net::DatagramSocket>,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    session: SessionContext,
) -> Result<()> {
    struct Close(crate::common::net::BoxPacketConn);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let connection = dispatcher.connect_packet(session.clone()).await?;
    let _close = Close(connection.clone());
    let mut replies = std::collections::HashMap::new();
    if overridden {
        let addr = destination
            .to_socket_addr()
            .ok_or_else(|| Error::Protocol("original UDP destination is not IP".into()))?;
        replies.insert(
            destination.clone(),
            fakeudp_linux::fake_udp_linux(addr, mark)?,
        );
    }
    let (activity, mut changed) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let uplink = async {
        loop {
            for packet in source.read().await?.into_buffers() {
                if let Some(target) = packet.udp.as_ref() {
                    connection.send_to(packet.as_slice(), target).await?;
                } else {
                    connection.send(packet.as_slice()).await?;
                }
                activity.send_replace(tokio::time::Instant::now());
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let downlink = async {
        loop {
            let (payload, target) = connection.recv_from().await?;
            if overridden {
                let target = if target.port == 0 {
                    destination.clone()
                } else {
                    target
                };
                if !replies.contains_key(&target) {
                    let created = target
                        .to_socket_addr()
                        .ok_or_else(|| Error::Protocol("UDP response target is not IP".into()))
                        .and_then(|addr| fakeudp_linux::fake_udp_linux(addr, mark));
                    match created {
                        Ok(socket) => {
                            replies.insert(target.clone(), socket);
                        }
                        Err(error) => {
                            crate::common::errors::log_info(error.to_string());
                            continue;
                        }
                    }
                }
                if let Err(error) = replies
                    .get(&target)
                    .unwrap()
                    .send_to(&payload, remote)
                    .await
                {
                    crate::common::errors::log_info(error.to_string());
                    replies.remove(&target);
                    continue;
                }
            } else {
                source.write(socket.as_ref(), remote, &payload).await?;
            }
            activity.send_replace(tokio::time::Instant::now());
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let idle = dispatcher.packet_timeouts(&session).connection_idle;
    let timeout = async {
        loop {
            let deadline = *changed.borrow_and_update() + idle;
            tokio::select! {_ = changed.changed()=>{},_ = tokio::time::sleep_until(deadline)=>return Err(Error::Timeout)}
        }
    };
    tokio::select! {result=uplink=>result,result=downlink=>result,result=timeout=>result}
}

#[cfg(test)]
mod runtime_test;
