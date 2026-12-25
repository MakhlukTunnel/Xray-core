use super::config_pb::{Account, ClientConfig};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Destination, Network};
use crate::common::protocol::{RequestCommand, SessionContext};
use crate::features::outbound::OutboundHandler;
use crate::proxy::trojan::protocol::RequestHeader;
use crate::transport::internet::TlsClient;
use async_trait::async_trait;
use prost::Message;
use std::sync::Arc;

pub struct Client {
    tag: String,
    level: u32,
    config: Option<ClientConfig>,
    transport: crate::transport::internet::carrier::ClientTransport,
    server: Destination,
    password: String,
}

impl Client {
    pub fn from_protobuf(tag: impl Into<String>, config: ClientConfig) -> Result<Self> {
        use crate::core::wire::common::net::ip_or_domain::Address;
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::Config("no target server found".into()))?;
        let address = match server.address.as_ref().and_then(|a| a.address.as_ref()) {
            Some(Address::Domain(host)) if !host.is_empty() => {
                Some(crate::common::net::Address::Domain(host.clone()))
            }
            Some(Address::Ip(bytes)) => crate::common::net::address::ip_address_from_bytes(bytes),
            _ => None,
        }
        .ok_or_else(|| Error::Config("invalid Trojan server address".into()))?;
        let port = u16::try_from(server.port)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::Config("Invalid Trojan port".into()))?;
        let user = server
            .user
            .as_ref()
            .ok_or_else(|| Error::Config("missing Trojan server user".into()))?;
        let mut client = Self::new(
            tag,
            Destination::tcp(address, port),
            Account::from_user(user)?.password,
            None,
            None,
        );
        client.level = user.level;
        client.config = Some(config);
        Ok(client)
    }
    pub fn server_address(&self) -> &crate::common::net::Address {
        self.transport.server_address()
    }
    pub fn with_tls(mut self, tls: Option<TlsClient>, sni: Option<String>) -> Self {
        self.transport = self.transport.with_security(tls, sni);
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
        password: impl Into<String>,
        tls_client: Option<TlsClient>,
        tls_sni: Option<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            level: 0,
            config: None,
            transport: crate::transport::internet::carrier::ClientTransport::new(
                server_addr.clone(),
                tls_client,
                tls_sni,
            ),
            server: server_addr,
            password: password.into(),
        }
    }
    pub fn with_websocket(mut self, path: impl Into<String>, host: Option<String>) -> Self {
        self.transport = self.transport.with_upgrade(
            crate::transport::internet::carrier::ClientUpgrade::websocket(
                &path.into(),
                host,
                Default::default(),
                0,
                None,
            ),
        );
        self
    }

    pub fn with_carrier(
        mut self,
        carrier: Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.transport = self.transport.with_carrier(carrier);
        self
    }
    pub fn with_httpcustom(
        mut self,
        settings: crate::transport::internet::httpcustom::Settings,
    ) -> crate::common::errors::Result<Self> {
        self.transport = self.transport.with_httpcustom(settings)?;
        Ok(self)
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
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.config.as_ref().map(|config| {
            crate::common::serial::TypedMessage::new(
                super::config::OUTBOUND,
                config.encode_to_vec(),
            )
            .encode_to_vec()
        })
    }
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
        let stream = self.open_stream(session).await?;
        // Go client wraps a UDP request body in PacketReader/
        // PacketWriter; the raw stream would leak packet framing
        // into the dispatch copy (and send replies unframed).
        if session.destination.network == Network::Udp {
            Ok(super::protocol::packet_stream(
                stream,
                session.destination.clone(),
            ))
        } else {
            Ok(stream)
        }
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(crate::common::errors::Error::Config(
                "Trojan packet connector requires UDP".into(),
            ));
        }
        let stream = self.open_stream(session).await?;
        let (mut reader, writer) = tokio::io::split(stream);
        // Decode in a task: callers select! on recv_from against
        // uplink packets, and cancelling a half-read frame would
        // corrupt the packet framing.
        let (packet_tx, packet_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let packet = super::protocol::TrojanUdpPacket::decode(&mut reader).await;
                let done = packet.is_err();
                if packet_tx.send(packet).await.is_err() || done {
                    break;
                }
            }
        });
        Ok(Arc::new(TrojanPacketConn {
            reader: tokio::sync::Mutex::new(packet_rx),
            writer: tokio::sync::Mutex::new(writer),
            target: session.destination.clone(),
            closed: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

impl Client {
    async fn open_stream(&self, session: &SessionContext) -> Result<BoxStream> {
        // Go trojan client dials under retry.ExponentialBackoff(5, 100).
        let mut stream = crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| self.transport.open(&self.tag, session))
            .await
            .map_err(|err| err.context("proxy/trojan: failed to find an available destination"))?;
        crate::common::errors::log_info_fmt(format_args!(
            "tunneling request to {} via {}",
            session.destination.go_string(),
            self.server.net_addr()
        ));
        let command = if session.destination.network == Network::Udp {
            RequestCommand::Udp
        } else {
            RequestCommand::Tcp
        };
        RequestHeader::new(&self.password, command, session.destination.clone())
            .encode(&mut stream)
            .await?;
        Ok(stream)
    }
}

/// One trojan UDP association: each packet carries its own
/// destination, Go `PacketWriter`/`PacketReader` (client.go).
struct TrojanPacketConn {
    reader:
        tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<super::protocol::TrojanUdpPacket>>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    target: Destination,
    closed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl crate::common::net::PacketConn for TrojanPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.target.clone()).await
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::common::errors::Error::Closed);
        }
        let mut writer = self.writer.lock().await;
        super::protocol::TrojanUdpPacket::new(destination.clone(), payload.to_vec())
            .encode(&mut *writer)
            .await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::common::errors::Error::Closed);
        }
        let packet = self
            .reader
            .lock()
            .await
            .recv()
            .await
            .ok_or(crate::common::errors::Error::Closed)??;
        Ok((packet.payload, packet.destination))
    }
    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

pub use Client as TrojanClient;
