use crate::common::errors::Result;
use crate::common::net::{BoxStream, Destination, Network};
use crate::common::protocol::{RequestCommand, SessionContext};
use crate::common::uuid::Uuid;
use crate::features::outbound::OutboundHandler;
use crate::proxy::vmess::encoding::{RequestHeader, stream::wrap_client};
use crate::transport::internet::TlsClient;
use async_trait::async_trait;
use std::sync::Arc;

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
        crate::common::errors::log_info_fmt(format_args!(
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
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(crate::common::errors::Error::Config(
                "VMess packet connector requires UDP".into(),
            ));
        }
        // Plain UDP command (Go singleXUDP XUDP framing for ports
        // other than 53/443 is not implemented for VMess here; the
        // fixed-destination packet path below is the plain form).
        let stream = self.connect(session).await?;
        let (mut reader, writer) = tokio::io::split(stream);
        // Read in a task so select! cancellation in callers cannot
        // drop a half-read record (see TrojanPacketConn).
        let (packet_tx, packet_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            loop {
                let mut buf = vec![0u8; 65535];
                let packet = match reader.read(&mut buf).await {
                    Ok(0) => Err(crate::common::errors::Error::Closed),
                    Ok(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Err(error) => Err(error.into()),
                };
                let done = packet.is_err();
                if packet_tx.send(packet).await.is_err() || done {
                    break;
                }
            }
        });
        Ok(Arc::new(VmessPacketConn {
            reader: tokio::sync::Mutex::new(packet_rx),
            writer: tokio::sync::Mutex::new(writer),
            target: session.destination.clone(),
            closed: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

/// Plain VMess UDP: one body record per datagram to a fixed target.
/// The wrapped stream preserves record boundaries, so one write is
/// one packet and one read returns one packet.
struct VmessPacketConn {
    reader: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<Vec<u8>>>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    target: Destination,
    closed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl crate::common::net::PacketConn for VmessPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::common::errors::Error::Closed);
        }
        use tokio::io::AsyncWriteExt;
        let mut writer = self.writer.lock().await;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok(())
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        if destination.address != self.target.address || destination.port != self.target.port {
            return Err(crate::common::errors::Error::Unsupported(
                "plain VMess UDP has a fixed destination".into(),
            ));
        }
        self.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::common::errors::Error::Closed);
        }
        self.reader
            .lock()
            .await
            .recv()
            .await
            .ok_or(crate::common::errors::Error::Closed)?
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        Ok((self.recv().await?, self.target.clone()))
    }
    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

pub use Client as VmessOutboundClient;
