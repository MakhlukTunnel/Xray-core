use super::config_pb::{Account, ClientConfig};
use super::protocol::SocksProtocol;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::transport::internet::{
    TlsClient,
    carrier::{ClientTransport, ClientUpgrade},
};
use async_trait::async_trait;
use prost::Message;
use std::sync::Arc;

pub struct Client {
    tag: String,
    level: u32,
    handshake: std::time::Duration,
    transport: ClientTransport,
    account: Option<(String, String)>,
    config: Option<ClientConfig>,
}

impl Client {
    pub fn from_protobuf(tag: impl Into<String>, config: ClientConfig) -> Result<Self> {
        use crate::core::wire::common::net::ip_or_domain::Address as WireAddress;

        let endpoint = config
            .server
            .as_ref()
            .ok_or_else(|| Error::Config("no target server found".into()))?;
        let endpoint_address = endpoint
            .address
            .as_ref()
            .and_then(|address| address.address.as_ref())
            .ok_or_else(|| Error::Config("missing SOCKS server address".into()))?;
        let address = match endpoint_address {
            WireAddress::Ip(bytes) => crate::common::net::address::ip_address_from_bytes(bytes)
                .ok_or_else(|| Error::Config("invalid SOCKS server IP".into()))?,
            WireAddress::Domain(domain) if !domain.is_empty() => {
                crate::common::net::Address::domain(domain.clone())
            }
            _ => return Err(Error::Config("invalid SOCKS server address".into())),
        };
        let port = u16::try_from(endpoint.port)
            .map_err(|_| Error::Config("SOCKS server port is outside u16".into()))?;
        let level = endpoint.user.as_ref().map_or(0, |user| user.level);
        let account = match &endpoint.user {
            None => None,
            Some(user) => {
                let account = user
                    .account
                    .as_ref()
                    .ok_or_else(|| Error::Config("SOCKS account is missing".into()))?;
                if account.type_name() != "xray.proxy.socks.Account" {
                    return Err(Error::Config(format!(
                        "unexpected SOCKS account type: {}",
                        account.type_name()
                    )));
                }
                let account = Account::decode(account.value.as_slice())
                    .map_err(|error| Error::Config(format!("invalid SOCKS account: {error}")))?;
                Some((account.username, account.password))
            }
        };
        let server = Destination::tcp(address, port);
        Ok(Self {
            tag: tag.into(),
            level,
            handshake: crate::features::policy::Timeout::default().handshake,
            transport: ClientTransport::new(server, None, None),
            account,
            config: Some(config),
        })
    }

    pub(crate) fn with_timeouts(
        mut self,
        for_level: impl FnOnce(u32) -> crate::features::policy::Timeout,
    ) -> Self {
        self.handshake = for_level(self.level).handshake;
        self
    }

    async fn negotiate<T>(&self, handshake: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::time::timeout(self.handshake, handshake)
            .await
            .map_err(|_| Error::Timeout)?
    }

    fn credentials(&self) -> Option<(&str, &str)> {
        self.account.as_ref().map(|(u, p)| (u.as_str(), p.as_str()))
    }

    async fn dial(&self, session: &SessionContext) -> Result<BoxStream> {
        // Retry only the dial. A rejected SOCKS handshake ends this request.
        crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| self.transport.open(&self.tag, session))
            .await
            .map_err(|err| err.context("proxy/socks: failed to find an available destination"))
    }

    pub fn server_address(&self) -> &crate::common::net::Address {
        self.transport.server_address()
    }

    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.transport = self.transport.with_proxy(tag);
        self
    }

    pub fn with_transport(
        mut self,
        tls: Option<TlsClient>,
        sni: Option<String>,
        upgrade: Option<ClientUpgrade>,
    ) -> Self {
        self.transport = self.transport.with_security(tls, sni);
        if let Some(upgrade) = upgrade {
            self.transport = self.transport.with_upgrade(upgrade);
        }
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

    pub fn new(tag: impl Into<String>, server: Destination) -> Self {
        Self {
            tag: tag.into(),
            level: 0,
            handshake: crate::features::policy::Timeout::default().handshake,
            transport: ClientTransport::new(server, None, None),
            account: None,
            config: None,
        }
    }

    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.account = Some((username.into(), password.into()));
        self
    }
}

#[async_trait]
impl OutboundHandler for Client {
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.transport.attach(manager);
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.config.as_ref().map(|config| {
            crate::common::serial::TypedMessage::new(
                "xray.proxy.socks.ClientConfig",
                config.encode_to_vec(),
            )
            .encode_to_vec()
        })
    }

    fn policy_level(&self) -> Option<u32> {
        Some(self.level)
    }

    fn shutdown(&self) {
        self.transport.shutdown();
    }

    async fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }

    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network == Network::Udp {
            // UDP associate, exposed as one datagram per chunk.
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        let mut stream = self.dial(session).await?;
        self.negotiate(SocksProtocol::client_handshake_with_auth(
            &mut stream,
            &session.destination,
            self.credentials(),
        ))
        .await?;
        Ok(stream)
    }

    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(Error::Config("SOCKS packet connector requires UDP".into()));
        }
        let mut control = self.dial(session).await?;
        let relay = self
            .negotiate(SocksProtocol::udp_associate(
                &mut control,
                self.credentials(),
                self.server_address(),
            ))
            .await?;
        let carrier = self
            .transport
            .open_packet(&self.tag, session, &relay)
            .await?;
        Ok(Arc::new(Association {
            control: std::sync::Mutex::new(Some(control)),
            carrier,
            destination: session.destination.clone(),
        }))
    }
}

struct Association {
    // The relay allocation lives until this control connection closes.
    control: std::sync::Mutex<Option<BoxStream>>,
    carrier: BoxPacketConn,
    destination: Destination,
}

#[async_trait]
impl PacketConn for Association {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.destination).await
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let packet = SocksProtocol::encode_udp_packet(destination, payload)?;
        self.carrier.send(&packet).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let mut packet = self.carrier.recv().await?;
        packet.truncate(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE);
        let (source, payload) = SocksProtocol::decode_udp_packet(&packet)?;
        Ok((payload, source))
    }
    fn close(&self) {
        self.carrier.close();
        self.control.lock().unwrap().take();
    }
}
