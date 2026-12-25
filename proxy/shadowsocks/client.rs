use super::protocol::{Account, AeadStream, CipherType, write_target_address};
use crate::common::{
    errors::{Error, Result},
    net::{BoxStream, Destination, Network},
    protocol::SessionContext,
};
use crate::features::outbound::OutboundHandler;
use async_trait::async_trait;
use prost::Message;
use tokio::io::AsyncWriteExt;

pub struct Client {
    tag: String,
    level: u32,
    dialer_proxy: crate::transport::internet::dialer_proxy::DialerProxy,
    server_addr: Destination,
    transport: crate::transport::internet::carrier::ClientTransport,
    method: String,
    password: String,
    config: Option<super::config_pb::ClientConfig>,
}
impl Client {
    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        let tag = tag.into();
        self.transport = self.transport.with_proxy(tag.clone());
        self.dialer_proxy = crate::transport::internet::dialer_proxy::DialerProxy::new(tag);
        self
    }

    pub fn with_transport(
        mut self,
        tls: Option<crate::transport::internet::TlsClient>,
        sni: Option<String>,
        upgrade: Option<crate::transport::internet::carrier::ClientUpgrade>,
    ) -> Self {
        self.transport = self.transport.with_security(tls, sni);
        if let Some(upgrade) = upgrade {
            self.transport = self.transport.with_upgrade(upgrade);
        }
        self
    }
    pub fn with_carrier(
        mut self,
        carrier: std::sync::Arc<dyn crate::transport::internet::ByteStreamCarrier>,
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
    pub fn server_address(&self) -> &Destination {
        &self.server_addr
    }

    pub fn new(
        tag: impl Into<String>,
        server_addr: Destination,
        method: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            level: 0,
            dialer_proxy: Default::default(),
            transport: crate::transport::internet::carrier::ClientTransport::new(
                server_addr.clone(),
                None,
                None,
            ),
            server_addr,
            method: method.into(),
            password: password.into(),
            config: None,
        }
    }
    pub fn try_new(
        tag: impl Into<String>,
        server_addr: Destination,
        method: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self> {
        let client = Self::new(tag, server_addr, method, password);
        if let Some(method) = crate::proxy::shadowsocks_2022::Method::parse(&client.method) {
            let psk_list =
                crate::proxy::shadowsocks_2022::parse_psk_list(&client.password, method.key_len())?;
            if method.is_chacha() && psk_list.len() > 1 {
                return Err(Error::Config(
                    "multi-key is not supported for chacha20-poly1305".into(),
                ));
            }
        } else {
            client.account()?;
        }
        Ok(client)
    }
    pub fn from_protobuf(
        tag: impl Into<String>,
        config: super::config_pb::ClientConfig,
    ) -> Result<Self> {
        use crate::core::wire::common::net::ip_or_domain::Address as Pb;
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::Config("no target server found".into()))?;
        let address = server
            .address
            .as_ref()
            .and_then(|a| a.address.as_ref())
            .ok_or_else(|| Error::Config("missing Shadowsocks server address".into()))?;
        let address = match address {
            Pb::Ip(bytes) => crate::common::net::address::ip_address_from_bytes(bytes)
                .ok_or_else(|| Error::Config("invalid Shadowsocks server IP".into()))?,
            Pb::Domain(domain) => crate::common::net::Address::Domain(domain.clone()),
        };
        let port = u16::try_from(server.port)
            .map_err(|_| Error::Config("Shadowsocks server port outside u16".into()))?;
        let user = server
            .user
            .clone()
            .ok_or_else(|| Error::Config("missing Shadowsocks server user".into()))?;
        let user = super::validator::MemoryUser::from_protobuf(user)?;
        Ok(Self {
            tag: tag.into(),
            level: user.level,
            dialer_proxy: Default::default(),
            transport: crate::transport::internet::carrier::ClientTransport::new(
                Destination::tcp(address.clone(), port),
                None,
                None,
            ),
            server_addr: Destination::tcp(address, port),
            method: user.account.cipher.method().into(),
            password: user.account.password,
            config: Some(config),
        })
    }
    fn account(&self) -> Result<Account> {
        if let Some(config) = &self.config {
            let user = config
                .server
                .as_ref()
                .and_then(|s| s.user.clone())
                .ok_or_else(|| Error::Config("missing Shadowsocks server user".into()))?;
            return Ok(super::validator::MemoryUser::from_protobuf(user)?.account);
        }
        let cipher = CipherType::parse(&self.method)
            .ok_or_else(|| Error::Config(format!("unknown cipher method: {}", self.method)))?;
        Account::new(cipher, self.password.clone())
    }
    pub fn method(&self) -> &str {
        &self.method
    }
    pub fn password(&self) -> &str {
        &self.password
    }
}
#[async_trait]
impl OutboundHandler for Client {
    fn policy_level(&self) -> Option<u32> {
        Some(self.level)
    }

    async fn close(&self) -> Result<()> {
        self.transport.shutdown();
        Ok(())
    }

    fn shutdown(&self) {
        self.transport.shutdown();
    }
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.transport.attach(manager.clone());
        self.dialer_proxy.attach(manager);
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.config.as_ref().map(|config| {
            crate::common::serial::TypedMessage::new(
                "xray.proxy.shadowsocks.ClientConfig",
                config.encode_to_vec(),
            )
            .encode_to_vec()
        })
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network != Network::Tcp {
            // Plain-UDP stream dispatch: one chunk is one datagram.
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        // Go shadowsocks client dials under retry.ExponentialBackoff(5, 100).
        let transport = crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| self.transport.open(&self.tag, session))
            .await
            .map_err(|err| {
                err.context("proxy/shadowsocks: failed to find an available destination")
            })?;
        crate::common::errors::log_info_fmt(format_args!(
            "tunneling request to {} via TCP:{}",
            session.destination.go_string(),
            self.server_addr.net_addr()
        ));
        if let Some(method) = crate::proxy::shadowsocks_2022::Method::parse(&self.method) {
            let psk_list =
                crate::proxy::shadowsocks_2022::parse_psk_list(&self.password, method.key_len())?;
            return crate::proxy::shadowsocks_2022::client_stream(
                transport,
                method,
                psk_list,
                session.destination.clone(),
            )
            .await;
        }
        let account = self.account()?;
        let mut stream = AeadStream::new(transport, account)?;
        write_target_address(&mut stream, &session.destination).await?;
        stream.flush().await?;
        Ok(Box::pin(stream))
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(Error::Config(
                "Shadowsocks packet connector requires UDP".into(),
            ));
        }
        let mut endpoint = self.server_addr.clone();
        endpoint.network = Network::Udp;
        // Go shadowsocks client dials the UDP destination under the
        // same retry.ExponentialBackoff(5, 100) as TCP.
        let carrier = crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| async {
                if self.dialer_proxy.enabled() {
                    self.dialer_proxy
                        .packet(&self.tag, session, &endpoint)
                        .await
                } else {
                    crate::proxy::freedom::Handler::new("ss-carrier")
                        .connect_packet(&SessionContext::new("ss-carrier", endpoint.clone()))
                        .await
                }
            })
            .await
            .map_err(|err| {
                err.context("proxy/shadowsocks: failed to find an available destination")
            })?;
        crate::common::errors::log_info_fmt(format_args!(
            "tunneling request to {} via UDP:{}",
            session.destination.go_string(),
            self.server_addr.net_addr()
        ));
        if let Some(method) = crate::proxy::shadowsocks_2022::Method::parse(&self.method) {
            let psk_list =
                crate::proxy::shadowsocks_2022::parse_psk_list(&self.password, method.key_len())?;
            return Ok(std::sync::Arc::new(PacketClient2022 {
                carrier,
                session: std::sync::Mutex::new(
                    crate::proxy::shadowsocks_2022::ClientUdpSession::new(method, psk_list)?,
                ),
                destination: session.destination.clone(),
            }));
        }
        let account = self.account()?;
        Ok(std::sync::Arc::new(PacketClient {
            carrier,
            account,
            destination: session.destination.clone(),
        }))
    }
}
struct PacketClient {
    carrier: crate::common::net::BoxPacketConn,
    account: Account,
    destination: Destination,
}
#[async_trait]
impl crate::common::net::PacketConn for PacketClient {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.destination).await
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let packet =
            super::protocol::make_udp_packet(&self.account, destination.clone(), payload.to_vec())?;
        self.carrier.send(&packet).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let packet = self.carrier.recv().await?;
        let (source, payload) = super::protocol::parse_udp_packet(&self.account, &packet)?;
        Ok((payload, source))
    }
    fn close(&self) {
        self.carrier.close();
    }
}

struct PacketClient2022 {
    carrier: crate::common::net::BoxPacketConn,
    session: std::sync::Mutex<crate::proxy::shadowsocks_2022::ClientUdpSession>,
    destination: Destination,
}
#[async_trait]
impl crate::common::net::PacketConn for PacketClient2022 {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.destination).await
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let packet = self.session.lock().unwrap().encode(destination, payload)?;
        self.carrier.send(&packet).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        loop {
            let packet = self.carrier.recv().await?;
            // Go UDPReader skips undecodable packets.
            if let Ok(decoded) = self.session.lock().unwrap().decode(&packet) {
                return Ok((decoded.payload, decoded.destination));
            }
        }
    }
    fn close(&self) {
        self.carrier.close();
    }
}
