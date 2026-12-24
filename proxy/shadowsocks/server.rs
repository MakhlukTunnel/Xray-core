use super::protocol::{Account, AeadStream, CipherType, PrefixedStream, read_target_address};
use super::validator::{MemoryUser, Validator};
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
    protocol::SessionContext,
};
use crate::features::inbound::{InboundHandler, InboundResult};
use async_trait::async_trait;
use prost::Message;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

pub struct Server {
    tag: String,
    method: String,
    password: String,
    validator: Option<Arc<Validator>>,
    config: Option<super::config_pb::ServerConfig>,
    udp_enabled: bool,
    udp_workers: tokio::sync::Mutex<
        HashMap<SocketAddr, Arc<crate::app::proxyman::inbound::worker::UdpWorker>>,
    >,
    udp_shutdown: Arc<std::sync::Mutex<CancellationToken>>,
}
impl Server {
    pub fn new(
        tag: impl Into<String>,
        method: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            method: method.into(),
            password: password.into(),
            validator: None,
            config: None,
            udp_enabled: false,
            udp_workers: Default::default(),
            udp_shutdown: Arc::new(std::sync::Mutex::new(CancellationToken::new())),
        }
    }
    pub fn try_new(
        tag: impl Into<String>,
        method: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self> {
        let server = Self::new(tag, method, password);
        server.account()?;
        Ok(server)
    }
    pub fn from_protobuf(
        tag: impl Into<String>,
        config: super::config_pb::ServerConfig,
    ) -> Result<Self> {
        let validator = Validator::default();
        for user in &config.users {
            validator.add(MemoryUser::from_protobuf(user.clone())?);
        }
        let first = validator.get_all().first().cloned();
        Ok(Self {
            tag: tag.into(),
            method: first
                .as_ref()
                .map_or("", |u| u.account.cipher.method())
                .into(),
            password: first
                .as_ref()
                .map_or_else(String::new, |u| u.account.password.clone()),
            validator: Some(Arc::new(validator)),
            udp_enabled: config.network.contains(&3),
            config: Some(config),
            udp_workers: Default::default(),
            udp_shutdown: Arc::new(std::sync::Mutex::new(CancellationToken::new())),
        })
    }
    pub fn validate_listener_networks(config: &super::config_pb::ServerConfig) -> Result<()> {
        if config
            .network
            .iter()
            .any(|network| !matches!(*network, 2 | 3))
        {
            return Err(Error::Unsupported(
                "Shadowsocks Unix inbound workers are not implemented".into(),
            ));
        }
        Ok(())
    }
    pub fn users(&self) -> Option<&Validator> {
        self.validator.as_deref()
    }
    fn account(&self) -> Result<Account> {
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

    pub fn udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    fn shutdown_token(&self) -> CancellationToken {
        self.udp_shutdown.lock().unwrap().clone()
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        self.validator
            .as_ref()
            .map(|validator| validator.as_ref() as &dyn crate::proxy::UserManager)
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.config.as_ref().map(|config| {
            crate::common::serial::TypedMessage::new(
                "xray.proxy.shadowsocks.ServerConfig",
                config.encode_to_vec(),
            )
            .encode_to_vec()
        })
    }
    fn supports_datagram(&self) -> bool {
        self.udp_enabled
    }

    async fn start(&self) -> Result<()> {
        let restart = {
            let mut token = self.udp_shutdown.lock().unwrap();
            if token.is_cancelled() {
                *token = CancellationToken::new();
                true
            } else {
                false
            }
        };
        if restart {
            for (_, worker) in self.udp_workers.lock().await.drain() {
                worker.reset().await;
            }
        }
        Ok(())
    }

    async fn handle_datagram(
        &self,
        packet: Vec<u8>,
        remote_addr: SocketAddr,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let key = (socket.local_addr()?, remote_addr);
        let shutdown = self.shutdown_token();
        let worker = self
            .udp_workers
            .lock()
            .await
            .entry(key.0)
            .or_default()
            .clone();
        let Some(source) = worker
            .enqueue(key, packet, &dispatcher.inbound_counters, shutdown)
            .await?
        else {
            return Ok(());
        };
        let validator = self.validator.clone();
        let fallback = if validator.is_none() {
            Some(self.account()?)
        } else {
            None
        };
        let tag = self.tag.clone();
        tokio::spawn(async move {
            let processing = serve_udp_source(
                tag,
                validator,
                fallback,
                remote_addr,
                socket,
                dispatcher,
                source.clone(),
            );
            tokio::select! {
                biased;
                _ = source.stopped.cancelled() => {},
                _ = processing => {},
            }
            worker.remove(key, &source).await;
        });
        Ok(())
    }

    async fn handle_connection(
        &self,
        mut transport: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        let mut probe = vec![0; 50];
        transport.read_exact(&mut probe).await?;
        let user = if let Some(validator) = &self.validator {
            validator.match_tcp(&probe)?
        } else {
            let account = self.account()?;
            if !account.matches_tcp_probe(&probe) {
                return Err(Error::AuthFailed("failed to match Shadowsocks user".into()));
            }
            Arc::new(MemoryUser {
                account,
                email: String::new(),
                level: 0,
            })
        };
        let mut stream = AeadStream::new(
            Box::pin(PrefixedStream::new(probe, transport)),
            user.account.clone(),
        )?;
        let destination = read_target_address(&mut stream).await?;
        crate::common::errors::log_info(format!(
            "tunnelling request to {}",
            destination.go_string()
        ));
        let mut session =
            SessionContext::new(&self.tag, destination).with_inbound_name("shadowsocks");
        session.source = Some(remote_addr);
        session.user = Some(crate::common::protocol::User::with_email(
            crate::common::uuid::Uuid::nil(),
            user.email.clone(),
            user.level,
        ));
        Ok(InboundResult {
            stream: Box::pin(stream),
            session,
        })
    }

    fn shutdown(&self) {
        self.udp_shutdown.lock().unwrap().cancel();
    }
}

// A UDP worker owns authentication and the first routing destination for its
// source. A ray can expire/reopen without changing either, just as in Go's
// shadowsocks.handleUDPPayload + udp.Dispatcher.
async fn serve_udp_source(
    tag: String,
    validator: Option<Arc<Validator>>,
    fallback: Option<Account>,
    remote: SocketAddr,
    socket: Arc<dyn crate::common::net::DatagramSocket>,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    source: Arc<crate::app::proxyman::inbound::worker::UdpSource>,
) {
    use crate::common::net::{BoxPacketConn, Destination};
    use std::time::Duration;
    struct Ray(
        Option<BoxPacketConn>,
        Option<Arc<crate::common::signal::ActivityTimer>>,
        CancellationToken,
    );
    impl Ray {
        fn clear(&mut self) {
            if let Some(timer) = self.1.take() {
                timer.finish();
            } else if let Some(connection) = &self.0 {
                connection.close();
            }
            self.0 = None;
        }
    }
    impl Drop for Ray {
        fn drop(&mut self) {
            self.clear();
        }
    }
    let mut ray = Ray(None, None, CancellationToken::new());
    let mut user: Option<Arc<MemoryUser>> = None;
    let mut first_destination: Option<Destination> = None;
    let mut request_destination = Destination::default();
    let mut pending = std::collections::VecDeque::new();
    loop {
        tokio::select! {
            _ = ray.2.cancelled(), if ray.0.is_some() => {
                ray.clear();
            }
            packet = async {
                if pending.is_empty() {
                    pending = source.read().await?.into_buffers().into();
                }
                pending.pop_front().ok_or(Error::Eof)
            } => {
                let packet = match packet { Ok(packet) => packet, Err(_) => break };
                let packet = packet.as_slice();
                let decoded = if let Some(user) = &user {
                    super::protocol::parse_udp_packet(&user.account, packet)
                        .map(|(destination, payload)| (user.clone(), destination, payload))
                } else if let Some(validator) = &validator {
                    validator.decode_udp(packet)
                } else {
                    let account = fallback.as_ref().unwrap();
                    super::protocol::parse_udp_packet(account, packet).map(|(destination, payload)| (
                        Arc::new(MemoryUser { account: account.clone(), email: String::new(), level: 0 }),
                        destination, payload,
                    ))
                };
                let (authenticated, destination, payload) = match decoded {
                    Ok(decoded) => decoded,
                    Err(error) => {
                        crate::common::errors::log_info_inner(
                            error,
                            format!(
                                "dropping invalid UDP packet from: {}",
                                crate::common::net::Destination::udp(
                                    crate::common::net::Address::ip(remote.ip()),
                                    remote.port(),
                                )
                                .go_string()
                            ),
                        );
                        continue;
                    }
                };
                user = Some(authenticated.clone());
                crate::common::errors::log_info(format!(
                    "tunnelling request to {}",
                    {
                        let mut destination = destination.clone();
                        destination.network = crate::common::net::Network::Udp;
                        destination.go_string()
                    }
                ));
                let first = first_destination.get_or_insert_with(|| destination.clone());
                if ray.0.is_none() {
                    let mut session = SessionContext::new(&tag, first.clone()).with_inbound_name("shadowsocks");
                    session.source = Some(remote);
                    session.user = Some(crate::common::protocol::User::with_email(
                        crate::common::uuid::Uuid::nil(), authenticated.email.clone(), authenticated.level));
                    match dispatcher.connect_packet(session).await {
                        Ok(connection) => {
                            ray.2 = CancellationToken::new();
                            let expired = ray.2.clone();
                            let closing = connection.clone();
                            ray.1 = Some(crate::common::signal::cancel_after_inactivity(move || {
                                closing.close();
                                expired.cancel();
                            }, Duration::from_secs(60)));
                            ray.0 = Some(connection);
                            // Callback context is fixed when this ray is created.
                            request_destination = destination.clone();
                        }
                        Err(error) => { crate::common::errors::log_debug(format!("Shadowsocks UDP dispatch failed: {error}")); continue; }
                    }
                }
                if let Some(connection) = &ray.0 {
                    let sent = if &destination == first {
                        connection.send(&payload).await
                    } else {
                        connection.send_to(&payload, &destination).await
                    };
                    if let Err(error) = sent {
                        crate::common::errors::log_debug(format!("Shadowsocks UDP write failed: {error}"));
                        ray.clear();
                    }
                }
            }
            response = async {
                match &ray.0 {
                    Some(connection) => connection.recv_from().await,
                    None => std::future::pending().await,
                }
            } => {
                let (payload, reply_source) = match response {
                    Ok(response) => response,
                    Err(_) => { ray.clear(); continue; }
                };
                if let Some(timer) = &ray.1 { timer.update(); }
                let reply_source = if reply_source.port == 0 { request_destination.clone() } else { reply_source };
                let Some(user) = &user else { continue };
                match super::protocol::make_udp_packet(&user.account, reply_source, payload) {
                    Ok(wire) => {
                        let _ = source.write(socket.as_ref(), remote, &wire).await;
                    }
                    Err(error) => {
                        crate::common::errors::log_warning_inner(
                            error,
                            "failed to encode UDP packet",
                        );
                    }
                }
            }
        }
    }
}
