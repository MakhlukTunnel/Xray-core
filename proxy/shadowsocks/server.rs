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

/// Shadowsocks 2022 server state (Go ServerConfig /
/// MultiUserServerConfig / RelayServerConfig).
pub struct Ss2022Server {
    pub method: crate::proxy::shadowsocks_2022::Method,
    pub master_psk: Vec<u8>,
    /// (email, level, user psk); empty for relay.
    pub users: Vec<(String, u32, Vec<u8>)>,
    /// Relay destinations: (email, level, next-hop psk, destination).
    pub relay: Vec<(String, u32, Vec<u8>, crate::common::net::Destination)>,
    pub salt_filter: crate::proxy::shadowsocks_2022::SharedSaltFilter,
    pub udp_codec: crate::proxy::shadowsocks_2022::ServerUdpCodec,
}
impl Ss2022Server {
    pub fn is_relay(&self) -> bool {
        !self.relay.is_empty()
    }
    pub fn with_eih(&self) -> bool {
        self.is_relay()
            || self.users.len() > 1
            || (self.users.len() == 1 && self.master_psk != self.users[0].2)
    }
    fn resolve_hash(&self, hash: [u8; 16]) -> Option<usize> {
        let pool: Vec<&Vec<u8>> = if self.is_relay() {
            self.relay.iter().map(|d| &d.2).collect()
        } else {
            self.users.iter().map(|u| &u.2).collect()
        };
        pool.iter()
            .position(|psk| crate::proxy::shadowsocks_2022::user_psk_hash(psk) == hash)
    }
}

pub struct Server {
    ss2022: Option<Arc<Ss2022Server>>,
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
            ss2022: None,
            udp_shutdown: Arc::new(std::sync::Mutex::new(CancellationToken::new())),
        }
    }
    pub fn try_new(
        tag: impl Into<String>,
        method: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self> {
        let server = Self::new(tag, method, password);
        if crate::proxy::shadowsocks_2022::Method::parse(&server.method).is_some() {
            // Single-user SS2022 via try_new: build the state now.
            let method = crate::proxy::shadowsocks_2022::Method::parse(&server.method).unwrap();
            let psk =
                crate::proxy::shadowsocks_2022::parse_key(&server.password, method.key_len())?;
            return Ok(server.with_ss2022(
                method,
                psk.clone(),
                vec![(String::new(), 0, psk)],
                Vec::new(),
                true,
            ));
        }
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
            ss2022: None,
            udp_shutdown: Arc::new(std::sync::Mutex::new(CancellationToken::new())),
        })
    }
    pub fn with_ss2022(
        mut self,
        method: crate::proxy::shadowsocks_2022::Method,
        master_psk: Vec<u8>,
        users: Vec<(String, u32, Vec<u8>)>,
        relay: Vec<(String, u32, Vec<u8>, crate::common::net::Destination)>,
        udp_enabled: bool,
    ) -> Self {
        let with_eih =
            !relay.is_empty() || users.len() > 1 || (users.len() == 1 && master_psk != users[0].2);
        self.udp_enabled = udp_enabled;
        self.ss2022 = Some(Arc::new(Ss2022Server {
            method,
            udp_codec: crate::proxy::shadowsocks_2022::ServerUdpCodec::new(
                method,
                master_psk.clone(),
                with_eih,
            ),
            master_psk,
            users,
            relay,
            salt_filter: Default::default(),
        }));
        self
    }
    pub fn ss2022(&self) -> Option<&Arc<Ss2022Server>> {
        self.ss2022.as_ref()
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
        if let Some(state) = self.ss2022.clone() {
            return self
                .handle_datagram_2022(state, packet, remote_addr, socket, dispatcher)
                .await;
        }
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
        if let Some(state) = self.ss2022.clone() {
            return self
                .handle_connection_2022(state, transport, remote_addr)
                .await;
        }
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
        crate::common::errors::log_info_fmt(format_args!(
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
                crate::common::errors::log_info_fmt(format_args!(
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
                        Err(error) => { crate::common::errors::log_debug_fmt(format_args!("Shadowsocks UDP dispatch failed: {error}")); continue; }
                    }
                }
                if let Some(connection) = &ray.0 {
                    let sent = if &destination == first {
                        connection.send(&payload).await
                    } else {
                        connection.send_to(&payload, &destination).await
                    };
                    if let Err(error) = sent {
                        crate::common::errors::log_debug_fmt(format_args!("Shadowsocks UDP write failed: {error}"));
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

impl Server {
    async fn handle_connection_2022(
        &self,
        state: Arc<Ss2022Server>,
        mut transport: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        use crate::proxy::shadowsocks_2022 as ss;
        let method = state.method;
        if state.is_relay() {
            // Go RelayInbound.processTCP: read salt+EIH+fixed chunk,
            // strip EIH, forward salt+rest to the next hop.
            let needed = method.key_len() + 16 + 11 + 16;
            let mut header = vec![0u8; needed];
            transport
                .read_exact(&mut header)
                .await
                .map_err(|_| Error::Protocol("shadowsocks-2022: invalid request".into()))?;
            let salt = &header[..method.key_len()];
            let eih: [u8; 16] = header[method.key_len()..method.key_len() + 16]
                .try_into()
                .unwrap();
            let hash = ss::decrypt_eih(method, &state.master_psk, salt, &eih);
            let index = state
                .resolve_hash(hash)
                .ok_or_else(|| Error::Protocol("shadowsocks-2022: invalid request".into()))?;
            let (email, level, _, destination) = state.relay[index].clone();
            let mut prefix = salt.to_vec();
            prefix.extend_from_slice(&header[method.key_len() + 16..]);
            let stream = Box::pin(super::protocol::PrefixedStream::new(prefix, transport));
            let mut session = SessionContext::new(&self.tag, destination)
                .with_inbound_name("shadowsocks-2022-relay");
            session.source = Some(remote_addr);
            session.user = Some(crate::common::protocol::User::with_email(
                crate::common::uuid::Uuid::nil(),
                email,
                level,
            ));
            return Ok(InboundResult { stream, session });
        }
        let with_eih = state.with_eih();
        let state2 = state.clone();
        let resolve = move |eih: Option<[u8; 16]>, salt: &[u8]| -> Result<(Vec<u8>, String)> {
            match eih {
                None => {
                    let (email, _, psk) = &state2.users[0];
                    Ok((psk.clone(), email.clone()))
                }
                Some(eih) => {
                    let hash = ss::decrypt_eih(method, &state2.master_psk, salt, &eih);
                    let index = state2.resolve_hash(hash).ok_or_else(|| {
                        Error::AuthFailed("shadowsocks-2022: user not found".into())
                    })?;
                    let (email, _, psk) = &state2.users[index];
                    Ok((psk.clone(), email.clone()))
                }
            }
        };
        let (header, psk, email) = ss::read_request_header(
            &mut transport,
            method,
            &resolve,
            with_eih,
            &state.salt_filter,
        )
        .await?;
        let level = state
            .users
            .iter()
            .find(|u| u.0 == email)
            .map(|u| u.1)
            .unwrap_or(0);
        crate::common::errors::log_info_fmt(format_args!(
            "tunneling request to {}",
            header.destination.go_string()
        ));
        let stream = ss::server_stream(
            transport,
            method,
            psk,
            header.client_salt.clone(),
            header.read_key.clone(),
            header.read_nonce,
            header.early_data.clone(),
        );
        let mut session = SessionContext::new(&self.tag, header.destination)
            .with_inbound_name("shadowsocks-2022");
        session.source = Some(remote_addr);
        session.user = Some(crate::common::protocol::User::with_email(
            crate::common::uuid::Uuid::nil(),
            email,
            level,
        ));
        Ok(InboundResult { stream, session })
    }

    async fn handle_datagram_2022(
        &self,
        state: Arc<Ss2022Server>,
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
        let tag = self.tag.clone();
        tokio::spawn(async move {
            let processing =
                serve_udp_source_2022(tag, state, remote_addr, socket, dispatcher, source.clone());
            tokio::select! {
                biased;
                _ = source.stopped.cancelled() => {},
                _ = processing => {},
            }
            worker.remove(key, &source).await;
        });
        Ok(())
    }
}

/// SS2022 UDP source loop: decode (single/multi) or strip-EIH relay,
/// dispatch once per source, encode replies per client session.
async fn serve_udp_source_2022(
    tag: String,
    state: Arc<Ss2022Server>,
    remote: SocketAddr,
    socket: Arc<dyn crate::common::net::DatagramSocket>,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    source: Arc<crate::app::proxyman::inbound::worker::UdpSource>,
) {
    use crate::common::net::{BoxPacketConn, Destination, Network};
    use crate::proxy::shadowsocks_2022::codec::aes_block_decrypt;
    use std::time::Duration;
    let mut ray: Option<BoxPacketConn> = None;
    let mut timer: Option<Arc<crate::common::signal::ActivityTimer>> = None;
    let mut expired = CancellationToken::new();
    let mut first_destination: Option<Destination> = None;
    let mut client_session: u64 = 0;
    let mut pending = std::collections::VecDeque::new();
    loop {
        tokio::select! {
            _ = expired.cancelled(), if ray.is_some() => {
                if let Some(connection) = ray.take() { connection.close(); }
                timer = None;
            }
            packet = async {
                if pending.is_empty() {
                    pending = source.read().await?.into_buffers().into();
                }
                pending.pop_front().ok_or(Error::Eof)
            } => {
                let packet = match packet { Ok(packet) => packet, Err(_) => break };
                let packet = packet.as_slice();
                // Decode / relay-strip.
                let decoded: Result<(u64, String, u32, Destination, Vec<u8>)> = if state.is_relay() {
                    (|| {
                        if packet.len() < 32 {
                            return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
                        }
                        let header: [u8; 16] = packet[..16].try_into().unwrap();
                        let raw = aes_block_decrypt(&state.master_psk, &header);
                        let eih: [u8; 16] = packet[16..32].try_into().unwrap();
                        let decrypted = aes_block_decrypt(&state.master_psk, &eih);
                        let mut hash = [0u8; 16];
                        for k in 0..16 { hash[k] = decrypted[k] ^ raw[k]; }
                        let index = state.resolve_hash(hash)
                            .ok_or_else(|| Error::AuthFailed("shadowsocks-2022: user not found".into()))?;
                        let (email, level, next_psk, destination) = &state.relay[index];
                        let session_id = u64::from_be_bytes(raw[..8].try_into().unwrap());
                        // Re-encrypt header with next-hop PSK, strip EIH.
                        let reencrypted = crate::proxy::shadowsocks_2022::codec::aes_block_encrypt(next_psk, &raw);
                        let mut stripped = reencrypted.to_vec();
                        stripped.extend_from_slice(&packet[32..]);
                        let mut destination = destination.clone();
                        destination.network = Network::Udp;
                        Ok((session_id, email.clone(), *level, destination, stripped))
                    })()
                } else {
                    let state2 = state.clone();
                    let resolve = move |hash: Option<[u8; 16]>| -> Result<(Vec<u8>, String)> {
                        match hash {
                            None => Ok((state2.users[0].2.clone(), state2.users[0].0.clone())),
                            Some(hash) => {
                                let index = state2.resolve_hash(hash).ok_or_else(|| {
                                    Error::AuthFailed("shadowsocks-2022: user not found".into())
                                })?;
                                Ok((state2.users[index].2.clone(), state2.users[index].0.clone()))
                            }
                        }
                    };
                    state.udp_codec.decode(packet, &resolve).map(|(session_id, email, destination, payload)| {
                        let level = state.users.iter().find(|u| u.0 == email).map(|u| u.1).unwrap_or(0);
                        (session_id, email, level, destination, payload)
                    })
                };
                let (session_id, email, level, destination, payload) = match decoded {
                    Ok(decoded) => decoded,
                    Err(_) => continue,
                };
                client_session = session_id;
                let first = first_destination.get_or_insert_with(|| destination.clone());
                if ray.is_none() {
                    let mut session = SessionContext::new(&tag, first.clone())
                        .with_inbound_name(if state.is_relay() { "shadowsocks-2022-relay" } else { "shadowsocks-2022" });
                    session.source = Some(remote);
                    session.user = Some(crate::common::protocol::User::with_email(
                        crate::common::uuid::Uuid::nil(), email, level));
                    match dispatcher.connect_packet(session).await {
                        Ok(connection) => {
                            expired = CancellationToken::new();
                            let token = expired.clone();
                            let closing = connection.clone();
                            timer = Some(crate::common::signal::cancel_after_inactivity(move || {
                                closing.close();
                                token.cancel();
                            }, Duration::from_secs(60)));
                            ray = Some(connection);
                        }
                        Err(error) => {
                            crate::common::errors::log_debug_fmt(format_args!("Shadowsocks 2022 UDP dispatch failed: {error}"));
                            continue;
                        }
                    }
                }
                if let Some(connection) = &ray {
                    if let Some(timer) = &timer { timer.update(); }
                    let sent = if &destination == first {
                        connection.send(&payload).await
                    } else {
                        connection.send_to(&payload, &destination).await
                    };
                    if sent.is_err() {
                        if let Some(connection) = ray.take() { connection.close(); }
                        timer = None;
                    }
                }
            }
            response = async {
                match &ray {
                    Some(connection) => connection.recv_from().await,
                    None => std::future::pending().await,
                }
            } => {
                let (payload, reply_source) = match response {
                    Ok(response) => response,
                    Err(_) => {
                        if let Some(connection) = ray.take() { connection.close(); }
                        timer = None;
                        continue;
                    }
                };
                if let Some(timer) = &timer { timer.update(); }
                let wire = if state.is_relay() {
                    // Next-hop reply is already wire-formatted for the client.
                    Ok(payload)
                } else {
                    let reply_source = if reply_source.port == 0 {
                        first_destination.clone().unwrap_or_default()
                    } else {
                        reply_source
                    };
                    state.udp_codec.encode_reply(client_session, &reply_source, &payload)
                };
                if let Ok(wire) = wire {
                    let _ = source.write(socket.as_ref(), remote, &wire).await;
                }
            }
        }
    }
}
