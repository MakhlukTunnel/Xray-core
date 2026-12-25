//! Port of Go `proxy/hysteria/server.go`: validator-backed user
//! manager, TCP request handling and UDP session dispatch over
//! the transport hub listener.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;

use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Destination, Network};
use crate::common::protocol::SessionContext;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::UserManager;
use crate::transport::internet::hysteria::hub::{
    Accepted, ConnHandler, ListenSettings, Listener, listen,
};

use super::account::config::{Account, MemoryUser, Validator};
use super::client::UdpPacketConn;
use super::protocol::{read_tcp_request, write_tcp_response};

pub struct HysteriaServer {
    pub tag: String,
    pub validator: Arc<Validator>,
    settings: Mutex<Option<ListenSettings>>,
    listener: Mutex<Option<Arc<Listener>>>,
    dispatcher: RwLock<Option<Arc<DefaultDispatcher>>>,
    self_arc: Mutex<Option<Arc<HysteriaServer>>>,
    sniffing: Option<crate::common::session::SniffingRequest>,
}

impl HysteriaServer {
    pub fn new(
        tag: impl Into<String>,
        users: Vec<crate::common::protocol::user_pb::User>,
        settings: ListenSettings,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<Arc<Self>> {
        let validator = Arc::new(Validator::new());
        for user in &users {
            let memory = memory_user(user)
                .map_err(|e| Error::Message(format!("failed to get hysteria user > {e}")))?;
            validator.add(memory);
        }
        // The hub authenticates against the same validator.
        let mut settings = settings;
        settings.validator = Some(validator.clone());
        Ok(Arc::new(Self {
            tag: tag.into(),
            validator,
            settings: Mutex::new(Some(settings)),
            listener: Mutex::new(None),
            dispatcher: RwLock::new(None),
            self_arc: Mutex::new(None),
            sniffing,
        }))
    }

    pub fn register_arc(self: &Arc<Self>) {
        *self.self_arc.lock().unwrap() = Some(self.clone());
    }

    pub async fn start_listening(
        self: &Arc<Self>,
        address: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<SocketAddr> {
        if let Some(listener) = self.listener.lock().unwrap().as_ref() {
            return Ok(listener.addr());
        }
        *self.dispatcher.write().unwrap() = Some(dispatcher);
        let settings = self
            .settings
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| Error::Message("hysteria server already started".into()))?;
        let server = self.clone();
        let handler: ConnHandler = Arc::new(move |accepted| {
            let server = server.clone();
            tokio::spawn(async move {
                if let Err(e) = server.process(accepted).await {
                    crate::common::errors::log_debug_fmt(format_args!("hysteria inbound: {e}"));
                }
            });
        });
        let listener = listen(address, settings, handler).await?;
        let bound = listener.addr();
        *self.listener.lock().unwrap() = Some(listener);
        Ok(bound)
    }

    pub async fn close(&self) {
        let listener = self.listener.lock().unwrap().take();
        if let Some(listener) = listener {
            listener.close().await;
        }
    }

    fn session(
        &self,
        destination: Destination,
        user: &Option<Arc<MemoryUser>>,
        remote: SocketAddr,
    ) -> SessionContext {
        let mut session = SessionContext::new(self.tag.clone(), destination);
        session.inbound_name = Some("hysteria".into());
        session.source = Some(remote);
        session.sniffing_request = self.sniffing.clone().map(std::sync::Arc::new);
        if let Some(user) = user {
            session.user = Some(crate::common::protocol::User {
                id: crate::common::uuid::Uuid::nil(),
                email: user.email.clone(),
                level: user.level,
            });
            session.vless_route = user.account.vr;
        }
        session
    }

    /// Go `Server.Process`.
    async fn process(self: &Arc<Self>, accepted: Accepted) -> Result<()> {
        crate::common::ctx::scope_session_id_if_absent(Box::pin(self.process_inner(accepted))).await
    }

    async fn process_inner(self: &Arc<Self>, accepted: Accepted) -> Result<()> {
        let dispatcher = self
            .dispatcher
            .read()
            .unwrap()
            .clone()
            .ok_or(Error::Closed)?;
        match accepted {
            Accepted::Tcp {
                mut stream,
                user,
                remote,
            } => {
                let addr = match read_tcp_request(&mut stream).await {
                    Ok(addr) => addr,
                    Err(e) => {
                        crate::common::errors::log_debug_fmt(format_args!(
                            "hysteria: access rejected from {remote}: {e}"
                        ));
                        return Err(e);
                    }
                };
                let destination = Destination::parse_str(&addr, Network::Tcp)?;
                crate::common::errors::log_info_fmt(format_args!(
                    "tunnelling request to {}",
                    destination.go_string()
                ));
                stream
                    .write_all(&write_tcp_response(true, ""))
                    .await
                    .map_err(Error::Io)?;
                stream.flush().await.map_err(Error::Io)?;
                let session = self.session(destination, &user, remote);
                dispatcher.dispatch(stream, session).await
            }
            Accepted::Udp(inter) => {
                let user = inter.user.clone();
                let remote = inter.remote;
                // Go reads the first packet immediately to learn
                // the destination, then replays it.
                let packet_conn = UdpPacketConn::new(inter, String::new());
                let (first_data, first_dest) = {
                    use crate::common::net::PacketConn;
                    packet_conn.recv_from().await?
                };
                let session = self.session(first_dest.clone(), &user, remote);
                packet_conn.set_first((first_data, first_dest));
                let outbound = dispatcher.connect_packet(session).await?;
                crate::common::net::packet::relay_packet_destinations(
                    packet_conn as crate::common::net::BoxPacketConn,
                    outbound,
                    std::time::Duration::from_secs(300),
                )
                .await
            }
        }
    }
}

fn memory_user(user: &crate::common::protocol::user_pb::User) -> Result<MemoryUser> {
    let account = user
        .account
        .as_ref()
        .ok_or_else(|| Error::Message("account is nil".into()))?;
    let proto: super::account::config_pb::Account =
        prost::Message::decode(account.value.as_slice())
            .map_err(|e| Error::Message(e.to_string()))?;
    Ok(MemoryUser {
        email: user.email.clone(),
        level: user.level,
        account: Account::new(&proto.auth).as_account(),
    })
}

fn user_proto(user: &MemoryUser) -> crate::common::protocol::user_pb::User {
    use prost::Message;
    let account = super::account::config_pb::Account {
        auth: user.account.auth.clone(),
    };
    crate::common::protocol::user_pb::User {
        level: user.level,
        email: user.email.clone(),
        account: Some(crate::common::serial::TypedMessage {
            r#type: "xray.proxy.hysteria.account.Account".into(),
            value: account.encode_to_vec(),
        }),
    }
}

impl UserManager for HysteriaServer {
    fn add_user(&self, user: crate::common::protocol::user_pb::User) -> Result<()> {
        self.validator.add(memory_user(&user)?);
        Ok(())
    }
    fn remove_user(&self, email: &str) -> Result<()> {
        self.validator.del_by_email(email);
        Ok(())
    }
    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.validator.get_by_email(email).map(|u| user_proto(&u))
    }
    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        self.validator
            .get_all()
            .iter()
            .map(|u| user_proto(u))
            .collect()
    }
    fn get_users_count(&self) -> usize {
        self.validator.get_count()
    }
}

#[async_trait]
impl InboundHandler for HysteriaServer {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }
    fn supports_stream(&self) -> bool {
        false
    }
    fn hysteria_server(&self) -> Option<Arc<HysteriaServer>> {
        self.self_arc.lock().unwrap().clone()
    }
    async fn close(&self) -> Result<()> {
        HysteriaServer::close(self).await;
        Ok(())
    }
    async fn handle_connection(
        &self,
        _stream: BoxStream,
        _remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Err(Error::Unsupported(
            "hysteria inbound owns its QUIC listener".into(),
        ))
    }
}
