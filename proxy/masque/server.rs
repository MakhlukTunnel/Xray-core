//! MASQUE inbound server, mirroring Go `proxy/masque/server.go`:
//! Basic-auth users, address pools, one user-space IP stack
//! (Go: gVisor netstack; here the project ipstack) whose accepted
//! flows dispatch through routing, client-to-client packet
//! forwarding, and per-tunnel write queues.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::common::base64::Engine;
use async_trait::async_trait;
use tokio::sync::mpsc;

use super::account::{MemoryAccount, MemoryUser, Validator};
use super::config_pb::ServerConfig;
use super::pool::AddressPool;
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination, Network};
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::UserManager;
use crate::proxy::tun::ipstack::{IpStack, IpStackConfig, IpStackStream, PacketDeviceHandle};
use crate::transport::internet::masque::connectip::{self, Prefix};
use crate::transport::internet::masque::{
    ConnHandler, ListenSettings, Listener, MIN_PACKET_SIZE, ServerConn, listen,
};

const AUTHENTICATE_HEADER: &str = "Basic realm=\"masque\", charset=\"UTF-8\"";
const TUNNEL_QUEUE_SIZE: usize = 128;

struct ServerTunnel {
    conn: Arc<ServerConn>,
    user: Arc<MemoryUser>,
    addrs: Vec<IpAddr>,
    queue: mpsc::Sender<Vec<u8>>,
    done: AtomicBool,
    conns: Mutex<Option<HashSet<usize>>>,
}

use std::collections::HashSet;

impl ServerTunnel {
    async fn send(&self, packet: Vec<u8>) -> bool {
        if self.done.load(Ordering::SeqCst) {
            return false;
        }
        // TCP backpressures instead of dropping (the stack's
        // retransmit only runs on incoming packets); UDP drops.
        if crate::proxy::tun::ipstack::is_tcp_packet(&packet) {
            self.queue.send(packet).await.is_ok()
        } else {
            self.queue.try_send(packet).is_ok()
        }
    }
    fn track(&self, id: usize) -> bool {
        let mut conns = self.conns.lock().unwrap();
        match &mut *conns {
            Some(set) => {
                set.insert(id);
                true
            }
            None => false,
        }
    }
    fn untrack(&self, id: usize) {
        if let Some(set) = &mut *self.conns.lock().unwrap() {
            set.remove(&id);
        }
    }
    fn close(&self) {
        let conns = self.conns.lock().unwrap().take();
        if conns.is_some() {
            self.done.store(true, Ordering::SeqCst);
        }
        // Tracked flow tasks observe `done` via tunnel close of
        // their stream halves; dropping the ServerConn closes the
        // tunnel itself.
        let conn = self.conn.clone();
        tokio::spawn(async move { conn.close().await });
    }
}

/// MASQUE inbound handler (Go `Server`).
pub struct Server {
    tag: String,
    validator: Validator,
    settings: ListenSettings,
    sniffing: Option<SniffingRequest>,
    mtu: u16,
    pools: Vec<AddressPool>,
    local: Vec<IpAddr>,
    state: RwLock<ServerState>,
    stack: Mutex<Option<Arc<IpStack>>>,
    inject: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    listener: Mutex<Option<Arc<Listener>>>,
    dispatcher: RwLock<Option<Arc<DefaultDispatcher>>>,
    self_arc: Mutex<Option<Arc<Server>>>,
}

struct ServerState {
    tunnels: HashMap<IpAddr, Arc<ServerTunnel>>,
    closed: bool,
    started: bool,
}

impl Server {
    /// Go `NewServer`. Transport/TLS presence is enforced by
    /// infra/conf in Go's order before construction.
    pub fn new(
        tag: &str,
        config: ServerConfig,
        settings: ListenSettings,
        sniffing: Option<SniffingRequest>,
    ) -> Result<Arc<Self>> {
        let validator = Validator::new();
        for user in &config.users {
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Error::Message("failed to get MASQUE user".into()))?;
            let account: super::config_pb::Account =
                prost::Message::decode(account.value.as_slice())
                    .map_err(|e| Error::Message(format!("failed to get MASQUE user > {e}")))?;
            validator
                .add(MemoryUser {
                    email: user.email.clone(),
                    level: user.level,
                    account: MemoryAccount::from_proto(&account),
                })
                .map_err(|e| Error::Message(format!("failed to add user > {e}")))?;
        }
        let mut pools = Vec::new();
        let mut local = Vec::new();
        for s in &config.address {
            let prefix: crate::common::ipnet::IpNet = s
                .parse()
                .map_err(|e| Error::Message(format!("invalid address {s} > {e}")))?;
            if local
                .iter()
                .any(|addr: &IpAddr| addr.is_ipv4() == prefix.addr().is_ipv4())
            {
                return Err(Error::Message(
                    "only one address per IP family is supported".into(),
                ));
            }
            pools.push(AddressPool::new(prefix)?);
            local.push(prefix.addr());
        }
        if pools.is_empty() {
            return Err(Error::Message("no address to assign".into()));
        }
        let mtu = if config.mtu == 0 {
            MIN_PACKET_SIZE as u16
        } else {
            config.mtu.min(u32::from(u16::MAX)) as u16
        };
        Ok(Arc::new(Self {
            tag: tag.to_owned(),
            validator,
            settings,
            sniffing,
            mtu,
            pools,
            local,
            state: RwLock::new(ServerState {
                tunnels: HashMap::new(),
                closed: false,
                started: false,
            }),
            stack: Mutex::new(None),
            inject: Mutex::new(None),
            listener: Mutex::new(None),
            dispatcher: RwLock::new(None),
            self_arc: Mutex::new(None),
        }))
    }

    /// Register the owning Arc so the inbound hook can hand it to
    /// the listener infrastructure.
    pub fn register_arc(self: &Arc<Self>) {
        *self.self_arc.lock().unwrap() = Some(self.clone());
    }

    fn lookup(&self, addr: IpAddr) -> Option<Arc<ServerTunnel>> {
        self.state.read().unwrap().tunnels.get(&addr).cloned()
    }

    fn in_pool(&self, addr: IpAddr) -> bool {
        self.pools.iter().any(|pool| pool.contains(addr))
    }

    fn register(&self, tunnel: &Arc<ServerTunnel>) -> bool {
        let mut state = self.state.write().unwrap();
        if state.closed {
            return false;
        }
        for addr in &tunnel.addrs {
            state.tunnels.insert(*addr, tunnel.clone());
        }
        true
    }

    fn release(&self, tunnel: &Arc<ServerTunnel>) {
        {
            let mut state = self.state.write().unwrap();
            for addr in &tunnel.addrs {
                if state
                    .tunnels
                    .get(addr)
                    .is_some_and(|t| Arc::ptr_eq(t, tunnel))
                {
                    state.tunnels.remove(addr);
                }
            }
        }
        tunnel.close();
        for addr in &tunnel.addrs {
            for pool in &self.pools {
                if pool.contains(*addr) {
                    pool.release(*addr);
                }
            }
        }
    }

    /// Go `Server.Start` + hub listen, called by the inbound
    /// listener infrastructure with the configured address.
    pub async fn start_listening(
        self: &Arc<Self>,
        address: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<SocketAddr> {
        {
            let mut state = self.state.write().unwrap();
            if state.started || state.closed {
                return Ok(self
                    .listener
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|l| l.addr())
                    .unwrap_or(address));
            }
            state.started = true;
        }
        *self.dispatcher.write().unwrap() = Some(dispatcher);
        // User-space stack over a packet device (Go CreateNetTUN
        // with the server as connection handler).
        let mut stack_config = IpStackConfig::default();
        stack_config.mtu_unchecked(self.mtu);
        let (stack, handle) = IpStack::new_packet_device(stack_config);
        let PacketDeviceHandle { inject, packets } = handle;
        *self.inject.lock().unwrap() = Some(inject);
        *self.stack.lock().unwrap() = Some(Arc::new(stack));
        self.spawn_stack_tasks(packets);

        let server = self.clone();
        let handler: ConnHandler = Arc::new(move |conn: Arc<ServerConn>| {
            let server = server.clone();
            tokio::spawn(async move {
                if let Err(e) = server.process(conn).await {
                    crate::common::errors::log_debug_fmt(format_args!("MASQUE inbound: {e}"));
                }
            });
        });
        let listener = listen(address, &self.settings, handler).await?;
        let bound = listener.addr();
        *self.listener.lock().unwrap() = Some(listener);
        Ok(bound)
    }

    fn spawn_stack_tasks(self: &Arc<Self>, mut packets: mpsc::Receiver<Vec<u8>>) {
        // Stack -> tunnels (Go readFromStack).
        {
            let server = self.clone();
            tokio::spawn(async move {
                while let Some(packet) = packets.recv().await {
                    let Some(dst) = packet_destination(&packet) else {
                        continue;
                    };
                    if let Some(tunnel) = server.lookup(dst) {
                        tunnel.send(packet).await;
                    }
                }
            });
        }
        // Accepted flows -> dispatcher (Go HandleConnection).
        let server = self.clone();
        tokio::spawn(async move {
            loop {
                let stack = server.stack.lock().unwrap().clone();
                let Some(stack) = stack else { break };
                let stream = stack.accept().await;
                match stream {
                    Ok(stream) => {
                        let server = server.clone();
                        tokio::spawn(async move { server.handle_flow(stream).await });
                    }
                    Err(_) => break,
                }
            }
        });
    }

    async fn handle_flow(self: &Arc<Self>, stream: IpStackStream) {
        crate::common::ctx::scope_session_id(
            crate::common::session::new_id(),
            Box::pin(self.handle_flow_inner(stream)),
        )
        .await
    }

    async fn handle_flow_inner(self: &Arc<Self>, stream: IpStackStream) {
        let local = stream.local_addr();
        let peer = stream.peer_addr();
        let network = match &stream {
            IpStackStream::Tcp(_) => Network::Tcp,
            IpStackStream::Udp(_) => Network::Udp,
            _ => return,
        };
        let source = Destination {
            network,
            address: Address::ip(local.ip()),
            port: local.port(),
        }
        .go_string();
        let dest = Destination {
            network,
            address: Address::ip(peer.ip()),
            port: peer.port(),
        }
        .go_string();
        let Some(tunnel) = self.lookup(local.ip()) else {
            crate::common::errors::log_info_fmt(format_args!(
                "MASQUE: no tunnel for {source} to {dest}"
            ));
            return;
        };
        let flow_id = &stream as *const _ as usize;
        if !tunnel.track(flow_id) {
            crate::common::errors::log_info_fmt(format_args!(
                "MASQUE: no tunnel for {source} to {dest}"
            ));
            return;
        }
        crate::common::errors::log_info_fmt(format_args!("processing from {source} to {dest}"));
        let dispatcher = self.dispatcher.read().unwrap().clone();
        if let Some(dispatcher) = dispatcher {
            let mut session = SessionContext::new(
                self.tag.clone(),
                Destination {
                    network,
                    address: Address::ip(peer.ip()),
                    port: peer.port(),
                },
            );
            session.inbound_name = Some("masque".into());
            session.source = Some(local);
            session.user = Some(crate::common::protocol::User {
                id: crate::common::uuid::Uuid::nil(),
                email: tunnel.user.email.clone(),
                level: tunnel.user.level,
            });
            session.sniffing_request = self.sniffing.clone().map(std::sync::Arc::new);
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
                crate::common::errors::log_error_inner(e, "connection closed");
            }
        }
        tunnel.untrack(flow_id);
    }

    /// Go `Server.Process`.
    pub async fn process(self: &Arc<Self>, conn: Arc<ServerConn>) -> Result<()> {
        let (name, pass) = basic_auth(conn.request().header("Authorization"));
        let Some(user) = self.validator.get(&name, &pass) else {
            conn.reject(
                401,
                &[("WWW-Authenticate".into(), AUTHENTICATE_HEADER.into())],
            )
            .await;
            return Err(Error::Message(format!(
                "MASQUE: authentication failed for {name}"
            )));
        };
        let (queue_tx, queue_rx) = mpsc::channel::<Vec<u8>>(TUNNEL_QUEUE_SIZE);
        let mut addrs = Vec::new();
        for pool in &self.pools {
            if let Some(addr) = pool.allocate() {
                addrs.push(addr);
            }
        }
        let tunnel = Arc::new(ServerTunnel {
            conn: conn.clone(),
            user: user.clone(),
            addrs,
            queue: queue_tx,
            done: AtomicBool::new(false),
            conns: Mutex::new(Some(HashSet::new())),
        });
        let result = self.process_tunnel(&tunnel, queue_rx, &name).await;
        self.release(&tunnel);
        result
    }

    async fn process_tunnel(
        self: &Arc<Self>,
        tunnel: &Arc<ServerTunnel>,
        queue_rx: mpsc::Receiver<Vec<u8>>,
        name: &str,
    ) -> Result<()> {
        if tunnel.addrs.is_empty() {
            tunnel.conn.reject(503, &[]).await;
            return Err(Error::Message("MASQUE: no address left to assign".into()));
        }
        let ip_conn =
            tunnel.conn.accept().await.map_err(|e| {
                Error::Message(format!("MASQUE: failed to accept the tunnel > {e}"))
            })?;
        if !self.register(tunnel) {
            return Err(Error::Message("MASQUE: server closed".into()));
        }
        if !self.validator.contains(&tunnel.user) {
            return Err(Error::Message(format!("MASQUE: user {name} was removed")));
        }
        self.spawn_write_to_tunnel(tunnel.clone(), queue_rx);
        let prefixes: Vec<Prefix> = tunnel
            .addrs
            .iter()
            .map(|addr| Prefix::new(*addr, if addr.is_ipv4() { 32 } else { 128 }))
            .collect();
        ip_conn.assign_addresses(Some(prefixes)).await?;
        ip_conn.advertise_route(full_routes(&tunnel.addrs)).await?;
        tokio::spawn(serve_address_requests(ip_conn, tunnel.addrs.clone()));
        crate::common::errors::log_info_fmt(format_args!(
            "MASQUE: tunnel from {} assigned [{}]",
            tunnel
                .conn
                .remote_addr()
                .map(|addr| Destination::tcp(Address::ip(addr.ip()), addr.port()).go_string())
                .unwrap_or_default(),
            tunnel
                .addrs
                .iter()
                .map(|addr| addr.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
        self.read_from_tunnel(tunnel).await
    }

    fn spawn_write_to_tunnel(
        &self,
        tunnel: Arc<ServerTunnel>,
        mut queue_rx: mpsc::Receiver<Vec<u8>>,
    ) {
        let inject = self.inject.lock().unwrap().clone();
        tokio::spawn(async move {
            while let Some(mut packet) = queue_rx.recv().await {
                if tunnel.done.load(Ordering::SeqCst) {
                    break;
                }
                match tunnel.conn.write_packet_icmp(&mut packet).await {
                    Ok(Some(icmp)) => {
                        if let Some(inject) = &inject {
                            let _ = inject.try_send(icmp);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
        });
    }

    /// Go `readFromTunnel`.
    async fn read_from_tunnel(&self, tunnel: &Arc<ServerTunnel>) -> Result<()> {
        let inject = self.inject.lock().unwrap().clone().ok_or(Error::Closed)?;
        let mut buf = vec![0u8; 65535];
        loop {
            let n = match tunnel.conn.read_packet(&mut buf).await {
                Ok(n) => n,
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData => continue,
                Err(e) => {
                    // Go returns nil on ErrClosed/EOF.
                    let text = e.to_string();
                    if text.contains("closed") || text.contains("EOF") {
                        return Ok(());
                    }
                    return Err(e);
                }
            };
            let packet = &buf[..n];
            let Some(dst) = packet_destination(packet) else {
                continue;
            };
            if is_link_local(dst) || dst.is_multicast() {
                continue;
            }
            if let Some(other) = self.lookup(dst) {
                if !Arc::ptr_eq(&other, tunnel) {
                    other.send(packet.to_vec()).await;
                }
                continue;
            }
            if self.in_pool(dst) && !self.local.contains(&dst) {
                continue;
            }
            if crate::proxy::tun::ipstack::is_tcp_packet(packet) {
                if inject.send(packet.to_vec()).await.is_err() {
                    return Ok(());
                }
            } else {
                match inject.try_send(packet.to_vec()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(_) => return Ok(()),
                }
            }
        }
    }

    pub async fn close(&self) {
        let tunnels: Vec<Arc<ServerTunnel>> = {
            let mut state = self.state.write().unwrap();
            if state.closed {
                return;
            }
            state.closed = true;
            let mut seen = HashSet::new();
            state
                .tunnels
                .values()
                .filter(|t| seen.insert(Arc::as_ptr(t) as usize))
                .cloned()
                .collect()
        };
        for tunnel in tunnels {
            tunnel.conn.close().await;
        }
        let listener = self.listener.lock().unwrap().take();
        if let Some(listener) = listener {
            listener.close().await;
        }
        *self.stack.lock().unwrap() = None;
        *self.inject.lock().unwrap() = None;
    }

    pub fn add_user(&self, user: MemoryUser) -> Result<Arc<MemoryUser>> {
        self.validator.add(user)
    }

    pub fn remove_user(&self, email: &str) -> Result<()> {
        let user = self.validator.del_by_email(email)?;
        let conns: Vec<Arc<ServerConn>> = {
            let state = self.state.read().unwrap();
            let mut seen = HashSet::new();
            state
                .tunnels
                .values()
                .filter(|t| Arc::ptr_eq(&t.user, &user))
                .filter(|t| seen.insert(Arc::as_ptr(&t.conn) as usize))
                .map(|t| t.conn.clone())
                .collect()
        };
        for conn in conns {
            tokio::spawn(async move { conn.close().await });
        }
        Ok(())
    }
}

fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// Go `packetDestination`.
pub fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(
            [packet[16], packet[17], packet[18], packet[19]].into(),
        )),
        6 if packet.len() >= 40 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(bytes.into()))
        }
        _ => None,
    }
}

/// Go `fullRoutes`.
pub fn full_routes(addrs: &[IpAddr]) -> Vec<connectip::capsule::IpRoute> {
    let mut routes = Vec::new();
    if addrs.iter().any(|a| a.is_ipv4()) {
        routes.push(connectip::capsule::IpRoute {
            start_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        });
    }
    if addrs.iter().any(|a| a.is_ipv6()) {
        routes.push(connectip::capsule::IpRoute {
            start_ip: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6([0xffff; 8].into()),
            ip_protocol: 0,
        });
    }
    routes
}

/// Go `serveAddressRequests`.
async fn serve_address_requests(ip_conn: Arc<connectip::conn::Conn>, addrs: Vec<IpAddr>) {
    loop {
        let Ok(request) = ip_conn.receive_address_request().await else {
            return;
        };
        let requested = request.prefixes().to_vec();
        let mut used: HashSet<IpAddr> = HashSet::new();
        let mut assigned: Vec<Option<Prefix>> = Vec::new();
        for prefix in &requested {
            let mut found = None;
            for addr in &addrs {
                if addr.is_ipv4() == prefix.addr().is_ipv4() && !used.contains(addr) {
                    used.insert(*addr);
                    found = Some(Prefix::new(*addr, if addr.is_ipv4() { 32 } else { 128 }));
                    break;
                }
            }
            assigned.push(found);
        }
        let additional: Vec<Prefix> = addrs
            .iter()
            .filter(|addr| !used.contains(addr))
            .map(|addr| Prefix::new(*addr, if addr.is_ipv4() { 32 } else { 128 }))
            .collect();
        if request.respond(&assigned, &additional).await.is_err() {
            return;
        }
    }
}

/// Go `Request.BasicAuth`.
pub fn basic_auth(header: Option<&str>) -> (String, String) {
    let Some(header) = header else {
        return (String::new(), String::new());
    };
    let Some(encoded) = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))
    else {
        return (String::new(), String::new());
    };
    let Ok(decoded) =
        crate::common::base64::engine::general_purpose::STANDARD.decode(encoded.trim())
    else {
        return (String::new(), String::new());
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (String::new(), String::new());
    };
    match text.split_once(':') {
        Some((name, pass)) => (name.to_owned(), pass.to_owned()),
        None => (String::new(), String::new()),
    }
}

impl UserManager for Server {
    fn add_user(&self, user: crate::common::protocol::user_pb::User) -> Result<()> {
        let account = user
            .account
            .as_ref()
            .ok_or_else(|| Error::Message("not a MASQUE account".into()))?;
        let account: super::config_pb::Account = prost::Message::decode(account.value.as_slice())
            .map_err(|e| Error::Message(e.to_string()))?;
        self.validator.add(MemoryUser {
            email: user.email,
            level: user.level,
            account: MemoryAccount::from_proto(&account),
        })?;
        Ok(())
    }
    fn remove_user(&self, email: &str) -> Result<()> {
        Server::remove_user(self, email)
    }
    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.validator
            .get_by_email(email)
            .map(|user| user_to_pb(&user))
    }
    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        self.validator
            .get_all()
            .iter()
            .map(|u| user_to_pb(u))
            .collect()
    }
    fn get_users_count(&self) -> usize {
        self.validator.count() as usize
    }
}

fn user_to_pb(user: &MemoryUser) -> crate::common::protocol::user_pb::User {
    use prost::Message;
    crate::common::protocol::user_pb::User {
        level: user.level,
        email: user.email.clone(),
        account: Some(crate::common::serial::TypedMessage {
            r#type: "xray.proxy.masque.Account".into(),
            value: user.account.to_proto().encode_to_vec(),
        }),
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }
    fn supports_stream(&self) -> bool {
        false
    }
    fn masque_server(&self) -> Option<Arc<Server>> {
        // Server is always held in Arc by infra/conf; the listener
        // infrastructure receives it through this hook. We cannot
        // fabricate an Arc from &self, so conf registers the Arc
        // via `register_arc` below.
        self.self_arc.lock().unwrap().clone()
    }
    async fn close(&self) -> Result<()> {
        Server::close(self).await;
        Ok(())
    }
    fn shutdown(&self) {
        let tunnels: Vec<Arc<ServerTunnel>> = {
            let mut state = self.state.write().unwrap();
            state.closed = true;
            state.tunnels.values().cloned().collect()
        };
        for tunnel in tunnels {
            tunnel.close();
        }
    }
    async fn handle_connection(
        &self,
        _stream: BoxStream,
        _remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Err(Error::Message("not a MASQUE connection".into()))
    }
}
