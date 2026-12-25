//! MASQUE outbound client, mirroring Go `proxy/masque/client.go`:
//! xmux-pooled CONNECT-IP tunnels, each with a user-space IP stack
//! (Go: gVisor netstack via `wireguard.CreateNetTUN`; here the
//! project ipstack extended with active-open) that dials TCP/UDP
//! to the target, resolving domains through the remote DNS servers
//! inside the tunnel.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use super::config_pb::ClientConfig;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxPacketConn, BoxStream, Destination, Network};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::proxy::tun::ipstack::{IpStack, IpStackConfig, PacketDeviceHandle};
use crate::transport::internet::masque::config_pb::RangeConfig;
use crate::transport::internet::masque::{Conn, DialSettings, MIN_PACKET_SIZE, dial};

const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_REMOTE_DNS: [&str; 4] = [
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
];

fn range_rand(range: &Option<RangeConfig>) -> i32 {
    let Some(range) = range else { return 0 };
    if range.to <= range.from {
        return range.from;
    }
    let span = (range.to - range.from + 1) as u32;
    range.from + (rand::random::<u32>() % span) as i32
}

/// One established tunnel + its user-space stack (Go `tunnel`).
pub struct Tunnel {
    conn: Option<Arc<Conn>>,
    stack: Option<IpStack>,
    local: Vec<IpAddr>,
    remote_dns: Vec<IpAddr>,
    closed: AtomicBool,
    err: Option<String>,
    on_close: Mutex<Option<Box<dyn Fn(&Arc<Tunnel>) + Send + Sync>>>,
    self_ref: Mutex<Option<std::sync::Weak<Tunnel>>>,
    next_port: std::sync::atomic::AtomicU32,
}

impl Tunnel {
    fn failed(err: String) -> Arc<Self> {
        let tunnel = Arc::new(Self {
            conn: None,
            stack: None,
            local: Vec::new(),
            remote_dns: Vec::new(),
            closed: AtomicBool::new(true),
            err: Some(err),
            on_close: Mutex::new(None),
            self_ref: Mutex::new(None),
            next_port: Default::default(),
        });
        *tunnel.self_ref.lock().unwrap() = Some(Arc::downgrade(&tunnel));
        tunnel
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn error(&self) -> Option<&str> {
        self.err.as_deref()
    }

    pub fn local_addrs(&self) -> &[IpAddr] {
        &self.local
    }

    fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(conn) = &self.conn {
            let conn = conn.clone();
            tokio::spawn(async move { conn.close().await });
        }
        if let Some(on_close) = self.on_close.lock().unwrap().take() {
            on_close(self);
        }
    }

    fn alloc_port(&self) -> u16 {
        // Ephemeral range; collisions surface as AddrInUse from the
        // stack and the caller retries with the next port.
        let base = 49152u32;
        let offset = self.next_port.fetch_add(1, Ordering::SeqCst) % (65535 - base);
        (base + offset) as u16
    }

    fn local_for(&self, remote: IpAddr) -> Option<IpAddr> {
        self.local
            .iter()
            .copied()
            .find(|addr| addr.is_ipv4() == remote.is_ipv4())
    }

    async fn resolve(&self, domain: &str) -> Result<IpAddr> {
        // Go netstack resolver: query the remote DNS servers inside
        // the tunnel. Prefer a family we have an address for.
        let mut last_err = Error::Message(format!("no such host {domain}"));
        for dns in &self.remote_dns {
            let Some(local) = self.local_for(*dns) else {
                continue;
            };
            for qtype in [1u16, 28] {
                if qtype == 28 && self.local.iter().all(|a| a.is_ipv4()) {
                    continue;
                }
                match self.query_dns(local, *dns, domain, qtype).await {
                    Ok(Some(ip)) if self.local_for(ip).is_some() => return Ok(ip),
                    Ok(_) => {}
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    }

    async fn query_dns(
        &self,
        local: IpAddr,
        dns: IpAddr,
        domain: &str,
        qtype: u16,
    ) -> Result<Option<IpAddr>> {
        let stack = self.stack.as_ref().ok_or(Error::Closed)?;
        let query = crate::app::dns::nameserver::build_dns_query_typed(domain, qtype);
        if query.is_empty() {
            return Err(Error::Message(format!("invalid domain {domain}")));
        }
        let udp = stack
            .dial_udp(
                SocketAddr::new(local, self.alloc_port()),
                SocketAddr::new(dns, 53),
            )
            .await?;
        let packet = udp.into_packet_conn();
        packet.send(&query).await?;
        let response = tokio::time::timeout(Duration::from_secs(5), packet.recv())
            .await
            .map_err(|_| Error::Timeout)??;
        packet.close();
        let ips = crate::app::dns::nameserver::parse_dns_response(&response, domain)?;
        Ok(ips.into_iter().next())
    }

    async fn target_addr(&self, dest: &Destination) -> Result<SocketAddr> {
        let ip = match &dest.address {
            Address::Ipv4(ip) => IpAddr::V4(*ip),
            Address::Ipv6(ip) => IpAddr::V6(*ip),
            Address::Domain(domain) => self.resolve(domain).await?,
        };
        Ok(SocketAddr::new(ip, dest.port))
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxStream> {
        let remote = self.target_addr(dest).await?;
        let local_ip = self.local_for(remote.ip()).ok_or_else(|| {
            Error::Message(format!(
                "no assigned address for {} destination {remote}",
                if remote.is_ipv4() { "IPv4" } else { "IPv6" }
            ))
        })?;
        let stack = self.stack.as_ref().ok_or(Error::Closed)?;
        let mut last_err = None;
        for _ in 0..16 {
            match stack
                .dial_tcp(SocketAddr::new(local_ip, self.alloc_port()), remote)
                .await
            {
                Ok(stream) => return Ok(Box::pin(stream)),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => last_err = Some(e),
                Err(e) => return Err(e.into()),
            }
        }
        Err(last_err.unwrap().into())
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<BoxPacketConn> {
        let remote = self.target_addr(dest).await?;
        let local_ip = self.local_for(remote.ip()).ok_or_else(|| {
            Error::Message(format!(
                "no assigned address for {} destination {remote}",
                if remote.is_ipv4() { "IPv4" } else { "IPv6" }
            ))
        })?;
        let stack = self.stack.as_ref().ok_or(Error::Closed)?;
        let mut last_err = None;
        for _ in 0..16 {
            match stack
                .dial_udp(SocketAddr::new(local_ip, self.alloc_port()), remote)
                .await
            {
                Ok(stream) => return Ok(stream.into_packet_conn()),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => last_err = Some(e),
                Err(e) => return Err(e.into()),
            }
        }
        Err(last_err.unwrap().into())
    }
}

/// Go `splithttp.XmuxClient` slice used by the MASQUE client.
struct XmuxClient {
    tunnel: Arc<Tunnel>,
    running: AtomicI32,
    left_usage: Mutex<i32>,
    left_requests: AtomicI32,
    unreusable_at: Option<Instant>,
    not_used: AtomicBool,
}

impl XmuxClient {
    fn maybe_close(&self) {
        if self.not_used.load(Ordering::SeqCst) && self.running.load(Ordering::SeqCst) <= 0 {
            self.tunnel.close();
        }
    }
    fn done_running(&self) {
        self.running.fetch_sub(1, Ordering::SeqCst);
        self.maybe_close();
    }
}

/// MASQUE outbound handler (Go `Client`).
pub struct Client {
    tag: String,
    server: Destination,
    remote_dns: Vec<IpAddr>,
    settings: DialSettings,
    concurrency: i32,
    connections: i32,
    state: Mutex<ClientState>,
    tunnels: Mutex<Option<HashSet<usize>>>,
    closed: AtomicBool,
}

struct ClientState {
    clients: Vec<Arc<XmuxClient>>,
    last_err: Option<(String, Instant)>,
}

impl Client {
    /// Go `NewClient`. `settings` carries the transport config and
    /// TLS; the caller (infra/conf) enforces Go's checks order:
    /// masque transport present, then TLS present.
    pub fn new(tag: &str, config: ClientConfig, settings: DialSettings) -> Result<Self> {
        let server = config
            .server
            .ok_or_else(|| Error::Message("no target server found".into()))?;
        use crate::core::wire::common::net::ip_or_domain::Address as WireAddress;
        let address = match server.address.as_ref().and_then(|a| a.address.as_ref()) {
            Some(WireAddress::Domain(host)) if !host.is_empty() => {
                Some(Address::Domain(host.clone()))
            }
            Some(WireAddress::Ip(bytes)) => {
                crate::common::net::address::ip_address_from_bytes(bytes)
            }
            _ => None,
        }
        .ok_or_else(|| Error::Message("failed to get server spec".into()))?;
        let server = Destination {
            address,
            port: server.port as u16,
            network: Network::Tcp,
        };
        let dns = if config.remote_dns.is_empty() {
            DEFAULT_REMOTE_DNS.iter().map(|s| s.to_string()).collect()
        } else {
            config.remote_dns
        };
        let mut remote_dns = Vec::new();
        for s in &dns {
            remote_dns.push(
                s.parse::<IpAddr>()
                    .map_err(|e| Error::Message(format!("invalid remote DNS server {s} > {e}")))?,
            );
        }
        let xmux = settings.config.xmux.clone().unwrap_or_default();
        Ok(Self {
            tag: tag.to_owned(),
            server,
            remote_dns,
            concurrency: range_rand(&xmux.max_concurrency),
            connections: range_rand(&xmux.max_connections),
            settings,
            state: Mutex::new(ClientState {
                clients: Vec::new(),
                last_err: None,
            }),
            tunnels: Mutex::new(Some(HashSet::new())),
            closed: AtomicBool::new(false),
        })
    }

    async fn establish(&self) -> Result<Arc<Tunnel>> {
        // Go #7705: retry transient dial errors, exponential backoff
        // 5 attempts from 100ms, bounded by the establish timeout.
        let conn = tokio::time::timeout(ESTABLISH_TIMEOUT, async {
            let mut attempt = 0u32;
            loop {
                match dial(&self.server, &self.settings).await {
                    Ok(conn) => return Ok(conn),
                    Err(e) => {
                        attempt += 1;
                        if attempt >= 5 || self.closed.load(Ordering::SeqCst) {
                            return Err(e);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(
                            100u64 << (attempt - 1),
                        ))
                        .await;
                    }
                }
            }
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let local = conn.local_addrs().to_vec();
        // Go newTunnel: keep DNS servers reachable from the
        // assigned families; warn and keep all if none match.
        let mut dns: Vec<IpAddr> = self
            .remote_dns
            .iter()
            .copied()
            .filter(|addr| local.iter().any(|l| l.is_ipv4() == addr.is_ipv4()))
            .collect();
        if dns.is_empty() {
            crate::common::errors::log_warning_fmt(format_args!(
                "MASQUE: no remote DNS server is reachable from the assigned addresses [{}], domain names will fail to resolve",
                local
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            dns = self.remote_dns.clone();
        }
        let mut stack_config = IpStackConfig::default();
        stack_config.mtu_unchecked(MIN_PACKET_SIZE as u16);
        stack_config.accept_enabled = false;
        let (stack, handle) = IpStack::new_packet_device(stack_config);
        let tunnel = Arc::new(Tunnel {
            conn: Some(conn.clone()),
            stack: Some(stack),
            local,
            remote_dns: dns,
            closed: AtomicBool::new(false),
            err: None,
            on_close: Mutex::new(None),
            self_ref: Mutex::new(None),
            next_port: Default::default(),
        });
        *tunnel.self_ref.lock().unwrap() = Some(Arc::downgrade(&tunnel));
        spawn_tunnel_pumps(tunnel.clone(), conn, handle);
        crate::common::errors::log_info_fmt(format_args!(
            "MASQUE: tunnel established from [{}]",
            tunnel
                .local
                .iter()
                .map(|addr| addr.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
        Ok(tunnel)
    }

    fn register_tunnel(&self, tunnel: &Arc<Tunnel>) -> bool {
        let mut tunnels = self.tunnels.lock().unwrap();
        match &mut *tunnels {
            Some(set) => {
                set.insert(Arc::as_ptr(tunnel) as usize);
                true
            }
            None => false,
        }
    }

    #[allow(dead_code)]
    fn remove_tunnel(&self, tunnel: &Arc<Tunnel>) {
        if let Some(set) = &mut *self.tunnels.lock().unwrap() {
            set.remove(&(Arc::as_ptr(tunnel) as usize));
        }
    }

    /// Go `getXmuxClient`: prune dead/exhausted, create when empty
    /// or under maxConnections / over maxConcurrency, else pick
    /// randomly among usable. Returns None when creation is needed
    /// (or, with create=false, when nothing usable exists).
    fn select_client(&self, state: &mut ClientState, create: bool) -> Option<Arc<XmuxClient>> {
        state.clients.retain(|client| {
            let dead = client.tunnel.is_closed()
                || *client.left_usage.lock().unwrap() == 0
                || client.left_requests.load(Ordering::SeqCst) <= 0
                || client.unreusable_at.is_some_and(|at| Instant::now() > at);
            if dead {
                client.not_used.store(true, Ordering::SeqCst);
                client.maybe_close();
            }
            !dead
        });
        if state.clients.is_empty() {
            return None;
        }
        if create && self.connections > 0 && (state.clients.len() as i32) < self.connections {
            return None;
        }
        let usable: Vec<Arc<XmuxClient>> = if self.concurrency > 0 {
            state
                .clients
                .iter()
                .filter(|c| c.running.load(Ordering::SeqCst) < self.concurrency)
                .cloned()
                .collect()
        } else {
            state.clients.clone()
        };
        if usable.is_empty() {
            return None;
        }
        let client = usable[rand::random::<u64>() as usize % usable.len()].clone();
        {
            let mut left = client.left_usage.lock().unwrap();
            if *left > 0 {
                *left -= 1;
            }
        }
        Some(client)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let clients = {
            let mut state = self.state.lock().unwrap();
            std::mem::take(&mut state.clients)
        };
        *self.tunnels.lock().unwrap() = None;
        for client in clients {
            client.not_used.store(true, Ordering::SeqCst);
            client.tunnel.close();
        }
    }
}

/// Go `readFromTunnel` / `writeToTunnel` pumps between the
/// CONNECT-IP conn and the user-space stack device.
fn spawn_tunnel_pumps(tunnel: Arc<Tunnel>, conn: Arc<Conn>, handle: PacketDeviceHandle) {
    let PacketDeviceHandle {
        inject,
        mut packets,
    } = handle;
    let inject_icmp = inject.clone();
    {
        let tunnel = tunnel.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match conn.read_packet(&mut buf).await {
                    Ok(n) => {
                        if crate::proxy::tun::ipstack::is_tcp_packet(&buf[..n]) {
                            if inject.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        } else {
                            match inject.try_send(buf[..n].to_vec()) {
                                Ok(()) => {}
                                // Full stack queue: drop UDP packet.
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    Err(e) => {
                        crate::common::errors::log_info_inner(e, "MASQUE: tunnel closed");
                        break;
                    }
                }
            }
            tunnel.close();
        });
    }
    tokio::spawn(async move {
        while let Some(mut packet) = packets.recv().await {
            match conn.write_packet_icmp(&mut packet).await {
                Ok(Some(icmp)) => {
                    // Packet too big: feed ICMP back into the stack
                    // (Go writeToTunnel).
                    tokio::spawn({
                        let inject = inject_icmp.clone();
                        async move {
                            let _ = inject.try_send(icmp);
                        }
                    });
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
        tunnel.close();
    });
}

#[async_trait]
impl OutboundHandler for Client {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn close(&self) -> Result<()> {
        Client::close(self);
        Ok(())
    }

    fn shutdown(&self) {
        Client::close(self);
    }

    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        self.connect_inner(session).await
    }

    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        _inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<crate::features::outbound::DispatchConnection> {
        let stream = self.connect_inner(session).await?;
        let mut stream = stream;
        tokio::io::AsyncWriteExt::write_all(&mut stream, initial).await?;
        Ok(crate::features::outbound::DispatchConnection {
            stream,
            policy_level: None,
            splice: false,
        })
    }

    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        let client = self.get_tunnel().await?;
        let result = client.tunnel.dial_udp(&session.destination).await;
        client.done_running();
        result.map_err(|e| Error::Message(format!("failed to establish CONNECT-IP tunnel > {e}")))
    }
}

impl Client {
    async fn connect_inner(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network == Network::Udp {
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        if session.destination.port == 0 && session.destination.address.is_domain() {
            return Err(Error::Message("target not specified".into()));
        }
        let client = self.get_tunnel().await?;
        let result = client.tunnel.dial_tcp(&session.destination).await;
        client.done_running();
        result.map_err(|e| Error::Message(format!("failed to create TCP connection > {e}")))
    }

    /// Go `getTunnel` + `newXmuxConn`: xmux selection with the
    /// retry-interval error cache and healthy-tunnel fallback.
    async fn get_tunnel(&self) -> Result<Arc<XmuxClient>> {
        enum Action {
            Use(Arc<XmuxClient>),
            Create,
            Fail(String),
        }
        loop {
            let action = {
                let mut state = self.state.lock().unwrap();
                if self.closed.load(Ordering::SeqCst) {
                    return Err(Error::Message("closed".into()));
                }
                let recent_err = state
                    .last_err
                    .as_ref()
                    .filter(|(_, at)| at.elapsed() < RETRY_INTERVAL)
                    .map(|(err, _)| err.clone());
                match self.select_client(&mut state, recent_err.is_none()) {
                    Some(client) => Action::Use(client),
                    None => match recent_err {
                        Some(err) => Action::Fail(err),
                        None => Action::Create,
                    },
                }
            };
            match action {
                Action::Use(client) => {
                    client.running.fetch_add(1, Ordering::SeqCst);
                    return Ok(client);
                }
                Action::Fail(err) => {
                    return Err(Error::Message(format!(
                        "failed to establish CONNECT-IP tunnel > {err}"
                    )));
                }
                Action::Create => {
                    let tunnel = match self.establish().await {
                        Ok(tunnel) => {
                            self.state.lock().unwrap().last_err = None;
                            if !self.register_tunnel(&tunnel) {
                                tunnel.close();
                                Tunnel::failed("closed".into())
                            } else {
                                tunnel
                            }
                        }
                        Err(e) => {
                            let message = e.to_string();
                            self.state.lock().unwrap().last_err =
                                Some((message.clone(), Instant::now()));
                            Tunnel::failed(message)
                        }
                    };
                    let xmux = self.settings.config.xmux.clone().unwrap_or_default();
                    let left_usage = match range_rand(&xmux.c_max_reuse_times) {
                        x if x > 0 => x - 1,
                        _ => -1,
                    };
                    let left_requests = match range_rand(&xmux.h_max_request_times) {
                        x if x > 0 => x,
                        _ => i32::MAX,
                    };
                    let unreusable_at = match range_rand(&xmux.h_max_reusable_secs) {
                        x if x > 0 => Some(Instant::now() + Duration::from_secs(x as u64)),
                        _ => None,
                    };
                    let client = Arc::new(XmuxClient {
                        tunnel: tunnel.clone(),
                        running: AtomicI32::new(0),
                        left_usage: Mutex::new(left_usage),
                        left_requests: AtomicI32::new(left_requests),
                        unreusable_at,
                        not_used: AtomicBool::new(false),
                    });
                    self.state.lock().unwrap().clients.push(client.clone());
                    if let Some(err) = tunnel.error() {
                        let existing = {
                            let mut state = self.state.lock().unwrap();
                            self.select_client(&mut state, false)
                        };
                        match existing {
                            Some(existing) => {
                                existing.running.fetch_add(1, Ordering::SeqCst);
                                return Ok(existing);
                            }
                            None => {
                                return Err(Error::Message(format!(
                                    "failed to establish CONNECT-IP tunnel > {err}"
                                )));
                            }
                        }
                    }
                    client.running.fetch_add(1, Ordering::SeqCst);
                    return Ok(client);
                }
            }
        }
    }
}
