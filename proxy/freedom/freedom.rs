use super::firewall::{DefaultRule, Firewall, blocking_rule, default_rule};
use async_trait::async_trait;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::lookup_host;

pub fn generate_random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rng().fill_bytes(&mut buf);
    buf
}

use crate::common::errors::Result;
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::transport::internet::TcpDialer;

/// Bind a UDP socket for `address`, applying the registered
/// dialer controllers first (Go dials freedom UDP through
/// `internet.DialSystem`; the TUN outbound-interface controller
/// must bind it to the physical interface or it loops into TUN).
fn bind_udp_socket(address: std::net::SocketAddr) -> Result<tokio::net::UdpSocket> {
    let socket = socket2::Socket::new(
        if address.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    crate::transport::internet::system_dialer::apply_dialer_controllers(
        &socket,
        if address.is_ipv4() { "udp4" } else { "udp6" },
        address,
    )?;
    // Go freedom UDP dials through DialSystem: bind the
    // sendThrough gateway when one is installed.
    let bind = crate::transport::internet::system_dialer::gateway_bind_addr(address);
    let _ = socket.set_recv_buffer_size(1024 * 1024);
    socket.bind(&bind.into())?;
    socket.set_nonblocking(true)?;
    Ok(tokio::net::UdpSocket::from_std(socket.into())?)
}

pub(crate) fn use_splice() -> bool {
    use crate::common::platform::{EnvFlag, USE_FREEDOM_SPLICE, register_env_reload};
    use std::sync::{
        Once,
        atomic::{AtomicBool, Ordering},
    };
    static INIT: Once = Once::new();
    static ENABLED: AtomicBool = AtomicBool::new(false);
    INIT.call_once(|| {
        register_env_reload(|| {
            let flag = EnvFlag::new(USE_FREEDOM_SPLICE).get_value_str("NOT_DEFINED_AT_ALL");
            ENABLED.store(
                matches!(flag.as_str(), "auto" | "enable" | "NOT_DEFINED_AT_ALL"),
                Ordering::Relaxed,
            );
            Ok(())
        })
    });
    cfg!(any(target_os = "linux", target_os = "android")) && ENABLED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    UseIP,
    UseIPv4,
    UseIPv6,
}

impl DomainStrategy {
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "useip" | "use_ip" => DomainStrategy::UseIP,
            "useipv4" | "use_ipv4" | "useip4" => DomainStrategy::UseIPv4,
            "useipv6" | "use_ipv6" | "useip6" => DomainStrategy::UseIPv6,
            _ => DomainStrategy::AsIs,
        }
    }
}

/// Go `freedom.Noise` runtime form: a fixed packet, or a random
/// packet of length in [length_min, length_max] when packet is
/// empty, sent before the first UDP datagram (except DNS).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseConfig {
    #[serde(default)]
    pub length_min: u64,
    #[serde(default)]
    pub length_max: u64,
    #[serde(default)]
    pub delay_min: u64,
    #[serde(default)]
    pub delay_max: u64,
    #[serde(default)]
    pub packet: Vec<u8>,
    #[serde(default)]
    pub apply_to: String,
}

impl From<&crate::core::wire::proxy::freedom::Noise> for NoiseConfig {
    fn from(noise: &crate::core::wire::proxy::freedom::Noise) -> Self {
        Self {
            length_min: noise.length_min,
            length_max: noise.length_max,
            delay_min: noise.delay_min,
            delay_max: noise.delay_max,
            packet: noise.packet.clone(),
            apply_to: noise.apply_to.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FreedomConfig {
    #[serde(default)]
    pub domain_strategy: DomainStrategy,
    #[serde(default)]
    pub timeout: u32,
    pub destination_override: Option<Destination>,
    #[serde(default)]
    pub user_level: u32,
    #[serde(default)]
    pub fragment: Option<crate::transport::internet::finalmask::fragment::Config>,
    #[serde(default)]
    pub noises: Vec<NoiseConfig>,
}

pub struct Handler {
    tag: String,
    tls: Option<(crate::transport::internet::TlsClient, String)>,
    pub config: FreedomConfig,
    firewall: Arc<[Firewall]>,
    finalmask: Option<Arc<crate::transport::internet::finalmask::FinalMask>>,
    tcp_header: Option<crate::transport::internet::headers::http::Config>,
    dialer_proxy: String,
    manager:
        std::sync::RwLock<Option<std::sync::Weak<dyn crate::features::outbound::OutboundManager>>>,
}

impl Handler {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            config: FreedomConfig::default(),
            tls: None,
            firewall: Arc::from([]),
            finalmask: None,
            tcp_header: None,
            dialer_proxy: String::new(),
            manager: Default::default(),
        }
    }
    pub fn with_config(tag: impl Into<String>, config: FreedomConfig) -> Self {
        Self {
            tag: tag.into(),
            config,
            tls: None,
            firewall: Arc::from([]),
            finalmask: None,
            tcp_header: None,
            dialer_proxy: String::new(),
            manager: Default::default(),
        }
    }
    pub(crate) fn with_tls(
        mut self,
        tls: Option<(crate::transport::internet::TlsClient, String)>,
    ) -> Self {
        self.tls = tls;
        self
    }
    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.dialer_proxy = tag.into();
        if !self.dialer_proxy.is_empty() {
            self.firewall = Arc::from([]);
        }
        self
    }
    async fn redirect(
        &self,
        session: &SessionContext,
        destination: Destination,
    ) -> Result<(Arc<dyn OutboundHandler>, SessionContext)> {
        use crate::common::errors::Error;
        let manager = self
            .manager
            .read()
            .unwrap()
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| {
                Error::NotFound("there is no outbound manager for dialerProxy".into())
            })?;
        let handler = manager
            .get_handler(&self.dialer_proxy)
            .await
            .ok_or_else(|| {
                Error::NotFound("there is no outbound handler for dialerProxy".into())
            })?;
        if session
            .dialer_proxy_path
            .iter()
            .any(|tag| tag == &self.dialer_proxy)
            || self.dialer_proxy == self.tag
        {
            return Err(Error::Config("dialerProxy cycle".into()));
        }
        let mut next = session.clone();
        next.destination = destination;
        next.original_destination = None;
        next.outbound_tag = Some(self.dialer_proxy.clone());
        next.dialer_proxy_path.push(self.tag.clone());
        Ok((handler, next))
    }
    pub fn with_firewall(
        mut self,
        rules: &[crate::core::wire::proxy::freedom::FirewallConfig],
    ) -> Result<Self> {
        if !self.dialer_proxy.is_empty() {
            return Ok(self);
        }
        self.firewall = rules
            .iter()
            .map(|rule| Firewall::build(rule, None))
            .collect::<Result<Vec<_>>>()?
            .into();
        Ok(self)
    }
    async fn blocked(
        &self,
        destination: &Destination,
        default: Option<DefaultRule>,
    ) -> Option<Firewall> {
        if let Some(rule) = self.firewall.first().filter(|rule| rule.blocks_all()) {
            return Some(rule.clone());
        }
        if self.firewall.is_empty() && default.is_none() {
            return None;
        }
        let network = if destination.network.is_udp() { 3 } else { 2 };
        if destination.address.is_ip() {
            return blocking_rule(
                &self.firewall,
                default,
                network,
                &destination.address,
                destination.port,
            );
        }
        // The baseline checks every system-resolved IP before dialing, even
        // when freedom's own domain strategy is AsIs.
        if let Ok(addresses) = lookup_host(destination.net_addr()).await {
            for address in addresses {
                if let Some(rule) = blocking_rule(
                    &self.firewall,
                    default,
                    network,
                    &address.ip().into(),
                    destination.port,
                ) {
                    return Some(rule);
                }
            }
        }
        None
    }
    pub fn with_strategy(mut self, strategy: DomainStrategy) -> Self {
        self.config.domain_strategy = strategy;
        self
    }
    pub fn with_destination_override(mut self, dest: Destination) -> Self {
        self.config.destination_override = Some(dest);
        self
    }
    pub fn with_fragment(
        mut self,
        fragment: crate::transport::internet::finalmask::fragment::Config,
    ) -> Self {
        self.config.fragment = Some(fragment);
        self
    }
    pub fn with_noises(mut self, noises: Vec<NoiseConfig>) -> Self {
        self.config.noises = noises;
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.finalmask = Some(finalmask);
        self
    }
    pub fn with_tcp_header(
        mut self,
        config: crate::transport::internet::headers::http::Config,
    ) -> Self {
        self.tcp_header = Some(config);
        self
    }
    async fn resolve_destination(&self, dest: &Destination) -> Result<Destination> {
        let Address::Domain(ref domain) = dest.address else {
            return Ok(dest.clone());
        };
        if self.config.domain_strategy == DomainStrategy::AsIs {
            return Ok(dest.clone());
        }
        match lookup_host(format!("{}:{}", domain, dest.port)).await {
            Ok(addrs) => {
                if let Some(sa) = addrs
                    .into_iter()
                    .find(|sa| match self.config.domain_strategy {
                        DomainStrategy::UseIPv4 => sa.is_ipv4(),
                        DomainStrategy::UseIPv6 => sa.is_ipv6(),
                        _ => true,
                    })
                {
                    let mut resolved = dest.clone();
                    resolved.address = Address::from(sa.ip());
                    return Ok(resolved);
                }
            }
            Err(error) => {
                // Go freedom resolve: failed to get IP address for domain
                crate::common::errors::log_info_inner(
                    error,
                    format!("failed to get IP address for domain {domain}"),
                );
            }
        }
        Ok(dest.clone())
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        *self.manager.write().unwrap() = Some(manager);
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        use crate::common::{
            errors::Error,
            net::{ConnectedUdp, Network},
        };
        if session.destination.network != Network::Udp {
            return Err(Error::Config(
                "Packet connector requires a UDP destination".into(),
            ));
        }
        let mut target = self
            .config
            .destination_override
            .clone()
            .unwrap_or_else(|| session.destination.clone());
        target.network = session.destination.network;
        let dest = &target;
        if !self.dialer_proxy.is_empty() {
            let destination = dest.clone();
            let (handler, next) = self.redirect(session, destination).await?;
            return Ok(Arc::new(RedirectedPacket(
                handler.connect_packet(&next).await?,
            )));
        }
        let default = default_rule(session.inbound_name.as_deref());
        if let Some(rule) = self.blocked(dest, default).await {
            return Ok(Arc::new(super::firewall_io::BlackholePacket::new(rule)));
        }
        let dial_dest = self.resolve_destination(dest).await?;
        let addresses = tokio::net::lookup_host(dial_dest.net_addr()).await?;
        let address = addresses
            .into_iter()
            .next()
            .ok_or_else(|| Error::NotFound("No UDP destination address".into()))?;
        if dest.address.is_domain()
            && let Some(rule) = blocking_rule(
                &self.firewall,
                default,
                3,
                &address.ip().into(),
                address.port(),
            )
        {
            return Ok(Arc::new(super::firewall_io::BlackholePacket::new(
                rule.clone(),
            )));
        }
        #[cfg(any(target_os = "windows", target_os = "android"))]
        let socket = {
            let iface = crate::proxy::tun::DEFAULT_OUTBOUND_INTERFACE.read().await;
            crate::proxy::tun::socket_helpers::new_udp_socket(None, iface.as_ref(), Some(address))
                .await?
        };
        #[cfg(not(any(target_os = "windows", target_os = "android")))]
        let socket = bind_udp_socket(address)?;
        let resolved = Destination::udp(Address::from(address.ip()), address.port());
        let mut domains = std::collections::HashMap::new();
        if let Address::Domain(domain) = &dest.address {
            domains.insert(domain.clone(), resolved.address.clone());
        }
        let local_endpoint = socket
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let inner: crate::common::net::BoxPacketConn = match &self.finalmask {
            Some(finalmask) if finalmask.has_udp() => {
                let dial: crate::transport::internet::finalmask::DialUdpFn =
                    Arc::new(|dest| Box::pin(async move { Ok(Arc::new(bind_udp_socket(dest)?)) }));
                let conn = finalmask.dial_udp(address, dial).await?;
                Arc::new(crate::transport::internet::finalmask::MaskPacketAdapter {
                    inner: conn,
                    dest: address,
                })
            }
            _ => Arc::new(ConnectedUdp::with_destination(socket, resolved.clone())),
        };
        crate::common::errors::log_info_fmt(format_args!(
            "connection opened to {}, local endpoint {}, remote endpoint {}",
            dest.go_string(),
            local_endpoint,
            address
        ));
        Ok(std::sync::Arc::new(FreedomPacketConn {
            inner,
            original: dest.clone(),
            resolved,
            config: self.config.clone(),
            domains: tokio::sync::Mutex::new(domains),
            firewall: self.firewall.clone(),
            default,
            first_write: std::sync::atomic::AtomicBool::new(true),
        }))
    }
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        _inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<crate::features::outbound::DispatchConnection> {
        let mut stream = self.connect(session).await?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, initial).await?;
        Ok(crate::features::outbound::DispatchConnection {
            stream,
            policy_level: Some(self.config.user_level),
            splice: self.tls.is_none()
                && self.tcp_header.is_none()
                && self.dialer_proxy.is_empty()
                && matches!(
                    session.inbound_name.as_deref(),
                    Some("socks" | "http" | "dokodemo-door")
                )
                && use_splice(),
        })
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        let mut target = self
            .config
            .destination_override
            .clone()
            .unwrap_or_else(|| session.destination.clone());
        target.network = session.destination.network;
        // Go freedom Process dials under retry.ExponentialBackoff(5, 100)
        // and wraps exhaustion as "failed to open connection to <dest>".
        // A dialerProxy cycle is a config error, not a dial failure:
        // return it directly instead of retrying/wrapping it.
        let mut errs: Vec<String> = Vec::new();
        for attempt in 0..5u64 {
            match self.connect_target(session, &target).await {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    if matches!(&error, crate::common::errors::Error::Config(message) if message.contains("cycle"))
                    {
                        return Err(error);
                    }
                    errs.push(error.to_string());
                    tokio::time::sleep(std::time::Duration::from_millis(attempt * 100)).await;
                }
            }
        }
        errs.dedup();
        Err(
            crate::common::errors::Error::Message("common/retry: all retry attempts failed".into())
                .context(format!("common/retry: [{}]", errs.join(" ")))
                .context(format!(
                    "proxy/freedom: failed to open connection to {}",
                    target.go_string()
                )),
        )
    }
}

impl Handler {
    async fn wrap_tcp(
        &self,
        session: &SessionContext,
        dest: &Destination,
        mut stream: BoxStream,
    ) -> Result<BoxStream> {
        if let Some((client, server)) = &self.tls
            && dest.network == crate::common::net::Network::Tcp
        {
            let address = dest.address.to_string();
            let name = if server.is_empty() {
                address.trim_matches(['[', ']'])
            } else {
                server
            };
            stream = client.connect_raw(name, stream, session).await?;
        }
        if let Some(header) = &self.tcp_header
            && dest.network == crate::common::net::Network::Tcp
        {
            // Go tcp dialer header authenticator inside TLS.
            stream = crate::transport::internet::headers::http::new_authenticator(header.clone())
                .client_stream(stream);
        }
        if let Some(config) = &self.config.fragment {
            // Go: LogDebug(ctx, "FRAGMENT", packetsFrom, packetsTo, ...)
            // serial.Concat joins without spaces.
            crate::common::errors::log_debug_fmt(format_args!(
                "FRAGMENT{}{}{}{}{}{}{}{}",
                config.packets_from,
                config.packets_to,
                config.length_min,
                config.length_max,
                config.delay_min,
                config.delay_max,
                config.max_split_min,
                config.max_split_max
            ));
            stream = Box::pin(
                crate::transport::internet::finalmask::fragment::FragmentConn::new_client(
                    config.clone(),
                    stream,
                ),
            );
        }
        Ok(stream)
    }

    async fn connect_target(
        &self,
        session: &SessionContext,
        dest: &Destination,
    ) -> Result<BoxStream> {
        if !self.dialer_proxy.is_empty() {
            let destination = dest.clone();
            let (handler, next) = self.redirect(session, destination).await?;
            let stream = handler.connect(&next).await?;
            return self.wrap_tcp(session, dest, stream).await;
        }
        let default = default_rule(session.inbound_name.as_deref());
        if let Some(rule) = self.blocked(dest, default).await {
            return Ok(super::firewall_io::blackhole_stream(rule));
        }
        let dial_dest = self.resolve_destination(dest).await?;
        if dial_dest.network == crate::common::net::Network::Udp {
            let stream = crate::transport::internet::dialer::dial_system(&dial_dest, None).await?;
            let local_endpoint = (stream.as_ref().get_ref() as &dyn std::any::Any)
                .downcast_ref::<crate::transport::internet::system_dialer::PacketConnWrapper>()
                .and_then(|wrapper| wrapper.local_addr())
                .map(|addr| addr.to_string())
                .unwrap_or_default();
            crate::common::errors::log_info_fmt(format_args!(
                "connection opened to {}, local endpoint {}, remote endpoint {}",
                dest.go_string(),
                local_endpoint,
                dial_dest.net_addr()
            ));
            Ok(stream)
        } else if let Some(finalmask) = &self.finalmask
            && finalmask.has_tcp()
        {
            // Go freedom dials through FinalMask.DialTCP below TLS.
            let stream = finalmask
                .dial_tcp(&dial_dest, session.source, || TcpDialer::dial(&dial_dest))
                .await?;
            crate::common::errors::log_info_fmt(format_args!(
                "connection opened to {}, local endpoint {}, remote endpoint {}",
                dest.go_string(),
                "",
                dial_dest.net_addr()
            ));
            self.wrap_tcp(session, &dial_dest, stream).await
        } else {
            let (s, peer, local) =
                TcpDialer::dial_for_relay(&dial_dest, self.tls.is_none() && use_splice()).await?;
            if dest.address.is_domain()
                && (!self.firewall.is_empty() || default.is_some())
                && let Some(rule) =
                    blocking_rule(&self.firewall, default, 2, &peer.ip().into(), peer.port())
            {
                drop(s);
                return Ok(super::firewall_io::blackhole_stream(rule.clone()));
            }
            crate::common::errors::log_info_fmt(format_args!(
                "connection opened to {}, local endpoint {}, remote endpoint {}",
                dest.go_string(),
                local.map(|a| a.to_string()).unwrap_or_default(),
                peer
            ));
            self.wrap_tcp(session, &dial_dest, s).await
        }
    }
}

// Like Xray freedom.PacketWriter/PacketReader, one outbound UDP socket carries
// per-packet destinations. Routing selects the outbound once for the ray.
struct FreedomPacketConn {
    inner: crate::common::net::BoxPacketConn,
    original: Destination,
    resolved: Destination,
    config: FreedomConfig,
    firewall: Arc<[Firewall]>,
    default: Option<DefaultRule>,
    domains: tokio::sync::Mutex<std::collections::HashMap<String, Address>>,
    first_write: std::sync::atomic::AtomicBool,
}

impl FreedomPacketConn {
    /// Go `NoisePacketWriter`: before the first UDP write (never
    /// for DNS), send each applicable noise packet to the same
    /// target, sleeping its delay after each one.
    async fn send_noises(&self, target: &Destination) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.config.noises.is_empty()
            || !self.first_write.swap(false, Ordering::SeqCst)
            || target.port == 53
        {
            return Ok(());
        }
        // Go: LogDebug(ctx, "NOISE", h.config.Noises)
        crate::common::errors::log_debug_fmt(format_args!("NOISE{:?}", self.config.noises));
        let is_ipv6 = matches!(&target.address, Address::Ipv6(_));
        for noise in &self.config.noises {
            match noise.apply_to.as_str() {
                "ipv4" if is_ipv6 => continue,
                "ipv6" if !is_ipv6 => continue,
                "ip" | "ipv4" | "ipv6" => {}
                _ => continue,
            }
            let packet = if !noise.packet.is_empty() {
                noise.packet.clone()
            } else {
                let length = if noise.length_max > noise.length_min {
                    use rand::RngExt;
                    rand::rng().random_range(noise.length_min..=noise.length_max)
                } else {
                    noise.length_min
                };
                generate_random_bytes(length as usize)
            };
            self.inner.send_to(&packet, target).await?;
            if noise.delay_min != 0 || noise.delay_max != 0 {
                let delay = if noise.delay_max > noise.delay_min {
                    use rand::RngExt;
                    rand::rng().random_range(noise.delay_min..=noise.delay_max)
                } else {
                    noise.delay_min
                };
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl crate::common::net::PacketConn for FreedomPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_noises(&self.resolved.clone()).await?;
        self.inner.send(payload).await
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }

    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let mut target = self
            .config
            .destination_override
            .as_ref()
            .unwrap_or(destination)
            .clone();
        target.network = destination.network;
        if let Address::Domain(domain) = &target.address {
            let mut domains = self.domains.lock().await;
            if let Some(address) = domains.get(domain) {
                target.address = address.clone();
            } else {
                let resolved = Handler::with_config("udp-resolver", self.config.clone())
                    .resolve_destination(&target)
                    .await?;
                let Ok(mut addresses) = tokio::net::lookup_host(resolved.net_addr()).await else {
                    return Ok(());
                };
                let Some(address) = addresses.next() else {
                    return Ok(());
                };
                let address = Address::from(address.ip());
                domains.insert(domain.clone(), address.clone());
                target.address = address;
            }
        }
        if blocking_rule(
            &self.firewall,
            self.default,
            3,
            &target.address,
            target.port,
        )
        .is_some()
        {
            return Ok(());
        }
        self.send_noises(&target.clone()).await?;
        self.inner.send_to(payload, &target).await
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let (payload, mut source) = loop {
            let (payload, source) = self.inner.recv_from().await?;
            if blocking_rule(
                &self.firewall,
                self.default,
                3,
                &source.address,
                source.port,
            )
            .is_some()
            {
                continue;
            }
            break (payload, source);
        };
        if self.config.destination_override.is_some() {
            // Upstream omits UDP metadata when destination override prevents
            // reconstructing the logical source. The caller uses its request.
            source = Destination::default();
        } else if source.address == self.resolved.address {
            source.address = self.original.address.clone();
        }
        Ok((payload, source))
    }

    fn close(&self) {
        self.inner.close();
    }
}

pub use Handler as Client;
pub use Handler as FreedomClient;

// Go redirect returns a cnc byte connection. Freedom's sequential writer loses
// per-packet target metadata on this path; the selected target remains fixed.
struct RedirectedPacket(crate::common::net::BoxPacketConn);
#[async_trait]
impl crate::common::net::PacketConn for RedirectedPacket {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.0.send(payload).await
    }
    async fn send_to(&self, payload: &[u8], _: &Destination) -> Result<()> {
        self.0.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        self.0.recv().await
    }
    fn close(&self) {
        self.0.close();
    }
}
