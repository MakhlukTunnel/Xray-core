use crate::app::dispatcher::connections::{
    ConnectionGuard, ConnectionRegistry, ConnectionSnapshot, OutboundAccountingSnapshot,
};
use crate::app::dispatcher::sniffer::{SniffResult, Sniffer};
use crate::app::dns::fakedns::FakeDnsHolder;
use crate::common::buf::copy::Shutdown;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::SessionContext;
use crate::common::session::SniffingRequest;
use crate::features::feature::{Feature, TYPE_DISPATCHER};
use crate::features::outbound::{OutboundHandler, OutboundManager};
use crate::features::policy::PolicyManager;
use crate::features::routing::{Dispatcher, DispatcherFeature, RouterFeature};
use crate::features::stats::StatsManagerTrait;
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

#[derive(Clone)]
pub struct DefaultDispatcher {
    outbounds: HashMap<String, Arc<dyn OutboundHandler>>,
    default_outbound_tag: Option<String>,
    outbound_manager: Option<Arc<dyn OutboundManager>>,
    router: Option<Arc<dyn RouterFeature>>,
    policy: Option<Arc<dyn PolicyManager>>,
    stats: Option<Arc<dyn StatsManagerTrait>>,
    fakedns: Option<Arc<FakeDnsHolder>>,
    observatory: Option<Arc<crate::app::observatory::Observatory>>,
    sniffer: Sniffer,
    inbound_local: Option<std::net::SocketAddr>,
    inbound_gateway: Option<std::net::SocketAddr>,
    pub(crate) inbound_counters: crate::app::stats::TrafficCounters,
    /// Shared by every scoped clone of this dispatcher.
    connections: Arc<ConnectionRegistry>,
}

impl DefaultDispatcher {
    pub fn new(
        outbounds: HashMap<String, Arc<dyn OutboundHandler>>,
        router: Arc<dyn RouterFeature>,
    ) -> Self {
        Self {
            outbounds,
            default_outbound_tag: None,
            outbound_manager: None,
            router: Some(router),
            policy: None,
            stats: None,
            fakedns: None,
            observatory: None,
            sniffer: Sniffer::new(None),
            inbound_local: None,
            inbound_gateway: None,
            inbound_counters: Default::default(),
            connections: ConnectionRegistry::new(),
        }
    }
    /// Live/closed connection inventory for embedders
    /// (Android FFI snapshot); relay behavior is unaffected.
    pub fn connection_registry(&self) -> Arc<ConnectionRegistry> {
        self.connections.clone()
    }
    pub fn connection_snapshot(&self) -> ConnectionSnapshot {
        self.connections.snapshot()
    }
    pub fn outbound_accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        self.connections.accounting_snapshot()
    }
    pub fn active_connection_count(&self) -> u64 {
        self.connections.active_count()
    }
    /// Completed plus live payload bytes (uplink, downlink).
    pub fn traffic_totals(&self) -> (u64, u64) {
        self.connections.traffic_totals()
    }
    pub fn close_connection(&self, id: u64) -> bool {
        self.connections.close(id)
    }
    pub fn close_all_connections(&self) -> u64 {
        self.connections.close_all()
    }
    pub fn with_default_outbound(mut self, tag: impl Into<String>) -> Self {
        self.default_outbound_tag = Some(tag.into());
        self
    }
    /// Per-connection metadata shared by protocol callbacks and mux children.
    /// Managers, routing snapshots and counters remain shared through Arc.
    pub fn with_inbound_local(&self, local: std::net::SocketAddr) -> Self {
        let mut scoped = self.clone();
        scoped.inbound_local = Some(local);
        scoped
    }
    pub(crate) fn inbound_local(&self) -> Option<std::net::SocketAddr> {
        self.inbound_local
    }
    pub fn with_inbound_gateway(&self, gateway: std::net::SocketAddr) -> Self {
        let mut scoped = self.clone();
        scoped.inbound_gateway = Some(gateway);
        scoped
    }
    pub(crate) fn inbound_gateway(&self) -> Option<std::net::SocketAddr> {
        self.inbound_gateway
    }
    pub fn with_outbound_manager(mut self, om: Arc<dyn OutboundManager>) -> Self {
        self.outbound_manager = Some(om);
        self
    }
    pub fn with_router(mut self, router: Arc<dyn RouterFeature>) -> Self {
        self.router = Some(router);
        self
    }
    pub fn with_policy(mut self, policy: Arc<dyn PolicyManager>) -> Self {
        self.policy = Some(policy);
        self
    }
    pub fn with_stats(mut self, stats: Arc<dyn StatsManagerTrait>) -> Self {
        self.stats = Some(stats);
        self
    }
    pub(crate) fn system_counters(&self) -> Option<crate::app::stats::SystemCounters> {
        Some(crate::app::stats::SystemCounters::new(
            self.stats.clone()?,
            self.policy.as_ref()?.for_system().stats,
        ))
    }
    pub fn with_fakedns(mut self, fakedns: Arc<FakeDnsHolder>) -> Self {
        self.sniffer = Sniffer::new(Some(fakedns.clone()));
        self.fakedns = Some(fakedns);
        self
    }
    pub fn outbound_manager(&self) -> Option<Arc<dyn OutboundManager>> {
        self.outbound_manager.clone()
    }
    pub fn with_observatory(
        mut self,
        observatory: Option<Arc<crate::app::observatory::Observatory>>,
    ) -> Self {
        self.observatory = observatory;
        self
    }
    pub fn observatory(&self) -> Option<Arc<crate::app::observatory::Observatory>> {
        self.observatory.clone()
    }
    pub fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        match &self.outbound_manager {
            Some(manager) => manager.get_handler_sync(tag),
            None => self.outbounds.get(tag).cloned(),
        }
    }
    /// Adapt a dispatched link to a connection, like cnc.NewConnection over
    /// Dispatcher.Dispatch in Xray-core. Dropping it interrupts the relay.
    pub fn dispatch_link(self: &Arc<Self>, session: SessionContext) -> BoxStream {
        let (connection, link) = tokio::io::duplex(64 * 1024);
        let dispatcher = self.clone();
        let relay = crate::common::ctx::spawn_with_session_id(async move {
            let _ = dispatcher.dispatch(Box::pin(link), session).await;
        });
        let (reader, writer) = tokio::io::split(connection);
        Box::pin(
            crate::common::net::CncConnection::new(reader, writer, None, None)
                .with_on_close(move || relay.abort()),
        )
    }
    // Follow routedDispatch in Xray-core: an explicit missing tag is terminal;
    // only a route miss consults the manager's current default handler.
    async fn select_outbound(
        &self,
        session: &mut SessionContext,
    ) -> Result<Arc<dyn OutboundHandler>> {
        let forced = session
            .forced_outbound_tag
            .take()
            .filter(|tag| !tag.is_empty());
        // Go routedDispatch isPickRoute: 1 forced, 2 rule, 0 default.
        let (selected, pick_route) = if let Some(tag) = forced {
            (Some(tag), 1)
        } else if let Some((tag, rule_tag)) = self
            .router
            .as_ref()
            .and_then(|router| router.pick_outbound_detailed(session))
        {
            session.rule_tag = rule_tag;
            (Some(tag), 2)
        } else {
            (None, 0)
        };
        session.pick_route = pick_route;
        let handler = if let Some(tag) = selected {
            let found = match &self.outbound_manager {
                Some(manager) => manager.get_handler(&tag).await,
                None => self.outbounds.get(&tag).cloned(),
            };
            if found.is_none() {
                if pick_route == 1 {
                    crate::common::errors::log_error_fmt(format_args!(
                        "non existing tag for platform initialized detour: {tag}"
                    ));
                } else {
                    crate::common::errors::log_warning_fmt(format_args!(
                        "non existing outTag: {tag}"
                    ));
                }
            }
            found.ok_or_else(|| Error::NotFound(format!("Outbound handler '{}' not found", tag)))?
        } else {
            match &self.outbound_manager {
                Some(manager) => manager.get_default_handler().await,
                None => self
                    .default_outbound_tag
                    .as_ref()
                    .and_then(|tag| self.outbounds.get(tag))
                    .cloned(),
            }
            .ok_or_else(|| {
                crate::common::errors::log_info("default outbound handler not exist");
                Error::NotFound("Default outbound handler not exist".into())
            })?
        };
        session.outbound_tag = Some(handler.tag().to_owned());
        Ok(handler)
    }
    pub fn r#type(&self) -> &'static str {
        TYPE_DISPATCHER
    }
    pub fn start(&self) -> Result<()> {
        Ok(())
    }
    pub fn close(&self) -> Result<()> {
        if let Some(manager) = &self.outbound_manager {
            manager.shutdown();
        }
        for handler in self.outbounds.values() {
            handler.shutdown();
        }
        Ok(())
    }
    pub async fn connect_packet(
        &self,
        session: SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        self.connect_packet_inner(session, None).await
    }

    /// Select the outbound using the original destination, then connect its
    /// packet path to a different transport endpoint. This is used by
    /// destination-aware services such as UDPGW DNS forwarding: routing sees
    /// the client request while the selected outbound reaches the resolver.
    pub async fn connect_packet_to(
        &self,
        session: SessionContext,
        destination: Destination,
    ) -> Result<crate::common::net::BoxPacketConn> {
        self.connect_packet_inner(session, Some(destination)).await
    }

    async fn connect_packet_inner(
        &self,
        mut session: SessionContext,
        transport_destination: Option<Destination>,
    ) -> Result<crate::common::net::BoxPacketConn> {
        session.local = session.local.or(self.inbound_local);
        if session.destination.network != crate::common::net::Network::Udp {
            return Err(Error::Config("Packet dispatch requires UDP".into()));
        }
        if transport_destination
            .as_ref()
            .is_some_and(|destination| destination.network != crate::common::net::Network::Udp)
        {
            return Err(Error::Config(
                "Packet dispatch destination must be UDP".into(),
            ));
        }
        if let Some(request) = session
            .sniffing_request
            .clone()
            .filter(|request| request.enabled)
            && let Some(ip) = session.destination.address.as_ip()
            && let Some(domain) = self.sniffer.sniff_ip(ip)
        {
            let result = SniffResult {
                protocol: "fakedns".into(),
                domain,
            };
            self.apply_sniff(&mut session, &result, &request, false);
        }
        // Snapshot shows the client's destination, not a
        // transport override (e.g. UDPGW resolver endpoint).
        let guard = self.connections.open(
            &session.inbound_tag,
            &session.destination,
            session.user.as_ref().map(|user| user.email.as_str()),
        );
        // Removing the user (or inbound) via gRPC cancels the
        // guard; interrupt outbound selection/connect too, not
        // just the established relay.
        let cancel = guard.cancel_token();
        let (tag, connection) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = async {
                let handler = self.select_outbound(&mut session).await?;
                let tag = handler.tag().to_owned();
                guard.set_outbound_tag(&tag);
                if let Some(destination) = transport_destination {
                    session.destination = destination;
                }
                let connection = handler.connect_packet(&session).await?;
                Ok::<_, Error>((tag, connection))
            } => result?,
        };
        guard.mark_active();
        let closer_conn = connection.clone();
        guard.set_closer(Arc::new(move || closer_conn.close()));
        let counters = self
            .system_counters()
            .map(|stats| stats.outbound(&tag))
            .unwrap_or_default();
        let (user_uplink, user_downlink, online) = self.user_stats(&session);
        Ok(Arc::new(PacketStats {
            inner: connection,
            uplink: counters.uplink,
            downlink: counters.downlink,
            user_uplink,
            user_downlink,
            _online: online,
            guard,
        }))
    }
    pub(crate) fn packet_timeouts(
        &self,
        session: &SessionContext,
    ) -> crate::features::policy::Timeout {
        let level = session.user.as_ref().map_or(0, |user| user.level);
        self.timeouts_for_level(level)
    }
    pub(crate) fn timeouts_for_level(&self, level: u32) -> crate::features::policy::Timeout {
        self.policy
            .as_ref()
            .map(|policy| policy.for_level(level).timeouts)
            .unwrap_or_default()
    }
    // Per-user traffic counters + online IP, shared by stream and packet
    // dispatch so UDP flows show up in statsonlineiplist too.
    fn user_stats(
        &self,
        session: &SessionContext,
    ) -> (
        Option<Arc<crate::features::stats::Counter>>,
        Option<Arc<crate::features::stats::Counter>>,
        Option<OnlineGuard>,
    ) {
        let (Some(user), Some(policy_mgr), Some(stats_mgr)) =
            (&session.user, &self.policy, &self.stats)
        else {
            return (None, None, None);
        };
        if user.email.is_empty() {
            return (None, None, None);
        }
        let p = policy_mgr.for_level(user.level);
        let up = p
            .stats
            .user_uplink
            .then(|| {
                stats_mgr
                    .get_or_register_counter(&format!("user>>>{}>>>traffic>>>uplink", user.email))
            })
            .and_then(Result::ok);
        let down = p
            .stats
            .user_downlink
            .then(|| {
                stats_mgr
                    .get_or_register_counter(&format!("user>>>{}>>>traffic>>>downlink", user.email))
            })
            .and_then(Result::ok);
        let online = if p.stats.user_online {
            let ip = session
                .source
                .map(|s| Address::ip(s.ip()).to_string())
                .unwrap_or_else(|| "127.0.0.1".into());
            stats_mgr
                .get_or_register_online_map(&format!("user>>>{}>>>online", user.email))
                .ok()
                .map(|map| {
                    map.add_ip(&ip);
                    OnlineGuard(map, ip)
                })
        } else {
            None
        };
        (up, down, online)
    }
    pub fn should_override(
        &self,
        result: &SniffResult,
        request: &SniffingRequest,
        destination: &Destination,
    ) -> bool {
        let domain = &result.domain;
        if domain.is_empty() {
            return false;
        }
        // Go shouldOverride: ExcludeForDomain.MatchAny(lower(domain)),
        // then ExcludeForIP.Match(destination IP).
        if let Some(matcher) = &request.exclude_for_domain
            && matcher.match_any(&domain.to_lowercase())
        {
            return false;
        }
        if let Some(matcher) = &request.exclude_for_ip
            && let Some(ip) = destination.address.as_ip()
            && matcher.matches(ip)
        {
            return false;
        }
        let proto = &result.protocol;
        request.override_destination_for_protocol.iter().any(|p| {
            proto.starts_with(p)
                || p.starts_with(proto)
                || (p == "fakedns"
                    && proto != "bittorrent"
                    && destination
                        .address
                        .as_ip()
                        .is_some_and(|ip| self.sniffer.is_in_fake_ip_pool(&ip)))
        })
    }
    fn apply_sniff(
        &self,
        session: &mut SessionContext,
        res: &SniffResult,
        req: &SniffingRequest,
        log_hit: bool,
    ) {
        session.sniffed_protocol = Some(res.protocol.clone());
        // Go: content.Protocol is always set, but the domain only
        // reaches routing (RouteTarget/Target) when shouldOverride
        // passes; an excluded domain must not leak into routing.
        if self.should_override(res, req, &session.destination) {
            session.sniffed_domain = Some(res.domain.clone());
            if log_hit {
                crate::common::errors::log_info_fmt(format_args!("sniffed domain: {}", res.domain));
            }
            let is_fake_ip = session
                .destination
                .address
                .as_ip()
                .is_some_and(|ip| self.sniffer.is_in_fake_ip_pool(&ip));
            let dst = Destination {
                address: Address::Domain(res.domain.clone()),
                port: session.destination.port,
                network: session.destination.network,
            };
            if req.route_only
                && res.protocol != "fakedns"
                && res.protocol != "fakedns+others"
                && !is_fake_ip
            {
                session.route_target = Some(dst);
            } else {
                session.destination = dst;
            }
        }
    }
    pub async fn dispatch(&self, inbound_stream: BoxStream, session: SessionContext) -> Result<()> {
        self.dispatch_stream(inbound_stream, session, false).await
    }

    /// An accepted native link reports backend failures through its child
    /// completion, separately from admission. A missing selected handler closes
    /// the link normally, following Go's routedDispatch close/interrupt path.
    pub async fn dispatch_accepted(
        &self,
        inbound_stream: BoxStream,
        session: SessionContext,
    ) -> Result<()> {
        self.dispatch_stream(inbound_stream, session, true).await
    }

    async fn dispatch_stream(
        &self,
        stream: BoxStream,
        session: SessionContext,
        native_completion: bool,
    ) -> Result<()> {
        // These servers own a link with its own lifetime before routing. Other
        // TCP servers hand the connection directly to DispatchLink.
        let protocol = session.inbound_name.as_deref();
        if session.destination.network != crate::common::net::Network::Tcp
            || !matches!(protocol, Some("shadowsocks" | "trojan"))
        {
            return self.relay_stream(stream, session, native_completion).await;
        }
        let level = session.user.as_ref().map_or(0, |user| user.level);
        let policy = self
            .policy
            .as_ref()
            .map(|p| p.for_level(level))
            .unwrap_or_default();
        // Internal duplex cap: policy buffer config is unchanged, but a
        // huge per-connection value must not preallocate unbounded RAM.
        let capacity = usize::try_from(policy.buffer.per_connection)
            .unwrap_or(usize::MAX)
            .max(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE)
            .min(64 * 1024);
        let (inbound, outbound) = tokio::io::duplex(capacity);
        let server = relay_inbound(
            stream,
            inbound,
            policy.timeouts,
            protocol == Some("shadowsocks"),
        );
        let dispatch = self.relay_stream(Box::pin(outbound), session, native_completion);
        tokio::pin!(server);
        // Dropping the outbound link signals response EOF. The server still
        // owns its TCP connection until the upload or its own timer finishes.
        tokio::select! {
            biased;
            result = &mut server => result,
            result = dispatch => {
                let finished = server.await;
                result.and(finished)
            }
        }
    }

    async fn relay_stream(
        &self,
        mut inbound_stream: BoxStream,
        mut session: SessionContext,
        native_completion: bool,
    ) -> Result<()> {
        session.local = session.local.or(self.inbound_local);
        // Register before sniffing so a gRPC user/inbound
        // removal during the sniff window still force-closes
        // this connection; the snapshot destination is
        // refreshed after sniffing below.
        let guard = self.connections.open(
            &session.inbound_tag,
            &session.destination,
            session.user.as_ref().map(|user| user.email.as_str()),
        );
        let mut initial_payload = Vec::with_capacity(4096);
        if let Some(sniff_req) = session.sniffing_request.clone()
            && sniff_req.enabled
        {
            if !sniff_req.metadata_only {
                let mut buf = [0u8; 4096];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                for _ in 0..4 {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() || initial_payload.len() >= 32767 {
                        break;
                    }
                    let cap = buf.len().min(32767 - initial_payload.len());
                    match timeout(rem, inbound_stream.read(&mut buf[..cap])).await {
                        Ok(Ok(n)) if n > 0 => {
                            initial_payload.extend_from_slice(&buf[..n]);
                            if session.destination.network == crate::common::net::Network::Tcp {
                                Sniffer::sniff_http_attributes(
                                    &initial_payload,
                                    &mut session.attributes,
                                );
                            }
                            if let Ok(res) = self
                                .sniffer
                                .sniff(&initial_payload, session.destination.network)
                            {
                                self.apply_sniff(&mut session, &res, &sniff_req, true);
                                break;
                            }
                            if !Sniffer::is_incomplete_tls_client_hello(&initial_payload) {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
            if session.sniffed_protocol.is_none()
                && let Some(ip) = session.destination.address.as_ip()
                && let Some(domain) = self.sniffer.sniff_ip(ip)
            {
                let res = SniffResult {
                    protocol: "fakedns".into(),
                    domain,
                };
                self.apply_sniff(&mut session, &res, &sniff_req, false);
            }
        }
        guard.set_destination(&session.destination);
        let source = session.source;
        let src_unknown = || {
            source
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".into())
        };
        let cancel = guard.cancel_token();
        // (is_selection, error): only handler selection's
        // NotFound is a normal native-link completion; a
        // chained backend reporting NotFound stays an error.
        let mut connect = async || -> std::result::Result<
            (String, crate::features::outbound::DispatchConnection),
            (bool, Error),
        > {
            let outbound = self
                .select_outbound(&mut session)
                .await
                .map_err(|error| (true, error))?;
                let outbound_tag = outbound.tag().to_owned();
                guard.set_outbound_tag(&outbound_tag);
                // Go app/dispatcher routedDispatch log lines + access log.
                let pick_route = session.pick_route;
                let access_enabled = crate::common::log::access_log_enabled();
                let destination = if access_enabled
                    || crate::common::log::severity_enabled(crate::common::log::Severity::Info)
                {
                    session.destination.go_string()
                } else {
                    String::new()
                };
                match pick_route {
                    1 => crate::common::errors::log_info_fmt(format_args!(
                        "taking platform initialized detour [{outbound_tag}] for [{destination}]"
                    )),
                    2 => match &session.rule_tag {
                        Some(rule_tag) => crate::common::errors::log_info_fmt(format_args!(
                            "Hit route rule: [{rule_tag}] so taking detour [{outbound_tag}] for [{destination}]"
                        )),
                        None => crate::common::errors::log_info_fmt(format_args!(
                            "taking detour [{outbound_tag}] for [{destination}]"
                        )),
                    },
                    _ => {
                        crate::common::errors::log_info_fmt(format_args!("default route for {destination}"))
                    }
                }
                if access_enabled {
                    // Go: socks/http inbounds set From to a net.Destination
                    // (`tcp:1.2.3.4:1234`); other inbounds use the raw
                    // remote address string.
                    let from = match session.source {
                        Some(source)
                            if matches!(session.inbound_name.as_deref(), Some("socks")) =>
                        {
                            format!(
                                "{}:{source}",
                                match session.destination.network {
                                    crate::common::net::Network::Tcp => "tcp",
                                    crate::common::net::Network::Udp => "udp",
                                }
                            )
                        }
                        Some(source) => source.to_string(),
                        None => src_unknown(),
                    };
                    let detour = if session.inbound_tag.is_empty() {
                        outbound_tag.clone()
                    } else {
                        let arrow = match pick_route {
                            1 => "==>",
                            2 => "->",
                            _ => ">>",
                        };
                        format!("{} {arrow} {outbound_tag}", session.inbound_tag)
                    };
                    crate::common::log::record(&crate::common::log::AccessMessage {
                        from,
                        to: session.access_to.clone().unwrap_or(destination),
                        status: crate::common::log::AccessStatus::Accepted,
                        reason: String::new(),
                        email: session
                            .user
                            .as_ref()
                            .map(|user| user.email.clone())
                            .unwrap_or_default(),
                        detour,
                    });
                }
                let connect = outbound.connect_for_dispatch(
                    &session,
                    &mut inbound_stream,
                    &mut initial_payload,
                );
                let stream = match connect.await {
                    Ok(stream) => stream,
                    Err(e) => {
                        // Go app/proxyman/outbound Handler.Dispatch:
                        // LogInfo(ctx, err) where err is
                        // "failed to process outbound traffic" based on
                        // the proxy error. EOF/closed/canceled causes
                        // are suppressed there.
                        let text = e.to_string();
                        if !matches!(e, Error::Closed)
                            && !text.contains("End of file")
                            && !text.contains("Connection closed")
                        {
                            crate::common::errors::do_log_package(
                                crate::common::log::Severity::Info,
                                "app/proxyman/outbound",
                                None,
                                &format_args!(
                                    "app/proxyman/outbound: failed to process outbound traffic > {text}"
                                ),
                            );
                        }
                        return Err((false, e));
                    }
                };
                Ok((outbound_tag, stream))
            };
        let (outbound_tag, connected) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = connect() => match result {
                Ok(pair) => pair,
                Err((true, Error::NotFound(_))) if native_completion => return Ok(()),
                Err((_, error)) => return Err(error),
            },
        };
        let initial_len = initial_payload.len();
        drop(initial_payload);
        guard.mark_active();
        if initial_len > 0 {
            guard.add_uplink(initial_len as u64);
        }
        let mut outbound_stream = connected.stream;
        let level = connected
            .policy_level
            .unwrap_or_else(|| session.user.as_ref().map_or(0, |user| user.level));
        let timeouts = self.timeouts_for_level(level);
        let (uplink_counter, downlink_counter, _online) = self.user_stats(&session);
        if initial_len > 0
            && let Some(c) = &uplink_counter
        {
            c.add(initial_len as i64);
        }
        let outbound = self
            .system_counters()
            .map(|stats| stats.outbound(&outbound_tag))
            .unwrap_or_default();
        if initial_len > 0
            && let Some(up) = &outbound.uplink
        {
            up.add(initial_len as i64);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let download = if connected.splice {
            crate::proxy::proxy::raw_copy::Download::new(&outbound_stream, &inbound_stream)
        } else {
            None
        };
        let relay = copy_bidirectional_with_timeout(
            &mut inbound_stream,
            &mut outbound_stream,
            timeouts,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            download,
            outbound.uplink,
            outbound.downlink,
            uplink_counter,
            downlink_counter,
            Some(guard.uplink_counter()),
            Some(guard.downlink_counter()),
            if native_completion {
                Shutdown::OnSuccess
            } else if session.inbound_name.as_deref() == Some("socks") {
                Shutdown::OnDrop
            } else {
                Shutdown::Always
            },
        );
        let cancel = guard.cancel_token();
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "connection closed by host",
            )),
            result = relay => result,
        };
        if native_completion {
            result.map(|_| ()).map_err(Error::Io)
        } else {
            Ok(())
        }
    }
}
// Dropping the relay on inbound timeout must also unregister its online IP.
struct OnlineGuard(Arc<dyn crate::features::stats::OnlineMap>, String);
impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.0.remove_ip(&self.1);
    }
}

struct StopTimer(Arc<crate::common::signal::ActivityTimer>);
impl Drop for StopTimer {
    fn drop(&mut self) {
        self.0.finish();
    }
}

async fn relay_inbound(
    stream: BoxStream,
    link: tokio::io::DuplexStream,
    timeouts: crate::features::policy::Timeout,
    shadowsocks: bool,
) -> Result<()> {
    use crate::common::buf::copy::copy_one_way_with_shutdown;
    let (source, target) = tokio::io::split(stream);
    let (response, request) = tokio::io::split(link);
    let expired = tokio_util::sync::CancellationToken::new();
    let cancel = expired.clone();
    let timer = crate::common::signal::cancel_after_inactivity(
        move || cancel.cancel(),
        timeouts.connection_idle,
    );
    let _guard = StopTimer(timer.clone());
    let upload = async {
        let result = copy_one_way_with_shutdown(
            source,
            request,
            None,
            |_| timer.update(),
            Shutdown::OnSuccess,
        )
        .await;
        timer.set_timeout(timeouts.downlink_only);
        result
    };
    let download = async {
        // Shadowsocks writes the buffered response before starting buf.Copy.
        let mut first = shadowsocks;
        let result = copy_one_way_with_shutdown(
            response,
            target,
            None,
            |_| {
                if !std::mem::take(&mut first) {
                    timer.update();
                }
            },
            Shutdown::OnDrop,
        )
        .await;
        timer.set_timeout(timeouts.uplink_only);
        if shadowsocks && matches!(result, Ok(0)) {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        result
    };
    tokio::select! {
        biased;
        _ = expired.cancelled() => Err(Error::Timeout),
        result = async { tokio::try_join!(upload, download) } => result.map(|_| ()).map_err(Error::Io),
    }
}

struct PacketStats {
    inner: crate::common::net::BoxPacketConn,
    uplink: Option<Arc<crate::features::stats::Counter>>,
    downlink: Option<Arc<crate::features::stats::Counter>>,
    user_uplink: Option<Arc<crate::features::stats::Counter>>,
    user_downlink: Option<Arc<crate::features::stats::Counter>>,
    _online: Option<OnlineGuard>,
    guard: ConnectionGuard,
}

#[async_trait]
impl crate::common::net::PacketConn for PacketStats {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let cancel = self.guard.cancel_token();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = self.inner.send(payload) => result?,
        }
        if let Some(counter) = &self.uplink {
            counter.add(payload.len() as i64);
        }
        if let Some(counter) = &self.user_uplink {
            counter.add(payload.len() as i64);
        }
        self.guard.add_uplink(payload.len() as u64);
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        let cancel = self.guard.cancel_token();
        let payload = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = self.inner.recv() => result?,
        };
        if let Some(counter) = &self.downlink {
            counter.add(payload.len() as i64);
        }
        if let Some(counter) = &self.user_downlink {
            counter.add(payload.len() as i64);
        }
        self.guard.add_downlink(payload.len() as u64);
        Ok(payload)
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let cancel = self.guard.cancel_token();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = self.inner.send_to(payload, destination) => result?,
        }
        if let Some(counter) = &self.uplink {
            counter.add(payload.len() as i64);
        }
        if let Some(counter) = &self.user_uplink {
            counter.add(payload.len() as i64);
        }
        self.guard.add_uplink(payload.len() as u64);
        Ok(())
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let cancel = self.guard.cancel_token();
        let (payload, source) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            result = self.inner.recv_from() => result?,
        };
        if let Some(counter) = &self.downlink {
            counter.add(payload.len() as i64);
        }
        if let Some(counter) = &self.user_downlink {
            counter.add(payload.len() as i64);
        }
        self.guard.add_downlink(payload.len() as u64);
        Ok((payload, source))
    }
    fn close(&self) {
        self.inner.close();
        self.guard.finish();
    }
}

impl Feature for DefaultDispatcher {
    fn feature_type(&self) -> &'static str {
        TYPE_DISPATCHER
    }
}

#[async_trait]
impl Dispatcher for DefaultDispatcher {
    async fn dispatch(&self, session: SessionContext, stream: BoxStream) -> Result<()> {
        self.dispatch(stream, session).await
    }
}

#[async_trait]
impl DispatcherFeature for DefaultDispatcher {
    async fn dispatch(&self, inbound_stream: BoxStream, session: SessionContext) -> Result<()> {
        self.dispatch(inbound_stream, session).await
    }
}

async fn copy_one_dir<R, W>(
    reader: R,
    writer: W,
    timer: &crate::common::signal::ActivityTimer,
    counter: Option<Arc<crate::features::stats::Counter>>,
    user_counter: Option<Arc<crate::features::stats::Counter>>,
    conn_counter: Option<Arc<crate::features::stats::Counter>>,
    shutdown: Shutdown,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    crate::common::buf::copy::copy_one_way_with_shutdown(
        reader,
        writer,
        counter,
        move |chunk| {
            timer.update();
            if let Some(c) = &user_counter {
                c.add(chunk.len() as i64);
            }
            if let Some(c) = &conn_counter {
                c.add(chunk.len() as i64);
            }
        },
        shutdown,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn copy_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    timeouts: crate::features::policy::Timeout,
    #[cfg(any(target_os = "linux", target_os = "android"))] download: Option<
        crate::proxy::proxy::raw_copy::Download,
    >,
    up_counter: Option<Arc<crate::features::stats::Counter>>,
    down_counter: Option<Arc<crate::features::stats::Counter>>,
    user_up_counter: Option<Arc<crate::features::stats::Counter>>,
    user_down_counter: Option<Arc<crate::features::stats::Counter>>,
    conn_up_counter: Option<Arc<crate::features::stats::Counter>>,
    conn_down_counter: Option<Arc<crate::features::stats::Counter>>,
    shutdown: Shutdown,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let expired = tokio_util::sync::CancellationToken::new();
    let cancel = expired.clone();
    let timer = crate::common::signal::cancel_after_inactivity(
        move || cancel.cancel(),
        timeouts.connection_idle,
    );
    // The timer owns its scheduled task even if the dispatch future is dropped.
    let _guard = StopTimer(timer.clone());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if download.is_some() {
        timer.set_timeout(Duration::from_secs(24 * 60 * 60));
    }
    let uplink = async {
        let result = copy_one_dir(
            a_read,
            b_write,
            &timer,
            up_counter,
            user_up_counter,
            conn_up_counter,
            if shutdown == Shutdown::OnDrop {
                Shutdown::Always
            } else {
                shutdown
            },
        )
        .await;
        timer.set_timeout(timeouts.downlink_only);
        result
    };
    let downlink = async {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(download) = download {
            use tokio::io::AsyncWriteExt;
            let result = download
                .copy(
                    down_counter
                        .into_iter()
                        .chain(user_down_counter)
                        .chain(conn_down_counter),
                )
                .await;
            if shutdown == Shutdown::Always || (shutdown == Shutdown::OnSuccess && result.is_ok()) {
                let mut writer = a_write;
                let _ = writer.shutdown().await;
            }
            timer.set_timeout(timeouts.uplink_only);
            return result;
        }
        let result = copy_one_dir(
            b_read,
            a_write,
            &timer,
            down_counter,
            user_down_counter,
            conn_down_counter,
            shutdown,
        )
        .await;
        timer.set_timeout(timeouts.uplink_only);
        result
    };
    tokio::select! {
        biased;
        _ = expired.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "session idle timeout")),
        result = async { tokio::try_join!(uplink, downlink) } => result,
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use crate::features::policy::Timeout;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn inbound_and_outbound_consume_activity_at_different_ticks() {
        let (mut client, inbound) = duplex(32);
        let (mut outbound, mut origin) = duplex(32);
        let timeout = |secs| Timeout {
            connection_idle: Duration::from_secs(secs),
            ..Default::default()
        };
        let start = tokio::time::Instant::now();
        let (link, mut dispatched) = duplex(32);
        let relay = tokio::spawn(async move {
            tokio::select! {
                result = relay_inbound(Box::pin(inbound), link, timeout(5), false) => assert!(matches!(result, Err(Error::Timeout))),
                result = copy_bidirectional_with_timeout(
                    &mut dispatched, &mut outbound, timeout(4),
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    None,
                    None, None, None, None, None, None, Shutdown::Always,
                ) => panic!("outbound ended first: {result:?}"),
            }
        });
        client.write_u8(1).await.unwrap();
        assert_eq!(origin.read_u8().await.unwrap(), 1);
        tokio::time::sleep(Duration::from_millis(4500)).await;
        origin.write_u8(2).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 2);
        // The 4s timer has tokens at 4 and 8. Both bytes fall inside the
        // 5s timer's first interval, so it runs out at 10, before 12.
        relay.await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn shadowsocks_buffered_response_alone_does_not_extend_idle() {
        let (_peer, stream) = duplex(32);
        let start = tokio::time::Instant::now();
        let timeout = Timeout {
            connection_idle: Duration::from_secs(3),
            ..Default::default()
        };
        let (link, mut dispatched) = duplex(32);
        dispatched.write_all(b"first response").await.unwrap();
        assert!(matches!(
            relay_inbound(Box::pin(stream), link, timeout, true).await,
            Err(Error::Timeout)
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_rearms_periodic_checks_and_drops_stale_activity() {
        let (mut client, mut inbound) = duplex(32);
        let (mut outbound, mut server) = duplex(32);
        let timeouts = Timeout {
            connection_idle: Duration::from_secs(1),
            downlink_only: Duration::from_secs(3),
            ..Default::default()
        };
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeout(
                &mut inbound,
                &mut outbound,
                timeouts,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Shutdown::OnSuccess,
            )
            .await
        });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        let start = tokio::time::Instant::now();
        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn zero_uplink_only_expires_on_downlink_eof() {
        let (_client, mut inbound) = duplex(32);
        let (mut outbound, mut server) = duplex(32);
        server.shutdown().await.unwrap();
        let timeouts = Timeout {
            uplink_only: Duration::ZERO,
            ..Default::default()
        };
        let start = tokio::time::Instant::now();
        let err = copy_bidirectional_with_timeout(
            &mut inbound,
            &mut outbound,
            timeouts,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Shutdown::OnSuccess,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
