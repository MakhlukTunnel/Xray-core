use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Network};
use crate::common::protocol::{RequestCommand, SessionContext, User};
use crate::common::uuid::Uuid;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::features::policy::PolicyManager;
use crate::features::stats::StatsManagerTrait;
use crate::proxy::UserManager;
use crate::proxy::vless::encoding::{RequestHeader, ResponseHeader};
use crate::proxy::vless::flow::{FLOW_VISION, FLOW_VISION_UDP443, VisionContext, VisionStream};
use crate::proxy::vless::validator::{MemoryValidator, Validator};
use crate::transport::internet::websocket::ws::PrefixedStream;
use async_trait::async_trait;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

struct RecordingReader<'a, R> {
    inner: &'a mut R,
    recorded: Vec<u8>,
}

impl<'a, R: AsyncRead + Unpin> AsyncRead for RecordingReader<'a, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before {
                self.recorded.extend_from_slice(&filled[before..]);
            }
        }
        poll
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fallback {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub r#type: String,
    pub dest: String,
    #[serde(default)]
    pub xver: u64,
}

enum Accepted {
    Request(InboundResult),
    Fallback(Fallback, BoxStream),
}

pub struct Handler {
    tag: String,
    validator: Arc<dyn Validator>,
    decryption: Option<Arc<crate::proxy::vless::encryption::ServerInstance>>,
    outbound_manager: Mutex<Option<Weak<dyn crate::features::outbound::OutboundManager>>>,
    fallbacks: Vec<Fallback>,
    policy_manager: Option<Arc<dyn PolicyManager>>,
    stats_manager: Option<Arc<dyn StatsManagerTrait>>,
    fallback_map: HashMap<String, HashMap<String, HashMap<String, Fallback>>>,
}

impl Handler {
    pub fn new(tag: impl Into<String>, users: Vec<Uuid>) -> Self {
        let validator = MemoryValidator::new();
        for u in users {
            let _ = validator.add(User::new(u));
        }
        Self::with_validator(tag, Arc::new(validator))
    }
    pub fn with_validator(tag: impl Into<String>, validator: Arc<dyn Validator>) -> Self {
        Self {
            tag: tag.into(),
            validator,
            decryption: None,
            outbound_manager: Mutex::new(None),
            fallbacks: Vec::new(),
            policy_manager: None,
            stats_manager: None,
            fallback_map: HashMap::new(),
        }
    }
    pub fn with_users(
        tag: impl Into<String>,
        users: Vec<crate::common::protocol::user_pb::User>,
    ) -> Result<Self> {
        let validator = MemoryValidator::new();
        for user in users {
            validator.add_api_user(user)?;
        }
        Ok(Self::with_validator(tag, Arc::new(validator)))
    }
    /// Go inbound `New` with a non-"none" decryption config.
    pub fn with_decryption(
        mut self,
        decryption: Arc<crate::proxy::vless::encryption::ServerInstance>,
    ) -> Self {
        self.decryption = Some(decryption);
        self
    }
    pub fn with_fallbacks(mut self, fallbacks: Vec<Fallback>) -> Self {
        self.fallbacks = fallbacks.clone();
        // Go inbound New: build name -> alpn -> path table, then fill
        // missing alpn/path buckets from the default ("") entries so a
        // named fallback inherits default alpn/path routes.
        let mut map: HashMap<String, HashMap<String, HashMap<String, Fallback>>> = HashMap::new();
        for fb in fallbacks {
            map.entry(fb.name.clone())
                .or_default()
                .entry(fb.alpn.clone())
                .or_default()
                .insert(fb.path.clone(), fb);
        }
        if map.contains_key("") {
            let global_alpns: Vec<String> = map[""].keys().cloned().collect();
            for (name, apfb) in map.iter_mut() {
                if !name.is_empty() {
                    for alpn in &global_alpns {
                        apfb.entry(alpn.clone()).or_default();
                    }
                }
            }
        }
        for apfb in map.values_mut() {
            if let Some(global_paths) = apfb.get("").cloned() {
                for (alpn, pfb) in apfb.iter_mut() {
                    if !alpn.is_empty() {
                        for (path, fb) in &global_paths {
                            pfb.entry(path.clone()).or_insert_with(|| fb.clone());
                        }
                    }
                }
            }
        }
        if let Some(global) = map.get("").cloned() {
            for (name, apfb) in map.iter_mut() {
                if !name.is_empty() {
                    for (alpn, pfb) in &global {
                        let bucket = apfb.entry(alpn.clone()).or_default();
                        for (path, fb) in pfb {
                            bucket.entry(path.clone()).or_insert_with(|| fb.clone());
                        }
                    }
                }
            }
        }
        self.fallback_map = map;
        self
    }
    pub fn with_policy_manager(mut self, policy_manager: Arc<dyn PolicyManager>) -> Self {
        self.policy_manager = Some(policy_manager);
        self
    }
    pub fn with_stats_manager(mut self, stats_manager: Arc<dyn StatsManagerTrait>) -> Self {
        self.stats_manager = Some(stats_manager);
        self
    }
    pub fn add_user(&self, user: User) -> Result<()> {
        self.validator.add(user)
    }
    pub fn del_user(&self, email: &str) -> Result<()> {
        self.remove_reverse(email);
        self.validator.del(email)
    }
    pub fn get_user(&self, uuid: &Uuid) -> Option<User> {
        self.validator.get(uuid)
    }
    pub fn get_user_count(&self) -> usize {
        self.validator.get_count()
    }
    /// Go `Handler.GetReverse`: the public endpoint registered under the
    /// reverse user's tag, created on first Rvs carrier. A pre-existing
    /// outbound with that tag that is not a public endpoint is an error.
    async fn get_reverse(
        &self,
        user_id: &Uuid,
        dispatcher: &crate::app::dispatcher::DefaultDispatcher,
    ) -> Result<Arc<crate::proxy::vless::reverse::PublicEndpoint>> {
        let reverse = self.validator.get_reverse(user_id).ok_or_else(|| {
            Error::AuthFailed(format!(
                "reverse: user {user_id} is not allowed to create reverse proxy"
            ))
        })?;
        if reverse.tag.is_empty() {
            return Err(Error::AuthFailed(format!(
                "reverse: user {user_id} is not allowed to create reverse proxy"
            )));
        }
        let manager = dispatcher
            .outbound_manager()
            .ok_or_else(|| Error::Config("reverse: outbound manager not available".into()))?;
        *self.outbound_manager.lock().unwrap() = Some(Arc::downgrade(&manager));
        if let Some(existing) = manager.get_handler(&reverse.tag).await {
            return existing
                .as_any()
                .downcast_ref::<crate::proxy::vless::reverse::PublicEndpoint>()
                .map(|endpoint| {
                    // The registry Arc keeps the endpoint alive; recover an
                    // Arc to it through the global reverse registry.
                    crate::proxy::vless::reverse::public::lookup_endpoint(endpoint.tag())
                        .unwrap_or_else(|| {
                            crate::proxy::vless::reverse::PublicEndpoint::new(
                                endpoint.tag(),
                                dispatcher.observatory(),
                            )
                        })
                })
                .ok_or_else(|| {
                    Error::Config(format!(
                        "reverse: outbound {} is not type PublicEndpoint",
                        reverse.tag
                    ))
                });
        }
        let endpoint = crate::proxy::vless::reverse::PublicEndpoint::new(
            reverse.tag.clone(),
            dispatcher.observatory(),
        );
        crate::proxy::vless::reverse::public::register_endpoint(&endpoint);
        match manager
            .add_handler_non_default(
                endpoint.clone() as Arc<dyn crate::features::outbound::OutboundHandler>
            )
            .await
        {
            Ok(()) => Ok(endpoint),
            Err(error) => {
                // A concurrent Rvs carrier won registration; reuse it.
                if let Some(existing) = manager.get_handler(&reverse.tag).await
                    && existing
                        .as_any()
                        .downcast_ref::<crate::proxy::vless::reverse::PublicEndpoint>()
                        .is_some()
                    && let Some(winner) =
                        crate::proxy::vless::reverse::public::lookup_endpoint(&reverse.tag)
                {
                    return Ok(winner);
                }
                crate::proxy::vless::reverse::public::unregister_endpoint(&reverse.tag);
                endpoint.close_endpoint();
                Err(error)
            }
        }
    }

    /// Go `Handler.RemoveReverse`: close and deregister the public
    /// endpoint owned by a removed reverse user.
    fn remove_reverse(&self, email: &str) {
        let Some(user) = self.validator.get_api_user(email) else {
            return;
        };
        let Some(account) = user.account.as_ref().and_then(|account| {
            crate::proxy::vless::account::AccountProto::decode(account.value.as_slice()).ok()
        }) else {
            return;
        };
        let Some(reverse) = account.reverse.filter(|reverse| !reverse.tag.is_empty()) else {
            return;
        };
        if let Some(endpoint) = crate::proxy::vless::reverse::public::lookup_endpoint(&reverse.tag)
        {
            endpoint.close_endpoint();
        }
        crate::proxy::vless::reverse::public::unregister_endpoint(&reverse.tag);
        if let Some(manager) = self
            .outbound_manager
            .lock()
            .unwrap()
            .clone()
            .and_then(|manager| manager.upgrade())
        {
            let tag = reverse.tag.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = manager.remove_handler(&tag).await;
                });
            }
        }
    }

    /// Go Process fallback selection: exact name, else longest
    /// configured name contained in the SNI (only when a named entry
    /// exists beside/above the default), else default name; then alpn
    /// exact-or-default; then path parsed from the first bytes when
    /// the bucket has more than the default entry. Missing defaults
    /// are Go's `failed to find the default "..." config` errors.
    pub fn select_fallback(&self, name: &str, alpn: &str, first: &[u8]) -> Result<&Fallback> {
        let mut name = name.to_lowercase();
        let mut alpn = alpn.to_lowercase();
        if (self.fallback_map.len() > 1 || !self.fallback_map.contains_key(""))
            && !name.is_empty()
            && !self.fallback_map.contains_key(&name)
        {
            let mut matched = "";
            for candidate in self.fallback_map.keys() {
                if !candidate.is_empty()
                    && name.contains(candidate.as_str())
                    && candidate.len() > matched.len()
                {
                    matched = candidate;
                }
            }
            name = matched.to_string();
        }
        if !self.fallback_map.contains_key(&name) {
            name = String::new();
        }
        let apfb = self
            .fallback_map
            .get(&name)
            .ok_or_else(|| Error::Config("failed to find the default \"name\" config".into()))?;
        if !apfb.contains_key(&alpn) {
            alpn = String::new();
        }
        let pfb = apfb
            .get(&alpn)
            .ok_or_else(|| Error::Config("failed to find the default \"alpn\" config".into()))?;
        let mut path = String::new();
        if (pfb.len() > 1 || !pfb.contains_key("")) && first.len() >= 18 && first[4] != b'*' {
            for i in 4..=8usize {
                if first[i] == b'/' && first[i - 1] == b' ' {
                    let search = first.len().min(64);
                    for j in i + 1..search {
                        match first[j] {
                            b'\r' | b'\n' => break,
                            b'?' | b' ' => {
                                if let Ok(parsed) = std::str::from_utf8(&first[i..j]) {
                                    path = parsed.to_string();
                                    crate::common::errors::log_info_fmt(format_args!(
                                        "realPath ={path}"
                                    ));
                                    if !pfb.contains_key(&path) {
                                        path = String::new();
                                    }
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    break;
                }
            }
        }
        pfb.get(&path)
            .ok_or_else(|| Error::Config("failed to find the default \"path\" config".into()))
    }
}

#[async_trait]
impl InboundHandler for Handler {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }
    fn supports_unix(&self) -> bool {
        true
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve_inner(stream, remote_addr, None, None, dispatcher)
            .await
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        _original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve_inner(stream, remote, Some(local), None, dispatcher)
            .await
    }
    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: crate::common::session::SniffingRequest,
    ) -> Result<()> {
        self.serve_inner(stream, remote_addr, None, Some(sniffing), dispatcher)
            .await
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Handler::handle_connection(self, stream, remote_addr).await
    }
    async fn close(&self) -> Result<()> {
        if let Some(decryption) = &self.decryption {
            decryption.close();
        }
        // Go Handler.Close removes every reverse endpoint it created.
        for user in self.validator.get_api_users() {
            self.remove_reverse(&user.email);
        }
        Ok(())
    }
}

impl Handler {
    async fn serve_inner(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        sniffing: Option<crate::common::session::SniffingRequest>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let timeouts = dispatcher.timeouts_for_level(0);
        let mut result =
            match tokio::time::timeout(timeouts.handshake, self.accept(stream, remote_addr))
                .await
                .map_err(|_| Error::Timeout)??
            {
                Accepted::Request(result) => result,
                Accepted::Fallback(fb, stream) => {
                    // Go fallback direct-dials fb.Dest; routing/dispatcher
                    // are bypassed.
                    return crate::proxy::trojan::server::fallback_parts(
                        &fb.r#type,
                        &fb.dest,
                        fb.xver,
                        stream,
                        remote_addr,
                        local_addr.or_else(|| dispatcher.inbound_local()),
                        timeouts,
                    )
                    .await;
                }
            };
        if result.session.local.is_none() {
            result.session.local = local_addr;
        }
        if result.session.sniffing_request.is_none() {
            result.session.sniffing_request = sniffing.map(std::sync::Arc::new);
        }
        if result.session.request_command == Some(RequestCommand::Rvs) {
            let user_id = result
                .session
                .user
                .as_ref()
                .map(|user| user.id)
                .ok_or_else(|| Error::AuthFailed("reverse: user missing".into()))?;
            let endpoint = self.get_reverse(&user_id, &dispatcher).await?;
            return endpoint.accept(result.stream).await;
        }
        if result.session.request_command == Some(RequestCommand::Mux) {
            let child_dispatcher = dispatcher.clone();
            let dispatch: crate::proxy::vless::multiplex::server::ChildDispatch =
                Arc::new(move |stream, session| {
                    let dispatcher = child_dispatcher.clone();
                    let relay: crate::proxy::vless::multiplex::server::ChildRelay = Box::pin(
                        async move { dispatcher.dispatch_accepted(stream, session).await },
                    );
                    Box::pin(async move { Ok(relay) })
                });
            let packet_dispatcher = dispatcher.clone();
            let packet_dispatch: crate::proxy::vless::multiplex::server::PacketDispatch =
                Arc::new(move |flow, session| {
                    let dispatcher = packet_dispatcher.clone();
                    let relay: crate::proxy::vless::multiplex::server::ChildRelay =
                        Box::pin(async move {
                            let timeouts = dispatcher.packet_timeouts(&session);
                            let outbound = tokio::time::timeout(
                                timeouts.handshake,
                                dispatcher.connect_packet(session),
                            )
                            .await
                            .map_err(|_| Error::Timeout)??;
                            crate::common::net::packet::relay_packet_destinations(
                                flow,
                                outbound,
                                if timeouts.connection_idle.is_zero() {
                                    std::time::Duration::from_secs(300)
                                } else {
                                    timeouts.connection_idle
                                },
                            )
                            .await
                        });
                    Box::pin(async move { Ok(relay) })
                });
            crate::proxy::vless::multiplex::server::serve_with_packet(
                result.stream,
                result.session,
                dispatch,
                packet_dispatch,
            )
            .await
        } else {
            dispatcher.dispatch(result.stream, result.session).await
        }
    }
}

impl Handler {
    pub async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        match self.accept(stream, remote_addr).await? {
            Accepted::Request(result) => Ok(result),
            Accepted::Fallback(fb, stream) => {
                crate::proxy::trojan::server::fallback_parts(
                    &fb.r#type,
                    &fb.dest,
                    fb.xver,
                    stream,
                    remote_addr,
                    None,
                    crate::features::policy::Timeout::default(),
                )
                .await?;
                Err(Error::Closed)
            }
        }
    }
    async fn accept(&self, mut stream: BoxStream, remote_addr: SocketAddr) -> Result<Accepted> {
        if let Some(decryption) = &self.decryption {
            // Go Process: ML-KEM-768 handshake before the request
            // header; fallbacks cannot combine with decryption.
            stream = decryption
                .handshake(stream, None)
                .await
                .map_err(|e| Error::Protocol(format!("ML-KEM-768 handshake failed: {e}")))?;
        }
        // Go Process reads the first chunk (buf.Size) before deciding:
        // SNI/ALPN come from the TLS/REALITY connection state, the
        // path from these first bytes.
        let tls = (stream.as_ref().get_ref() as &dyn std::any::Any)
            .downcast_ref::<tokio_rustls::server::TlsStream<BoxStream>>()
            .map(|s| {
                (
                    s.get_ref().1.server_name().unwrap_or_default().to_string(),
                    s.get_ref()
                        .1
                        .alpn_protocol()
                        .and_then(|v| std::str::from_utf8(v).ok())
                        .unwrap_or_default()
                        .to_string(),
                )
            });
        let mut first = vec![0u8; crate::common::buf::buffer::DEFAULT_BUFFER_SIZE];
        let first_len = stream.read(&mut first).await?;
        if first_len == 0 {
            return Err(Error::Closed);
        }
        first.truncate(first_len);
        crate::common::errors::log_info_fmt(format_args!("firstLen = {first_len}"));
        let has_fallbacks = !self.fallbacks.is_empty();
        let make_fallback =
            |recorded: Vec<u8>, stream: BoxStream, inner: String| -> Result<Accepted> {
                crate::common::errors::log_info_inner(inner, "fallback starts");
                let (name, alpn) = match &tls {
                    Some((name, alpn)) => {
                        crate::common::errors::log_info_fmt(format_args!("realName ={name}"));
                        crate::common::errors::log_info_fmt(format_args!("realAlpn ={alpn}"));
                        (name.as_str(), alpn.as_str())
                    }
                    None => ("", ""),
                };
                let fb = self.select_fallback(name, alpn, &first)?.clone();
                let out: BoxStream = if recorded.is_empty() {
                    stream
                } else {
                    Box::pin(PrefixedStream {
                        prefix: recorded,
                        offset: 0,
                        inner: stream,
                    })
                };
                Ok(Accepted::Fallback(fb, out))
            };
        if has_fallbacks && first_len < 18 {
            return make_fallback(
                Vec::new(),
                Box::pin(PrefixedStream {
                    prefix: first.clone(),
                    offset: 0,
                    inner: stream,
                }),
                "fallback directly".into(),
            );
        }
        let mut stream: BoxStream = Box::pin(PrefixedStream {
            prefix: first.clone(),
            offset: 0,
            inner: stream,
        });
        let (req_result, recorded) = {
            let mut rec = RecordingReader {
                inner: &mut stream,
                recorded: Vec::with_capacity(64),
            };
            (RequestHeader::decode(&mut rec).await, rec.recorded)
        };
        let req = match req_result {
            Ok(r) => r,
            Err(e) => {
                if has_fallbacks {
                    return make_fallback(recorded, stream, e.to_string());
                }
                return Err(e);
            }
        };
        let user = match self.validator.get(&req.user_id) {
            Some(user) => user,
            None => {
                if has_fallbacks {
                    return make_fallback(
                        recorded,
                        stream,
                        format!("invalid request user id: {}", req.user_id),
                    );
                }
                return Err(Error::AuthFailed(format!(
                    "Unauthorized VLESS user UUID: {}",
                    req.user_id
                )));
            }
        };
        crate::common::errors::log_info_fmt(format_args!(
            "received request for {}",
            req.destination.go_string()
        ));
        if self.validator.get_reverse(&req.user_id).is_some() && req.command != RequestCommand::Rvs
        {
            return Err(Error::AuthFailed(format!(
                "for safety reasons, user {} is not allowed to use forward proxy",
                req.user_id
            )));
        }
        let account_flow = self.validator.get_flow(&req.user_id).unwrap_or_default();
        match req.addons.flow.as_str() {
            "" if account_flow == FLOW_VISION && req.command == RequestCommand::Tcp => {
                return Err(Error::AuthFailed(format!(
                    "VLESS user {} requires flow {}",
                    req.user_id, FLOW_VISION
                )));
            }
            "" => {}
            FLOW_VISION if account_flow == FLOW_VISION && req.command == RequestCommand::Udp => {
                return Err(Error::Unsupported(format!(
                    "{FLOW_VISION} doesn't support UDP"
                )));
            }
            FLOW_VISION if account_flow == FLOW_VISION => {}
            other => {
                return Err(Error::AuthFailed(format!(
                    "VLESS user {} does not allow flow {}",
                    req.user_id, other
                )));
            }
        }
        ResponseHeader::new().encode(&mut stream).await?;
        let mut session = SessionContext::new(&self.tag, req.destination)
            .with_inbound_name("vless")
            .with_request_command(req.command);
        session.source = Some(remote_addr);
        session.vless_route = u16::from_be_bytes(req.user_id.as_bytes()[6..8].try_into().unwrap());
        session.destination.network = if matches!(req.command, RequestCommand::Udp) {
            Network::Udp
        } else {
            Network::Tcp
        };
        session.user = Some(user);
        let final_stream: BoxStream =
            if req.addons.flow == FLOW_VISION || req.addons.flow == FLOW_VISION_UDP443 {
                session.sniffed_protocol = Some("tls".into());
                Box::pin(VisionStream::new(
                    stream,
                    VisionContext::new(req.user_id.into_bytes().to_vec(), false),
                    true,
                ))
            } else {
                stream
            };
        // Go DecodeBodyAddons/EncodeBodyAddons: a plain UDP request
        // body is length-prefixed packets, not a raw byte stream.
        let final_stream: BoxStream = if req.command == RequestCommand::Udp {
            Box::pin(crate::proxy::vless::encoding::addons::LengthPacketStream::new(final_stream))
        } else {
            final_stream
        };
        Ok(Accepted::Request(InboundResult {
            stream: final_stream,
            session,
        }))
    }
}

impl UserManager for Handler {
    fn add_user(&self, user: crate::common::protocol::user_pb::User) -> Result<()> {
        self.validator.add_api_user(user)
    }

    fn remove_user(&self, email: &str) -> Result<()> {
        self.remove_reverse(email);
        self.validator.del(email)
    }

    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.validator.get_api_user(email)
    }

    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        self.validator.get_api_users()
    }

    fn get_users_count(&self) -> usize {
        self.validator.get_count()
    }
}

pub use Handler as Server;
pub use Handler as VlessInboundServer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::user_pb::User as ApiUser;
    use crate::proxy::vless::account::AccountProto;
    use crate::proxy::vless::encoding::Addons;
    use prost::Message;
    use tokio::io::AsyncWriteExt;

    fn fb(name: &str, alpn: &str, path: &str, dest: &str) -> Fallback {
        Fallback {
            name: name.into(),
            alpn: alpn.into(),
            path: path.into(),
            r#type: "tcp".into(),
            dest: dest.into(),
            xver: 0,
        }
    }

    #[test]
    fn fallback_selection_matches_go() {
        let handler = Handler::new("in", vec![]).with_fallbacks(vec![
            fb("", "", "", "127.0.0.1:8080"),
            fb("", "", "/ws", "127.0.0.1:8081"),
            fb("", "h2", "", "127.0.0.1:8443"),
            fb("example.com", "", "", "127.0.0.1:9000"),
            fb("ample", "", "", "127.0.0.1:9001"),
        ]);
        let get = b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n";
        // path specific, alpn specific, default
        assert_eq!(
            handler.select_fallback("", "", get).unwrap().dest,
            "127.0.0.1:8081"
        );
        assert_eq!(
            handler
                .select_fallback("", "h2", b"PRI * HTTP/2.0\r\n\r\n")
                .unwrap()
                .dest,
            "127.0.0.1:8443"
        );
        assert_eq!(
            handler
                .select_fallback("", "", b"PRI * HTTP/2.0\r\n\r\n")
                .unwrap()
                .dest,
            "127.0.0.1:8080"
        );
        // exact name beats substring; substring longest wins; named
        // inherits default alpn/path buckets
        assert_eq!(
            handler
                .select_fallback("example.com", "", b"GET /other HTTP/1.1\r\n\r\n")
                .unwrap()
                .dest,
            "127.0.0.1:9000"
        );
        assert_eq!(
            handler
                .select_fallback("www.example.com", "", b"GET /other HTTP/1.1\r\n\r\n")
                .unwrap()
                .dest,
            "127.0.0.1:9000"
        );
        assert_eq!(
            handler
                .select_fallback("example.com", "h2", b"GET /other HTTP/1.1\r\n\r\n")
                .unwrap()
                .dest,
            // Go expansion order: named default-path fills the h2
            // bucket before the global alpn entry is copied in.
            "127.0.0.1:9000"
        );
        // named-only without default: match works, miss errors Go text
        let named =
            Handler::new("in", vec![]).with_fallbacks(vec![fb("a.com", "", "", "127.0.0.1:1")]);
        assert_eq!(
            named.select_fallback("a.com", "", get).unwrap().dest,
            "127.0.0.1:1"
        );
        assert_eq!(
            named
                .select_fallback("b.com", "", get)
                .unwrap_err()
                .to_string(),
            "Configuration error: failed to find the default \"name\" config"
        );
    }

    #[tokio::test]
    async fn vision_flow_rejects_udp_before_sending_response_header() {
        let user_id = Uuid::parse_str("66ad4540-b58c-4ad2-9926-ea63445a9b57").unwrap();
        let account = AccountProto {
            id: user_id.to_string(),
            flow: FLOW_VISION.into(),
            ..Default::default()
        };
        let user = ApiUser {
            level: 0,
            email: "vision@example.test".into(),
            account: Some(crate::common::serial::TypedMessage::new(
                "xray.proxy.vless.Account",
                account.encode_to_vec(),
            )),
        };
        let handler = Handler::with_users("vless-in", vec![user]).unwrap();
        let request = RequestHeader {
            user_id,
            command: RequestCommand::Udp,
            destination: Destination::udp(Address::Domain("example.test".into()), 53),
            addons: Addons::new(FLOW_VISION),
        };
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&request.encode_bytes()).await.unwrap();

        let result = handler
            .handle_connection(Box::pin(server), "127.0.0.1:12345".parse().unwrap())
            .await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("Vision UDP request was accepted"),
        };

        assert_eq!(
            error.to_string(),
            "Unsupported feature: xtls-rprx-vision doesn't support UDP"
        );
    }
}
