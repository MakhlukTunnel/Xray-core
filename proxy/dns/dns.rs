use super::config_pb::{Config, RuleAction};
use crate::{
    app::dns::DnsClient,
    common::{
        buf::{Buffer, MultiBuffer, buffer::DEFAULT_BUFFER_SIZE},
        errors::{
            Error, Result, error_is, log_error, log_info, log_info_fmt, log_info_inner,
            log_warning_inner,
        },
        net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn},
        protocol::{
            SessionContext,
            dns::{DnsTcpReader, DnsTcpWriter},
        },
    },
    features::{
        dns::{DnsClient as DnsFeature, IPOption, rcode_from_error},
        outbound::OutboundHandler,
    },
};
use async_trait::async_trait;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, OnceCell, watch},
};
use tokio_util::sync::CancellationToken;

pub struct DefaultDnsHandler {
    pub tag: String,
}
impl DefaultDnsHandler {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Query {
    pub id: u16,
    pub qtype: u16,
    pub domain: String,
    name: Vec<u8>,
}

/// Go dnsmessage.Type String(): `TypeA`, `TypeAAAA`, `Type(65)`, ...
fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "TypeA".into(),
        2 => "TypeNS".into(),
        5 => "TypeCNAME".into(),
        6 => "TypeSOA".into(),
        12 => "TypePTR".into(),
        15 => "TypeMX".into(),
        16 => "TypeTXT".into(),
        28 => "TypeAAAA".into(),
        33 => "TypeSRV".into(),
        41 => "TypeOPT".into(),
        65 => "TypeHTTPS".into(),
        255 => "TypeALL".into(),
        other => format!("Type({other})"),
    }
}

// Like dnsmessage.Parser.Question, inspect only the first question. A malformed
// later section does not invalidate a question the baseline already accepted.
pub(super) fn parse_query(wire: &[u8]) -> Option<Query> {
    if wire.len() < 12 {
        log_info_inner(
            Error::Protocol("dnsmessage: insufficient data for message header".into()),
            "parser start",
        );
        return None;
    }
    if wire[4..6] == [0, 0] {
        log_info_inner(
            Error::Protocol("dnsmessage: no questions".into()),
            "question",
        );
        return None;
    }
    match parse_question(wire) {
        Some(query) => Some(query),
        None => {
            log_info_inner(
                Error::Protocol("dnsmessage: malformed question".into()),
                "question",
            );
            None
        }
    }
}

fn parse_question(wire: &[u8]) -> Option<Query> {
    let mut cursor = 12;
    let mut next = None;
    let mut pointers = 0;
    let mut name = Vec::new();
    let mut domain = Vec::new();
    loop {
        let length = *wire.get(cursor)?;
        cursor += 1;
        match length & 0xc0 {
            0 => {
                if length == 0 {
                    name.push(0);
                    if domain.is_empty() {
                        domain.push(b'.');
                    }
                    break;
                }
                let label = wire.get(cursor..cursor + usize::from(length))?;
                if label.contains(&b'.') || domain.len() + label.len() >= 255 {
                    return None;
                }
                name.push(length);
                name.extend_from_slice(label);
                domain.extend_from_slice(label);
                domain.push(b'.');
                cursor += label.len();
            }
            0xc0 => {
                let low = *wire.get(cursor)?;
                cursor += 1;
                next.get_or_insert(cursor);
                pointers += 1;
                if pointers > 10 {
                    return None;
                }
                cursor = (usize::from(length ^ 0xc0) << 8) | usize::from(low);
            }
            _ => return None,
        }
    }
    let end = next.unwrap_or(cursor);
    let qtype = u16::from_be_bytes(wire.get(end..end + 2)?.try_into().ok()?);
    wire.get(end + 2..end + 4)?; // Question class is parsed, then discarded upstream.
    Some(Query {
        id: u16::from_be_bytes([wire[0], wire[1]]),
        qtype,
        domain: String::from_utf8_lossy(&domain).into_owned(),
        name,
    })
}

// The Go builder normalizes response flags and question class, compresses
// answer names against the question, and preserves the resolver's TTL (even 0).
pub(super) fn build_response(
    query: &Query,
    rcode: u16,
    ips: &[IpAddr],
    ttl: u32,
) -> Option<Vec<u8>> {
    let mut wire = vec![0; 12];
    wire[..2].copy_from_slice(&query.id.to_be_bytes());
    wire[2..4].copy_from_slice(&(0x8580 | rcode).to_be_bytes());
    wire[4..6].copy_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&query.name);
    wire.extend_from_slice(&query.qtype.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    let mut count = 0u16;
    for ip in ips {
        let data = match (query.qtype, ip) {
            (1, IpAddr::V4(ip)) => ip.octets().to_vec(),
            (1, IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
                Some(ip) => ip.octets().to_vec(),
                None => continue,
            },
            (28, IpAddr::V4(ip)) => ip.to_ipv6_mapped().octets().to_vec(),
            (28, IpAddr::V6(ip)) => ip.octets().to_vec(),
            _ => continue,
        };
        if query.name == [0] {
            wire.push(0);
        } else {
            wire.extend_from_slice(&[0xc0, 0x0c]);
        }
        wire.extend_from_slice(&query.qtype.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&ttl.to_be_bytes());
        wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
        wire.extend_from_slice(&data);
        count += 1;
        if wire.len() > DEFAULT_BUFFER_SIZE {
            return None;
        }
    }
    wire[6..8].copy_from_slice(&count.to_be_bytes());
    Some(wire)
}

pub(super) fn reject_response(query: &Query, rcode: u16) -> Result<Vec<u8>> {
    if query.domain == "." {
        return Err(Error::Message("proxy/dns: empty domain name".into()));
    }
    build_response(query, rcode, &[], 0).ok_or_else(|| {
        let error = Error::Message("proxy/dns: reject response too large".into());
        log_info_inner(&error, "pack reject message");
        error
    })
}

pub(super) enum Reply {
    Ignore,
    Message(Vec<u8>),
    Close,
}
pub(super) fn ip_response(query: &Query, ips: &[IpAddr], ttl: u32, error: Option<&Error>) -> Reply {
    let rcode = rcode_from_error(error);
    if rcode == 0
        && ips.is_empty()
        && !error.is_some_and(|error| error_is(error, &Error::DnsEmptyResponse))
    {
        match error {
            Some(error) => log_info_inner(error, "ip query"),
            None => log_info("ip query"),
        }
        return Reply::Ignore;
    }
    match build_response(query, rcode, ips, ttl) {
        Some(wire) => Reply::Message(wire),
        None => {
            log_error("DNS response message too large");
            Reply::Close
        }
    }
}

#[derive(Clone)]
pub struct DnsOutbound {
    pub tag: String,
    dns_client: Arc<dyn DnsFeature>,
    stopped: CancellationToken,
    idle: Duration,
    config: Arc<Config>,
    rules: Arc<Vec<config::Rule>>,
    dialer: Arc<dyn OutboundHandler>,
}
impl DnsOutbound {
    pub fn new(tag: String, dns_client: Arc<DnsClient>) -> Self {
        Self::with_client(tag, dns_client)
    }
    pub fn with_client(tag: String, dns_client: Arc<dyn DnsFeature>) -> Self {
        Self {
            tag,
            dns_client,
            stopped: CancellationToken::new(),
            config: Arc::new(Config::default()),
            rules: Arc::new(vec![]),
            dialer: Arc::new(crate::proxy::freedom::Handler::new("dns-upstream")),
            idle: crate::features::policy::session_default()
                .timeouts
                .connection_idle,
        }
    }
    pub fn with_config(mut self, config: Config) -> Result<Self> {
        self.rules = Arc::new(config::rules(&config)?);
        self.config = Arc::new(config);
        Ok(self)
    }
    /// Supply the outbound connector used by Direct and own-link forwarding.
    pub fn with_dialer(mut self, dialer: Arc<dyn OutboundHandler>) -> Self {
        self.dialer = dialer;
        self
    }
    pub(super) fn apply_rules(&self, qtype: u16, domain: &str) -> (RuleAction, u16) {
        for rule in self.rules.iter() {
            if rule.applies(qtype, domain) {
                return (rule.action, rule.rcode);
            }
        }
        (
            if matches!(qtype, 1 | 28) {
                RuleAction::Hijack
            } else {
                RuleAction::Return
            },
            0,
        )
    }
    pub fn with_idle_timeout(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }
    async fn handle_query(&self, query: Query) -> Reply {
        let option = IPOption {
            ipv4_enable: query.qtype == 1,
            ipv6_enable: query.qtype == 28,
            fake_enable: true,
        };
        match self
            .dns_client
            .lookup_ip_with_option(&query.domain, option)
            .await
        {
            Ok((ips, ttl)) => ip_response(&query, &ips, ttl, None),
            Err(error) => ip_response(&query, &[], 0, Some(&error)),
        }
    }
    async fn dispatch_message(
        &self,
        wire: &[u8],
        upstream: &Upstream,
        own_link: bool,
    ) -> Result<()> {
        if own_link {
            return upstream.send(wire).await;
        }
        let Some(query) = parse_query(wire) else {
            return Ok(());
        };
        let (action, rcode) = self.apply_rules(query.qtype, &query.domain);
        match action {
            RuleAction::Direct => upstream.send(wire).await,
            RuleAction::Drop => {
                log_info_fmt(format_args!(
                    "blocked type {} query for domain {}",
                    qtype_name(query.qtype),
                    query.domain
                ));
                Ok(())
            }
            RuleAction::Return | RuleAction::Hijack
                if action == RuleAction::Return || !matches!(query.qtype, 1 | 28) =>
            {
                if action == RuleAction::Return {
                    log_info_fmt(format_args!(
                        "rejected type {} query for domain {}",
                        qtype_name(query.qtype),
                        query.domain
                    ));
                } else {
                    log_error("can only hijack A/AAAA records");
                }
                let response = reject_response(&query, rcode)?;
                upstream
                    .responses
                    .send(response)
                    .await
                    .inspect_err(|error| {
                        log_info_inner(error, "write reject answer");
                    })
            }
            RuleAction::Hijack => {
                self.launch(query, upstream.responses.clone(), upstream.closed.clone());
                Ok(())
            }
            RuleAction::Return => unreachable!(),
        }
    }
    fn launch(&self, query: Query, responses: Responses, closed: CancellationToken) {
        let handler = self.clone();
        tokio::spawn(async move {
            let reply = tokio::select! {biased;_ = closed.cancelled()=>return,reply=handler.handle_query(query)=>reply};
            match reply {
                Reply::Ignore => {}
                Reply::Message(message) => {
                    if let Err(error) = responses.send(message).await {
                        log_info_inner(&error, "write IP answer");
                        closed.cancel();
                    }
                }
                Reply::Close => closed.cancel(),
            }
        });
    }
    fn idle_timer(&self, closed: CancellationToken, updated: Arc<AtomicBool>) {
        let idle = self.idle;
        if idle.is_zero() {
            closed.cancel();
            return;
        }
        tokio::spawn(async move {
            loop {
                tokio::select! {biased;_ = closed.cancelled()=>return,_=tokio::time::sleep(idle)=>{}}
                // ActivityTimer checks whether any activity occurred during
                // each period; it is not a fresh deadline after each message.
                if !updated.swap(false, Ordering::SeqCst) {
                    closed.cancel();
                    return;
                }
            }
        });
    }
    fn is_own_link(&self, session: &SessionContext) -> bool {
        self.dns_client.is_own_link(&session.inbound_tag)
    }
    pub async fn process<S>(&self, stream: S, dest: Destination) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.process_inner(stream, dest, false, None).await
    }
    async fn process_pipe<R: AsyncRead + Unpin>(
        &self,
        mut reader: R,
        dest: Destination,
        own_link: bool,
        responses: Responses,
    ) -> Result<()> {
        let closed = responses.closed.clone();
        let _guard = closed.clone().drop_guard();
        let updated = Arc::new(AtomicBool::new(false));
        self.idle_timer(closed.clone(), updated.clone());
        let (terminal_sender, mut terminal) = watch::channel(None);
        let dest = config::destination(&self.config, &dest)?;
        log_info_fmt(format_args!("handling DNS traffic to {}", dest.go_string()));
        let upstream = Upstream::new(
            dest,
            responses,
            closed.clone(),
            updated.clone(),
            Some(terminal_sender),
            self.dialer.clone(),
        );
        let request = async {
            loop {
                let message = match DnsTcpReader::read_message(&mut reader).await {
                    Ok(message) => message,
                    Err(Error::Eof) => return Ok(()),
                    Err(error) => return Err(error),
                };
                updated.store(true, Ordering::SeqCst);
                self.dispatch_message(message.as_slice(), &upstream, own_link)
                    .await?;
            }
        };
        let response = async {
            loop {
                if let Some(error) = terminal.borrow_and_update().clone() {
                    return if matches!(error, Error::Eof) {
                        Ok(())
                    } else {
                        Err(error)
                    };
                }
                terminal.changed().await.map_err(|_| Error::Closed)?;
            }
        };
        let result = tokio::select! {biased;_=closed.cancelled()=>Ok(()),result=request=>result,result=response=>result};
        if result.is_err() {
            upstream.responses.reader.interrupt().await;
        }
        result
    }
    async fn process_inner<S>(
        &self,
        stream: S,
        dest: Destination,
        own_link: bool,
        buffer_policy: Option<i32>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if dest.network != Network::Tcp {
            return Err(Error::Unsupported(
                "DNS UDP requires the packet connector".into(),
            ));
        }
        let closed = self.stopped.child_token();
        let _guard = closed.clone().drop_guard();
        let updated = Arc::new(AtomicBool::new(false));
        self.idle_timer(closed.clone(), updated.clone());
        let (mut reader, mut writer) = tokio::io::split(stream);
        let responses = Responses::new(closed.clone(), Network::Tcp, buffer_policy);
        let receive = responses.reader.clone();
        let dest = config::destination(&self.config, &dest)?;
        log_info_fmt(format_args!("handling DNS traffic to {}", dest.go_string()));
        let upstream = Upstream::new(
            dest,
            responses,
            closed.clone(),
            updated.clone(),
            None,
            self.dialer.clone(),
        );
        let request = async {
            loop {
                let message = match DnsTcpReader::read_message(&mut reader).await {
                    Ok(message) => message,
                    Err(Error::Eof) => return Ok(()),
                    Err(error) => return Err(error),
                };
                updated.store(true, Ordering::SeqCst);
                self.dispatch_message(message.as_slice(), &upstream, own_link)
                    .await?;
            }
        };
        let response = async {
            loop {
                match receive.read_multi_buffer().await {
                    Ok(messages) => writer.write_all(&messages.to_vec()).await?,
                    Err(Error::Eof) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
        };
        tokio::select! {biased;_ = closed.cancelled()=>Ok(()),result=request=>result,result=response=>result}
    }
}

// The shared pipe follows the incoming link's byte policy. TCPWriter submits
// prefix and body atomically; UDPWriter submits one buffer per datagram.
#[derive(Clone)]
struct Responses {
    reader: crate::transport::pipe::Reader,
    writer: crate::transport::pipe::Writer,
    closed: CancellationToken,
    network: Network,
}
impl Responses {
    fn new(closed: CancellationToken, network: Network, limit: Option<i32>) -> Self {
        let (reader, writer) =
            crate::transport::pipe::new_pipe(crate::transport::pipe::PipeOption {
                limit: limit.unwrap_or_else(|| {
                    crate::features::policy::default_buffer_policy().per_connection
                }),
                discard_overflow: false,
            });
        Self::from_pipe(closed, network, reader, writer, false)
    }
    fn from_pipe(
        closed: CancellationToken,
        network: Network,
        reader: crate::transport::pipe::Reader,
        writer: crate::transport::pipe::Writer,
        drain_on_close: bool,
    ) -> Self {
        let cleanup = reader.clone();
        let output = writer.clone();
        let done = closed.clone();
        tokio::spawn(async move {
            done.cancelled().await;
            if drain_on_close {
                let _ = output.close().await;
            } else {
                cleanup.interrupt().await;
            }
        });
        Self {
            reader,
            writer,
            closed,
            network,
        }
    }
    async fn send(&self, message: Vec<u8>) -> Result<()> {
        let mut buffers = MultiBuffer::new();
        if self.network == Network::Tcp {
            if message.is_empty() {
                return Ok(());
            }
            buffers.push(Buffer::from_bytes(&(message.len() as u16).to_be_bytes()));
        }
        buffers.push(Buffer::from_bytes(&message));
        tokio::select! {biased;_=self.closed.cancelled()=>Err(Error::Closed),result=self.writer.write_multi_buffer(buffers)=>result}
    }
    async fn fail(&self, error: Error) {
        if matches!(error, Error::Eof) {
            let _ = self.writer.close().await;
        } else {
            tokio::select! {biased;_=self.closed.cancelled()=>{},_=self.reader.return_an_error(error)=>{}}
        }
    }
}

// One lazy upstream connection per accepted flow, shared by every Direct query.
// The reader starts only after dialing and never holds the resolver/root instance.
struct Upstream {
    destination: Destination,
    connection: OnceCell<BoxPacketConn>,
    responses: Responses,
    closed: CancellationToken,
    updated: Arc<AtomicBool>,
    sending: Mutex<()>,
    terminal: Option<watch::Sender<Option<Error>>>,
    dialer: Arc<dyn OutboundHandler>,
}
impl Upstream {
    fn new(
        destination: Destination,
        responses: Responses,
        closed: CancellationToken,
        updated: Arc<AtomicBool>,
        terminal: Option<watch::Sender<Option<Error>>>,
        dialer: Arc<dyn OutboundHandler>,
    ) -> Self {
        Self {
            destination,
            connection: OnceCell::new(),
            responses,
            closed,
            updated,
            sending: Mutex::new(()),
            terminal,
            dialer,
        }
    }
    async fn send(&self, payload: &[u8]) -> Result<()> {
        // TCPWriter discards empty buffers; UDPWriter preserves datagrams.
        if payload.is_empty() && self.destination.network == Network::Tcp {
            return Ok(());
        }
        let result = tokio::select! {biased;_ = self.closed.cancelled()=>Err(Error::Closed),result=async {
            let _serial = self.sending.lock().await;
            let connection = self.connection.get_or_try_init(|| async {
                let session = SessionContext::new("dns-upstream", self.destination.clone());
                let connection: BoxPacketConn = if self.destination.network == Network::Tcp {
                    let stream = self.dialer.connect(&session).await?;
                    let (reader, writer) = tokio::io::split(stream);
                    Arc::new(FramedConnection { reader: Mutex::new(reader), writer: Mutex::new(writer), closed: self.closed.child_token() })
                } else { self.dialer.connect_packet(&session).await? };
                let reader = connection.clone();
                let closed = self.closed.clone();
                let responses = self.responses.clone();
                let updated = self.updated.clone();
                let terminal = self.terminal.clone();
                tokio::spawn(async move {
                    let error = loop {
                        let message = tokio::select! {biased;_ = closed.cancelled()=>break Error::Closed, result=reader.recv()=>match result {Ok(message)=>message,Err(error)=>break error}};
                        updated.store(true, Ordering::SeqCst);
                        if let Err(error) = responses.send(message).await {break error;}
                    };
                    if let Some(terminal) = terminal {
                        // The process supervisor interrupts its output on error.
                        // Publishing to that pipe first would race the supervisor
                        // and expose a raw framing error to the client.
                        terminal.send_replace(Some(error));
                    } else {
                        responses.fail(error).await;
                    }
                    reader.close();
                });
                Ok::<_,Error>(connection)
            }).await.inspect_err(|error| {
                log_warning_inner(error, "failed to dial outbound connection");
            })?;
            connection.send(payload).await
        }=>result};
        result
    }
}
struct FramedConnection {
    reader: Mutex<tokio::io::ReadHalf<BoxStream>>,
    writer: Mutex<tokio::io::WriteHalf<BoxStream>>,
    closed: CancellationToken,
}
#[async_trait]
impl PacketConn for FramedConnection {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        tokio::select! {biased;_ = self.closed.cancelled()=>Err(Error::Closed),result=async {
            DnsTcpWriter::write_message(&mut *self.writer.lock().await, &Buffer::from_bytes(payload)).await
        }=>result}
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        tokio::select! {biased;_ = self.closed.cancelled()=>Err(Error::Closed),result=async {
            Ok(DnsTcpReader::read_message(&mut *self.reader.lock().await).await?.as_slice().to_vec())
        }=>result}
    }
    fn close(&self) {
        self.closed.cancel();
    }
}

struct ForwardOnlyResolver;
impl crate::features::feature::Feature for ForwardOnlyResolver {
    fn feature_type(&self) -> &'static str {
        "dns_client"
    }
}
#[async_trait]
impl DnsFeature for ForwardOnlyResolver {
    async fn lookup_ip_with_option(
        &self,
        _domain: &str,
        _option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        unreachable!("own-link forwarding never resolves DNS queries")
    }
}

struct DnsPacketConn {
    handler: Option<DnsOutbound>,
    upstream: Upstream,
    receive: Mutex<std::collections::VecDeque<Buffer>>,
    closed: CancellationToken,
    updated: Arc<AtomicBool>,
}
#[async_trait]
impl PacketConn for DnsPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        if self.closed.is_cancelled() {
            return Err(Error::Closed);
        }
        self.updated.store(true, Ordering::SeqCst);
        if let Some(handler) = &self.handler {
            let result = handler
                .dispatch_message(payload, &self.upstream, false)
                .await;
            if result.is_err() {
                self.closed.cancel();
            }
            result
        } else {
            let result = self.upstream.send(payload).await;
            if result.is_err() {
                self.closed.cancel();
            }
            result
        }
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        let result = tokio::select! {biased;_ = self.closed.cancelled()=>Err(Error::Closed),result=async {
            let mut cached = self.receive.lock().await;
            loop {
                if let Some(message) = cached.pop_front() {return Ok(message.as_slice().to_vec());}
                *cached = self.upstream.responses.reader.read_multi_buffer().await?.into_buffers().into();
            }
        }=>result};
        if result.is_err() {
            self.close();
        }
        result
    }
    fn close(&self) {
        self.closed.cancel();
        if let Ok(mut cached) = self.receive.try_lock() {
            cached.clear();
        }
    }
}
impl Drop for DnsPacketConn {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}
#[async_trait]
impl OutboundHandler for DnsOutbound {
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        use prost::Message;
        Some(
            crate::common::serial::TypedMessage::new(
                "xray.proxy.dns.Config",
                self.config.encode_to_vec(),
            )
            .encode_to_vec(),
        )
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn shutdown(&self) {
        self.stopped.cancel();
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if self.stopped.is_cancelled() {
            return Err(Error::Closed);
        }
        if session.destination.network != Network::Tcp {
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        let option = crate::transport::pipe::options_from_context(session);
        let (requests, request_writer) = crate::transport::pipe::new_pipe(option);
        let (responses, response_writer) = crate::transport::pipe::new_pipe(option);
        let client = crate::common::net::cnc::PipeStream::new(responses.clone(), request_writer);
        let server = crate::common::net::cnc::PipeStream::new(requests, response_writer.clone());
        let closed = self.stopped.child_token();
        let replies = Responses::from_pipe(closed, Network::Tcp, responses, response_writer, true);
        let own_link = self.is_own_link(session);
        let handler = if own_link {
            // The forwarding flow does not call the resolver, and must not retain it.
            Self {
                dns_client: Arc::new(ForwardOnlyResolver),
                ..self.clone()
            }
        } else {
            self.clone()
        };
        let dest = session.destination.clone();
        let task = tokio::spawn(async move {
            let _ = handler.process_pipe(server, dest, own_link, replies).await;
        });
        let (reader, writer) = tokio::io::split(client);
        Ok(Box::pin(
            crate::common::net::CncConnection::new(reader, writer, None, None)
                .with_on_close(move || task.abort()),
        ))
    }
    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        if self.stopped.is_cancelled() {
            return Err(Error::Closed);
        }
        if session.destination.network != Network::Udp {
            return Err(Error::Config("DNS packet connector requires UDP".into()));
        }
        let closed = self.stopped.child_token();
        let updated = Arc::new(AtomicBool::new(false));
        self.idle_timer(closed.clone(), updated.clone());
        let responses = Responses::new(
            closed.clone(),
            Network::Udp,
            Some(crate::transport::pipe::options_from_context(session).limit),
        );
        let destination = config::destination(&self.config, &session.destination)?;
        log_info_fmt(format_args!(
            "handling DNS traffic to {}",
            destination.go_string()
        ));
        Ok(Arc::new(DnsPacketConn {
            // Own DNS rays must not retain the resolver that owns those rays.
            handler: if self.is_own_link(session) {
                None
            } else {
                Some(self.clone())
            },
            upstream: Upstream::new(
                destination,
                responses,
                closed.clone(),
                updated.clone(),
                None,
                self.dialer.clone(),
            ),
            receive: Mutex::new(Default::default()),
            closed,
            updated,
        }))
    }
}

// Handler initialization and rewrite setup corresponding to Handler.Init/Process.
pub(crate) mod config {
    use crate::common::geodata::{
        domain_registry::{DOMAIN_REG, DynamicDomainMatcher},
        strmatcher::lowercase,
    };
    use crate::common::{
        errors::{Error, Result},
        net::{Address, Destination, Network},
    };
    use crate::proxy::dns::config_pb::{Config, RuleAction};

    pub(super) struct Rule {
        pub action: RuleAction,
        pub rcode: u16,
        pub qtypes: Vec<u16>,
        domains: Option<std::sync::Arc<DynamicDomainMatcher>>,
    }
    impl Rule {
        pub fn applies(&self, qtype: u16, domain: &str) -> bool {
            (self.qtypes.is_empty() || self.qtypes.contains(&qtype))
                && self.domains.as_ref().is_none_or(|group| {
                    group.match_any(&lowercase(domain.strip_suffix('.').unwrap_or(domain)))
                })
        }
    }
    pub(super) fn rules(config: &Config) -> Result<Vec<Rule>> {
        config
            .rule
            .iter()
            .map(|rule| {
                let domains = DOMAIN_REG.optional(&rule.domain)?;
                Ok(Rule {
                    action: RuleAction::try_from(rule.action)
                        .map_err(|_| Error::Config("unknown DNS rule action".into()))?,
                    rcode: rule.r_code as u16,
                    qtypes: rule.q_type.iter().map(|q| *q as u16).collect(),
                    domains,
                })
            })
            .collect()
    }
    pub(super) fn destination(config: &Config, original: &Destination) -> Result<Destination> {
        let mut destination = original.clone();
        if let Some(rewrite) = &config.rewrite_server {
            match rewrite.network {
                0 => {}
                2 => destination.network = Network::Tcp,
                3 => destination.network = Network::Udp,
                _ => {
                    return Err(Error::Unsupported(
                        "DNS rewrite network is not implemented".into(),
                    ));
                }
            }
            if rewrite.port != 0 {
                destination.port = rewrite.port as u16;
            }
            if let Some(address) = &rewrite.address {
                use crate::core::wire::common::net::ip_or_domain::Address as Wire;
                destination.address = match &address.address {
                    Some(Wire::Ip(ip)) if ip.len() == 4 => Address::ip(std::net::IpAddr::from(
                        <[u8; 4]>::try_from(ip.as_slice()).unwrap(),
                    )),
                    Some(Wire::Ip(ip)) if ip.len() == 16 => Address::ip(std::net::IpAddr::from(
                        <[u8; 16]>::try_from(ip.as_slice()).unwrap(),
                    )),
                    Some(Wire::Domain(domain)) => Address::Domain(domain.clone()),
                    _ => return Err(Error::Config("invalid rewrite address".into())),
                };
            }
        }
        Ok(destination)
    }
}
