use super::codec::Frame;
use crate::common::errors::{Error, Result};
use crate::{
    app::dispatcher::DefaultDispatcher,
    common::{
        net::{BoxPacketConn, BoxStream, Destination, Network},
        protocol::SessionContext,
    },
    features::inbound::{InboundHandler, InboundResult},
};
use async_trait::async_trait;
use serde::Deserialize;
use std::net::SocketAddr;
use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Semaphore, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Settings {
    pub max_clients: usize,
    pub max_flows: usize,
    pub idle_timeout: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            max_clients: 64,
            max_flows: 128,
            idle_timeout: 120,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1024).contains(&self.max_clients)
            || !(1..=4096).contains(&self.max_flows)
            || !(1..=3600).contains(&self.idle_timeout)
        {
            return Err(Error::Config(
                "UDPGW requires maxClients 1..1024, maxFlows 1..4096 and idleTimeout 1..3600"
                    .into(),
            ));
        }
        Ok(())
    }
}

pub struct Server {
    tag: String,
    settings: Settings,
    clients: Arc<Semaphore>,
    stopped: CancellationToken,
    dns_servers: Option<Vec<SocketAddr>>,
}
impl Server {
    pub fn new(tag: impl Into<String>, settings: Settings) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            tag: tag.into(),
            clients: Arc::new(Semaphore::new(settings.max_clients)),
            settings,
            stopped: CancellationToken::new(),
            dns_servers: None,
        })
    }
    #[cfg(test)]
    pub(super) fn with_dns_servers(mut self, servers: Vec<SocketAddr>) -> Self {
        self.dns_servers = Some(servers);
        self
    }
    pub async fn serve(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        let _permit = self.clients.clone().try_acquire_owned().map_err(|_| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "UDPGW client budget exhausted",
            ))
        })?;
        let stopped = self.stopped.child_token();
        let _guard = stopped.clone().drop_guard();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(32);
        let read = async {
            let mut flows: HashMap<u16, ServerFlow> = HashMap::new();
            loop {
                let frame = Frame::read(&mut reader).await?;
                if frame.flags & super::codec::KEEPALIVE != 0 {
                    continue;
                }
                flows.retain(|_, flow| !flow.task.is_finished());
                if frame.flags & super::codec::REBIND != 0 {
                    flows.remove(&frame.id);
                }
                if frame.flags & (super::codec::REBIND | super::codec::DNS)
                    == super::codec::REBIND | super::codec::DNS
                    && frame.payload.is_empty()
                    && frame.remote == SocketAddr::from(([127, 0, 0, 1], 53))
                {
                    continue; // MT-Box flow teardown; never emit an empty DNS datagram.
                }
                if frame.remote.port() == 0 {
                    continue;
                }
                if frame.flags & super::codec::DNS != 0 {
                    let dns_servers = self.dns_servers.clone().unwrap_or_else(system_dns_servers);
                    if let Some(payload) = forward_dns_query(
                        &dispatcher,
                        &self.tag,
                        remote,
                        frame.remote,
                        &frame.payload,
                        &dns_servers,
                    )
                    .await
                        && let Ok(reply) = encode_dns_reply(frame.id, frame.remote, &payload)
                    {
                        let _ = sender.try_send(reply);
                    }
                    continue;
                }
                if let Some(flow) = flows.get(&frame.id) {
                    if flow.remote != frame.remote {
                        continue;
                    }
                } else {
                    if flows.len() >= self.settings.max_flows {
                        continue;
                    }
                    let mut destination = Destination::from(frame.remote);
                    destination.network = Network::Udp;
                    let mut session = SessionContext::new(&self.tag, destination);
                    session.source = Some(remote);
                    let connection = match tokio::time::timeout(
                        Duration::from_secs(10),
                        dispatcher.connect_packet(session),
                    )
                    .await
                    {
                        Ok(Ok(connection)) => connection,
                        _ => continue, // Never bypass the selected outbound on routing/connector failure.
                    };
                    let connection_clone = connection.clone();
                    let reply = sender.clone();
                    let child = stopped.child_token();
                    let recv_cancel = child.clone();
                    let address = frame.remote;
                    let id = frame.id;
                    let idle = Duration::from_secs(self.settings.idle_timeout);
                    let activity = Arc::new(StdMutex::new(tokio::time::Instant::now()));
                    let receive_activity = activity.clone();
                    let task = tokio::spawn(async move {
                        loop {
                            let deadline = *receive_activity.lock().unwrap() + idle;
                            tokio::select! {
                                biased;
                                _ = recv_cancel.cancelled() => break,
                                result = tokio::time::timeout_at(deadline,connection_clone.recv()) => match result {
                                    Ok(Ok(payload)) => {
                                        *receive_activity.lock().unwrap() = tokio::time::Instant::now();
                                        if let Ok(frame) = encode_reply(id,address,&payload) { let _ = reply.try_send(frame); }
                                    }
                                    Err(_) if receive_activity.lock().unwrap().elapsed() < idle => continue,
                                    _ => break,
                                }
                            }
                        }
                        connection_clone.close();
                    });
                    flows.insert(
                        id,
                        ServerFlow {
                            remote: frame.remote,
                            connection,
                            task,
                            stopped: child,
                            activity,
                        },
                    );
                }
                let flow = flows.get(&frame.id).unwrap();
                *flow.activity.lock().unwrap() = tokio::time::Instant::now();
                if !matches!(
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        flow.connection.send(&frame.payload)
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    flows.remove(&frame.id);
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), Error>(())
        };
        let write = async {
            while let Some(frame) = receiver.recv().await {
                writer.write_all(&frame).await?;
                writer.flush().await?;
            }
            Ok::<(), Error>(())
        };
        tokio::select! {
            biased;
            _ = stopped.cancelled() => Err(Error::Closed),
            result = read => result,
            result = write => result,
        }
    }
}
struct ServerFlow {
    remote: SocketAddr,
    connection: BoxPacketConn,
    task: JoinHandle<()>,
    stopped: CancellationToken,
    activity: Arc<StdMutex<tokio::time::Instant>>,
}
impl Drop for ServerFlow {
    fn drop(&mut self) {
        self.stopped.cancel();
        self.connection.close();
        self.task.abort();
    }
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn handle_connection(&self, _: BoxStream, _: SocketAddr) -> Result<InboundResult> {
        Err(Error::Unsupported(
            "UDPGW requires multi-flow serve_connection".into(),
        ))
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.serve(stream, remote, dispatcher).await
    }
    fn shutdown(&self) {
        self.stopped.cancel();
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}

pub fn decode_client_frame(frame: &[u8]) -> Result<Frame> {
    Frame::decode(frame).map_err(Error::Io)
}

pub fn encode_reply(id: u16, remote: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let flags = if remote.is_ipv6() {
        super::codec::IPV6
    } else {
        0
    };
    Frame {
        flags,
        id,
        remote,
        payload: payload.to_vec(),
    }
    .encode()
    .map_err(Error::Io)
}

fn encode_dns_reply(id: u16, remote: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let flags = super::codec::DNS
        | if remote.is_ipv6() {
            super::codec::IPV6
        } else {
            0
        };
    Frame {
        flags,
        id,
        remote,
        payload: payload.to_vec(),
    }
    .encode()
    .map_err(Error::Io)
}

async fn forward_dns_query(
    dispatcher: &DefaultDispatcher,
    tag: &str,
    source: SocketAddr,
    requested: SocketAddr,
    query: &[u8],
    servers: &[SocketAddr],
) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return None;
    }
    let id = [query[0], query[1]];
    for server in servers.iter().copied() {
        let mut requested_destination = Destination::from(requested);
        requested_destination.network = Network::Udp;
        let mut requested_session = SessionContext::new(tag, requested_destination);
        requested_session.source = Some(source);
        let mut resolver = Destination::from(server);
        resolver.network = Network::Udp;
        let connection = match tokio::time::timeout(
            Duration::from_secs(2),
            dispatcher.connect_packet_to(requested_session, resolver),
        )
        .await
        {
            Ok(Ok(connection)) => connection,
            _ => continue,
        };
        let response = tokio::time::timeout(Duration::from_secs(2), async {
            connection.send(query).await?;
            loop {
                let payload = connection.recv().await?;
                if payload.len() >= 12 && payload[..2] == id && payload[2] & 0x80 != 0 {
                    return Ok::<_, Error>(payload);
                }
            }
        })
        .await;
        connection.close();
        if let Ok(Ok(response)) = response {
            return Some(response);
        }
    }
    None
}

fn system_dns_servers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    if cfg!(unix)
        && Path::new("/etc/resolv.conf").exists()
        && let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf")
    {
        for line in contents.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("nameserver")
                && let Some(value) = fields.next()
                && let Ok(address) = value.parse::<IpAddr>()
            {
                servers.push(SocketAddr::new(address, 53));
            }
        }
    }
    if servers.is_empty() {
        servers.extend([
            "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
            "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
        ]);
    }
    servers
}
