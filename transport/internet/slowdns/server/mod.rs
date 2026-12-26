//! Protocol-neutral SlowDNS ingress. DNS admission/output follows rust_proxy;
//! accepted smux streams belong to the configured inbound adapter, not SSH.
mod output;
mod packet;
mod state;

use super::{dns, session::Session};
use kcp_tokio::{KcpConfig, config::NodeDelayConfig, listener::KcpListener};
use output::{DnsRecord, dns_send_loop, route_outbound};
use packet::{ClientId, DnsKcpTransport, InboundPacket};
use state::ClientRegistry;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct Settings {
    pub domain: String,
    pub private_key: Option<[u8; 32]>,
    pub udp_limit: usize,
    pub max_sessions: usize,
    pub max_streams: usize,
    pub max_streams_per_session: usize,
    pub outbound_queue_bytes: usize,
    pub kcp_window: u32,
}
impl Settings {
    pub fn validate(&self) -> io::Result<()> {
        if self.domain.is_empty()
            || self.domain.split('.').any(|s| s.is_empty() || s.len() > 63)
            || self.domain.len() > 253
            || !(512..=4096).contains(&self.udp_limit)
            || self.max_sessions > 4096
            || self.max_streams > 65536
            || self.max_streams_per_session > 65536
            || self.max_sessions == 0
            || self.max_streams == 0
            || self.max_streams_per_session == 0
            || self.outbound_queue_bytes < 4096
            || self.outbound_queue_bytes > 64 * 1024 * 1024
            || !(32..=8192).contains(&self.kcp_window)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SlowDNS server settings",
            ));
        }
        Ok(())
    }
}

/// Effective resolver IP for the online map: a dns-router on the
/// same host stamps the original resolver IP into a private EDNS
/// option before forwarding, because the backend UDP source is
/// then the router itself. Trusted only from a loopback peer
/// (same model as X-Forwarded-For); a direct public query
/// carrying the option cannot spoof another resolver.
fn effective_resolver_ip(
    peer: std::net::IpAddr,
    forwarded: Option<std::net::IpAddr>,
) -> std::net::IpAddr {
    match forwarded {
        Some(ip) if peer.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() => ip,
        _ => peer,
    }
}

/// Resolver source is available for diagnostics, never the original client IP.
pub struct AcceptedStream {
    stream: smux::Stream,
    pub resolver_ip: Option<std::net::IpAddr>,
    pub client_id: [u8; 8],
    _global_slot: OwnedSemaphorePermit,
    _session_slot: OwnedSemaphorePermit,
}

/// Owns every UDP/KCP/session worker. Dropping cancels the entire listener.
pub struct Listener {
    address: SocketAddr,
    incoming: mpsc::Receiver<AcceptedStream>,
    cancel: CancellationToken,
    task: Option<JoinHandle<io::Result<()>>>,
}
impl Listener {
    pub async fn bind(address: SocketAddr, settings: Settings) -> io::Result<Self> {
        settings.validate()?;
        let socket = Arc::new(UdpSocket::bind(address).await?);
        let address = socket.local_addr()?;
        let cancel = CancellationToken::new();
        let (accepted, incoming) = mpsc::channel(settings.max_streams.min(1024));
        let token = cancel.clone();
        let task = tokio::spawn(run(socket, settings, accepted, token));
        Ok(Self {
            address,
            incoming,
            cancel,
            task: Some(task),
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub async fn accept(&mut self) -> io::Result<AcceptedStream> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "SlowDNS listener stopped"))
    }
    pub async fn close(&mut self) -> io::Result<()> {
        self.cancel.cancel();
        self.incoming.close();
        while self.incoming.try_recv().is_ok() {}
        if let Some(task) = self.task.take() {
            task.await.map_err(io::Error::other)??;
        }
        Ok(())
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn run(
    socket: Arc<UdpSocket>,
    settings: Settings,
    accepted: mpsc::Sender<AcceptedStream>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let _cancel_on_exit = cancel.clone().drop_guard();
    let domain: Vec<_> = settings
        .domain
        .trim_end_matches('.')
        .split('.')
        .map(|s| s.as_bytes().to_vec())
        .collect();
    let queues = Arc::new(Mutex::new(HashMap::new()));
    let clients = Arc::new(ClientRegistry::new(queues.clone(), settings.udp_limit));
    let notify = Arc::new(Notify::new());
    let (output, output_rx) = mpsc::channel(8192);
    let (input, input_rx) = mpsc::channel(8192);
    let transport = Arc::new(DnsKcpTransport::with_budget(
        input_rx,
        output,
        settings.outbound_queue_bytes,
    ));
    // Start every session at the 512-byte-budget MTU (TXT: 215, SVCB: 209).
    // Provider resolvers mix EDNS 512/1232 and some paths drop
    // larger responses; the MTU grows per session only after a
    // larger response is proven to arrive (see state::SizeState).
    let initial_budget = settings.udp_limit.min(512);
    let capacities: HashMap<_, _> = [
        16, 64, 10, 2, 5, 15, 33, 6, 12, 39, 99, 257, 13, 256, 35, 46, 48,
    ]
    .into_iter()
    .map(|q| (q, dns::compute_capacity(q, initial_budget)))
    .collect();
    let base = KcpConfig::new()
        .mtu((capacities[&16] - 2) as u32)
        .stream_mode(true)
        .window_size(settings.kcp_window, settings.kcp_window)
        .keep_alive(None)
        .nodelay_config(NodeDelayConfig::custom(true, 10, 2, true));
    let mut base = base;
    base.cleanup_interval = Duration::from_secs(1);
    base.max_pending_connections = settings.max_sessions.min(128);
    let peer_clients = clients.clone();
    let peer_capacities = capacities.clone();
    let peer_base = base.clone();
    let mut kcp = KcpListener::with_transport_and_config_provider(transport, base, move |id| {
        let qtype = peer_clients.qtype(id).unwrap_or(16);
        peer_base.clone().mtu(
            peer_capacities
                .get(&qtype)
                .copied()
                .unwrap_or(514)
                .saturating_sub(2)
                .max(80) as u32,
        )
    })
    .await
    .map_err(io::Error::other)?;
    // JoinSet owns and aborts workers on every error/return path.
    let mut workers = JoinSet::new();
    let router_clients = clients.clone();
    let router_notify = notify.clone();
    workers.spawn(async move {
        route_outbound(output_rx, router_clients, router_notify).await;
        Ok(())
    });
    let cleanup = clients.clone();
    workers.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            cleanup.expire(Duration::from_secs(240)).await;
        }
        #[allow(unreachable_code)]
        Ok(())
    });
    let (records, records_rx) = mpsc::channel(1024);
    workers.spawn(dns_send_loop(
        socket.clone(),
        records_rx,
        queues,
        clients.clone(),
        notify,
        settings.udp_limit,
    ));
    let session_clients = clients.clone();
    let session_cancel = cancel.clone();
    let session_settings = settings.clone();
    workers.spawn(async move {
        let mut sessions=JoinSet::new();
        let global=Arc::new(Semaphore::new(session_settings.max_streams));
        let slots=Arc::new(Semaphore::new(session_settings.max_sessions));
        loop {
            let permit=tokio::select! {
                _=session_cancel.cancelled()=>break,
                permit=slots.clone().acquire_owned()=>permit.map_err(io::Error::other)?,
            };
            let (stream,id)=tokio::select! {
                _=session_cancel.cancelled()=>break,
                stream=kcp.accept()=>stream.map_err(io::Error::other)?,
            };
            let clients=session_clients.clone();
            clients.set_mtu_handle(&id, stream.mtu_handle());
            let (generation,resolver_ip)=clients.activate(id).await;
            let token=session_cancel.clone();
            let settings=session_settings.clone();
            let accepted=accepted.clone();
            let global=global.clone();
            sessions.spawn(async move {
                let _permit=permit;
                let work=async {
                    let session=Session::accept_server(stream,settings.private_key.as_ref(),Duration::from_secs(30)).await?;
                    let slots=Arc::new(Semaphore::new(settings.max_streams_per_session));
                    loop {
                        let stream=session.accept_stream().await.map_err(io::Error::other)?;
                        let (Ok(global_slot),Ok(session_slot))=(global.clone().try_acquire_owned(),slots.clone().try_acquire_owned()) else { drop(stream); continue; };
                        let incoming=AcceptedStream {stream,resolver_ip,client_id:id.0,_global_slot:global_slot,_session_slot:session_slot};
                        // Queue admission is bounded. Dropping rejects this stream
                        // without blocking acceptance/teardown of other streams.
                        let _=accepted.try_send(incoming);
                    }
                    #[allow(unreachable_code)] Ok::<(),io::Error>(())
                };
                tokio::select! { _=token.cancelled()=>{}, result=work=>{ if let Err(error)=result { crate::common::errors::log_debug(format!("SlowDNS session {id}: {error}")); } } }
                clients.retire(&id,generation).await;
            });
            while sessions.try_join_next().is_some() {}
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        kcp.close().await.map_err(io::Error::other)?;
        Ok(())
    });
    let mut buf = vec![0; 4096];
    let mut scratch = Vec::with_capacity(255);
    let result = loop {
        tokio::select! {
            biased;
            _=cancel.cancelled()=>break Ok(()),
            finished=workers.join_next()=>break Err(io::Error::other(format!("SlowDNS worker stopped: {finished:?}"))),
            received=socket.recv_from(&mut buf)=>{
                let (len,addr)=match received {Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::ConnectionReset=>continue,Err(e)=>break Err(e)};
                let Ok(query)=dns::parse_query(&buf[..len]) else {continue};
                let resolver_ip=effective_resolver_ip(addr.ip(),query.forwarded_resolver_ip);
                let (response,decoded)=dns::policy::response_for_with_scratch(query,&domain,settings.udp_limit,&mut scratch);
                let mut record=DnsRecord{response,addr,client_id:None};
                if let Some(decoded)=decoded {
                    let id=ClientId(decoded.client_id);
                    if !clients.observe(id,resolver_ip,record.response.query.qtype(),settings.max_sessions.saturating_mul(2)).await {continue}
                    record.client_id=Some(id);
                    clients.check_una(&id,&decoded.packets);
                    for packet in decoded.packets { if input.try_send(InboundPacket{client_id:id,packet}).is_err(){break} }
                }
                if let Err(mpsc::error::TrySendError::Closed(_))=records.try_send(record) {break Err(io::Error::new(io::ErrorKind::BrokenPipe,"SlowDNS response queue closed"))}
            }
        }
    };
    cancel.cancel();
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    result
}

impl tokio::io::AsyncRead for AcceptedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for AcceptedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings() -> Settings {
        Settings {
            domain: "t.example".into(),
            private_key: Some([42; 32]),
            udp_limit: 1232,
            max_sessions: 8,
            max_streams: 16,
            max_streams_per_session: 4,
            outbound_queue_bytes: 4 * 1024 * 1024,
            kcp_window: 1024,
        }
    }
    #[test]
    fn forwarded_resolver_trusted_only_from_loopback() {
        let forwarded: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        // dns-router on the same host: stamp wins over 127.0.0.1.
        assert_eq!(
            effective_resolver_ip("127.0.0.1".parse().unwrap(), Some(forwarded)),
            forwarded
        );
        assert_eq!(
            effective_resolver_ip("::1".parse().unwrap(), Some(forwarded)),
            forwarded
        );
        // Direct public query: stamp ignored, peer is the resolver.
        let peer: std::net::IpAddr = "198.51.100.9".parse().unwrap();
        assert_eq!(effective_resolver_ip(peer, Some(forwarded)), peer);
        // No stamp / bogus stamp: peer unchanged.
        assert_eq!(
            effective_resolver_ip("127.0.0.1".parse().unwrap(), None),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            effective_resolver_ip(
                "127.0.0.1".parse().unwrap(),
                Some("0.0.0.0".parse().unwrap())
            ),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
    }
    fn client_settings(address: SocketAddr, key: [u8; 32]) -> super::super::config::Settings {
        client_settings_qtype(address, key, "TXT")
    }
    fn client_settings_qtype(
        address: SocketAddr,
        key: [u8; 32],
        qtype: &str,
    ) -> super::super::config::Settings {
        let public = crate::common::crypto::x25519::PublicKey::from(
            &crate::common::crypto::x25519::StaticSecret::from(key),
        );
        super::super::config::JsonSettings {
            domain: "t.example".into(),
            public_key: public
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            resolver: super::super::config::ResolverInput::One(format!("udp://{address}")),
            qtype: Some(qtype.into()),
            ..Default::default()
        }
        .build()
        .unwrap()
    }
    #[tokio::test]
    async fn listener_authentication_multiplex_close_and_port_release() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut listener = Listener::bind("127.0.0.1:0".parse().unwrap(), settings())
            .await
            .unwrap();
        let address = listener.local_addr();
        let bad = super::super::client::Client::new(client_settings(address, [99; 32]));
        let bad_handshake = {
            let bad = bad.clone();
            tokio::spawn(async move { bad.open_stream().await })
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "unauthenticated stream admitted"
        );
        bad.shutdown();
        assert!(bad_handshake.await.unwrap().is_err());
        let client = super::super::client::Client::new(client_settings(address, [42; 32]));
        tokio::time::timeout(Duration::from_secs(10), async {
            let (a, b) = tokio::join!(client.open_stream(), client.open_stream());
            let (mut a, mut b) = (a.unwrap(), b.unwrap());
            // smux SYNs are buffered until writes wake the carrier.
            a.write_all(b"one").await.unwrap();
            b.write_all(b"two").await.unwrap();
            let mut first = listener.accept().await.unwrap();
            let mut second = listener.accept().await.unwrap();
            assert_eq!(first.client_id, second.client_id);
            assert_eq!(first.resolver_ip, Some("127.0.0.1".parse().unwrap()));
            for stream in [&mut first, &mut second] {
                let mut bytes = [0; 3];
                stream.read_exact(&mut bytes).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            }
            let mut bytes = [0; 3];
            a.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"one");
            b.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"two");
            listener.close().await.unwrap();
            let mut byte = [0];
            let end = tokio::time::timeout(Duration::from_secs(2), first.read(&mut byte))
                .await
                .expect("server close left stream alive");
            assert!(matches!(end, Ok(0) | Err(_)));
        })
        .await
        .expect("listener relay timed out");
        client.shutdown();
        // Windows can hold the UDP port briefly after close; retry
        // for a bounded window instead of asserting instant release.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if UdpSocket::bind(address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("UDP port leaked after close");
    }
    #[tokio::test]
    async fn listener_svcb_qtype_bulk_echo() {
        // SVCB (64) is the qtype provider resolvers that drop TXT
        // answers (XL) pass; prove the full carrier both ways with
        // bulk data so downstream MTU probing/grow runs over SVCB.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut listener = Listener::bind("127.0.0.1:0".parse().unwrap(), settings())
            .await
            .unwrap();
        let address = listener.local_addr();
        let client =
            super::super::client::Client::new(client_settings_qtype(address, [42; 32], "SVCB"));
        tokio::time::timeout(Duration::from_secs(30), async {
            let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
            let client_payload = payload.clone();
            let task_client = client.clone();
            let client_task = tokio::spawn(async move {
                let mut stream = task_client.open_stream().await.unwrap();
                // smux SYN is buffered until a write wakes the carrier.
                stream.write_all(&client_payload[..1]).await.unwrap();
                let total = client_payload.len();
                let (mut read, mut write) = tokio::io::split(stream);
                let writer = tokio::spawn(async move {
                    write.write_all(&client_payload[1..]).await.unwrap();
                });
                let mut echoed = vec![0u8; total];
                read.read_exact(&mut echoed).await.unwrap();
                writer.await.unwrap();
                echoed
            });
            let mut accepted = listener.accept().await.unwrap();
            let mut received = vec![0u8; payload.len()];
            accepted.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
            accepted.write_all(&payload).await.unwrap();
            assert_eq!(client_task.await.unwrap(), payload);
            listener.close().await.unwrap();
        })
        .await
        .expect("SVCB carrier timed out");
        client.shutdown();
    }
    #[tokio::test]
    #[ignore = "requires XRAY_SLOWDNS_CARRIER_PEER built from Go baseline"]
    async fn go_client_to_rust_listener_all_qtypes_and_teardown() {
        let binary =
            std::env::var_os("XRAY_SLOWDNS_CARRIER_PEER").expect("set XRAY_SLOWDNS_CARRIER_PEER");
        let key = [42; 32];
        let public = crate::common::crypto::x25519::PublicKey::from(
            &crate::common::crypto::x25519::StaticSecret::from(key),
        );
        let public: String = public
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        for qtype in [
            "TXT", "NULL", "NS", "CNAME", "MX", "SRV", "SOA", "PTR", "DNAME", "SPF", "CAA",
            "HINFO", "URI", "NAPTR", "RRSIG", "DNSKEY",
        ] {
            let settings = Settings {
                domain: "t.example".into(),
                private_key: Some(key),
                udp_limit: 1232,
                max_sessions: 8,
                max_streams: 16,
                max_streams_per_session: 4,
                outbound_queue_bytes: 4 * 1024 * 1024,
                kcp_window: 1024,
            };
            let mut listener = Listener::bind("127.0.0.1:0".parse().unwrap(), settings)
                .await
                .unwrap();
            let address = listener.local_addr();
            let mut client = tokio::process::Command::new(&binary)
                .args([
                    "-mode",
                    "client",
                    "-resolver",
                    &address.to_string(),
                    "-public-key",
                    &public,
                    "-qtype",
                    qtype,
                ])
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            tokio::time::timeout(Duration::from_secs(65), async {
                let mut echoes = JoinSet::new();
                for _ in 0..3 {
                    let mut incoming = listener.accept().await.unwrap();
                    echoes.spawn(async move {
                        let (mut read, mut write) = tokio::io::split(&mut incoming);
                        tokio::io::copy(&mut read, &mut write).await.unwrap();
                    });
                }
                assert!(
                    client.wait().await.unwrap().success(),
                    "Go {qtype} echo failed"
                );
                listener.close().await.unwrap();
                echoes.abort_all();
                while echoes.join_next().await.is_some() {}
            })
            .await
            .unwrap_or_else(|_| panic!("Go {qtype} test timed out"));
            let rebound = UdpSocket::bind(address)
                .await
                .expect("listener shutdown retained UDP socket");
            drop(rebound);
            eprintln!("Go -> Rust {qtype}: 3 x 224 KiB echoed; UDP port released");
        }
    }
}
