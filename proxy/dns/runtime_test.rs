use super::dns::DnsOutbound;
use crate::{
    common::{
        errors::{Error, Result},
        net::{Address, BoxStream, Destination, Network},
        protocol::SessionContext,
    },
    features::{
        dns::{DnsClient, IPOption},
        feature::Feature,
        outbound::OutboundHandler,
    },
};
use async_trait::async_trait;
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
};

struct Resolver {
    seen: Mutex<Vec<(String, IPOption)>>,
    slow: Semaphore,
    active: Arc<AtomicUsize>,
}
impl Resolver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(vec![]),
            slow: Semaphore::new(0),
            active: Arc::new(AtomicUsize::new(0)),
        })
    }
}
struct Active(Arc<AtomicUsize>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Feature for Resolver {
    fn feature_type(&self) -> &'static str {
        "dns_client"
    }
}
#[async_trait]
impl DnsClient for Resolver {
    async fn lookup_ip_with_option(
        &self,
        domain: &str,
        option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        self.seen.lock().unwrap().push((domain.to_owned(), option));
        if domain.starts_with("slow.") {
            self.active.fetch_add(1, Ordering::SeqCst);
            let _active = Active(self.active.clone());
            self.slow
                .acquire()
                .await
                .map_err(|_| Error::Closed)?
                .forget();
        }
        if domain.starts_with("negative.") {
            return Err(Error::DnsRCode(3).context("app/dns: returning nil"));
        }
        if domain.starts_with("empty.") {
            return Err(Error::DnsEmptyResponse);
        }
        if domain.starts_with("timeout.") {
            return Err(Error::Timeout);
        }
        if domain.starts_with("nil.") {
            return Ok((vec![], 37));
        }
        let address = if option.ipv6_enable {
            "2001:db8::8"
        } else {
            "192.0.2.8"
        }
        .parse()
        .unwrap();
        let count = if domain.starts_with("large.") { 600 } else { 1 };
        Ok((
            vec![address; count],
            if domain.starts_with("zero.") { 0 } else { 37 },
        ))
    }
}
fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    crate::app::dns::dnscommon::build_query(name, qtype, id, None, 0).unwrap()
}
// Minimal DNS wire helper (own codec, no external resolver crate).
#[allow(dead_code)]
pub(super) struct Answer {
    pub ttl: u32,
    pub rtype: u16,
}
#[allow(dead_code)]
pub(super) struct Message {
    pub id: u16,
    pub response_code: u16,
    pub answers: Vec<Answer>,
    pub additionals: Vec<Answer>,
}
impl Message {
    pub(super) fn from_vec(wire: &[u8]) -> std::result::Result<Self, ()> {
        if wire.len() < 12 {
            return Err(());
        }
        let read16 = |p: usize| u16::from_be_bytes([wire[p], wire[p + 1]]);
        let mut cursor = 12;
        let skip_name = |wire: &[u8], mut cursor: usize| -> std::result::Result<usize, ()> {
            loop {
                let len = *wire.get(cursor).ok_or(())? as usize;
                cursor += 1;
                if len == 0 {
                    return Ok(cursor);
                }
                if len & 0xc0 == 0xc0 {
                    return Ok(cursor + 1);
                }
                cursor += len;
            }
        };
        for _ in 0..read16(4) {
            cursor = skip_name(wire, cursor)? + 4;
        }
        let mut sections = Vec::new();
        for count in [read16(6), read16(8), read16(10)] {
            let mut records = Vec::new();
            for _ in 0..count {
                cursor = skip_name(wire, cursor)?;
                if cursor + 10 > wire.len() {
                    return Err(());
                }
                let rtype = read16(cursor);
                let ttl = u32::from_be_bytes(wire[cursor + 4..cursor + 8].try_into().unwrap());
                let len = usize::from(read16(cursor + 8));
                cursor += 10 + len;
                records.push(Answer { ttl, rtype });
            }
            sections.push(records);
        }
        let mut sections = sections.into_iter();
        Ok(Self {
            id: read16(0),
            response_code: u16::from(wire[3] & 15),
            answers: sections.next().unwrap(),
            additionals: {
                sections.next();
                sections.next().unwrap()
            },
        })
    }
}

fn session(network: Network) -> SessionContext {
    let mut destination = Destination::new(Address::ip("127.0.0.1".parse().unwrap()), 53);
    destination.network = network;
    SessionContext::new("test", destination)
}
async fn read_tcp(stream: &mut BoxStream) -> Message {
    tokio::time::timeout(Duration::from_secs(2), async {
        let size = stream.read_u16().await.unwrap();
        let mut wire = vec![0; usize::from(size)];
        stream.read_exact(&mut wire).await.unwrap();
        Message::from_vec(&wire).unwrap()
    })
    .await
    .expect("DNS TCP reply stalled")
}
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn udp_connector_resolves_both_families_and_preserves_errors_and_zero_ttl() {
    let resolver = Resolver::new();
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone());
    let connection = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    for (id, name, qtype, code, answers, ttl) in [
        (1, "cold.example.", 28, 0, 1, 37),
        (2, "zero.example.", 1, 0, 1, 0),
        (3, "negative.example.", 28, 3, 0, 0),
        (4, "empty.example.", 1, 0, 0, 0),
        (5, "example.", 65, 0, 0, 0),
    ] {
        connection.send(&query(id, name, qtype)).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), connection.recv())
            .await
            .unwrap()
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.id, id);
        assert_eq!(reply.response_code, code);
        assert_eq!(reply.answers.len(), answers);
        for answer in reply.answers {
            assert_eq!(answer.ttl, ttl);
        }
    }
    let seen = resolver.seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert_eq!(
        seen[0],
        (
            "cold.example.".into(),
            IPOption {
                ipv4_enable: false,
                ipv6_enable: true,
                fake_enable: true
            }
        )
    );
    assert_eq!(
        seen[1],
        (
            "zero.example.".into(),
            IPOption {
                ipv4_enable: true,
                ipv6_enable: false,
                fake_enable: true
            }
        )
    );
    drop(seen);
    connection.close();
    assert!(matches!(connection.recv().await, Err(Error::Closed)));
    assert!(connection.send(b"late").await.is_err());
}

#[tokio::test]
async fn ignored_messages_have_no_synthetic_servfail_and_do_not_close_udp_flow() {
    let resolver = Resolver::new();
    let handler = DnsOutbound::with_client("dns".into(), resolver);
    let connection = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    connection.send(&[]).await.unwrap();
    connection.send(b"invalid").await.unwrap();
    for (id, name) in [(1, "timeout.example."), (2, "nil.example.")] {
        connection.send(&query(id, name, 1)).await.unwrap();
    }
    connection
        .send(&query(3, "success.example.", 1))
        .await
        .unwrap();
    let reply = Message::from_vec(
        &tokio::time::timeout(Duration::from_secs(2), connection.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply.id, 3);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), connection.recv())
            .await
            .is_err()
    );
    connection.close();
}

#[tokio::test]
async fn tcp_pipelines_queries_and_never_loses_partial_next_frame() {
    let resolver = Resolver::new();
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone());
    let mut connection = handler.connect(&session(Network::Tcp)).await.unwrap();
    let slow = query(1, "slow.example.", 1);
    connection.write_u16(slow.len() as u16).await.unwrap();
    for fragment in slow.chunks(3) {
        connection.write_all(fragment).await.unwrap();
    }
    // Empty frames must be ignored rather than end the request loop.
    connection.write_all(&[0, 0]).await.unwrap();
    let fast = query(2, "fast.example.", 28);
    connection.write_u16(fast.len() as u16).await.unwrap();
    connection.write_all(&fast).await.unwrap();
    let tail = query(3, "tail.example.", 1);
    let length = (tail.len() as u16).to_be_bytes();
    connection.write_all(&length[..1]).await.unwrap();
    assert_eq!(read_tcp(&mut connection).await.id, 2);
    connection.write_all(&length[1..]).await.unwrap();
    connection.write_all(&tail).await.unwrap();
    assert_eq!(read_tcp(&mut connection).await.id, 3);
    resolver.slow.add_permits(1);
    assert_eq!(read_tcp(&mut connection).await.id, 1);
    for id in 10..42 {
        let wire = query(id, "pipeline.example.", 1);
        connection.write_u16(wire.len() as u16).await.unwrap();
        connection.write_all(&wire).await.unwrap();
    }
    let mut ids = std::collections::BTreeSet::new();
    for _ in 10..42 {
        ids.insert(read_tcp(&mut connection).await.id);
    }
    assert_eq!(ids, (10..42).collect());
    drop(connection);
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tcp_oversized_and_partial_frames_terminate_connection() {
    for prefix in [vec![0x20, 0x01], vec![0x00]] {
        let handler = DnsOutbound::with_client("dns".into(), Resolver::new());
        let mut connection = handler.connect(&session(Network::Tcp)).await.unwrap();
        connection.write_all(&prefix).await.unwrap();
        if prefix.len() == 1 {
            connection.shutdown().await.unwrap();
        }
        let mut data = [0; 1];
        // proxyman/outbound interrupts the writer on malformed framing;
        // the direct CNC adapter preserves io.ErrClosedPipe (BrokenPipe).
        let error = tokio::time::timeout(Duration::from_secs(2), connection.read(&mut data))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
}

#[tokio::test]
async fn closing_or_shutdown_cancels_outstanding_lookups_and_wakes_receivers() {
    let resolver = Resolver::new();
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone());
    let connection = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    connection
        .send(&query(1, "slow.example.", 1))
        .await
        .unwrap();
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 1);
    connection.close();
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 0);
    let packet = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    let mut tcp = handler.connect(&session(Network::Tcp)).await.unwrap();
    packet.send(&query(2, "slow.example.", 1)).await.unwrap();
    let wire = query(3, "slow.example.", 28);
    tcp.write_u16(wire.len() as u16).await.unwrap();
    tcp.write_all(&wire).await.unwrap();
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 2);
    handler.shutdown();
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 0);
    assert!(packet.recv().await.is_err());
    let mut byte = [0; 1];
    assert_eq!(tcp.read(&mut byte).await.unwrap(), 0);
    assert!(matches!(
        handler.connect_packet(&session(Network::Udp)).await,
        Err(Error::Closed)
    ));
}

#[tokio::test]
async fn oversized_response_closes_udp_session() {
    let handler = DnsOutbound::with_client("dns".into(), Resolver::new());
    let packet = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    packet.send(&query(1, "large.example.", 28)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), packet.recv())
            .await
            .unwrap()
            .is_err()
    );
    assert!(packet.send(&query(2, "valid.example.", 1)).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn idle_timer_uses_periodic_activity_checks() {
    let handler = DnsOutbound::with_client("dns".into(), Resolver::new())
        .with_idle_timeout(Duration::from_secs(3));
    let packet = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    settle().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    packet.send(&query(1, "valid.example.", 1)).await.unwrap();
    packet.recv().await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    // There has been activity in the previous period, so expiry occurs at the
    // next empty check (t=6), not at t=5 measured from the last request.
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(packet.recv().await.is_err());
}

#[tokio::test]
#[ignore = "requires Go and /root/Xray-core"]
async fn independent_go_client_drives_dispatcher_dns_proxy_over_tcp_and_udp() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    let path = std::env::temp_dir().join(format!(
        "xray-proxy-dns-peer-{}-{}",
        std::process::id(),
        crate::common::uuid::Uuid::new_v4()
    ));
    struct Executable(std::path::PathBuf);
    impl Drop for Executable {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _executable = Executable(path.clone());
    let build = tokio::process::Command::new("go")
        .args(["build", "-o"])
        .arg(&path)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testing/interop/dns-proxy/peer.go"
        ))
        .current_dir("/root/Xray-core")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut peer = tokio::process::Command::new(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(peer.stdout.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
    let instance=Arc::new(crate::core::Instance::new(serde_json::from_value(serde_json::json!({
        "dns":{"servers":[ready["upstream"].as_str().unwrap().replace("udp+local://","udp://")],"disableCache":true},
        "outbounds":[{"protocol":"dns","tag":"dns"}]
    })).unwrap()).unwrap());
    struct Task(tokio::task::JoinHandle<()>);
    impl Drop for Task {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let tcp_instance = instance.clone();
    let _tcp = Task(tokio::spawn(async move {
        loop {
            let (stream, _) = tcp.accept().await.unwrap();
            let dispatcher = tcp_instance.dispatcher.clone();
            tokio::spawn(async move {
                let _ = dispatcher
                    .dispatch(Box::pin(stream), session(Network::Tcp))
                    .await;
            });
        }
    }));
    let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_address = udp.local_addr().unwrap();
    let udp_instance = instance.clone();
    let _udp = Task(tokio::spawn(async move {
        let mut payload = vec![0; 8192];
        loop {
            let (size, remote) = udp.recv_from(&mut payload).await.unwrap();
            let query = payload[..size].to_vec();
            let udp = udp.clone();
            let dispatcher = udp_instance.dispatcher.clone();
            tokio::spawn(async move {
                let connection = dispatcher
                    .connect_packet(session(Network::Udp))
                    .await
                    .unwrap();
                connection.send(&query).await.unwrap();
                let reply = connection.recv().await.unwrap();
                udp.send_to(&reply, remote).await.unwrap();
                connection.close();
            });
        }
    }));
    let mut input = peer.stdin.take().unwrap();
    input
        .write_all(
            serde_json::to_string(
                &serde_json::json!({"tcp":tcp_address.to_string(),"udp":udp_address.to_string()}),
            )
            .unwrap()
            .as_bytes(),
        )
        .await
        .unwrap();
    input.write_all(b"\n").await.unwrap();
    drop(input);
    line.clear();
    tokio::time::timeout(Duration::from_secs(15), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(!line.is_empty(), "Go peer exited before its result");
    let result: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(result["queries"], 10);
    let result = peer.wait_with_output().await.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    instance.dispatcher.close().unwrap();
    instance.dns_client.shutdown();
}

#[tokio::test]
async fn own_tcp_link_forwards_without_parsing_and_dials_after_first_nonempty_frame() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut root = crate::app::dns::DnsClient::new();
    root.add_server(crate::app::dns::DnsServerConfig {
        address: format!("tcp+local://{address}"),
        tag: Some("owner".into()),
        ..Default::default()
    })
    .unwrap();
    let root = Arc::new(root);
    let weak = Arc::downgrade(&root);
    let handler = DnsOutbound::new("dns".into(), root.clone());
    let mut context = SessionContext::new(
        "owner",
        Destination::tcp(Address::ip(address.ip()), address.port()),
    );
    context.skip_dns_resolve = true;
    let mut connection = handler.connect(&context).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
    connection.write_all(&[0, 0]).await.unwrap();
    settle().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
    let payload = b"not a DNS question";
    connection.write_u16(payload.len() as u16).await.unwrap();
    connection.write_all(payload).await.unwrap();
    let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(upstream.read_u16().await.unwrap(), payload.len() as u16);
    let mut body = vec![0; payload.len()];
    upstream.read_exact(&mut body).await.unwrap();
    assert_eq!(body, payload);
    upstream.write_u16(payload.len() as u16).await.unwrap();
    upstream.write_all(payload).await.unwrap();
    assert_eq!(connection.read_u16().await.unwrap(), payload.len() as u16);
    connection.read_exact(&mut body).await.unwrap();
    assert_eq!(body, payload);
    handler.shutdown();
    settle().await;
    let mut byte = [0; 1];
    assert_eq!(connection.read(&mut byte).await.unwrap(), 0);
    assert_eq!(upstream.read(&mut byte).await.unwrap(), 0);
    drop(connection);
    drop(handler);
    drop(root);
    settle().await;
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn own_udp_link_forwards_packets_and_shutdown_releases_root_without_a_cycle() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let mut root = crate::app::dns::DnsClient::new();
    root.add_server(crate::app::dns::DnsServerConfig {
        address: format!("udp+local://{address}"),
        tag: Some("owner".into()),
        ..Default::default()
    })
    .unwrap();
    let root = Arc::new(root);
    let weak = Arc::downgrade(&root);
    let handler = DnsOutbound::with_client("dns".into(), root.clone());
    let connection = handler
        .connect_packet(&SessionContext::new(
            "owner",
            Destination::udp(Address::ip(address.ip()), address.port()),
        ))
        .await
        .unwrap();
    connection.send(b"raw query").await.unwrap();
    let mut body = [0; 128];
    let (size, remote) = upstream.recv_from(&mut body).await.unwrap();
    assert_eq!(&body[..size], b"raw query");
    upstream.send_to(b"raw reply", remote).await.unwrap();
    assert_eq!(connection.recv().await.unwrap(), b"raw reply");
    handler.shutdown();
    assert!(matches!(connection.recv().await, Err(Error::Closed)));
    assert!(connection.send(b"late").await.is_err());
    drop(root);
    drop(handler);
    assert!(
        weak.upgrade().is_none(),
        "accepted own-link must not retain the resolver cyclically"
    );
}

#[test]
fn rule_order_and_matching_agree_with_actual_go_handler() {
    use prost::Message;
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../testing/interop/dns-proxy/testdata/xray_proxy_dns_rules.json"
    ))
    .unwrap();
    for (index, row) in rows.iter().enumerate() {
        let config = super::config_pb::Config::decode(
            crate::common::hex::decode(row["wire"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let handler = DnsOutbound::with_client("dns".into(), Resolver::new()).with_config(config);
        if !row["error"].as_str().unwrap().is_empty() {
            assert!(handler.is_err(), "case {index}");
            continue;
        }
        let handler = handler.unwrap();
        for example in row["matches"].as_array().unwrap() {
            let (action, rcode) = handler.apply_rules(
                example["qtype"].as_u64().unwrap() as u16,
                example["domain"].as_str().unwrap(),
            );
            assert_eq!(
                (action as i32, rcode),
                (
                    example["action"].as_i64().unwrap() as i32,
                    example["rcode"].as_u64().unwrap() as u16
                ),
                "case {index}: {example}"
            );
        }
    }
}

enum TestLink {
    Tcp(BoxStream),
    Udp(crate::common::net::BoxPacketConn),
}
impl TestLink {
    async fn send(&mut self, wire: &[u8]) {
        match self {
            Self::Tcp(stream) => {
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(wire).await.unwrap();
            }
            Self::Udp(connection) => connection.send(wire).await.unwrap(),
        }
    }
    async fn recv(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(15), async {
            match self {
                Self::Tcp(stream) => {
                    let length = stream.read_u16().await.unwrap();
                    let mut wire = vec![0; length as usize];
                    stream.read_exact(&mut wire).await.unwrap();
                    wire
                }
                Self::Udp(connection) => connection.recv().await.unwrap(),
            }
        })
        .await
        .expect("DNS flow stalled")
    }
}
impl Drop for TestLink {
    fn drop(&mut self) {
        if let Self::Udp(connection) = self {
            connection.close();
        }
    }
}

#[tokio::test]
async fn direct_rewrite_preserves_wire_and_one_lazy_connection_for_all_four_network_pairs() {
    use crate::common::{
        buf::Buffer,
        protocol::dns::{DnsTcpReader, DnsTcpWriter},
    };
    for source in [Network::Tcp, Network::Udp] {
        for target in [Network::Tcp, Network::Udp] {
            let received = Arc::new(AtomicUsize::new(0));
            let (tcp, udp, address) = if target == Network::Tcp {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                (Some(listener), None, address)
            } else {
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address = socket.local_addr().unwrap();
                (None, Some(socket), address)
            };
            let counter = received.clone();
            let server = tokio::spawn(async move {
                if let Some(tcp) = tcp {
                    let (mut stream, _) = tcp.accept().await.unwrap();
                    let mut requests = vec![];
                    for _ in 0..2 {
                        requests.push(
                            DnsTcpReader::read_message(&mut stream)
                                .await
                                .unwrap()
                                .as_slice()
                                .to_vec(),
                        );
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    for request in requests.iter().rev() {
                        DnsTcpWriter::write_message(&mut stream, &Buffer::from_bytes(request))
                            .await
                            .unwrap();
                    }
                    requests
                } else {
                    let socket = udp.unwrap();
                    let mut buffer = vec![0; 8192];
                    let mut requests = vec![];
                    let mut remote = None;
                    for _ in 0..2 {
                        let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                        assert!(remote.is_none() || remote == Some(peer));
                        remote = Some(peer);
                        requests.push(buffer[..size].to_vec());
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    for request in requests.iter().rev() {
                        socket.send_to(request, remote.unwrap()).await.unwrap();
                    }
                    requests
                }
            });
            let resolver = Resolver::new();
            let settings:crate::infra::conf::dns_proxy::DnsProxyConfig=serde_json::from_value(serde_json::json!({
                "rewriteAddress":"127.0.0.1","rewritePort":address.port(),"rewriteNetwork":if target==Network::Tcp{"tcp"}else{"udp"},
                "rules":[
                    {"action":"drop","domain":["full:drop.example"]},
                    {"action":"return","domain":["full:return.example"],"rCode":5},
                    {"action":"hijack","domain":["full:resolve.example","full:nonip.example"],"rCode":3},
                    {"action":"direct"}
                ]
            })).unwrap();
            let handler = DnsOutbound::with_client("dns".into(), resolver.clone())
                .with_config(settings.build().unwrap())
                .unwrap();
            let mut link = if source == Network::Tcp {
                TestLink::Tcp(handler.connect(&session(source)).await.unwrap())
            } else {
                TestLink::Udp(handler.connect_packet(&session(source)).await.unwrap())
            };
            link.send(b"malformed DNS").await;
            link.send(&query(1, "drop.example.", 1)).await;
            link.send(&query(2, "return.example.", 28)).await;
            let returned = Message::from_vec(&link.recv().await).unwrap();
            assert_eq!(returned.id, 2);
            assert_eq!(returned.response_code, 5);
            link.send(&query(3, "resolve.example.", 28)).await;
            let hijacked = Message::from_vec(&link.recv().await).unwrap();
            assert_eq!(hijacked.id, 3);
            assert_eq!(hijacked.answers.len(), 1);
            assert_eq!(hijacked.response_code, 0);
            link.send(&query(4, "nonip.example.", 15)).await;
            assert_eq!(
                Message::from_vec(&link.recv().await).unwrap().response_code,
                3
            );
            assert_eq!(
                received.load(Ordering::SeqCst),
                0,
                "upstream opened before Direct"
            );
            let mut first = query(5, "first.direct.", 65);
            first.extend_from_slice(b"opaque extra bytes");
            let second = query(6, "second.direct.", 1);
            link.send(&first).await;
            link.send(&second).await;
            assert_eq!(link.recv().await, second);
            assert_eq!(link.recv().await, first);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), server)
                    .await
                    .unwrap()
                    .unwrap(),
                vec![first, second]
            );
            assert_eq!(resolver.seen.lock().unwrap().len(), 1);
            handler.shutdown();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn json_builder_applies_dns_settings_and_selected_user_level_idle_policy() {
    use crate::features::outbound::OutboundManager;
    let instance=crate::core::Instance::new(serde_json::from_value(serde_json::json!({
        "policy":{"levels":{"7":{"connIdle":2},"0":{"connIdle":30}}},
        "outbounds":[{"protocol":"dns","tag":"dns","settings":{"userLevel":7,"rules":[{"action":"return","rCode":5}]}}]
    })).unwrap()).unwrap();
    let handler = instance.outbound_manager.get_handler("dns").await.unwrap();
    let packet = handler
        .connect_packet(&session(Network::Udp))
        .await
        .unwrap();
    settle().await;
    packet.send(&query(1, "return.example.", 1)).await.unwrap();
    assert_eq!(
        Message::from_vec(&packet.recv().await.unwrap())
            .unwrap()
            .response_code,
        5
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    assert!(packet.recv().await.is_err());
    instance.close().unwrap();
}

#[tokio::test]
async fn udp_return_obeys_incoming_zero_buffer_policy_and_close_unblocks_write() {
    use crate::common::stream_ext::FutureExt;
    let settings: crate::infra::conf::dns_proxy::DnsProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":[{"action":"return","rCode":5}]}))
            .unwrap();
    let handler = DnsOutbound::with_client("dns".into(), Resolver::new())
        .with_config(settings.build().unwrap())
        .unwrap();
    let connection = handler
        .connect_packet(&session(Network::Udp).with_buffer_policy(0))
        .await
        .unwrap();
    connection
        .send(&query(1, "first.example.", 1))
        .await
        .unwrap();
    let wire = query(2, "second.example.", 28);
    let second = connection.send(&wire);
    tokio::pin!(second);
    assert!(
        second.as_mut().now_or_never().is_none(),
        "second Return must backpressure"
    );
    assert_eq!(
        Message::from_vec(&connection.recv().await.unwrap())
            .unwrap()
            .id,
        1
    );
    second.await.unwrap();
    let wire = query(3, "third.example.", 1);
    let third = connection.send(&wire);
    tokio::pin!(third);
    assert!(third.as_mut().now_or_never().is_none());
    connection.close();
    assert!(matches!(third.await, Err(Error::Closed)));
    assert!(matches!(connection.recv().await, Err(Error::Closed)));
}

#[tokio::test]
async fn udp_hijack_backpressured_responses_are_released_by_shutdown() {
    let resolver = Resolver::new();
    let weak = Arc::downgrade(&resolver);
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone());
    let connection = handler
        .connect_packet(&session(Network::Udp).with_buffer_policy(0))
        .await
        .unwrap();
    for id in 0..32 {
        connection
            .send(&query(id, "hijack.example.", 1))
            .await
            .unwrap();
    }
    settle().await;
    assert_eq!(resolver.seen.lock().unwrap().len(), 32);
    handler.shutdown();
    drop(connection);
    drop(handler);
    drop(resolver);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if weak.upgrade().is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("blocked Hijack writers retained DNS client after shutdown");
}

#[tokio::test]
async fn udp_response_batch_cache_preserves_each_datagram_after_pipe_drain() {
    let handler = DnsOutbound::with_client("dns".into(), Resolver::new());
    let connection = handler
        .connect_packet(&session(Network::Udp).with_buffer_policy(-1))
        .await
        .unwrap();
    for id in 0..16 {
        connection
            .send(&query(id, "batch.example.", 65))
            .await
            .unwrap();
    }
    for id in 0..16 {
        let message = Message::from_vec(&connection.recv().await.unwrap()).unwrap();
        assert_eq!(message.id, id);
        assert!(message.answers.is_empty());
    }
    connection.close();
}

#[tokio::test]
async fn tcp_zero_buffer_return_backpressure_prevents_later_query_dispatch_without_duplex_stage() {
    let resolver = Resolver::new();
    let settings: crate::infra::conf::dns_proxy::DnsProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":[{"qType":65,"action":"return"}]}))
            .unwrap();
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone())
        .with_config(settings.build().unwrap())
        .unwrap();
    let mut connection = handler
        .connect(&session(Network::Tcp).with_buffer_policy(0))
        .await
        .unwrap();
    let mut batch = vec![];
    for (id, qtype) in [(1, 65), (2, 65), (3, 1)] {
        let wire = query(id, "backpressure.example.", qtype);
        batch.extend_from_slice(&(wire.len() as u16).to_be_bytes());
        batch.extend_from_slice(&wire);
    }
    connection.write_all(&batch).await.unwrap();
    settle().await;
    assert!(
        resolver.seen.lock().unwrap().is_empty(),
        "extra output buffering let request loop pass the blocked second Return"
    );
    assert_eq!(read_tcp(&mut connection).await.id, 1);
    assert_eq!(read_tcp(&mut connection).await.id, 2);
    assert_eq!(read_tcp(&mut connection).await.id, 3);
    assert_eq!(resolver.seen.lock().unwrap().len(), 1);
    handler.shutdown();
}

// Exercise the production DNS framing over an injected byte stream, without
// requiring OS sockets. The connector is consumed once, like one upstream dial.
struct MemoryDialer(Mutex<Option<tokio::io::DuplexStream>>);
#[async_trait]
impl OutboundHandler for MemoryDialer {
    fn tag(&self) -> &str {
        "memory-dns-upstream"
    }
    async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
        Ok(Box::pin(
            self.0
                .lock()
                .unwrap()
                .take()
                .expect("upstream dialed twice"),
        ))
    }
}
fn memory_upstream() -> (Arc<MemoryDialer>, tokio::io::DuplexStream) {
    let (client, server) = tokio::io::duplex(16384);
    (Arc::new(MemoryDialer(Mutex::new(Some(client)))), server)
}

#[tokio::test]
async fn upstream_tcp_eof_stops_request_loop_and_pending_hijack_without_client_close() {
    let (dialer, mut upstream) = memory_upstream();
    let resolver = Resolver::new();
    let weak = Arc::downgrade(&resolver);
    let settings: crate::infra::conf::dns_proxy::DnsProxyConfig =
        serde_json::from_value(serde_json::json!({
            "rewriteAddress":"127.0.0.1","rewritePort":53,"rewriteNetwork":"tcp",
            "rules":[{"action":"direct","qType":65}]
        }))
        .unwrap();
    let handler = DnsOutbound::with_client("dns".into(), resolver.clone())
        .with_dialer(dialer)
        .with_config(settings.build().unwrap())
        .unwrap();
    let mut connection = handler.connect(&session(Network::Tcp)).await.unwrap();
    let mut wire = vec![];
    for (id, name, kind) in [(1, "slow.example.", 1), (2, "direct.example.", 65)] {
        let message = query(id, name, kind);
        wire.extend_from_slice(&(message.len() as u16).to_be_bytes());
        wire.extend_from_slice(&message);
    }
    connection.write_all(&wire).await.unwrap();
    let direct = crate::common::protocol::dns::DnsTcpReader::read_message(&mut upstream)
        .await
        .unwrap();
    assert_eq!(Message::from_vec(direct.as_slice()).unwrap().id, 2);
    settle().await;
    assert_eq!(resolver.active.load(Ordering::SeqCst), 1);
    // The last upstream reply must survive termination of its response loop.
    upstream.write_u16(direct.len() as u16).await.unwrap();
    upstream.write_all(direct.as_slice()).await.unwrap();
    drop(upstream);
    assert_eq!(read_tcp(&mut connection).await.id, 2);
    let mut byte = [0; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), connection.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while resolver.active.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(handler);
    drop(resolver);
    settle().await;
    assert!(
        weak.upgrade().is_none(),
        "completed upstream left request task retaining resolver"
    );
}

#[tokio::test]
async fn upstream_tcp_frame_error_stops_request_loop_and_interrupts_client_output() {
    for invalid in [vec![0x20, 0x01], vec![0x00], vec![0, 4, 1]] {
        let (dialer, mut upstream) = memory_upstream();
        let resolver = Resolver::new();
        let settings:crate::infra::conf::dns_proxy::DnsProxyConfig=serde_json::from_value(serde_json::json!({"rewriteAddress":"127.0.0.1","rewritePort":53,"rewriteNetwork":"tcp","rules":[{"qType":65,"action":"direct"}]})).unwrap();
        let handler = DnsOutbound::with_client("dns".into(), resolver.clone())
            .with_dialer(dialer)
            .with_config(settings.build().unwrap())
            .unwrap();
        let mut connection = handler.connect(&session(Network::Tcp)).await.unwrap();
        for (id, name, kind) in [(1, "slow.example.", 1), (2, "direct.example.", 65)] {
            let message = query(id, name, kind);
            connection.write_u16(message.len() as u16).await.unwrap();
            connection.write_all(&message).await.unwrap();
        }
        crate::common::protocol::dns::DnsTcpReader::read_message(&mut upstream)
            .await
            .unwrap();
        settle().await;
        assert_eq!(resolver.active.load(Ordering::SeqCst), 1);
        upstream.write_all(&invalid).await.unwrap();
        drop(upstream);
        let mut byte = [0; 1];
        let error = tokio::time::timeout(Duration::from_secs(2), connection.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        tokio::time::timeout(Duration::from_secs(2), async {
            while resolver.active.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        handler.shutdown();
    }
}
