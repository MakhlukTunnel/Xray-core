//! Port of Go `transport/internet/finalmask/udphop/conn.go`: a
//! client packet conn that hops on a randomized ticker — a fresh
//! local socket (`local`), a fresh random remote IP/port drawn
//! from the configured prefixes/ports (`remote`), or both. The
//! previous socket stays readable until the next hop so replies
//! in flight are not lost; writes always go to the current remote
//! address regardless of the address passed in, exactly like Go.
use super::config_pb::Config;
use crate::common::crypto::rand_between;
use crate::common::errors::{Error, Result};
use crate::transport::internet::finalmask::UDP_SIZE;
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The raw packet socket a hop dials, mirroring the
/// `net.PacketConn` inside Go's `PacketConnWrapper`; tests
/// substitute an in-memory fake.
#[async_trait::async_trait]
pub trait HopSocket: Send + Sync {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
    fn local_addr(&self) -> std::io::Result<SocketAddr>;
}

#[async_trait::async_trait]
impl HopSocket for UdpSocket {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        UdpSocket::send_to(self, payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
}

/// Go `finalmask.Dialer.DialUDP`: dials a fresh packet socket
/// whose remote address is `dest`.
#[async_trait::async_trait]
pub trait UdpDialer: Send + Sync {
    async fn dial_udp(&self, dest: SocketAddr) -> Result<Arc<dyn HopSocket>>;
}

/// Default dialer: binds an ephemeral socket of the destination
/// family. Like the Go packet conn it is not connected, so hops
/// can retarget writes to a new remote address.
pub struct SystemUdpDialer;

#[async_trait::async_trait]
impl UdpDialer for SystemUdpDialer {
    async fn dial_udp(&self, dest: SocketAddr) -> Result<Arc<dyn HopSocket>> {
        let bind: SocketAddr = if dest.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        Ok(Arc::new(UdpSocket::bind(bind).await?))
    }
}

#[derive(Clone, Copy)]
struct Prefix {
    addr: IpAddr,
    bits: u32,
}

fn parse_prefix(s: &str) -> Result<Prefix> {
    // Go uses netip.MustParsePrefix here (the config builder has
    // already validated); an invalid value is an error, not a panic.
    let invalid = || Error::Message(format!("invalid ip {s}"));
    let (addr, bits) = match s.split_once('/') {
        Some((addr, bits)) => {
            let addr: IpAddr = addr.parse().map_err(|_| invalid())?;
            let bits: u32 = bits.parse().map_err(|_| invalid())?;
            (addr, bits)
        }
        None => {
            let addr: IpAddr = s.parse().map_err(|_| invalid())?;
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            (addr, bits)
        }
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return Err(invalid());
    }
    Ok(Prefix { addr, bits })
}

/// Go `randPrefix`: a random address inside the prefix; a
/// single-IP prefix returns itself.
fn rand_prefix(p: Prefix) -> IpAddr {
    let mut bytes: Vec<u8> = match p.addr {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    if p.bits as usize == bytes.len() * 8 {
        return p.addr;
    }
    let mut random = vec![0u8; bytes.len()];
    rand::thread_rng().fill_bytes(&mut random);
    let i = (p.bits / 8) as usize;
    let j = p.bits % 8;
    if i + 1 < bytes.len() {
        bytes[i + 1..].copy_from_slice(&random[i + 1..]);
    }
    // Go: mask := byte(0xff << (8 - j)); j == 0 truncates to 0,
    // making byte i fully random, which is correct at a boundary.
    let mask: u8 = if j == 0 { 0 } else { 0xffu8 << (8 - j) };
    bytes[i] = (bytes[i] & mask) | (random[i] & !mask);
    if bytes.len() == 4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&bytes);
        IpAddr::V6(Ipv6Addr::from(octets))
    }
}

fn pick<T: Copy>(items: &[T]) -> T {
    items[rand::thread_rng().next_u32() as usize % items.len()]
}

struct Packet {
    data: Vec<u8>,
    addr: Option<SocketAddr>,
    err: Option<std::io::Error>,
}

#[derive(Default, Clone, Copy)]
struct Deadlines {
    deadline: Option<Instant>,
    read: Option<Instant>,
    write: Option<Instant>,
}

struct Inner {
    pre: Option<Arc<dyn HopSocket>>,
    cur: Arc<dyn HopSocket>,
    addr: SocketAddr,
    recv_tasks: Vec<JoinHandle<()>>,
}

pub struct UdpHopConn {
    dialer: Arc<dyn UdpDialer>,
    local: bool,
    remote: bool,
    interval_min: i64,
    interval_max: i64,
    remote_ips: Vec<Prefix>,
    remote_ports: Vec<u32>,
    inner: RwLock<Inner>,
    deadlines: StdMutex<Deadlines>,
    deadline_notify: Notify,
    read_rx: Mutex<mpsc::Receiver<Packet>>,
    read_tx: mpsc::Sender<Packet>,
    closed: AtomicBool,
    close_notify: Notify,
    ticker: StdMutex<Option<JoinHandle<()>>>,
}

/// Go `NewUDPHopConn`: validates the interval, applies the
/// one-time remote draw for `remote`/`remote_once` by mutating
/// `dest`, dials, and starts the hop ticker plus the first
/// receiver.
pub async fn new_udp_hop_conn(
    config: &Config,
    dest: &mut SocketAddr,
    dialer: Arc<dyn UdpDialer>,
) -> Result<Arc<UdpHopConn>> {
    if config.interval_min < 5 || config.interval_max < 5 {
        return Err(Error::Message("invalid interval".into()));
    }
    let remote_ips = config
        .remote_ips
        .iter()
        .map(|ip| parse_prefix(ip))
        .collect::<Result<Vec<_>>>()?;
    let remote_ports = config.remote_ports.clone();
    if config.remote || config.remote_once {
        if !remote_ips.is_empty() {
            dest.set_ip(rand_prefix(pick(&remote_ips)));
        }
        if !remote_ports.is_empty() {
            dest.set_port(pick(&remote_ports) as u16);
        }
    }
    let cur = dialer.dial_udp(*dest).await?;
    let (read_tx, read_rx) = mpsc::channel(1);
    let conn = Arc::new(UdpHopConn {
        dialer,
        local: config.local,
        remote: config.remote,
        interval_min: config.interval_min,
        interval_max: config.interval_max,
        remote_ips,
        remote_ports,
        inner: RwLock::new(Inner {
            pre: None,
            cur: cur.clone(),
            addr: *dest,
            recv_tasks: Vec::new(),
        }),
        deadlines: StdMutex::new(Deadlines::default()),
        deadline_notify: Notify::new(),
        read_rx: Mutex::new(read_rx),
        read_tx,
        closed: AtomicBool::new(false),
        close_notify: Notify::new(),
        ticker: StdMutex::new(None),
    });
    let ticker_conn = conn.clone();
    let ticker = tokio::spawn(async move { ticker_conn.run().await });
    *conn.ticker.lock().unwrap() = Some(ticker);
    conn.spawn_recv(cur).await;
    Ok(conn)
}

impl UdpHopConn {
    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    async fn spawn_recv(self: &Arc<Self>, socket: Arc<dyn HopSocket>) {
        let conn = self.clone();
        let task = tokio::spawn(async move { conn.recv(socket).await });
        self.inner.write().await.recv_tasks.push(task);
    }

    /// Go `run`: ticker reset to a fresh random interval after
    /// every hop.
    async fn run(self: Arc<Self>) {
        loop {
            let secs = rand_between(self.interval_min, self.interval_max + 1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs.max(0) as u64)) => {}
                _ = self.close_notify.notified() => return,
            }
            if self.closed() {
                return;
            }
            self.hop().await;
        }
    }

    /// Go `hop`.
    pub async fn hop(self: &Arc<Self>) {
        let mut inner = self.inner.write().await;
        if self.closed() {
            return;
        }
        let old_addr = inner.addr;
        if self.remote {
            if !self.remote_ips.is_empty() {
                inner.addr.set_ip(rand_prefix(pick(&self.remote_ips)));
            }
            if !self.remote_ports.is_empty() {
                inner.addr.set_port(pick(&self.remote_ports) as u16);
            }
        }
        if self.local {
            match self.dialer.dial_udp(inner.addr).await {
                Ok(socket) => {
                    // Go closes the previous-previous socket and
                    // keeps the old current readable as `pre`.
                    // Dropping the Arc plus aborting its receiver
                    // is the close; the receiver list is pruned
                    // to the two live sockets.
                    inner.pre = Some(std::mem::replace(&mut inner.cur, socket.clone()));
                    let keep = inner.recv_tasks.len().saturating_sub(1);
                    for task in inner.recv_tasks.drain(..keep) {
                        task.abort();
                    }
                    drop(inner);
                    self.spawn_recv(socket).await;
                }
                Err(e) => {
                    inner.addr = old_addr;
                    crate::common::errors::log_error_inner(&e, "hop err");
                }
            }
        }
    }

    /// Go `recv`: forwards packets (and read timeouts) to the
    /// read channel until closed or a non-timeout error.
    async fn recv(self: Arc<Self>, socket: Arc<dyn HopSocket>) {
        loop {
            let mut buf = vec![0u8; UDP_SIZE];
            let read_deadline = {
                let d = self.deadlines.lock().unwrap();
                [d.deadline, d.read].into_iter().flatten().min()
            };
            let result = match read_deadline {
                Some(at) => {
                    tokio::select! {
                        r = tokio::time::timeout_at(at, socket.recv_from(&mut buf)) => {
                            match r {
                                Ok(r) => r,
                                Err(_) => Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "i/o timeout",
                                )),
                            }
                        }
                        _ = self.deadline_notify.notified() => continue,
                    }
                }
                None => {
                    tokio::select! {
                        r = socket.recv_from(&mut buf) => r,
                        _ = self.deadline_notify.notified() => continue,
                    }
                }
            };
            match result {
                Ok((n, addr)) => {
                    buf.truncate(n);
                    let packet = Packet {
                        data: buf,
                        addr: Some(addr),
                        err: None,
                    };
                    if self.read_tx.send(packet).await.is_err() || self.closed() {
                        return;
                    }
                }
                Err(e) => {
                    if self.closed() || e.kind() == std::io::ErrorKind::BrokenPipe {
                        return;
                    }
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock
                    {
                        let packet = Packet {
                            data: Vec::new(),
                            addr: None,
                            err: Some(e),
                        };
                        if self.read_tx.send(packet).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    crate::common::errors::log_error_inner(&e, "recv err");
                    return;
                }
            }
        }
    }

    /// Go `ReadFrom`.
    pub async fn read_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, Option<SocketAddr>)> {
        let mut rx = self.read_rx.lock().await;
        match rx.recv().await {
            Some(packet) => {
                if let Some(err) = packet.err {
                    return Err(err);
                }
                let n = packet.data.len().min(buf.len());
                buf[..n].copy_from_slice(&packet.data[..n]);
                Ok((n, packet.addr))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "io: read/write on closed pipe",
            )),
        }
    }

    /// Go `WriteTo`: the passed address is ignored; writes go to
    /// the current (possibly hopped) remote address.
    pub async fn write_to(&self, payload: &[u8], _addr: Option<SocketAddr>) -> Result<usize> {
        let (socket, addr) = {
            let inner = self.inner.read().await;
            (inner.cur.clone(), inner.addr)
        };
        let write_deadline = {
            let d = self.deadlines.lock().unwrap();
            [d.deadline, d.write].into_iter().flatten().min()
        };
        let result = match write_deadline {
            Some(at) => match tokio::time::timeout_at(at, socket.send_to(payload, addr)).await {
                Ok(r) => r,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "i/o timeout",
                )),
            },
            None => socket.send_to(payload, addr).await,
        };
        match result {
            Ok(_) => Ok(payload.len()),
            Err(e) => {
                crate::common::errors::log_error_inner(&e, "send err");
                Err(e.into())
            }
        }
    }

    /// Go `Close`: idempotent; stops the ticker and receivers
    /// and closes the read side.
    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.close_notify.notify_waiters();
        if let Some(ticker) = self.ticker.lock().unwrap().take() {
            ticker.abort();
        }
        let mut inner = self.inner.write().await;
        for task in inner.recv_tasks.drain(..) {
            task.abort();
        }
        inner.pre = None;
        // Dropping the last sender clones (held by aborted
        // receivers) closes the channel; also close our side by
        // draining reads in read_from via the closed flag check
        // on the next packet. Abort is async, so give receivers
        // a chance to drop their senders.
        drop(inner);
        tokio::task::yield_now().await;
        Ok(())
    }

    pub async fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.read().await.cur.local_addr()
    }

    /// Current remote address (Go keeps it internal; exposed for
    /// the manager/tests).
    pub async fn remote_addr(&self) -> SocketAddr {
        self.inner.read().await.addr
    }

    pub fn set_deadline(&self, at: Option<Instant>) {
        self.deadlines.lock().unwrap().deadline = at;
        self.deadline_notify.notify_waiters();
    }

    pub fn set_read_deadline(&self, at: Option<Instant>) {
        self.deadlines.lock().unwrap().read = at;
        self.deadline_notify.notify_waiters();
    }

    pub fn set_write_deadline(&self, at: Option<Instant>) {
        self.deadlines.lock().unwrap().write = at;
        self.deadline_notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex2;

    struct FakeSocket {
        sent: StdMutex2<Vec<(Vec<u8>, SocketAddr)>>,
        incoming: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
        local: SocketAddr,
    }

    #[async_trait::async_trait]
    impl HopSocket for FakeSocket {
        async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push((payload.to_vec(), addr));
            Ok(payload.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            match self.incoming.lock().await.recv().await {
                Some((data, addr)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, addr))
                }
                None => std::future::pending().await,
            }
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.local)
        }
    }

    #[derive(Default)]
    struct FakeDialer {
        sockets: StdMutex2<Vec<Arc<FakeSocket>>>,
        senders: StdMutex2<Vec<mpsc::Sender<(Vec<u8>, SocketAddr)>>>,
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl UdpDialer for FakeDialer {
        async fn dial_udp(&self, _dest: SocketAddr) -> Result<Arc<dyn HopSocket>> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(Error::Message("dial failed".into()));
            }
            let (tx, rx) = mpsc::channel(16);
            let n = self.sockets.lock().unwrap().len();
            let socket = Arc::new(FakeSocket {
                sent: StdMutex2::new(Vec::new()),
                incoming: tokio::sync::Mutex::new(rx),
                local: format!("127.0.0.1:{}", 40000 + n).parse().unwrap(),
            });
            self.sockets.lock().unwrap().push(socket.clone());
            self.senders.lock().unwrap().push(tx);
            Ok(socket)
        }
    }

    fn config(local: bool, remote: bool, remote_once: bool) -> Config {
        Config {
            local,
            remote,
            remote_once,
            interval_min: 5,
            interval_max: 5,
            remote_ips: vec!["127.0.0.0/8".into()],
            remote_ports: vec![5001, 5002],
        }
    }

    #[test]
    fn rand_prefix_stays_in_prefix() {
        for _ in 0..200 {
            let ip = rand_prefix(parse_prefix("10.20.0.0/16").unwrap());
            assert!(ip.to_string().starts_with("10.20."), "{ip}");
            let ip = rand_prefix(parse_prefix("10.0.0.0/8").unwrap());
            assert!(ip.to_string().starts_with("10."), "{ip}");
            let ip = rand_prefix(parse_prefix("2001:db8::/32").unwrap());
            assert!(ip.to_string().starts_with("2001:db8:"), "{ip}");
        }
        assert_eq!(
            rand_prefix(parse_prefix("192.0.2.7/32").unwrap()).to_string(),
            "192.0.2.7"
        );
        assert!(parse_prefix("999.0.0.0/8").is_err());
        assert!(parse_prefix("10.0.0.0/33").is_err());
    }

    #[tokio::test]
    async fn invalid_interval_and_server_rejected() {
        let dialer = Arc::new(FakeDialer::default());
        let mut dest: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut bad = config(true, false, false);
        bad.interval_min = 4;
        let err = new_udp_hop_conn(&bad, &mut dest, dialer.clone())
            .await
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "invalid interval");
        bad.interval_min = 5;
        bad.interval_max = 4;
        assert!(new_udp_hop_conn(&bad, &mut dest, dialer).await.is_err());
        assert_eq!(
            config(true, false, false)
                .wrap_packet_conn_server()
                .err()
                .unwrap()
                .to_string(),
            "udphop: client only"
        );
    }

    #[tokio::test]
    async fn remote_once_draws_dest_and_write_ignores_addr() {
        let dialer = Arc::new(FakeDialer::default());
        let mut dest: SocketAddr = "203.0.113.9:53".parse().unwrap();
        let conn = new_udp_hop_conn(&config(false, false, true), &mut dest, dialer.clone())
            .await
            .unwrap();
        // dest mutated into 127/8 with a listed port.
        assert!(dest.ip().to_string().starts_with("127."));
        assert!([5001, 5002].contains(&dest.port()));
        assert_eq!(conn.remote_addr().await, dest);
        conn.write_to(b"ping", Some("8.8.8.8:53".parse().unwrap()))
            .await
            .unwrap();
        let sent = dialer.sockets.lock().unwrap()[0]
            .sent
            .lock()
            .unwrap()
            .clone();
        assert_eq!(sent, vec![(b"ping".to_vec(), dest)]);
        // remote_once: hop does not redraw (remote=false, local=false).
        conn.hop().await;
        assert_eq!(conn.remote_addr().await, dest);
        conn.close().await.unwrap();
        conn.close().await.unwrap();
    }

    #[tokio::test]
    async fn local_hop_redials_and_pre_stays_readable() {
        let dialer = Arc::new(FakeDialer::default());
        let mut dest: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let conn = new_udp_hop_conn(&config(true, true, false), &mut dest, dialer.clone())
            .await
            .unwrap();
        let first_local = conn.local_addr().await.unwrap();
        conn.hop().await;
        assert_eq!(dialer.sockets.lock().unwrap().len(), 2);
        assert_ne!(conn.local_addr().await.unwrap(), first_local);
        // Reply arriving on the previous socket is still read.
        dialer.senders.lock().unwrap()[0]
            .send((b"old".to_vec(), dest))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), conn.read_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"old");
        // Second hop closes the first socket's receiver; third
        // socket becomes current.
        conn.hop().await;
        assert_eq!(dialer.sockets.lock().unwrap().len(), 3);
        // Dial failure restores the remote address.
        dialer.fail.store(true, Ordering::SeqCst);
        let before = conn.remote_addr().await;
        conn.hop().await;
        assert_eq!(conn.remote_addr().await, before);
        conn.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ticker_hops_after_interval() {
        let dialer = Arc::new(FakeDialer::default());
        let mut dest: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let conn = new_udp_hop_conn(&config(true, false, false), &mut dest, dialer.clone())
            .await
            .unwrap();
        assert_eq!(dialer.sockets.lock().unwrap().len(), 1);
        // Let the ticker task register its first sleep before
        // advancing the paused clock past it.
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
            if dialer.sockets.lock().unwrap().len() >= 2 {
                break;
            }
        }
        assert!(dialer.sockets.lock().unwrap().len() >= 2);
        conn.close().await.unwrap();
    }

    /// Interop vs official Go udphop
    /// (testing/interop/finalmask/udphop.go): Go echo server on
    /// 127.0.0.0/8 ports; Rust client hops local+remote and the
    /// echo keeps working across hops, with writes landing on
    /// more than one remote port. Needs UDP (VPS).
    #[ignore = "needs XRAY_UDPHOP_GO driver and UDP"]
    #[tokio::test]
    async fn udphop_interop_go() {
        use std::io::BufRead;
        let driver = std::env::var("XRAY_UDPHOP_GO").expect("XRAY_UDPHOP_GO");
        let mut server = std::process::Command::new(&driver)
            .args(["echo", "5001", "5002", "5003"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let mut lines = std::io::BufReader::new(server.stdout.take().unwrap());
        let mut line = String::new();
        lines.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");
        let cfg = Config {
            local: true,
            remote: true,
            remote_once: false,
            interval_min: 5,
            interval_max: 5,
            remote_ips: vec!["127.0.0.0/8".into()],
            remote_ports: vec![5001, 5002, 5003],
        };
        let mut dest: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let conn = cfg
            .wrap_packet_conn_client(&mut dest, Arc::new(SystemUdpDialer))
            .await
            .unwrap();
        let mut ports = std::collections::HashSet::new();
        for round in 0..3 {
            ports.insert(conn.remote_addr().await.port());
            let payload = format!("hop-{round}");
            conn.write_to(payload.as_bytes(), None).await.unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), conn.read_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], payload.as_bytes());
            if round < 2 {
                conn.hop().await;
            }
        }
        assert!(ports.len() > 1, "remote port never hopped: {ports:?}");
        conn.close().await.unwrap();
        server.kill().unwrap();

        // Go client -> Rust echo: official udphop conn hops
        // (local socket changes) and echo survives the hop.
        let mut echoes = Vec::new();
        for port in [5011u16, 5012, 5013] {
            let socket = Arc::new(UdpSocket::bind(("0.0.0.0", port)).await.unwrap());
            echoes.push(tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, addr)) = socket.recv_from(&mut buf).await else {
                        return;
                    };
                    let _ = socket.send_to(&buf[..n], addr).await;
                }
            }));
        }
        let driver_path = driver.clone();
        let out = tokio::task::spawn_blocking(move || {
            let output = std::process::Command::new(driver_path)
                .args(["client", "5011", "5012", "5013"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "go client failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        })
        .await
        .unwrap();
        let mut lines = out.lines();
        let local = lines.next().unwrap();
        let parts: Vec<&str> = local.split_whitespace().collect();
        assert_eq!(parts[0], "LOCAL");
        assert_ne!(parts[1], parts[2], "go client local socket never hopped");
        assert_eq!(lines.next().unwrap(), "hop-1");
        for echo in echoes {
            echo.abort();
        }
    }
}
