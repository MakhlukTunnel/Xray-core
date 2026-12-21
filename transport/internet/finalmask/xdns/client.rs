//! Port of Go `xdns/client.go`: packet conn tunneling over DNS
//! queries via resolvers, with poll queries and fragmentation.

use super::config_pb::Config;
use super::dns::{Message, Name, Question, ResourceRecord};
use super::domain::{Domain, type_map};
use super::resolver::{Resolver, new_resolver};
use super::resp::Resp;
use crate::common::errors::{Error, Result};
use rand::RngCore;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub const INIT_POLL_DELAY: Duration = Duration::from_millis(500);
pub const MAX_POLL_DELAY: Duration = Duration::from_secs(10);
pub const POLL_LIMIT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientId(pub [u8; 8]);

impl ClientId {
    pub fn new_random() -> Self {
        let mut id = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut id);
        id[0] &= 0xFC;
        Self(id)
    }
    pub fn from_raw(mut id: [u8; 8]) -> Self {
        id[0] &= 0xFC;
        Self(id)
    }
    pub fn from_addr(addr: SocketAddr) -> Self {
        match addr.ip() {
            IpAddr::V6(ip) => {
                let octets = ip.octets();
                let mut id = [0u8; 8];
                id.copy_from_slice(&octets[8..]);
                Self(id)
            }
            _ => Self([0u8; 8]),
        }
    }
    pub fn addr(&self) -> SocketAddr {
        let mut ip = [0u8; 16];
        ip[0] = 0xFD;
        ip[8..].copy_from_slice(&self.0);
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), 0)
    }
}

pub struct XdnsClient {
    client_id: ClientId,
    frag_id: AtomicU32,
    domains: Vec<Arc<Domain>>,
    extra_poll: i32,
    resolvers: Vec<Arc<Resolver>>,
    resolver_sends: Vec<AtomicU32>,
    resolver_index: AtomicU32,
    read_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    pool_tx: mpsc::Sender<()>,
    close_tx: Mutex<Option<mpsc::Sender<()>>>,
    mu: Mutex<()>,
}

pub async fn new_client(c: &Config) -> Result<Arc<XdnsClient>> {
    if c.domains.is_empty() {
        return Err(Error::Message("empty domains".into()));
    }
    if c.resolvers.is_empty() {
        return Err(Error::Message("empty resolvers".into()));
    }
    if !(0..=3).contains(&c.extra_poll) {
        return Err(Error::Message("c.ExtraPoll < 0 || c.ExtraPoll > 3".into()));
    }
    let mut domains = Vec::new();
    for d in &c.domains {
        let mut types: Vec<u16> = d.types.iter().map(|&t| t as u16).collect();
        if types.is_empty() {
            types = vec![16];
        }
        domains.push(Arc::new(Domain::new(
            &d.name,
            d.len_limit,
            d.label_limit,
            &types,
            d.edns0 as u16,
            &d.alphabet,
        )?));
    }
    let mut resolvers = Vec::new();
    for r in &c.resolvers {
        match new_resolver(r).await {
            Ok(resolver) => resolvers.push(Arc::new(resolver)),
            Err(e) => {
                for resolver in &resolvers {
                    resolver.close();
                }
                return Err(e);
            }
        }
    }
    let (read_tx, read_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(128);
    let (pool_tx, pool_rx) = mpsc::channel::<()>(POLL_LIMIT);
    let (close_tx, close_rx) = mpsc::channel::<()>(1);
    let client = Arc::new(XdnsClient {
        client_id: ClientId::new_random(),
        frag_id: AtomicU32::new(0),
        domains,
        extra_poll: c.extra_poll,
        resolver_sends: (0..resolvers.len()).map(|_| AtomicU32::new(0)).collect(),
        resolvers,
        resolver_index: AtomicU32::new(0),
        read_rx: tokio::sync::Mutex::new(read_rx),
        pool_tx,
        close_tx: Mutex::new(Some(close_tx)),
        mu: Mutex::new(()),
    });
    // recv tasks
    for i in 0..client.resolvers.len() {
        let client = client.clone();
        let read_tx = read_tx.clone();
        tokio::spawn(async move {
            loop {
                match client.resolvers[i].read().await {
                    Ok(buf) => {
                        let addr = client.resolvers[i]
                            .addr()
                            .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
                        if client.read(&buf, addr, &read_tx).await {
                            client.resolver_sends[i].store(0, Ordering::SeqCst);
                            let _ = client.pool_tx.try_send(());
                        }
                    }
                    Err(e) => {
                        if !client.closed() {
                            crate::common::errors::log_error_inner(&e, format!("recv err {i}"));
                        }
                        return;
                    }
                }
            }
        });
    }
    // poll task
    {
        let client = client.clone();
        tokio::spawn(async move {
            client.poll(pool_rx, close_rx).await;
        });
    }
    Ok(client)
}

impl XdnsClient {
    fn closed(&self) -> bool {
        self.close_tx.lock().unwrap().is_none()
    }

    fn send(&self, p: &[u8]) {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let domain = &self.domains[rng.gen_range(0..self.domains.len())];
        let qtype = domain.types[rng.gen_range(0..domain.types.len())];

        let send_one = |data: &[u8]| {
            let mut msg = Message {
                id: 0,
                flags: 0x0100, // recursion desired
                questions: vec![Question {
                    name: domain.encode(data),
                    qtype,
                    qclass: 1,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
            };
            if domain.edns0 > 0 {
                msg.additional.push(ResourceRecord {
                    name: Name::default(),
                    rrtype: 41,
                    class: domain.edns0,
                    ttl: 0,
                    data: Vec::new(),
                });
            }
            let mut pack = msg.to_wire_format().unwrap_or_default();
            if pack.len() >= 2 {
                rand::thread_rng().fill_bytes(&mut pack[..2]);
            }
            let index = self.resolver_index.load(Ordering::SeqCst) as usize;
            let cur = self.resolver_sends[index].fetch_add(1, Ordering::SeqCst) + 1;
            let mut i = index;
            loop {
                i += 1;
                if i == self.resolvers.len() {
                    i = 0;
                }
                if i == index || cur > self.resolver_sends[i].load(Ordering::SeqCst) {
                    break;
                }
            }
            self.resolver_index.store(i as u32, Ordering::SeqCst);
            self.resolvers[index].send(&pack);
        };

        let mut data = [0u8; 255];
        if p.is_empty() {
            data[..8].copy_from_slice(&self.client_id.0);
            data[0] |= type_map(qtype);
            data[8] = 8;
            rand::thread_rng().fill_bytes(&mut data[9..17]);
            send_one(&data[..17]);
            return;
        }
        if p.len() <= domain.cap - 12 {
            data[..8].copy_from_slice(&self.client_id.0);
            data[0] |= type_map(qtype);
            data[8] = 3;
            rand::thread_rng().fill_bytes(&mut data[9..12]);
            data[12..12 + p.len()].copy_from_slice(p);
            send_one(&data[..12 + p.len()]);
            return;
        }
        if p.len() <= 255 * (domain.cap - 15) {
            data[..8].copy_from_slice(&self.client_id.0);
            data[0] |= type_map(qtype);
            data[8] = 3 | 0xC0;
            rand::thread_rng().fill_bytes(&mut data[9..12]);
            let frag_id = self.frag_id.fetch_add(1, Ordering::SeqCst) as u8;
            let unit = domain.cap - 15;
            let frag_n = p.len().div_ceil(unit);
            let mut rest = p;
            for i in 0..frag_n {
                data[12] = frag_id;
                data[13] = i as u8;
                data[14] = frag_n as u8;
                let size = rest.len().min(unit);
                data[15..15 + size].copy_from_slice(&rest[..size]);
                send_one(&data[..15 + size]);
                rest = &rest[size..];
            }
            return;
        }
        crate::common::errors::log_error(format!("err size {}", p.len()));
    }

    async fn read(
        &self,
        buf: &[u8],
        addr: SocketAddr,
        read_tx: &mpsc::Sender<(Vec<u8>, SocketAddr)>,
    ) -> bool {
        let Ok(msg) = Message::from_wire_format(buf) else {
            return false;
        };
        if msg.flags & 0x8000 == 0
            || msg.flags & 0x0200 != 0
            || msg.rcode() != 0
            || msg.questions.len() != 1
        {
            return false;
        }
        let Some(domain) = self
            .domains
            .iter()
            .find(|d| d.is_domain(&msg.questions[0].name))
            .cloned()
        else {
            return false;
        };
        if !domain.has_type(msg.questions[0].qtype) {
            return false;
        }
        let edns0 = msg
            .additional
            .iter()
            .find(|rr| rr.rrtype == 41)
            .map_or(0, |rr| rr.class);
        crate::common::errors::log_debug(format!(
            "{addr} edns0 {edns0} buf {} {}",
            buf.len(),
            super::dns::type_string(msg.questions[0].qtype)
        ));
        let resp = Resp::new(msg, domain, 0);
        let p = resp.decode();
        let mut bs: Vec<Vec<u8>> = Vec::new();
        let mut b = &p[..];
        while b.len() > 1 {
            let last = b[0] & 0xC0 == 0xC0;
            let length = (((b[0] & 0x3F) as usize) << 8) | b[1] as usize;
            b = &b[2..];
            if length > b.len() {
                bs.clear();
                break;
            }
            bs.push(b[..length].to_vec());
            if last {
                break;
            }
            b = &b[length..];
            if b.len() < 2 {
                bs.clear();
            }
        }
        let any = !bs.is_empty();
        for packet in bs {
            if read_tx.send((packet, addr)).await.is_err() {
                return true;
            }
        }
        any
    }

    async fn poll(&self, mut pool_rx: mpsc::Receiver<()>, mut close_rx: mpsc::Receiver<()>) {
        tokio::select! {
            _ = close_rx.recv() => return,
            _ = pool_rx.recv() => {}
        }
        let mut delay = INIT_POLL_DELAY;
        loop {
            tokio::select! {
                _ = close_rx.recv() => return,
                _ = pool_rx.recv() => {
                    delay = INIT_POLL_DELAY;
                }
                _ = tokio::time::sleep(delay) => {
                    delay = (delay * 2).min(MAX_POLL_DELAY);
                }
            }
            if self.closed() {
                return;
            }
            self.send(&[]);
            for _ in 0..self.extra_poll {
                self.send(&[]);
            }
        }
    }

    pub async fn read_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.read_rx.lock().await;
        match rx.recv().await {
            Some((packet, addr)) => {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok((n, addr))
            }
            None => Err(Error::Message("io: read/write on closed pipe".into())),
        }
    }

    pub fn write_to(&self, p: &[u8], _addr: SocketAddr) -> Result<usize> {
        let _guard = self.mu.lock().unwrap();
        if self.closed() {
            return Err(Error::Message("io: read/write on closed pipe".into()));
        }
        if p.is_empty() || p.len() > 4096 {
            crate::common::errors::log_error(format!("err size {}", p.len()));
            return Err(Error::Message("err size".into()));
        }
        self.send(p);
        for _ in 0..self.extra_poll {
            self.send(&[]);
        }
        Ok(p.len())
    }

    pub fn close(&self) {
        let _guard = self.mu.lock().unwrap();
        if self.close_tx.lock().unwrap().take().is_none() {
            return;
        }
        for resolver in &self.resolvers {
            resolver.close();
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        "0.0.0.0:0".parse().unwrap()
    }
}
