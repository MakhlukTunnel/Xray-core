//! Port of Go `xdns/server.go`: DNS query server side of the
//! tunnel; downlink packets are piggybacked on query responses
//! (max response delay 1s).

use super::client::ClientId;
use super::config_pb::Config;
use super::dns::Message;
use super::domain::{Domain, type_map_rev};
use super::frag::{FragKey, FragManager};
use super::resp::{Resp, SendManager};
use crate::common::errors::{Error, Result};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub const MAX_RESPONSE_DELAY: Duration = Duration::from_secs(1);

struct Rec {
    resp: Resp,
    client_id: ClientId,
    addr: SocketAddr,
}

pub struct XdnsServer {
    raw: Arc<UdpSocket>,
    domains: Vec<Arc<Domain>>,
    frag_manager: Arc<FragManager>,
    send_manager: Arc<SendManager>,
    read_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    close_tx: Mutex<Option<mpsc::Sender<()>>>,
}

pub async fn new_server(c: &Config, raw: Arc<UdpSocket>) -> Result<Arc<XdnsServer>> {
    if c.domains.is_empty() {
        return Err(Error::Message("empty domains".into()));
    }
    let mut domains = Vec::new();
    for d in &c.domains {
        let mut types: Vec<u16> = d.types.iter().map(|&t| t as u16).collect();
        if types.is_empty() {
            types = vec![1, 5, 16, 28];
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
    let (read_tx, read_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(128);
    let (rec_tx, rec_rx) = mpsc::channel::<Rec>(255);
    let (dr_tx, dr_rx) = mpsc::channel::<(Message, SocketAddr)>(128);
    let (close_tx, close_rx) = mpsc::channel::<()>(1);
    let server = Arc::new(XdnsServer {
        raw,
        domains,
        frag_manager: Arc::new(FragManager::new()),
        send_manager: Arc::new(SendManager::new()),
        read_rx: tokio::sync::Mutex::new(read_rx),
        close_tx: Mutex::new(Some(close_tx)),
    });
    // recv
    {
        let server = server.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                match server.raw.recv_from(&mut buf).await {
                    Ok((n, addr)) => {
                        server
                            .read(&buf[..n], addr, &read_tx, &rec_tx, &dr_tx)
                            .await;
                    }
                    Err(e) => {
                        if !server.closed() {
                            crate::common::errors::log_error_inner(&e, "recv err");
                        }
                        return;
                    }
                }
            }
        });
    }
    // send
    {
        let server = server.clone();
        tokio::spawn(async move {
            server.send_loop(rec_rx).await;
        });
    }
    // decref (error responses)
    {
        let server = server.clone();
        tokio::spawn(async move {
            let mut dr_rx = dr_rx;
            while let Some((msg, addr)) = dr_rx.recv().await {
                if let Ok(pack) = msg.to_wire_format() {
                    let _ = server.raw.send_to(&pack, addr).await;
                }
            }
        });
    }
    // close watcher: nothing to do beyond dropping senders.
    tokio::spawn(async move {
        let mut close_rx = close_rx;
        let _ = close_rx.recv().await;
    });
    Ok(server)
}

impl XdnsServer {
    fn closed(&self) -> bool {
        self.close_tx.lock().unwrap().is_none()
    }

    fn decref(
        &self,
        dr_tx: &mpsc::Sender<(Message, SocketAddr)>,
        mut msg: Message,
        addr: SocketAddr,
        rcode: u16,
    ) {
        msg.flags = (msg.flags & !0x8000) | 0x8000 | rcode;
        let _ = dr_tx.try_send((msg, addr));
    }

    async fn read(
        &self,
        buf: &[u8],
        addr: SocketAddr,
        read_tx: &mpsc::Sender<(Vec<u8>, SocketAddr)>,
        rec_tx: &mpsc::Sender<Rec>,
        dr_tx: &mpsc::Sender<(Message, SocketAddr)>,
    ) {
        let Ok(mut msg) = Message::from_wire_format(buf) else {
            return;
        };
        if msg.flags & 0x8000 != 0 {
            return;
        }
        if msg.opcode() != 0 {
            self.decref(dr_tx, msg, addr, 4);
            return;
        }
        if msg.questions.len() != 1 {
            self.decref(dr_tx, msg, addr, 1);
            return;
        }
        let mut opt = false;
        let mut edns0: u16 = 0;
        for i in 0..msg.additional.len() {
            if msg.additional[i].rrtype == 41 {
                if opt {
                    // Go sets RCode without Response here (bug kept).
                    msg.flags |= 1;
                    let _ = dr_tx.try_send((msg, addr));
                    return;
                }
                opt = true;
                edns0 = msg.additional[i].class;
                if (msg.additional[i].ttl >> 16) & 0xFF != 0 {
                    msg.flags &= !0x0F;
                    msg.additional[i].ttl = 1 << 24;
                    let _ = dr_tx.try_send((msg, addr));
                    return;
                }
            }
        }
        if opt {
            edns0 = edns0.clamp(512, 4096);
        }
        crate::common::errors::log_debug_fmt(format_args!(
            "{addr} edns0 {edns0} buf {} {}",
            buf.len(),
            super::dns::type_string(msg.questions[0].qtype)
        ));
        let Some(domain) = self
            .domains
            .iter()
            .find(|d| d.is_domain(&msg.questions[0].name))
            .cloned()
        else {
            self.decref(dr_tx, msg, addr, 3);
            return;
        };
        if !domain.has_type(msg.questions[0].qtype) {
            msg.flags |= 0x0400;
            self.decref(dr_tx, msg, addr, 0);
            return;
        }
        let decoded = domain.decode(&msg.questions[0].name);
        let n = decoded.len();
        if n < 9 {
            msg.flags |= 0x0400;
            self.decref(dr_tx, msg, addr, 0);
            return;
        }
        // Go #7507: fragmented uploads carry 3 extra header bytes.
        let kind = decoded[8] & 0x3F;
        let data_offset = if decoded[8] & 0xC0 == 0xC0 { 15 } else { 12 };
        if type_map_rev(decoded[0] & 3) != msg.questions[0].qtype
            || (kind != 3 && kind != 8)
            || (kind == 3 && n <= data_offset)
            || (kind == 8 && n != 17)
        {
            msg.flags |= 0x0400;
            self.decref(dr_tx, msg, addr, 0);
            return;
        }
        let mut raw_id = [0u8; 8];
        raw_id.copy_from_slice(&decoded[..8]);
        let client_id = ClientId::from_raw(raw_id);
        let resp = Resp::new(msg.clone(), domain, edns0);
        if rec_tx
            .try_send(Rec {
                resp,
                client_id,
                addr,
            })
            .is_err()
        {
            msg.flags |= 0x0400;
            self.decref(dr_tx, msg, addr, 0);
        }
        if decoded[8] & 0x3F == 8 {
            return;
        }
        let packet = if decoded[8] & 0xC0 == 0xC0 {
            match self.frag_manager.feed(
                FragKey {
                    client_id,
                    frag_id: decoded[12],
                },
                decoded[13],
                decoded[14],
                &decoded[15..n],
            ) {
                Some(p) => p,
                None => return,
            }
        } else {
            decoded[12..n].to_vec()
        };
        let _ = read_tx.send((packet, client_id.addr())).await;
    }

    async fn send_loop(&self, mut rec_rx: mpsc::Receiver<Rec>) {
        let mut next_rec: Option<Rec> = None;
        loop {
            let rec = match next_rec.take() {
                Some(rec) => rec,
                None => match rec_rx.recv().await {
                    Some(rec) => rec,
                    None => return,
                },
            };
            let (ch_rx, stash_rx) = self.send_manager.pop(rec.client_id);
            let mut left = rec.resp.cap as i64;
            let deadline = tokio::time::Instant::now() + MAX_RESPONSE_DELAY;
            let mut ps: Vec<Vec<u8>> = Vec::new();
            loop {
                // stash first, then ch, like Go's nested selects.
                let mut p: Option<Vec<u8>> = {
                    let mut rx = stash_rx.lock().unwrap();
                    rx.try_recv().ok()
                };
                if p.is_none() {
                    p = {
                        let mut rx = ch_rx.lock().unwrap();
                        rx.try_recv().ok()
                    };
                }
                if p.is_none() {
                    // Wait for stash/ch/timer/nextRec. Receivers are
                    // shared Arcs; poll with a short sleep to avoid
                    // holding locks across await points.
                    let wait = async {
                        loop {
                            {
                                let mut rx = stash_rx.lock().unwrap();
                                if let Ok(p) = rx.try_recv() {
                                    return Some(p);
                                }
                            }
                            {
                                let mut rx = ch_rx.lock().unwrap();
                                if let Ok(p) = rx.try_recv() {
                                    return Some(p);
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    };
                    tokio::select! {
                        p2 = wait => { p = p2; }
                        _ = tokio::time::sleep_until(deadline) => {}
                        next = rec_rx.recv() => { next_rec = next; }
                    }
                }
                let Some(p) = p else { break };
                if p.is_empty() {
                    break;
                }
                left -= 2 + p.len() as i64;
                if left < 0 {
                    if ps.is_empty() {
                        crate::common::errors::log_error_fmt(format_args!("err size {}", p.len()));
                    } else {
                        self.send_manager.stash(rec.client_id, p);
                    }
                    break;
                }
                ps.push(p);
                // After first packet Go resets timer to 0: only
                // already-queued packets join this response.
                let mut drained = false;
                while !drained {
                    let mut q: Option<Vec<u8>> = {
                        let mut rx = stash_rx.lock().unwrap();
                        rx.try_recv().ok()
                    };
                    if q.is_none() {
                        q = {
                            let mut rx = ch_rx.lock().unwrap();
                            rx.try_recv().ok()
                        };
                    }
                    match q {
                        Some(q) if !q.is_empty() => {
                            left -= 2 + q.len() as i64;
                            if left < 0 {
                                self.send_manager.stash(rec.client_id, q);
                                drained = true;
                            } else {
                                ps.push(q);
                            }
                        }
                        _ => drained = true,
                    }
                }
                break;
            }
            let mut d = Vec::new();
            for (i, p) in ps.iter().enumerate() {
                let mut l = p.len();
                if i == ps.len() - 1 {
                    l |= 0xC000;
                }
                d.extend_from_slice(&(l as u16).to_be_bytes());
                d.extend_from_slice(p);
            }
            let _ = self.raw.send_to(&rec.resp.encode(&d), rec.addr).await;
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

    pub fn write_to(&self, p: &[u8], addr: SocketAddr) -> Result<usize> {
        if self.closed() {
            return Err(Error::Message("io: read/write on closed pipe".into()));
        }
        if p.is_empty() || p.len() > 4096 {
            crate::common::errors::log_error_fmt(format_args!("err size {}", p.len()));
            return Err(Error::Message("err size".into()));
        }
        self.send_manager.push(ClientId::from_addr(addr), p);
        Ok(p.len())
    }

    pub fn close(&self) {
        if self.close_tx.lock().unwrap().take().is_none() {
            return;
        }
        self.frag_manager.close();
        self.send_manager.close();
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.raw
            .local_addr()
            .map_err(|e| Error::Message(e.to_string()))
    }
}
