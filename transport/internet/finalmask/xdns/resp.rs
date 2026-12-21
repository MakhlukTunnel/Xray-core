//! Port of Go `xdns/resp.go`: downlink data encoded into DNS
//! answers (A/CNAME/TXT/AAAA fragments) plus the per-client
//! SendManager queue (stash 1, channel 128, TTL 4s).

use super::client::ClientId;
use super::dns::{Message, Name, ResourceRecord, decode_rdata_txt};
use super::domain::{Domain, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const SEND_TTL: Duration = Duration::from_secs(4);

pub struct Resp {
    pub msg: Message,
    pub domain: Arc<Domain>,
    pub edns0: u16,
    pub cap: usize,
}

impl Resp {
    /// Go NewResp. For a response message cap is 0 (decode side).
    pub fn new(msg: Message, domain: Arc<Domain>, edns0: u16) -> Self {
        if msg.flags & 0x8000 != 0 {
            return Self {
                msg,
                domain,
                edns0: 0,
                cap: 0,
            };
        }
        let size = (edns0 as usize)
            .max(512)
            .min((domain.edns0 as usize).max(512));
        let qname_len = msg.questions[0]
            .name
            .labels
            .iter()
            .map(|l| l.len() + 1)
            .sum::<usize>();
        let mut left = size as i64 - 12 - qname_len as i64 - 2 - 2;
        if edns0 > 0 {
            left -= 1 + 2 + 2 + 4 + 2;
        }
        let cap = match msg.questions[0].qtype {
            TYPE_A => {
                let n = (left / 16).min(255).max(0);
                4 * n - n - 1
            }
            TYPE_CNAME => {
                let single = 12 + domain.len_max as i64;
                let n = (left / single).min(255).max(0);
                domain.cap as i64 * n - n - 1
            }
            TYPE_TXT => {
                left -= 12;
                let n = left / 255;
                let m = left % 255;
                let mut cap = 255 * n - n;
                if m > 1 {
                    cap += m - 1;
                }
                cap
            }
            TYPE_AAAA => {
                let n = (left / 28).min(255).max(0);
                16 * n - n - 1
            }
            _ => 0,
        };
        Self {
            msg,
            domain,
            edns0,
            cap: cap.max(0) as usize,
        }
    }

    fn frag_count(data_len: usize, unit: usize) -> usize {
        if data_len == 0 {
            return 0;
        }
        let first = unit - 2;
        if data_len <= first {
            return 1;
        }
        let rest = data_len - first;
        1 + rest.div_ceil(unit - 1)
    }

    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let mut msg = self.msg.clone();
        msg.flags = 0x8000 | 0x0400; // response + authoritative, rcode 0
        msg.answers.clear();
        msg.authority.clear();
        msg.additional.clear();
        let q = msg.questions[0].clone();
        let mut rest = data;
        match q.qtype {
            TYPE_A | TYPE_AAAA => {
                let unit = if q.qtype == TYPE_A { 4 } else { 16 };
                let frag_n = Self::frag_count(data.len(), unit);
                for i in 0..frag_n {
                    let mut a = vec![0u8; unit];
                    a[0] = i as u8;
                    let n = if i == 0 {
                        a[1] = frag_n as u8;
                        let n = rest.len().min(unit - 2);
                        a[2..2 + n].copy_from_slice(&rest[..n]);
                        n
                    } else {
                        let n = rest.len().min(unit - 1);
                        a[1..1 + n].copy_from_slice(&rest[..n]);
                        n
                    };
                    rest = &rest[n..];
                    msg.answers.push(ResourceRecord {
                        name: q.name.clone(),
                        rrtype: q.qtype,
                        class: 1,
                        ttl: 60,
                        data: a,
                    });
                }
            }
            TYPE_CNAME => {
                let unit = self.domain.cap;
                let frag_n = Self::frag_count(data.len(), unit);
                // Compression pointer to the domain suffix inside the
                // question name (offset 12 + prefix wire length).
                let prefix_wire: usize = q.name.labels
                    [..q.name.labels.len() - self.domain.name.labels.len()]
                    .iter()
                    .map(|l| l.len() + 1)
                    .sum();
                let suffix_ptr = 12 + prefix_wire;
                for i in 0..frag_n {
                    let mut buf = vec![0u8; unit];
                    buf[0] = i as u8;
                    let n = if i == 0 {
                        buf[1] = frag_n as u8;
                        let n = rest.len().min(unit - 2);
                        buf[2..2 + n].copy_from_slice(&rest[..n]);
                        n
                    } else {
                        let n = rest.len().min(unit - 1);
                        buf[1..1 + n].copy_from_slice(&rest[..n]);
                        n
                    };
                    rest = &rest[n..];
                    let used = if i == 0 { 2 + n } else { 1 + n };
                    let encoded_name = self.domain.encode(&buf[..used]);
                    let prefix_labels = &encoded_name.labels
                        [..encoded_name.labels.len() - self.domain.name.labels.len()];
                    let mut rdata = Vec::new();
                    for label in prefix_labels {
                        rdata.push(label.len() as u8);
                        rdata.extend_from_slice(label);
                    }
                    rdata.extend_from_slice(&(0xC000 | suffix_ptr as u16).to_be_bytes());
                    msg.answers.push(ResourceRecord {
                        name: q.name.clone(),
                        rrtype: q.qtype,
                        class: 1,
                        ttl: 60,
                        data: rdata,
                    });
                }
            }
            TYPE_TXT => {
                let mut txt = Vec::new();
                let mut d = data;
                while !d.is_empty() {
                    let size = d.len().min(255);
                    txt.push(size as u8);
                    txt.extend_from_slice(&d[..size]);
                    d = &d[size..];
                }
                msg.answers.push(ResourceRecord {
                    name: q.name.clone(),
                    rrtype: q.qtype,
                    class: 1,
                    ttl: 60,
                    data: txt,
                });
            }
            _ => {}
        }
        if self.edns0 > 0 {
            msg.additional.push(ResourceRecord {
                name: Name::default(),
                rrtype: 41,
                class: self.edns0,
                ttl: 0,
                data: Vec::new(),
            });
        }
        msg.to_wire_format().unwrap_or_default()
    }

    pub fn decode(&self) -> Vec<u8> {
        let msg = &self.msg;
        if msg.questions.is_empty() {
            return Vec::new();
        }
        let qtype = msg.questions[0].qtype;
        if qtype == TYPE_TXT {
            if msg.answers.len() == 1
                && self.domain.is_domain(&msg.answers[0].name)
                && msg.answers[0].rrtype == TYPE_TXT
            {
                return decode_rdata_txt(&msg.answers[0].data).unwrap_or_default();
            }
            return Vec::new();
        }
        let mut frags: Vec<Vec<u8>> = Vec::new();
        for ans in &msg.answers {
            if !self.domain.is_domain(&ans.name) || ans.rrtype != qtype {
                continue;
            }
            match qtype {
                TYPE_A | TYPE_AAAA => frags.push(ans.data.clone()),
                TYPE_CNAME => {
                    // ans.data is raw rdata; the name inside may be
                    // compressed, so re-parse via a synthetic message
                    // is overkill: decode labels directly, expanding
                    // a trailing pointer against the question name.
                    if let Some(name) = parse_rdata_name(&ans.data, &msg.questions[0].name) {
                        let decoded = self.domain.decode(&name);
                        if !decoded.is_empty() {
                            frags.push(decoded);
                        }
                    }
                }
                _ => {}
            }
        }
        frags.sort_by_key(|f| f.first().copied().unwrap_or(0));
        if frags.is_empty() || frags[0].len() < 2 || frags[0][1] as usize > frags.len() {
            return Vec::new();
        }
        let mut out = frags[0][2..].to_vec();
        for i in 1..frags.len() {
            if frags[i][0] == frags[i - 1][0] {
                return Vec::new();
            }
            out.extend_from_slice(&frags[i][1..]);
        }
        out
    }
}

/// Parse a (possibly compressed) name from CNAME rdata. A trailing
/// compression pointer is expanded against the question name wire
/// layout, which is how Go dnsmessage packs it.
fn parse_rdata_name(rdata: &[u8], question: &Name) -> Option<Name> {
    let mut labels = Vec::new();
    let mut off = 0;
    loop {
        let len = *rdata.get(off)? as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *rdata.get(off)? as usize;
            // Question name starts at offset 12; walk its labels to
            // find which label the pointer targets.
            let mut pos = 12;
            let mut idx = 0;
            while pos < ptr && idx < question.labels.len() {
                pos += 1 + question.labels[idx].len();
                idx += 1;
            }
            if pos != ptr {
                return None;
            }
            labels.extend(question.labels[idx..].iter().cloned());
            break;
        }
        if len & 0xC0 != 0 || off + len > rdata.len() {
            return None;
        }
        labels.push(rdata[off..off + len].to_vec());
        off += len;
    }
    Some(Name { labels })
}

// ---------- SendManager ----------

pub struct SendInfo {
    pub stash_tx: mpsc::Sender<Vec<u8>>,
    pub stash_rx: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    pub ch_tx: mpsc::Sender<Vec<u8>>,
    pub ch_rx: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    deadline: Instant,
}

pub struct SendManager {
    m: Mutex<HashMap<ClientId, SendInfo>>,
    closed: Mutex<bool>,
}

impl Default for SendManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SendManager {
    pub fn new() -> Self {
        Self {
            m: Mutex::new(HashMap::new()),
            closed: Mutex::new(false),
        }
    }

    fn info(m: &mut HashMap<ClientId, SendInfo>, id: ClientId) -> &mut SendInfo {
        m.entry(id).or_insert_with(|| {
            let (stash_tx, stash_rx) = mpsc::channel(1);
            let (ch_tx, ch_rx) = mpsc::channel(128);
            SendInfo {
                stash_tx,
                stash_rx: Arc::new(Mutex::new(stash_rx)),
                ch_tx,
                ch_rx: Arc::new(Mutex::new(ch_rx)),
                deadline: Instant::now() + SEND_TTL,
            }
        })
    }

    pub fn push(&self, id: ClientId, p: &[u8]) {
        let mut m = self.m.lock().unwrap();
        Self::gc(&mut m);
        let info = Self::info(&mut m, id);
        let _ = info.ch_tx.try_send(p.to_vec());
    }

    pub fn stash(&self, id: ClientId, p: Vec<u8>) {
        let mut m = self.m.lock().unwrap();
        if let Some(info) = m.get_mut(&id) {
            info.deadline = Instant::now() + SEND_TTL;
            let _ = info.stash_tx.try_send(p);
        }
    }

    /// Returns (ch_rx, stash_rx) like Go Pop.
    pub fn pop(
        &self,
        id: ClientId,
    ) -> (
        Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
        Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    ) {
        let mut m = self.m.lock().unwrap();
        Self::gc(&mut m);
        let info = Self::info(&mut m, id);
        info.deadline = Instant::now() + SEND_TTL;
        (info.ch_rx.clone(), info.stash_rx.clone())
    }

    fn gc(m: &mut HashMap<ClientId, SendInfo>) {
        let now = Instant::now();
        m.retain(|_, info| now <= info.deadline);
    }

    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
        self.m.lock().unwrap().clear();
    }
}
