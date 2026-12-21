//! The lightweight TCP stack, following `proxy/tun/tcp_lightweight.go`
//! in official Xray-core.
//!
//! This is the connection state machine of that stack: SYN/SYN-ACK
//! option negotiation (MSS, window scale, SACK permitted, timestamps),
//! in-order and out-of-order receive with held segments and SACK
//! blocks, send window and congestion window accounting, duplicate-ACK
//! counting, retransmission of unacknowledged data, and FIN/RST
//! handling. It works on whole IP packets through `packet.rs`, the
//! same boundary the Go stack has with its TUN.
//!
//! What it is not: the TUN runner still uses the project `ipstack` for
//! live traffic, so this state machine is not yet wired into the data
//! path, and Go's timer-driven behaviour (RTT estimation, retransmit
//! backoff ticks, linger) is represented by the explicit
//! [`TcpLightweightConn::retransmit`] call rather than a clock. No
//! wire-parity claim beyond the segment format and state transitions
//! the tests pin down.
#![allow(dead_code)]

use super::packet::{
    IPV6_HEADER_SIZE, PROTO_TCP, TCP_HEADER_SIZE, parse_packet, put_ip_header, set_ip_length,
    transport_checksum,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;

pub(crate) const TCP_FIN: u8 = 1 << 0;
pub(crate) const TCP_SYN: u8 = 1 << 1;
pub(crate) const TCP_RST: u8 = 1 << 2;
pub(crate) const TCP_PSH: u8 = 1 << 3;
pub(crate) const TCP_ACK: u8 = 1 << 4;

/// What a connection takes from the system before its reader has to
/// take it, and the most it sends before that is acknowledged.
pub(crate) const TCP_WINDOW: u32 = 256 << 10;
/// The same for a TUN that takes and gives segments larger than its MTU.
pub(crate) const TCP_LARGE_WINDOW: u32 = 1 << 20;
/// Makes the windows fit the 16 bits of a window field.
pub(crate) const TCP_WINDOW_SHIFT: u8 = 5;
/// How many segments wait for one that was lost before them.
pub(crate) const TCP_HELD: usize = 1024;
/// The smallest MSS the system is believed, the one of Linux.
pub(crate) const TCP_SMALLEST: usize = 48;
/// What the timestamps take of the options of every segment (RFC 7323).
pub(crate) const TCP_STAMPS: usize = 12;
/// How many segments are sent before any of them is acknowledged.
pub(crate) const TCP_START: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpState {
    /// SYN sent, waiting for the SYN-ACK (DialTCP side).
    SynSent,
    /// SYN taken, SYN-ACK sent, waiting for the ACK.
    SynReceived,
    Established,
    /// Our FIN sent, waiting for its ACK and the peer's FIN.
    FinWait,
    /// Peer's FIN taken; the reader sees end of stream.
    CloseWait,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpError {
    Reset,
    Refused,
    Timeout,
    Unreachable,
}

impl std::fmt::Display for TcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TcpError::Reset => "connection reset",
            TcpError::Refused => "connection refused",
            TcpError::Timeout => "connection timed out",
            TcpError::Unreachable => "destination unreachable",
        })
    }
}

/// A TCP segment that came from the TUN (Go `segment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

/// The first option of `o` and what follows it; kind is zero when there
/// is none (Go `nextOption`).
pub(crate) fn next_option(o: &[u8]) -> (u8, &[u8], &[u8]) {
    let mut o = o;
    while !o.is_empty() && o[0] == 1 {
        o = &o[1..];
    }
    if o.len() < 2 || (o[1] as usize) < 2 || (o[1] as usize) > o.len() {
        return (0, &[], &[]);
    }
    (o[0], &o[2..o[1] as usize], &o[o[1] as usize..])
}

/// Reads a TCP segment out of an IP packet payload; `None` when it is
/// too short or its header length is impossible.
pub(crate) fn parse_segment(payload: &[u8]) -> Option<Segment> {
    if payload.len() < TCP_HEADER_SIZE {
        return None;
    }
    let header = (payload[12] >> 4) as usize * 4;
    if header < TCP_HEADER_SIZE || header > payload.len() {
        return None;
    }
    Some(Segment {
        seq: u32::from_be_bytes(payload[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(payload[8..12].try_into().unwrap()),
        flags: payload[13] & 0x3f,
        window: u16::from_be_bytes(payload[14..16].try_into().unwrap()),
        options: payload[TCP_HEADER_SIZE..header].to_vec(),
        payload: payload[header..].to_vec(),
    })
}

fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// One lightweight TCP connection: opened by the system through the
/// TUN, or opened to it. `local` is this side's address on the TUN
/// side of the flow, `remote` the system's.
#[derive(Debug)]
pub(crate) struct TcpLightweightConn {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub error: Option<TcpError>,
    mtu: usize,
    window: u32,
    mss: usize,
    snd_shift: u8,
    rcv_shift: u8,
    sack: bool,
    stamps: bool,
    stamp: u32,
    stamp_base: u32,
    stamp_sent: u32,
    // receive side
    rcv_nxt: u32,
    rcv_queue: Vec<u8>,
    rcv_held: BTreeMap<u32, Vec<u8>>,
    rcv_fin: bool,
    // send side
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    snd_queue: Vec<(u32, Vec<u8>)>,
    snd_fin: bool,
    dup_acks: u32,
    cwnd: u32,
    ssthresh: u32,
    sacked: Vec<(u32, u32)>,
}

impl TcpLightweightConn {
    fn new(local: SocketAddr, remote: SocketAddr, mtu: usize, isn: u32, large: bool) -> Self {
        let window = if large { TCP_LARGE_WINDOW } else { TCP_WINDOW };
        let ip_size = if local.is_ipv6() {
            IPV6_HEADER_SIZE
        } else {
            20
        };
        Self {
            local,
            remote,
            state: TcpState::Closed,
            error: None,
            mtu,
            window,
            mss: mtu.saturating_sub(ip_size + TCP_HEADER_SIZE),
            snd_shift: 0,
            rcv_shift: 0,
            sack: false,
            stamps: false,
            stamp: 0,
            stamp_base: isn ^ 0x9e37_79b9,
            stamp_sent: 0,
            rcv_nxt: 0,
            rcv_queue: Vec::new(),
            rcv_held: BTreeMap::new(),
            rcv_fin: false,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            snd_wnd: 0,
            snd_queue: Vec::new(),
            snd_fin: false,
            dup_acks: 0,
            cwnd: 0,
            ssthresh: window,
            sacked: Vec::new(),
        }
    }

    /// The server side: takes the SYN of the other side and answers
    /// with the SYN-ACK packet (Go `newTCPConn` + `synchronize` +
    /// `sendSyn`). `None` when the packet is not a SYN for this flow.
    pub fn accept(
        local: SocketAddr,
        remote: SocketAddr,
        mtu: usize,
        isn: u32,
        syn_packet: &[u8],
    ) -> Option<(Self, Vec<u8>)> {
        let packet = parse_packet(syn_packet, 0)?;
        if packet.proto != PROTO_TCP || !packet.verified() {
            return None;
        }
        let syn = parse_segment(&packet.payload)?;
        if syn.flags & TCP_SYN == 0 || syn.flags & TCP_ACK != 0 {
            return None;
        }
        let mut conn = Self::new(local, remote, mtu, isn, false);
        conn.synchronize(&syn, true);
        conn.state = TcpState::SynReceived;
        let syn_ack = conn.send_syn(true);
        Some((conn, syn_ack))
    }

    /// The client side: opens to the system and returns the SYN packet
    /// (Go `DialTCP` up to `sendSyn`).
    pub fn dial(local: SocketAddr, remote: SocketAddr, mtu: usize, isn: u32) -> (Self, Vec<u8>) {
        let mut conn = Self::new(local, remote, mtu, isn, false);
        // What the SYN offers, until the answer says what is taken.
        conn.sack = true;
        conn.stamps = true;
        conn.rcv_shift = TCP_WINDOW_SHIFT;
        conn.state = TcpState::SynSent;
        let syn = conn.send_syn(false);
        (conn, syn)
    }

    /// Takes what the SYN of the other side says (Go `synchronize`).
    fn synchronize(&mut self, syn: &Segment, stamps_allowed: bool) {
        self.rcv_nxt = syn.seq.wrapping_add(1);
        self.snd_wnd = syn.window as u32;
        self.sack = false;
        self.stamps = false;
        self.snd_shift = 0;
        self.rcv_shift = 0;
        let mut options = syn.options.as_slice();
        loop {
            let (kind, value, rest) = next_option(options);
            if kind == 0 {
                break;
            }
            match (kind, value.len()) {
                (2, 2) => {
                    self.mss = self
                        .mss
                        .min(u16::from_be_bytes(value.try_into().unwrap()) as usize)
                }
                (3, 1) => {
                    self.snd_shift = value[0].min(14);
                    self.rcv_shift = TCP_WINDOW_SHIFT;
                }
                (4, _) => self.sack = true,
                (8, 8) if stamps_allowed => {
                    self.stamps = true;
                    self.stamp = u32::from_be_bytes(value[..4].try_into().unwrap());
                }
                _ => {}
            }
            options = rest;
        }
        if self.stamps {
            self.mss = self.mss.saturating_sub(TCP_STAMPS);
        }
        self.mss = self.mss.max(TCP_SMALLEST);
        self.cwnd = TCP_START * self.mss as u32;
    }

    fn header(&mut self, seq: u32, flags: u8, options: &[u8], size: usize) -> Vec<u8> {
        let mut b = vec![0u8; IPV6_HEADER_SIZE + TCP_HEADER_SIZE + 40];
        let ip_size = put_ip_header(&mut b, PROTO_TCP, self.local.ip(), self.remote.ip());
        let stamps = if self.stamps { TCP_STAMPS } else { 0 };
        let tcp_len = TCP_HEADER_SIZE + stamps + options.len();
        {
            let t = &mut b[ip_size..ip_size + tcp_len];
            t[0..2].copy_from_slice(&self.local.port().to_be_bytes());
            t[2..4].copy_from_slice(&self.remote.port().to_be_bytes());
            t[4..8].copy_from_slice(&seq.to_be_bytes());
            t[8..12].copy_from_slice(&self.rcv_nxt.to_be_bytes());
            t[12] = ((tcp_len / 4) as u8) << 4;
            t[13] = flags;
            let window = self.window.saturating_sub(self.rcv_queue.len() as u32);
            let advertised = if flags & TCP_SYN != 0 {
                window.min(u16::MAX as u32)
            } else {
                (window >> self.rcv_shift).min(u16::MAX as u32)
            };
            t[14..16].copy_from_slice(&(advertised as u16).to_be_bytes());
            if self.stamps {
                let o = &mut t[TCP_HEADER_SIZE..TCP_HEADER_SIZE + TCP_STAMPS];
                o[0..4].copy_from_slice(&[1, 1, 8, 10]);
                self.stamp_sent = self.stamp_sent.wrapping_add(1);
                let sent = self.stamp_base.wrapping_add(self.stamp_sent);
                o[4..8].copy_from_slice(&sent.to_be_bytes());
                o[8..12].copy_from_slice(&self.stamp.to_be_bytes());
            }
            t[TCP_HEADER_SIZE + stamps..].copy_from_slice(options);
        }
        set_ip_length(&mut b[..ip_size], ip_size + tcp_len + size);
        b.truncate(ip_size + tcp_len);
        b
    }

    fn send(&mut self, seq: u32, flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut packet = self.header(seq, flags, options, payload.len());
        let ip_size = if self.local.is_ipv6() {
            IPV6_HEADER_SIZE
        } else {
            20
        };
        let checksum =
            transport_checksum(&packet[..ip_size], PROTO_TCP, &packet[ip_size..], payload);
        packet[ip_size + 16..ip_size + 18].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    /// The SYN-ACK answering a SYN, or the SYN of a connection opened
    /// from here (Go `sendSyn`).
    fn send_syn(&mut self, ack: bool) -> Vec<u8> {
        let mut options = vec![2, 4];
        let ip_size = if self.local.is_ipv6() {
            IPV6_HEADER_SIZE
        } else {
            20
        };
        let mss = (self.mtu - ip_size - TCP_HEADER_SIZE) as u16;
        options.extend_from_slice(&mss.to_be_bytes());
        if self.sack {
            options.extend_from_slice(&[1, 1, 4, 2]);
        }
        if self.rcv_shift != 0 {
            options.extend_from_slice(&[1, 3, 3, self.rcv_shift]);
        }
        let flags = if ack { TCP_SYN | TCP_ACK } else { TCP_SYN };
        self.send(self.snd_una, flags, &options, &[])
    }

    /// Acknowledges what was received, telling what of the held
    /// segments waits for a lost one (Go `sendAck`).
    fn send_ack(&mut self) -> Vec<u8> {
        if !self.sack || self.rcv_held.is_empty() {
            return self.send(self.snd_nxt, TCP_ACK, &[], &[]);
        }
        // Contiguous held ranges, at most 4 blocks (3 with timestamps).
        let room = if self.stamps { 3 } else { 4 };
        let mut blocks: Vec<(u32, u32)> = Vec::new();
        for (seq, data) in &self.rcv_held {
            let end = seq.wrapping_add(data.len() as u32);
            if blocks.last().is_some_and(|(_, last_end)| *last_end == *seq) {
                blocks.last_mut().unwrap().1 = end;
            } else if blocks.len() < room {
                blocks.push((*seq, end));
            }
        }
        let mut options = vec![1, 1, 5, (2 + 8 * blocks.len()) as u8];
        for (start, end) in blocks {
            options.extend_from_slice(&start.to_be_bytes());
            options.extend_from_slice(&end.to_be_bytes());
        }
        self.send(self.snd_nxt, TCP_ACK, &options, &[])
    }

    /// Takes one IP packet of this connection and returns the packets
    /// to write back to the TUN. A packet that is not TCP, fails its
    /// checksum, or belongs to another flow is ignored.
    pub fn input(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        let Some(packet) = parse_packet(packet, 0) else {
            return Vec::new();
        };
        if packet.proto != PROTO_TCP
            || packet.src != self.remote.ip()
            || packet.dst != self.local.ip()
            || !packet.verified()
        {
            return Vec::new();
        }
        let Some(segment) = parse_segment(&packet.payload) else {
            return Vec::new();
        };
        self.input_segment(&segment)
    }

    fn input_segment(&mut self, s: &Segment) -> Vec<Vec<u8>> {
        if self.state == TcpState::Closed {
            return Vec::new();
        }
        if s.flags & TCP_RST != 0 {
            self.error = Some(if self.state == TcpState::SynSent {
                TcpError::Refused
            } else {
                TcpError::Reset
            });
            self.state = TcpState::Closed;
            return Vec::new();
        }
        // Keep the peer's timestamp to echo back.
        if self.stamps {
            let mut options = s.options.as_slice();
            loop {
                let (kind, value, rest) = next_option(options);
                if kind == 0 {
                    break;
                }
                if kind == 8 && value.len() == 8 {
                    let stamp = u32::from_be_bytes(value[..4].try_into().unwrap());
                    if seq_before(self.stamp, stamp) {
                        self.stamp = stamp;
                    }
                }
                options = rest;
            }
        }
        match self.state {
            TcpState::SynSent => {
                if s.flags & (TCP_SYN | TCP_ACK) != TCP_SYN | TCP_ACK || s.ack != self.snd_nxt {
                    return Vec::new();
                }
                self.synchronize(s, true);
                self.snd_una = s.ack;
                self.state = TcpState::Established;
                return vec![self.send_ack()];
            }
            TcpState::SynReceived => {
                if s.flags & TCP_ACK == 0 || s.ack != self.snd_nxt {
                    return Vec::new();
                }
                self.snd_una = s.ack;
                self.state = TcpState::Established;
                // The ACK may already carry data; fall through.
            }
            _ => {}
        }
        let mut out = Vec::new();
        if s.flags & TCP_ACK != 0 {
            self.acknowledge(s);
        }
        if !s.payload.is_empty() || s.flags & TCP_FIN != 0 {
            if self.receive(s) {
                out.push(self.send_ack());
            }
        }
        if self.state == TcpState::FinWait && self.snd_fin && self.snd_una == self.snd_nxt {
            if self.rcv_fin {
                self.state = TcpState::Closed;
            }
        }
        out
    }

    /// Takes an ACK: advances the unacknowledged queue, grows the
    /// congestion window, counts duplicates and records SACK blocks
    /// (Go `acknowledge`, without the timer bookkeeping).
    fn acknowledge(&mut self, s: &Segment) {
        self.snd_wnd = (s.window as u32) << self.snd_shift;
        if seq_before(self.snd_una, s.ack) && !seq_before(self.snd_nxt, s.ack) {
            let acked = s.ack.wrapping_sub(self.snd_una);
            self.snd_una = s.ack;
            self.dup_acks = 0;
            // Slow start below ssthresh, congestion avoidance above.
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked).min(self.window);
            } else {
                let grow = (self.mss as u32 * acked) / self.cwnd.max(1);
                self.cwnd = self.cwnd.saturating_add(grow.max(1)).min(self.window);
            }
            self.snd_queue
                .retain(|(seq, data)| seq_before(s.ack, seq.wrapping_add(data.len() as u32)));
            self.sacked.retain(|(_, end)| seq_before(s.ack, *end));
        } else if s.ack == self.snd_una && !self.snd_queue.is_empty() {
            self.dup_acks += 1;
            if self.dup_acks == 3 {
                // Fast retransmit territory: halve the window.
                self.ssthresh = (self.cwnd / 2).max(2 * self.mss as u32);
                self.cwnd = self.ssthresh;
            }
        }
        if self.sack {
            let mut options = s.options.as_slice();
            loop {
                let (kind, value, rest) = next_option(options);
                if kind == 0 {
                    break;
                }
                if kind == 5 {
                    for block in value.chunks_exact(8) {
                        let start = u32::from_be_bytes(block[..4].try_into().unwrap());
                        let end = u32::from_be_bytes(block[4..].try_into().unwrap());
                        if seq_before(start, end) && !self.sacked.contains(&(start, end)) {
                            self.sacked.push((start, end));
                        }
                    }
                    self.sacked.sort_unstable();
                }
                options = rest;
            }
        }
    }

    /// Takes payload and FIN in sequence order, holding what came
    /// after a gap. Returns whether an ACK should be sent.
    fn receive(&mut self, s: &Segment) -> bool {
        let mut seq = s.seq;
        let mut payload = s.payload.as_slice();
        // Trim what was already received.
        if seq_before(seq, self.rcv_nxt) {
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= payload.len() && s.flags & TCP_FIN == 0 {
                return true; // duplicate: re-ACK
            }
            payload = &payload[skip.min(payload.len())..];
            seq = self.rcv_nxt;
        }
        if seq == self.rcv_nxt {
            self.rcv_queue.extend_from_slice(payload);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
            // Release held segments that now continue the stream.
            while let Some(data) = self.rcv_held.remove(&self.rcv_nxt) {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(data.len() as u32);
                self.rcv_queue.extend_from_slice(&data);
            }
            if s.flags & TCP_FIN != 0 && s.seq.wrapping_add(s.payload.len() as u32) == self.rcv_nxt
            {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                self.rcv_fin = true;
                if self.state == TcpState::Established {
                    self.state = TcpState::CloseWait;
                }
            }
            true
        } else if seq_before(self.rcv_nxt, seq) {
            // Out of order: hold it (bounded), ACK with SACK.
            if self.rcv_held.len() < TCP_HELD && !payload.is_empty() {
                self.rcv_held.entry(seq).or_insert_with(|| payload.to_vec());
            }
            true
        } else {
            false
        }
    }

    /// Writes data as segments bounded by MSS and by the smaller of
    /// the congestion and advertised windows; what does not fit stays
    /// queued for the next ACK. Returns the packets to write and how
    /// many bytes were taken.
    pub fn write(&mut self, data: &[u8]) -> (Vec<Vec<u8>>, usize) {
        if self.state != TcpState::Established && self.state != TcpState::CloseWait {
            return (Vec::new(), 0);
        }
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
        let allowed = self
            .cwnd
            .min(self.snd_wnd.max(self.mss as u32))
            .saturating_sub(in_flight) as usize;
        let take = allowed.min(data.len());
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < take {
            let size = self.mss.min(take - offset);
            let chunk = &data[offset..offset + size];
            let flags = TCP_ACK | if offset + size == take { TCP_PSH } else { 0 };
            out.push(self.send(self.snd_nxt, flags, &[], chunk));
            self.snd_queue.push((self.snd_nxt, chunk.to_vec()));
            self.snd_nxt = self.snd_nxt.wrapping_add(size as u32);
            offset += size;
        }
        (out, take)
    }

    /// Drains received in-order data (Go `Read`).
    pub fn read(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.rcv_queue)
    }

    pub fn read_eof(&self) -> bool {
        self.rcv_fin && self.rcv_queue.is_empty()
    }

    /// Closes our side: FIN after everything queued (Go `Close`).
    pub fn close(&mut self) -> Vec<Vec<u8>> {
        if self.snd_fin || self.state == TcpState::Closed {
            return Vec::new();
        }
        self.snd_fin = true;
        let fin = self.send(self.snd_nxt, TCP_FIN | TCP_ACK, &[], &[]);
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.state = match self.state {
            TcpState::CloseWait => TcpState::FinWait,
            _ => TcpState::FinWait,
        };
        vec![fin]
    }

    /// Resends what is unacknowledged: the SYN/SYN-ACK while opening,
    /// else the oldest unacknowledged segment (Go `resend`/`tick`
    /// without the clock).
    pub fn retransmit(&mut self) -> Vec<Vec<u8>> {
        match self.state {
            TcpState::SynSent => vec![self.send_syn(false)],
            TcpState::SynReceived => vec![self.send_syn(true)],
            TcpState::Established | TcpState::FinWait | TcpState::CloseWait => {
                match self.snd_queue.first().cloned() {
                    Some((seq, data)) => vec![self.send(seq, TCP_ACK | TCP_PSH, &[], &data)],
                    None if self.snd_fin && self.snd_una != self.snd_nxt => {
                        vec![self.send(self.snd_nxt.wrapping_sub(1), TCP_FIN | TCP_ACK, &[], &[])]
                    }
                    None => Vec::new(),
                }
            }
            TcpState::Closed => Vec::new(),
        }
    }

    /// Aborts with RST (Go `reset`).
    pub fn reset(&mut self) -> Vec<Vec<u8>> {
        let rst = self.send(self.snd_nxt, TCP_RST | TCP_ACK, &[], &[]);
        self.state = TcpState::Closed;
        self.error = Some(TcpError::Reset);
        vec![rst]
    }

    pub fn mss(&self) -> usize {
        self.mss
    }

    pub fn cwnd(&self) -> u32 {
        self.cwnd
    }

    pub fn dup_acks(&self) -> u32 {
        self.dup_acks
    }

    pub fn sacked(&self) -> &[(u32, u32)] {
        &self.sacked
    }

    pub fn unacked(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs() -> (SocketAddr, SocketAddr) {
        (
            "10.0.0.1:443".parse().unwrap(),
            "10.0.0.2:12345".parse().unwrap(),
        )
    }

    /// Client (system side) and server (TUN side) complete the
    /// handshake purely by exchanging the packets each produces.
    fn established() -> (TcpLightweightConn, TcpLightweightConn) {
        let (server_addr, client_addr) = addrs();
        let (mut client, syn) = TcpLightweightConn::dial(client_addr, server_addr, 1500, 1000);
        let (mut server, syn_ack) =
            TcpLightweightConn::accept(server_addr, client_addr, 1500, 5000, &syn).unwrap();
        let ack = client.input(&syn_ack);
        assert_eq!(client.state, TcpState::Established);
        assert_eq!(ack.len(), 1);
        server.input(&ack[0]);
        assert_eq!(server.state, TcpState::Established);
        (client, server)
    }

    #[test]
    fn handshake_negotiates_options() {
        let (client, server) = established();
        // 1500 - 20 - 20 - 12 (timestamps) = 1448.
        assert_eq!(client.mss(), 1448);
        assert_eq!(server.mss(), 1448);
        assert!(client.sack && server.sack);
        assert!(client.stamps && server.stamps);
    }

    #[test]
    fn data_round_trip_and_ack() {
        let (mut client, mut server) = established();
        let (packets, taken) = client.write(b"hello lightweight");
        assert_eq!(taken, 17);
        let acks = server.input(&packets[0]);
        assert_eq!(server.read(), b"hello lightweight");
        assert_eq!(acks.len(), 1);
        client.input(&acks[0]);
        assert_eq!(client.unacked(), 0);
        let (packets, _) = server.write(b"reply");
        let acks = client.input(&packets[0]);
        assert_eq!(client.read(), b"reply");
        server.input(&acks[0]);
        assert_eq!(server.unacked(), 0);
    }

    #[test]
    fn out_of_order_held_and_sacked() {
        let (mut client, mut server) = established();
        let data = vec![7u8; 3000];
        let (packets, taken) = client.write(&data);
        assert_eq!(taken, 3000);
        assert!(packets.len() >= 3);
        // Second segment first: held, SACK block in the ACK.
        let acks = server.input(&packets[1]);
        assert!(server.read().is_empty());
        let ack_packet = parse_packet(&acks[0], 0).unwrap();
        let ack = parse_segment(&ack_packet.payload).unwrap();
        let mut options = ack.options.as_slice();
        let mut sack = Vec::new();
        loop {
            let (kind, value, rest) = next_option(options);
            if kind == 0 {
                break;
            }
            if kind == 5 {
                sack = value.to_vec();
            }
            options = rest;
        }
        assert_eq!(sack.len(), 8);
        client.input(&acks[0]);
        assert_eq!(client.sacked().len(), 1);
        // The missing first segment releases the held one.
        server.input(&packets[0]);
        assert_eq!(server.read().len(), 1448 * 2);
    }

    #[test]
    fn fin_close_and_rst_refused() {
        let (mut client, mut server) = established();
        let fin = client.close();
        let acks = server.input(&fin[0]);
        assert_eq!(server.state, TcpState::CloseWait);
        assert!(server.read_eof());
        client.input(&acks[0]);
        let fin = server.close();
        let acks = client.input(&fin[0]);
        server.input(&acks[0]);
        assert_eq!(client.state, TcpState::Closed);

        // RST answering a SYN is a refusal.
        let (server_addr, client_addr) = addrs();
        let (mut client, _syn) = TcpLightweightConn::dial(client_addr, server_addr, 1500, 42);
        let (mut peer, _) = TcpLightweightConn::dial(server_addr, client_addr, 1500, 7);
        peer.state = TcpState::Established;
        let rst = peer.reset();
        client.input(&rst[0]);
        assert_eq!(client.error, Some(TcpError::Refused));
    }

    #[test]
    fn retransmit_resends_unacked() {
        let (mut client, mut server) = established();
        let (packets, _) = client.write(b"lost");
        let resent = client.retransmit();
        assert_eq!(resent.len(), 1);
        server.input(&resent[0]);
        assert_eq!(server.read(), b"lost");
        // Duplicate delivery is re-ACKed, not re-read.
        let acks = server.input(&packets[0]);
        assert_eq!(acks.len(), 1);
        assert!(server.read().is_empty());
    }

    #[test]
    fn next_option_skips_nops_and_rejects_garbage() {
        let (kind, value, rest) = next_option(&[1, 1, 2, 4, 0x05, 0xb4, 1]);
        assert_eq!(kind, 2);
        assert_eq!(value, &[0x05, 0xb4]);
        assert_eq!(rest, &[1]);
        assert_eq!(next_option(&[2, 9, 0]).0, 0);
        assert_eq!(next_option(&[]).0, 0);
    }
}
