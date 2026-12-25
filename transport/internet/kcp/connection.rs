use super::config::KcpConfig;
use super::receiving::{AckList, ReceivingWindow};
use super::segment::{
    COMMAND_PING, COMMAND_TERMINATE, CmdOnlySegment, DATA_SEGMENT_OVERHEAD, DataSegment,
    OPTION_CLOSE, Segment, read_segment,
};
use super::sending::SendingWindow;
use crate::common::errors::{Error, Result};
use crate::transport::internet::finalmask::MaskPacketConn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active = 0,
    ReadyToClose = 1,
    PeerClosed = 2,
    Terminating = 3,
    PeerTerminating = 4,
    Terminated = 5,
}

impl State {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => State::ReadyToClose,
            2 => State::PeerClosed,
            3 => State::Terminating,
            4 => State::PeerTerminating,
            5 => State::Terminated,
            _ => State::Active,
        }
    }
}

pub fn now_millis() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u32
}

pub struct RoundTripInfo {
    pub variation: u32,
    pub srtt: u32,
    pub rto: u32,
    pub min_rtt: u32,
    pub updated_timestamp: u32,
}

impl RoundTripInfo {
    pub fn new() -> Self {
        Self {
            variation: 0,
            srtt: 0,
            rto: 200,
            min_rtt: 20,
            updated_timestamp: 0,
        }
    }
    pub fn update(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7FFFFFFF {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            self.variation = (3 * self.variation + rtt.abs_diff(self.srtt)) / 4;
            self.srtt = ((7 * self.srtt + rtt) / 8).max(self.min_rtt);
        }
        let rto = (self.srtt
            + if self.min_rtt < 4 * self.variation {
                4 * self.variation
            } else {
                self.variation
            })
        .min(10000);
        self.rto = (rto * 5 / 4).max(self.min_rtt);
        self.updated_timestamp = current;
    }
    /// Go `UpdatePeerRTO`: adopt the peer's RTO at most once per 3s.
    pub fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated_timestamp) < 3000 {
            return;
        }
        self.updated_timestamp = current;
        self.rto = rto;
    }
}

impl Default for RoundTripInfo {
    fn default() -> Self {
        Self::new()
    }
}

/// One KCP session. The packet transport is any finalmask
/// [`MaskPacketConn`] (Go: `net.PacketConn` writer/closer pair); the
/// `UdpSocket` constructors are kept for the pre-existing callers/tests.
#[derive(Clone)]
pub struct KcpConnection {
    pub conv: u16,
    pub packet_conn: Arc<dyn MaskPacketConn>,
    pub remote_addr: Option<SocketAddr>,
    pub config: KcpConfig,
    pub mss: usize,
    pub rtt_info: Arc<Mutex<RoundTripInfo>>,
    pub send_window: Arc<Mutex<SendingWindow>>,
    pub recv_window: Arc<Mutex<ReceivingWindow>>,
    pub ack_list: Arc<Mutex<AckList>>,
    pub next_send_num: Arc<AtomicU32>,
    pub received_stream_buf: Arc<Mutex<Vec<u8>>>,
    state: Arc<AtomicU8>,
    since: Instant,
    state_begin_ms: Arc<AtomicU64>,
    last_incoming_ms: Arc<AtomicU64>,
    last_ping_ms: Arc<AtomicU64>,
    /// Go `SendingWorker.remoteNextNumber`: peer receive window end.
    remote_next_number: Arc<AtomicU32>,
    // Explicit waker slots: a dropped `Notify::notified()` future
    // deregisters its waiter, so poll_read/poll_write cannot rely on it.
    read_waker: Arc<std::sync::Mutex<Option<Waker>>>,
    write_waker: Arc<std::sync::Mutex<Option<Waker>>>,
    flush_notify: Arc<Notify>,
    terminated_notify: Arc<Notify>,
    update_started: Arc<AtomicBool>,
}

impl KcpConnection {
    pub fn new(conv: u16, socket: Arc<UdpSocket>) -> Self {
        let remote_addr = socket.peer_addr().ok();
        Self::with_remote_addr(conv, socket, remote_addr)
    }
    pub fn with_remote_addr(
        conv: u16,
        socket: Arc<UdpSocket>,
        remote_addr: Option<SocketAddr>,
    ) -> Self {
        Self::with_packet_conn(
            conv,
            socket as Arc<dyn MaskPacketConn>,
            remote_addr,
            &KcpConfig::default(),
        )
    }
    pub fn with_packet_conn(
        conv: u16,
        packet_conn: Arc<dyn MaskPacketConn>,
        remote_addr: Option<SocketAddr>,
        config: &KcpConfig,
    ) -> Self {
        crate::common::errors::log_info_fmt(format_args!(
            "#{conv} creating connection to {}",
            remote_addr.map(|a| a.to_string()).unwrap_or_default()
        ));
        let config = config.normalized();
        // Go: mss = config.Mtu - DataSegmentOverhead (18).
        let mss = (config.mtu as usize)
            .saturating_sub(DATA_SEGMENT_OVERHEAD)
            .max(1);
        let mut rtt = RoundTripInfo::new();
        rtt.rto = 100; // Go NewConnection initial RTO.
        rtt.min_rtt = config.tti;
        Self {
            conv,
            packet_conn,
            remote_addr,
            mss,
            config,
            rtt_info: Arc::new(Mutex::new(rtt)),
            send_window: Arc::new(Mutex::new(SendingWindow::new())),
            recv_window: Arc::new(Mutex::new(ReceivingWindow::new())),
            ack_list: Arc::new(Mutex::new(AckList::new())),
            next_send_num: Arc::new(AtomicU32::new(0)),
            received_stream_buf: Arc::new(Mutex::new(Vec::with_capacity(65535))),
            state: Arc::new(AtomicU8::new(State::Active as u8)),
            since: Instant::now(),
            state_begin_ms: Arc::new(AtomicU64::new(0)),
            last_incoming_ms: Arc::new(AtomicU64::new(0)),
            last_ping_ms: Arc::new(AtomicU64::new(0)),
            remote_next_number: Arc::new(AtomicU32::new(32)),
            read_waker: Arc::new(std::sync::Mutex::new(None)),
            write_waker: Arc::new(std::sync::Mutex::new(None)),
            flush_notify: Arc::new(Notify::new()),
            terminated_notify: Arc::new(Notify::new()),
            update_started: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.next_send_num, &other.next_send_num)
    }
    pub fn conv(&self) -> u16 {
        self.conv
    }
    pub fn state(&self) -> State {
        State::from_u8(self.state.load(Ordering::SeqCst))
    }
    fn set_state(&self, state: State) {
        crate::common::errors::log_debug_fmt(format_args!(
            "#{} entering state {} at {}",
            self.conv,
            state as u8,
            self.elapsed_ms()
        ));
        self.state.store(state as u8, Ordering::SeqCst);
        self.state_begin_ms
            .store(self.elapsed_ms() as u64, Ordering::SeqCst);
        self.wake_read();
        self.wake_write();
        self.flush_notify.notify_waiters();
        if state == State::Terminated {
            self.terminated_notify.notify_waiters();
        }
    }
    fn wake_read(&self) {
        if let Some(w) = self.read_waker.lock().unwrap().take() {
            w.wake();
        }
    }
    fn wake_write(&self) {
        if let Some(w) = self.write_waker.lock().unwrap().take() {
            w.wake();
        }
    }
    fn elapsed_ms(&self) -> u32 {
        self.since.elapsed().as_millis() as u32
    }
    pub async fn is_closed(&self) -> bool {
        matches!(self.state(), State::Terminated | State::Terminating)
    }
    pub fn is_terminated(&self) -> bool {
        self.state() == State::Terminated
    }
    /// Resolves once the session reaches `State::Terminated`.
    pub async fn terminated(&self) {
        loop {
            if self.is_terminated() {
                return;
            }
            let notified = self.terminated_notify.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable() && self.is_terminated() {
                return;
            }
            notified.await;
        }
    }

    async fn send_packet(&self, buf: &[u8]) -> Result<usize> {
        // Go kcp Connection.output is a RetryableWriter:
        // retry.Timed(5, 100) around the segment write.
        crate::common::retry::timed(5, 100)
            .on_async(|| async {
                match self.remote_addr {
                    Some(addr) => self.packet_conn.send_to(buf, addr).await,
                    None => Err(Error::Protocol(
                        "missing destination address for kcp packet".into(),
                    )),
                }
            })
            .await
    }

    pub async fn handle_incoming_segment(&self, raw: &[u8]) -> Result<()> {
        self.input_packet(raw).await
    }

    /// Go `Connection.Input`: consume every segment in one packet.
    pub async fn input_packet(&self, mut raw: &[u8]) -> Result<()> {
        let current = self.elapsed_ms();
        self.last_incoming_ms
            .store(current as u64, Ordering::SeqCst);
        let mut data_available = false;
        while let Some((seg, remaining)) = read_segment(raw) {
            raw = remaining;
            if seg.conversation() != self.conv {
                continue;
            }
            match seg {
                Segment::Data(data_seg) => {
                    if data_seg.option & OPTION_CLOSE != 0 {
                        self.on_peer_closed();
                    }
                    // Go ReceivingWorker.ProcessSegment: drop beyond the
                    // receiving in-flight window, clear acked list entries.
                    let idx = data_seg
                        .number
                        .wrapping_sub(self.recv_window.lock().await.next_number);
                    if idx >= self.config.receiving_in_flight_size() {
                        continue;
                    }
                    {
                        let mut acks = self.ack_list.lock().await;
                        acks.clear(data_seg.sending_next);
                        acks.add(data_seg.number, data_seg.timestamp);
                    }
                    let mut r_wnd = self.recv_window.lock().await;
                    r_wnd.set(data_seg);
                    let drained = r_wnd.drain_in_order(&mut *self.received_stream_buf.lock().await);
                    data_available |= drained > 0;
                }
                Segment::Ack(ack_seg) => {
                    if ack_seg.option & OPTION_CLOSE != 0 {
                        self.on_peer_closed();
                    }
                    if ack_seg.receiving_window > self.remote_next_number.load(Ordering::SeqCst) {
                        self.remote_next_number
                            .store(ack_seg.receiving_window, Ordering::SeqCst);
                    }
                    let rto = self.rtt_info.lock().await.rto;
                    let mut s_wnd = self.send_window.lock().await;
                    s_wnd.clear(ack_seg.receiving_next);
                    let mut maxack: Option<u32> = None;
                    for &num in &ack_seg.number_list {
                        if let Some(measured) = s_wnd.acknowledge(num, current) {
                            // Segment timestamps are elapsed-ms (see flush),
                            // so `measured` is a real RTT sample.
                            self.rtt_info.lock().await.update(measured, current);
                            if maxack.is_none_or(|m| num > m) {
                                maxack = Some(num);
                            }
                        }
                    }
                    if let Some(maxack) = maxack {
                        s_wnd.handle_fast_ack(maxack, rto);
                    }
                    drop(s_wnd);
                    self.wake_write();
                    self.flush_notify.notify_waiters();
                }
                Segment::CmdOnly(cmd_seg) => {
                    if cmd_seg.option & OPTION_CLOSE != 0 {
                        self.on_peer_closed();
                    }
                    if cmd_seg.cmd == COMMAND_TERMINATE {
                        match self.state() {
                            State::Active | State::PeerClosed => {
                                self.set_state(State::PeerTerminating)
                            }
                            State::ReadyToClose => self.set_state(State::Terminating),
                            State::Terminating => self.set_state(State::Terminated),
                            _ => {}
                        }
                    }
                    self.send_window.lock().await.clear(cmd_seg.receiving_next);
                    self.ack_list.lock().await.clear(cmd_seg.sending_next);
                    self.rtt_info
                        .lock()
                        .await
                        .update_peer_rto(cmd_seg.peer_rto, current);
                    self.wake_write();
                    self.flush_notify.notify_waiters();
                }
            }
        }
        if data_available {
            self.wake_read();
        }
        self.flush_acks().await
    }

    fn on_peer_closed(&self) {
        match self.state() {
            State::ReadyToClose => self.set_state(State::Terminating),
            State::Active => self.set_state(State::PeerClosed),
            _ => {}
        }
    }

    /// Queue payload as mss-sized segments and flush immediately.
    /// Unlike `poll_write` this never blocks on the send window.
    pub async fn send_data(&self, payload: &[u8]) -> Result<()> {
        if self.is_closed().await {
            return Err(Error::Closed);
        }
        {
            let mut s_wnd = self.send_window.lock().await;
            self.queue_data_locked(&mut s_wnd, payload);
        }
        self.flush().await
    }

    fn queue_data_locked(&self, s_wnd: &mut SendingWindow, payload: &[u8]) {
        for chunk in payload.chunks(self.mss) {
            let seg = DataSegment::new(
                self.conv,
                self.next_send_num.fetch_add(1, Ordering::SeqCst),
                chunk.to_vec(),
            );
            s_wnd.push(seg);
        }
    }

    /// Go `GetSendingBufferSize`: max queued segments before backpressure
    /// (MaxSendingWindow / Mtu; here write_buffer_size / mtu).
    fn sending_buffer_segments(&self) -> usize {
        ((self.config.write_buffer_size / self.config.mtu.max(1)) as usize).max(32)
    }

    pub async fn flush_acks(&self) -> Result<()> {
        let current = self.elapsed_ms();
        let ack_seg = {
            let mut acks = self.ack_list.lock().await;
            let r_wnd = self.recv_window.lock().await;
            // Go ReceivingWorker.Write: ReceivingWindow = next + windowSize.
            let rcv_wnd = r_wnd
                .next_number
                .wrapping_add(self.config.receiving_in_flight_size());
            let mut seg = acks.flush(self.conv, rcv_wnd, r_wnd.next_number, current);
            if let Some(seg) = &mut seg
                && self.state() == State::ReadyToClose
            {
                seg.option = OPTION_CLOSE;
            }
            seg
        };
        if let Some(ack_seg) = ack_seg {
            let mut buf = vec![0u8; ack_seg.byte_size()];
            let len = ack_seg.serialize(&mut buf)?;
            self.send_packet(&buf[..len]).await?;
        }
        Ok(())
    }

    async fn ping(&self, cmd: u8) -> Result<()> {
        let mut seg = CmdOnlySegment::new(self.conv, cmd);
        seg.receiving_next = self.recv_window.lock().await.next_number;
        seg.sending_next = self.first_unacknowledged().await;
        seg.peer_rto = self.rtt_info.lock().await.rto;
        if self.state() == State::ReadyToClose {
            seg.option = OPTION_CLOSE;
        }
        let mut buf = vec![0u8; seg.byte_size()];
        let len = seg.serialize(&mut buf)?;
        self.last_ping_ms
            .store(self.elapsed_ms() as u64, Ordering::SeqCst);
        self.send_packet(&buf[..len]).await?;
        Ok(())
    }

    async fn first_unacknowledged(&self) -> u32 {
        self.send_window
            .lock()
            .await
            .first_number()
            .unwrap_or_else(|| self.next_send_num.load(Ordering::SeqCst))
    }

    /// Go `Connection.flush` (update task body): state timeouts, data and
    /// ack flush, periodic ping / terminate.
    pub async fn flush(&self) -> Result<()> {
        let current = self.elapsed_ms();
        let state = self.state();
        if state == State::Terminated {
            return Ok(());
        }
        let state_age = current.wrapping_sub(self.state_begin_ms.load(Ordering::SeqCst) as u32);
        if state == State::Active
            && current.wrapping_sub(self.last_incoming_ms.load(Ordering::SeqCst) as u32) >= 30000
        {
            // Go: Close() from Active.
            self.set_state(State::ReadyToClose);
        }
        if self.state() == State::ReadyToClose && self.send_window.lock().await.is_empty() {
            self.set_state(State::Terminating);
        }
        match self.state() {
            State::Terminating => {
                crate::common::errors::log_debug_fmt(format_args!(
                    "#{} sending terminating cmd.",
                    self.conv
                ));
                let _ = self.ping(COMMAND_TERMINATE).await;
                if state_age > 8000 {
                    self.set_state(State::Terminated);
                }
                return Ok(());
            }
            State::PeerTerminating if state_age > 4000 => {
                self.set_state(State::Terminating);
                return Ok(());
            }
            State::ReadyToClose if state_age > 15000 => {
                self.set_state(State::Terminating);
                return Ok(());
            }
            _ => {}
        }

        // Go SendingWorker.Flush cwnd (segments per flush): min of the
        // configured sending in-flight size and the peer receive window.
        // (Go additionally scales by CwndMultiplier and a loss-driven
        // controlWindow; the Rust config has no multiplier field, and
        // `congestion` is not wired to a control window yet.)
        let first_unacked = self.first_unacknowledged().await;
        let remote_window = self
            .remote_next_number
            .load(Ordering::SeqCst)
            .wrapping_sub(first_unacked);
        let cwnd = self
            .config
            .sending_in_flight_size()
            .min(remote_window)
            .max(1);
        let rto = self.rtt_info.lock().await.rto;
        let mut to_send = Vec::new();
        self.send_window
            .lock()
            .await
            .flush(current, rto, cwnd, &mut to_send);
        for mut seg in to_send {
            seg.sending_next = first_unacked;
            seg.option = if self.state() == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            };
            let mut buf = vec![0u8; seg.byte_size()];
            let len = seg.serialize(&mut buf)?;
            self.send_packet(&buf[..len]).await?;
        }
        self.flush_acks().await?;
        if current.wrapping_sub(self.last_ping_ms.load(Ordering::SeqCst) as u32) >= 3000 {
            let _ = self.ping(COMMAND_PING).await;
        }
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut stream = self.received_stream_buf.lock().await;
        if stream.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(stream.len());
        buf[..n].copy_from_slice(&stream[..n]);
        stream.drain(..n);
        Ok(n)
    }

    /// Send COMMAND_TERMINATE and mark terminated (pre-existing `close`
    /// semantics; Go `Close` only enters ReadyToClose and lets the update
    /// loop terminate once the send window drains — that path is
    /// `shutdown_write` on the stream adapter).
    pub async fn close(&self) -> Result<()> {
        if self.state() == State::Terminated {
            return Ok(());
        }
        crate::common::errors::log_info_fmt(format_args!(
            "#{} terminating connection to {}",
            self.conv,
            self.remote_addr.map(|a| a.to_string()).unwrap_or_default()
        ));
        self.set_state(State::Terminating);
        let _ = self.ping(COMMAND_TERMINATE).await;
        self.set_state(State::Terminated);
        Ok(())
    }

    /// Half-close: Go `Close` from Active/PeerClosed. The update loop
    /// sends COMMAND_TERMINATE once queued data is acked/drained.
    pub fn shutdown_write(&self) {
        match self.state() {
            State::Active => self.set_state(State::ReadyToClose),
            State::PeerClosed => self.set_state(State::Terminating),
            _ => return,
        }
        crate::common::errors::log_info_fmt(format_args!(
            "#{} closing connection to {}",
            self.conv,
            self.remote_addr.map(|a| a.to_string()).unwrap_or_default()
        ));
        self.flush_notify.notify_waiters();
    }

    /// Spawn the Go data/ping updater equivalent: flush every `tti` ms,
    /// waking early on new data/acks. Exits when terminated.
    pub fn spawn_update_loop(&self) {
        if self.update_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let conn = self.clone();
        tokio::spawn(async move {
            let interval = Duration::from_millis(conn.config.tti.max(1) as u64);
            loop {
                if conn.is_terminated() {
                    break;
                }
                let _ = conn.flush().await;
                if conn.is_terminated() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = conn.flush_notify.notified() => {}
                }
            }
        });
    }

    fn poll_read_inner(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Ok(mut stream) = self.received_stream_buf.try_lock() {
                if !stream.is_empty() {
                    let n = buf.remaining().min(stream.len());
                    buf.put_slice(&stream[..n]);
                    stream.drain(..n);
                    return Poll::Ready(Ok(()));
                }
            } else {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            // EOF once the peer is terminating/terminated and the buffer
            // is drained. ReadyToClose (local half-close) stays readable,
            // unlike Go Read which EOFs immediately; AsyncWrite shutdown
            // semantics need the read side to survive.
            if matches!(self.state(), State::PeerTerminating | State::Terminated) {
                return Poll::Ready(Ok(()));
            }
            *self.read_waker.lock().unwrap() = Some(cx.waker().clone());
            // Re-check after registering the waker to avoid a lost wakeup.
            let has_data = self
                .received_stream_buf
                .try_lock()
                .map(|s| !s.is_empty())
                .unwrap_or(true);
            if has_data || matches!(self.state(), State::PeerTerminating | State::Terminated) {
                continue;
            }
            return Poll::Pending;
        }
    }

    fn poll_write_inner(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.state() {
                State::Active => {}
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "kcp connection closed for writing",
                    )));
                }
            }
            let cap = self.sending_buffer_segments();
            match self.send_window.try_lock() {
                Ok(mut s_wnd) => {
                    if s_wnd.len() < cap {
                        // Accept whole mss chunks while there is room;
                        // a partial final chunk is accepted as-is.
                        let room_segments = cap - s_wnd.len();
                        let accept = buf.len().min(room_segments * self.mss);
                        self.queue_data_locked(&mut s_wnd, &buf[..accept]);
                        drop(s_wnd);
                        self.flush_notify.notify_waiters();
                        return Poll::Ready(Ok(accept));
                    }
                }
                Err(_) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
            *self.write_waker.lock().unwrap() = Some(cx.waker().clone());
            let has_room = self
                .send_window
                .try_lock()
                .map(|s| s.len() < cap)
                .unwrap_or(true);
            if has_room || self.state() != State::Active {
                continue;
            }
            return Poll::Pending;
        }
    }
}

/// AsyncRead/AsyncWrite stream over one KCP session (Go `*Connection` as
/// `stat.Connection`). Dropping the stream terminates the session.
pub struct KcpStream {
    conn: KcpConnection,
}

impl KcpStream {
    pub fn new(conn: KcpConnection) -> Self {
        Self { conn }
    }
    pub fn connection(&self) -> &KcpConnection {
        &self.conn
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.conn.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.conn.poll_write_inner(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Data is queued in the send window; the update loop transmits it.
        self.conn.flush_notify.notify_waiters();
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.conn.shutdown_write();
        Poll::Ready(Ok(()))
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        if self.conn.is_terminated() {
            return;
        }
        let conn = self.conn.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    let _ = conn.close().await;
                });
            }
            Err(_) => conn.set_state(State::Terminated),
        }
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FlakyConn {
        calls: AtomicUsize,
        fail_first: usize,
    }

    #[async_trait::async_trait]
    impl MaskPacketConn for FlakyConn {
        async fn send_to(&self, payload: &[u8], _addr: SocketAddr) -> Result<usize> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                Err(Error::Other("write failed".into()))
            } else {
                Ok(payload.len())
            }
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            Err(Error::Other("no recv".into()))
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    fn make_conn(fail_first: usize) -> (KcpConnection, Arc<FlakyConn>) {
        let flaky = Arc::new(FlakyConn {
            calls: AtomicUsize::new(0),
            fail_first,
        });
        let conn = KcpConnection::with_packet_conn(
            7,
            flaky.clone() as Arc<dyn MaskPacketConn>,
            Some("127.0.0.1:9".parse().unwrap()),
            &KcpConfig::default(),
        );
        (conn, flaky)
    }

    /// Go RetryableWriter: retry.Timed(5, 100) around the segment write.
    #[tokio::test]
    async fn send_packet_retries_timed_five() {
        let (conn, flaky) = make_conn(2);
        let started = Instant::now();
        assert_eq!(conn.send_packet(b"seg").await.unwrap(), 3);
        assert_eq!(flaky.calls.load(Ordering::SeqCst), 3);
        assert!(started.elapsed() >= Duration::from_millis(200));

        let (conn, flaky) = make_conn(usize::MAX);
        let started = Instant::now();
        let err = conn.send_packet(b"seg").await.unwrap_err();
        assert_eq!(flaky.calls.load(Ordering::SeqCst), 5);
        assert!(started.elapsed() >= Duration::from_millis(500));
        assert!(
            err.to_string().contains("all retry attempts failed"),
            "{err}"
        );
    }
}
