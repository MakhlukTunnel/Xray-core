/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/conn.go in Xray-core.
 */

//! CONNECT-IP connection runtime: capsule stream reader/writer tasks,
//! IP packet datagrams (QUIC datagrams on HTTP/3, DATAGRAM capsules on
//! HTTP/2), address assignment/request and route advertisement state,
//! mirroring Go `connectip.Conn`.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};

use bytes::{Buf, Bytes};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};

use super::address::AddressRequest as AddressRequestCapsuleState;
use super::capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AddressRequestId, AssignedAddress,
    CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_DATAGRAM,
    CAPSULE_TYPE_ROUTE_ADVERTISEMENT, IpRoute, RouteAdvertisementCapsule, capsule_limit_error,
    check_route_order, compare_addr, is_capsule_limit_error, parse_capsule_header,
};
use super::checksum::calculate_ipv4_checksum;
use super::icmp::{compose_icmp_too_large_packet, ip_version, is_mtu_too_small};
use super::{Prefix, append_quic_varint, parse_quic_varint, quic_varint_len};
use crate::common::errors::{Error, Result};

pub const MAX_QUEUED_CAPSULES: usize = 128;
pub const MAX_QUEUED_DATAGRAMS: usize = 128;
pub const MAX_CAPSULE_PACKET_SIZE: usize = (1 << 16) - 1;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_ICMPV6: u8 = 58;
/// Largest capsule payload we buffer whole; known CONNECT-IP capsules
/// are far smaller (8192 entries). Larger or unknown capsules are
/// discarded streaming, like Go's capsule parser.
const MAX_BUFFERED_CAPSULE: u64 = 1 << 20;

/// Go `connectip.CloseError`: the connection is closed; `remote`
/// distinguishes a peer-initiated close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseError {
    pub remote: bool,
}

impl std::fmt::Display for CloseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Go net.ErrClosed.
        f.write_str("use of closed network connection")
    }
}

impl std::error::Error for CloseError {}

fn close_error(remote: bool) -> Error {
    Error::Message(CloseError { remote }.to_string())
}

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sending half of a capsule stream (HTTP/3 request stream or HTTP/2
/// stream), mirroring the write side of Go's `requestStream`.
pub trait CapsuleSendStream: Send + 'static {
    fn send_data<'a>(&'a mut self, data: Bytes) -> BoxFuture<'a, Result<()>>;
    fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<()>>;
    fn cancel_write(&mut self, code: h3::error::Code);
}

/// Receiving half of a capsule stream.
pub trait CapsuleRecvStream: Send + 'static {
    /// Next chunk of stream data, `None` at end of stream.
    fn recv_data<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<Bytes>>>;
    fn cancel_read(&mut self, code: h3::error::Code);
}

macro_rules! impl_h3_bytes_stream {
    ($stream:ty) => {
        impl<S: Send + 'static> CapsuleSendStream for $stream
        where
            S: h3::quic::SendStream<Bytes> + Send,
        {
            fn send_data<'a>(&'a mut self, data: Bytes) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.send_data(data)
                        .await
                        .map_err(|e| Error::Message(e.to_string()))
                })
            }
            fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.finish()
                        .await
                        .map_err(|e| Error::Message(e.to_string()))
                })
            }
            fn cancel_write(&mut self, code: h3::error::Code) {
                self.stop_stream(code);
            }
        }
        impl<S: Send + 'static> CapsuleRecvStream for $stream
        where
            S: h3::quic::RecvStream + Send,
        {
            fn recv_data<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<Bytes>>> {
                Box::pin(async move {
                    match self.recv_data().await {
                        Ok(Some(mut data)) => Ok(Some(data.copy_to_bytes(data.remaining()))),
                        Ok(None) => Ok(None),
                        Err(e) => Err(Error::Message(e.to_string())),
                    }
                })
            }
            fn cancel_read(&mut self, code: h3::error::Code) {
                self.stop_sending(code);
            }
        }
    };
}

impl_h3_bytes_stream!(h3::client::RequestStream<S, Bytes>);
impl_h3_bytes_stream!(h3::server::RequestStream<S, Bytes>);

/// Demultiplexes QUIC datagrams of one HTTP/3 connection to the
/// CONNECT-IP streams registered on it, by quarter stream ID
/// (RFC 9297). quic-go does this inside `http3.RequestStream`;
/// h3-quinn exposes only the raw connection datagram handle, so the
/// router owns the receive loop. One router per QUIC connection.
pub struct DatagramRouter {
    handle: h3_quinn::DatagramHandle,
    routes: Arc<StdMutex<HashMap<u64, mpsc::Sender<Bytes>>>>,
}

impl DatagramRouter {
    pub fn new(handle: h3_quinn::DatagramHandle) -> Arc<Self> {
        let router = Arc::new(Self {
            handle,
            routes: Arc::new(StdMutex::new(HashMap::new())),
        });
        let routes = router.routes.clone();
        let recv_handle = router.handle.clone();
        tokio::spawn(async move {
            loop {
                match recv_handle.recv_datagram().await {
                    Ok(data) => {
                        let Some((quarter_id, consumed)) = parse_quic_varint(&data) else {
                            continue;
                        };
                        let sender = routes.lock().unwrap().get(&(quarter_id * 4)).cloned();
                        if let Some(sender) = sender {
                            // Payload after the quarter stream ID; the
                            // context ID is parsed by Conn, like Go.
                            let _ = sender.try_send(data.slice(consumed..));
                        }
                    }
                    Err(_) => {
                        routes.lock().unwrap().clear();
                        break;
                    }
                }
            }
        });
        router
    }

    pub fn handle(&self) -> h3_quinn::DatagramHandle {
        self.handle.clone()
    }

    /// Register a stream; datagrams for it are queued (bounded, excess
    /// dropped like a full QUIC datagram receive buffer).
    pub fn register(&self, stream_id: u64) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        self.routes.lock().unwrap().insert(stream_id, tx);
        rx
    }

    pub fn unregister(&self, stream_id: u64) {
        self.routes.lock().unwrap().remove(&stream_id);
    }
}

/// How IP packet datagrams travel for a [`Conn`].
pub enum DatagramIo {
    /// HTTP/2: DATAGRAM capsules on the request stream.
    Capsule,
    /// HTTP/3: QUIC datagrams framed with the quarter stream ID.
    Quic {
        router: Arc<DatagramRouter>,
        stream_id: u64,
    },
}

struct StreamWrite {
    data: Bytes,
    fin: bool,
    /// Datagram-capsule writes (HTTP/2 WritePacket) block the caller
    /// and are not subject to the capsule queue limit, like Go's
    /// direct stream write under writeMu.
    ack: Option<oneshot::Sender<Result<()>>>,
}

#[derive(Default)]
struct State {
    queued_writes: VecDeque<StreamWrite>,
    close: Option<CloseError>,
    peer_addresses: Option<Vec<Prefix>>,
    local_routes: Vec<IpRoute>,
    assigned_addresses: Vec<Prefix>,
    last_address_request_id: u64,
    datagram_capsule_warned: bool,
    write_result: Option<Result<()>>,
}

struct Inner {
    state: StdMutex<State>,
    write_notify: Notify,
    close_notify: Notify,
    route_update: StdMutex<Option<Vec<IpRoute>>>,
    route_notify: Notify,
    cancel_read: StdMutex<Option<h3::error::Code>>,
    cancel_read_notify: Notify,
    cancel_write: StdMutex<Option<h3::error::Code>>,
    cancel_write_notify: Notify,
    bare: bool,
    datagram: Option<(Arc<DatagramRouter>, u64)>, // None => capsule mode
}

impl Inner {
    fn is_closed(&self) -> Option<CloseError> {
        self.state.lock().unwrap().close
    }

    fn set_close(&self, remote: bool) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.close.is_some() {
            return false;
        }
        state.close = Some(CloseError { remote });
        drop(state);
        self.close_notify.notify_waiters();
        self.route_notify.notify_waiters();
        true
    }

    fn cancel_both(&self, code: h3::error::Code) {
        *self.cancel_read.lock().unwrap() = Some(code);
        self.cancel_read_notify.notify_waiters();
        *self.cancel_write.lock().unwrap() = Some(code);
        self.cancel_write_notify.notify_waiters();
    }

    fn queue_write(&self, write: StreamWrite) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.queued_writes.len() >= MAX_QUEUED_CAPSULES {
            drop(state);
            self.set_close(false);
            self.cancel_both(h3::error::Code::H3_EXCESSIVE_LOAD);
            return Err(Error::Message("connect-ip: capsule queue full".into()));
        }
        state.queued_writes.push_back(write);
        drop(state);
        self.write_notify.notify_waiters();
        Ok(())
    }

    fn queue_fin(&self) {
        let mut state = self.state.lock().unwrap();
        state.queued_writes.push_back(StreamWrite {
            data: Bytes::new(),
            fin: true,
            ack: None,
        });
        drop(state);
        self.write_notify.notify_waiters();
    }

    fn send_address_assignment(
        &self,
        capsule: &AddressAssignCapsule,
        restrict_peer: bool,
    ) -> Result<()> {
        if let Some(close) = self.is_closed() {
            return Err(close_error(close.remote));
        }
        self.queue_write(StreamWrite {
            data: Bytes::from(capsule.encode()),
            fin: false,
            ack: None,
        })?;
        let mut state = self.state.lock().unwrap();
        if !restrict_peer && state.peer_addresses.is_none() {
            return Ok(());
        }
        state.peer_addresses = Some(
            capsule
                .assigned_addresses
                .iter()
                .filter(|a| !a.rejected())
                .map(|a| a.ip_prefix)
                .collect(),
        );
        Ok(())
    }
}

/// A CONNECT-IP connection, mirroring Go `connectip.Conn`. Cheap to
/// clone-share via `Arc`; methods take `&self` like Go.
pub struct Conn {
    inner: Arc<Inner>,
    assigned_rx: Mutex<mpsc::Receiver<Vec<AssignedAddress>>>,
    requests_rx: Mutex<mpsc::Receiver<AddressRequestCapsule>>,
    datagram_rx: Mutex<mpsc::Receiver<Bytes>>,
    close_once: Mutex<Option<Result<()>>>,
}

impl Conn {
    /// Start a proxied connection over a capsule stream pair.
    /// `bare` is the Cloudflare HTTP/2 mode without context IDs.
    pub fn new<S, R>(send: S, recv: R, datagram: DatagramIo, bare: bool) -> Arc<Self>
    where
        S: CapsuleSendStream,
        R: CapsuleRecvStream,
    {
        let (assigned_tx, assigned_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let (requests_tx, requests_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let (datagram_tx, datagram_rx, datagram_info) = match datagram {
            DatagramIo::Capsule => {
                let (tx, rx) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
                (Some(tx), rx, None)
            }
            DatagramIo::Quic { router, stream_id } => {
                let rx = router.register(stream_id);
                (None, rx, Some((router, stream_id)))
            }
        };
        let inner = Arc::new(Inner {
            state: StdMutex::new(State::default()),
            write_notify: Notify::new(),
            close_notify: Notify::new(),
            route_update: StdMutex::new(None),
            route_notify: Notify::new(),
            cancel_read: StdMutex::new(None),
            cancel_read_notify: Notify::new(),
            cancel_write: StdMutex::new(None),
            cancel_write_notify: Notify::new(),
            bare,
            datagram: datagram_info,
        });
        tokio::spawn(reader_task(
            recv,
            inner.clone(),
            assigned_tx,
            requests_tx,
            datagram_tx,
        ));
        tokio::spawn(writer_task(send, inner.clone()));
        Arc::new(Self {
            inner,
            assigned_rx: Mutex::new(assigned_rx),
            requests_rx: Mutex::new(requests_rx),
            datagram_rx: Mutex::new(datagram_rx),
            close_once: Mutex::new(None),
        })
    }

    pub fn close_error(&self) -> Option<CloseError> {
        self.inner.is_closed()
    }

    /// Go `Conn.AdvertiseRoute`.
    pub async fn advertise_route(&self, routes: Vec<IpRoute>) -> Result<()> {
        for (i, route) in routes.iter().enumerate() {
            let result = route.validate().and_then(|()| {
                if i > 0 {
                    check_route_order(&routes[i - 1], route)
                } else {
                    Ok(())
                }
            });
            if let Err(e) = result {
                return Err(Error::Message(format!(
                    "connect-ip: invalid route {i}: {e}"
                )));
            }
        }
        if let Some(close) = self.inner.is_closed() {
            return Err(close_error(close.remote));
        }
        let capsule = RouteAdvertisementCapsule {
            ip_address_ranges: routes.clone(),
        };
        if let Err(e) = self.inner.queue_write(StreamWrite {
            data: Bytes::from(capsule.encode()),
            fin: false,
            ack: None,
        }) {
            let _ = self.close().await;
            return Err(e);
        }
        self.inner.state.lock().unwrap().local_routes = routes;
        Ok(())
    }

    /// Go `Conn.RequestAddresses`.
    pub async fn request_addresses(&self, prefixes: &[Prefix]) -> Result<Vec<AddressRequestId>> {
        if prefixes.is_empty() {
            return Err(Error::Message(
                "connect-ip: address request must contain at least one prefix".into(),
            ));
        }
        for (i, p) in prefixes.iter().enumerate() {
            if !p.is_valid() || *p != p.masked() {
                return Err(Error::Message(format!(
                    "connect-ip: invalid requested prefix {i}: {p}"
                )));
            }
        }
        if let Some(close) = self.inner.is_closed() {
            return Err(close_error(close.remote));
        }
        let ids: Vec<AddressRequestId> = {
            let state = self.inner.state.lock().unwrap();
            (0..prefixes.len())
                .map(|i| AddressRequestId(state.last_address_request_id + i as u64 + 1))
                .collect()
        };
        let capsule = AddressRequestCapsule {
            request_ids: ids.clone(),
            prefixes: prefixes.to_vec(),
        };
        if let Err(e) = self.inner.queue_write(StreamWrite {
            data: Bytes::from(capsule.encode()),
            fin: false,
            ack: None,
        }) {
            let _ = self.close().await;
            return Err(e);
        }
        self.inner.state.lock().unwrap().last_address_request_id = ids.last().unwrap().0;
        Ok(ids)
    }

    /// Go `Conn.ReceiveAddressAssignment`.
    pub async fn receive_address_assignment(&self) -> Result<Vec<AssignedAddress>> {
        let mut rx = self.assigned_rx.lock().await;
        tokio::select! {
            assignment = rx.recv() => match assignment {
                Some(assignment) => Ok(assignment),
                None => Err(self.closed_or_remote()),
            },
            () = self.wait_closed() => {
                match rx.try_recv() {
                    Ok(assignment) => Ok(assignment),
                    Err(_) => Err(self.closed_or_remote()),
                }
            }
        }
    }

    /// Go `Conn.SetAssignedAddresses`.
    pub fn set_assigned_addresses(&self, prefixes: Vec<Prefix>) {
        self.inner.state.lock().unwrap().assigned_addresses = prefixes;
    }

    /// Go `Conn.ReceiveAddressRequest`.
    pub async fn receive_address_request(self: &Arc<Self>) -> Result<AddressRequest> {
        let mut rx = self.requests_rx.lock().await;
        let requested = tokio::select! {
            requested = rx.recv() => match requested {
                Some(requested) => requested,
                None => return Err(self.closed_or_remote()),
            },
            () = self.wait_closed() => {
                match rx.try_recv() {
                    Ok(requested) => requested,
                    Err(_) => return Err(self.closed_or_remote()),
                }
            }
        };
        Ok(AddressRequest {
            state: AddressRequestCapsuleState::new(requested),
            conn: Arc::downgrade(self),
        })
    }

    /// Go `Conn.AssignAddresses`; `None` mirrors a nil slice (empty
    /// assignment list on the wire, peer restriction applies).
    pub async fn assign_addresses(&self, prefixes: Option<Vec<Prefix>>) -> Result<()> {
        let capsule = AddressAssignCapsule {
            assigned_addresses: prefixes
                .unwrap_or_default()
                .into_iter()
                .map(|p| AssignedAddress {
                    request_id: AddressRequestId(0),
                    ip_prefix: p,
                })
                .collect(),
        };
        if let Err(e) = self.inner.send_address_assignment(&capsule, true) {
            if !self.inner.is_closed().is_some() {
                let _ = self.close().await;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Go `Conn.Routes`: the latest route advertisement.
    pub async fn routes(&self) -> Result<Vec<IpRoute>> {
        loop {
            if let Some(routes) = self.inner.route_update.lock().unwrap().take() {
                return Ok(routes);
            }
            if let Some(close) = self.inner.is_closed() {
                return Err(close_error(close.remote));
            }
            let notified = self.inner.route_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(routes) = self.inner.route_update.lock().unwrap().take() {
                return Ok(routes);
            }
            notified.await;
        }
    }

    /// Go `Conn.ReadPacket`.
    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        let mut rx = self.datagram_rx.lock().await;
        loop {
            // A datagram that arrived before the close is still
            // delivered; only an empty queue on a closed conn errors.
            if self.inner.is_closed().is_some() && rx.is_empty() {
                return Err(self.closed_or_remote());
            }
            let data = tokio::select! {
                data = rx.recv() => match data {
                    Some(data) => data,
                    None => return Err(self.closed_or_remote()),
                },
                () = self.wait_closed() => {
                    match rx.try_recv() {
                        Ok(data) => data,
                        Err(_) => return Err(self.closed_or_remote()),
                    }
                }
            };
            let packet: &[u8] = if !self.inner.bare || data.is_empty() || data[0] == 0 {
                let Some((context_id, consumed)) = parse_quic_varint(&data) else {
                    crate::common::errors::log_debug("dropping malformed datagram");
                    continue; // malformed datagram, dropped like Go
                };
                if context_id != 0 {
                    continue;
                }
                &data[consumed..]
            } else {
                &data[..]
            };
            if let Err(e) = self.handle_incoming_packet(packet) {
                crate::common::errors::log_debug_inner(&e, "dropping proxied packet");
                continue; // dropped like Go
            }
            if packet.len() > buf.len() {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::InvalidInput,
                )));
            }
            buf[..packet.len()].copy_from_slice(packet);
            return Ok(packet.len());
        }
    }

    fn handle_incoming_packet(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Err(Error::Message("connect-ip: empty packet".into()));
        }
        let (src, dst, ip_proto): (IpAddr, IpAddr, u8) = match ip_version(data) {
            4 => {
                if data.len() < 20 {
                    return Err(Error::Message(
                        "connect-ip: malformed datagram: too short".into(),
                    ));
                }
                (
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        data[12], data[13], data[14], data[15],
                    )),
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        data[16], data[17], data[18], data[19],
                    )),
                    data[9],
                )
            }
            6 => {
                if data.len() < 40 {
                    return Err(Error::Message(
                        "connect-ip: malformed datagram: too short".into(),
                    ));
                }
                let mut src = [0u8; 16];
                src.copy_from_slice(&data[8..24]);
                let mut dst = [0u8; 16];
                dst.copy_from_slice(&data[24..40]);
                (IpAddr::V6(src.into()), IpAddr::V6(dst.into()), data[6])
            }
            version => {
                return Err(Error::Message(format!(
                    "connect-ip: unknown IP versions: {version}"
                )));
            }
        };
        let state = self.inner.state.lock().unwrap();
        if let Some(peer_addresses) = &state.peer_addresses
            && !peer_addresses.iter().any(|p| p.contains(src))
        {
            return Err(Error::Message(format!(
                "connect-ip: datagram source address not allowed: {src}"
            )));
        }
        let mut allowed = state.assigned_addresses.iter().any(|p| p.contains(dst));
        if !allowed {
            allowed = state.local_routes.iter().any(|r| {
                if compare_addr(r.start_ip, dst) == std::cmp::Ordering::Greater
                    || compare_addr(dst, r.end_ip) == std::cmp::Ordering::Greater
                {
                    return false;
                }
                if (ip_version(data) == 4 && ip_proto == IP_PROTO_ICMP)
                    || (ip_version(data) == 6 && ip_proto == IP_PROTO_ICMPV6)
                {
                    return true;
                }
                r.ip_protocol == 0 || r.ip_protocol == ip_proto
            });
        }
        if !allowed {
            return Err(Error::Message(format!(
                "connect-ip: datagram destination address / protocol not allowed: {dst} (protocol: {ip_proto})"
            )));
        }
        Ok(())
    }

    /// Go `Conn.WritePacket`: decrements TTL/hop limit in place,
    /// returns an ICMP Packet Too Big packet when the datagram does
    /// not fit, and silently drops packets that cannot be proxied.
    pub async fn write_packet(&self, packet: &mut [u8]) -> Result<Option<Vec<u8>>> {
        if let Some(close) = self.inner.is_closed() {
            return Err(close_error(close.remote));
        }
        let packet_len = packet.len();
        // QUIC datagrams carry the quarter stream ID in front;
        // compose into the same allocation instead of copying.
        let prefix = self
            .inner
            .datagram
            .as_ref()
            .map(|(_, stream_id)| *stream_id / 4);
        let data = match self.compose_datagram(packet, prefix) {
            Ok(data) => data,
            Err(e) => {
                crate::common::errors::log_debug_inner(
                    &e,
                    format!("dropping proxied packet ({packet_len} bytes) that can't be proxied"),
                );
                return Ok(None); // dropped like Go
            }
        };
        match &self.inner.datagram {
            None => {
                // HTTP/2 DATAGRAM capsule, written directly (blocking).
                let (ack_tx, ack_rx) = oneshot::channel();
                {
                    let mut state = self.inner.state.lock().unwrap();
                    state.queued_writes.push_back(StreamWrite {
                        data: Bytes::from(data),
                        fin: false,
                        ack: Some(ack_tx),
                    });
                }
                self.inner.write_notify.notify_waiters();
                match ack_rx.await {
                    Ok(Ok(())) => Ok(None),
                    Ok(Err(e)) => Err(self.closed_or(e)),
                    Err(_) => Err(self.closed_or_remote()),
                }
            }
            Some((router, _stream_id)) => match router.handle().send_datagram(Bytes::from(data)) {
                Ok(()) => Ok(None),
                Err(quinn::SendDatagramError::TooLarge) => {
                    let max = router.handle().max_datagram_size().unwrap_or(0);
                    let mtu = max.saturating_sub(self.datagram_overhead());
                    match compose_icmp_too_large_packet(packet, mtu) {
                        Ok(icmp) => Ok(Some(icmp)),
                        Err(e) if is_mtu_too_small(&e) => Err(e),
                        Err(e) => {
                            crate::common::errors::log_debug_inner(
                                &e,
                                "failed to compose ICMP Packet Too Big",
                            );
                            Ok(None)
                        }
                    }
                }
                Err(e) => Err(self.closed_or(Error::Message(e.to_string()))),
            },
        }
    }

    fn compose_datagram(&self, packet: &mut [u8], prefix: Option<u64>) -> Result<Vec<u8>> {
        if packet.is_empty() {
            return Err(Error::Message("connect-ip: empty packet".into()));
        }
        match ip_version(packet) {
            4 => {
                if packet.len() < 20 {
                    return Err(Error::Message("connect-ip: IPv4 packet too short".into()));
                }
                let hdr_len = ((packet[0] & 0x0f) as usize) << 2;
                let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
                if hdr_len < 20 || hdr_len > total_len || total_len > packet.len() {
                    return Err(Error::Message(format!(
                        "connect-ip: malformed IPv4 header: header length {hdr_len}, total length {total_len}, packet length {}",
                        packet.len()
                    )));
                }
                let ttl = packet[8];
                if ttl <= 1 {
                    return Err(Error::Message(format!(
                        "connect-ip: datagram TTL too small: {ttl}"
                    )));
                }
                packet[8] -= 1;
                let checksum = calculate_ipv4_checksum(&packet[..hdr_len]);
                packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            6 => {
                if packet.len() < 40 {
                    return Err(Error::Message("connect-ip: IPv6 packet too short".into()));
                }
                let hop_limit = packet[7];
                if hop_limit <= 1 {
                    return Err(Error::Message(format!(
                        "connect-ip: datagram Hop Limit too small: {hop_limit}"
                    )));
                }
                packet[7] -= 1;
            }
            version => {
                return Err(Error::Message(format!(
                    "connect-ip: unknown IP versions: {version}"
                )));
            }
        }
        let context_len = if self.inner.bare { 0 } else { 1 };
        let size = context_len + packet.len();
        let header_len = prefix.map_or(0, quic_varint_len)
            + if self.inner.datagram.is_none() {
                quic_varint_len(CAPSULE_TYPE_DATAGRAM) + quic_varint_len(size as u64)
            } else {
                0
            };
        let mut data = Vec::with_capacity(header_len + size);
        if let Some(prefix) = prefix {
            append_quic_varint(&mut data, prefix);
        }
        if self.inner.datagram.is_none() {
            append_quic_varint(&mut data, CAPSULE_TYPE_DATAGRAM);
            append_quic_varint(&mut data, size as u64);
        }
        if !self.inner.bare {
            append_quic_varint(&mut data, 0);
        }
        data.extend_from_slice(packet);
        Ok(data)
    }

    fn datagram_overhead(&self) -> usize {
        match &self.inner.datagram {
            Some((_, stream_id)) => quic_varint_len(stream_id / 4) + 1,
            None => 1,
        }
    }

    /// Go `Conn.MaxPacketSize`.
    pub fn max_packet_size(&self) -> usize {
        if self.inner.is_closed().is_some() {
            return 0;
        }
        match &self.inner.datagram {
            None => MAX_CAPSULE_PACKET_SIZE,
            Some((router, _)) => router
                .handle()
                .max_datagram_size()
                .map(|max| max.saturating_sub(self.datagram_overhead()))
                .unwrap_or(0),
        }
    }

    /// Go `Conn.Close`: queue FIN, wait for the writer, cancel reads.
    pub async fn close(&self) -> Result<()> {
        let mut once = self.close_once.lock().await;
        if let Some(result) = &*once {
            return result.clone();
        }
        if self.inner.set_close(false) {
            self.inner.queue_fin();
        }
        // Wait for the writer task to finish.
        let result = loop {
            {
                let state = self.inner.state.lock().unwrap();
                if let Some(result) = &state.write_result {
                    break result.clone();
                }
            }
            let notified = self.inner.write_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.inner.state.lock().unwrap();
                if let Some(result) = &state.write_result {
                    break result.clone();
                }
            }
            notified.await;
        };
        *self.inner.cancel_read.lock().unwrap() = Some(h3::error::Code::H3_NO_ERROR);
        self.inner.cancel_read_notify.notify_waiters();
        if let Some((router, stream_id)) = &self.inner.datagram {
            router.unregister(*stream_id);
        }
        *once = Some(result.clone());
        result
    }

    async fn wait_closed(&self) {
        loop {
            if self.inner.is_closed().is_some() {
                return;
            }
            let notified = self.inner.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.is_closed().is_some() {
                return;
            }
            notified.await;
        }
    }

    fn closed_or_remote(&self) -> Error {
        match self.inner.is_closed() {
            Some(close) => close_error(close.remote),
            None => close_error(true),
        }
    }

    fn closed_or(&self, err: Error) -> Error {
        match self.inner.is_closed() {
            Some(close) => close_error(close.remote),
            None => err,
        }
    }
}

/// A peer's ADDRESS_REQUEST awaiting a response, mirroring Go
/// `connectip.AddressRequest`.
pub struct AddressRequest {
    state: AddressRequestCapsuleState,
    conn: std::sync::Weak<Conn>,
}

impl AddressRequest {
    pub fn prefixes(&self) -> &[Prefix] {
        &self.state.prefixes
    }

    /// Go `AddressRequest.Respond`. `None` assignments reject the
    /// corresponding request.
    pub async fn respond(
        &self,
        assignments: &[Option<Prefix>],
        additional: &[Prefix],
    ) -> Result<()> {
        let (capsule, restrict_peer) = self.state.prepare_response(assignments, additional)?;
        let Some(conn) = self.conn.upgrade() else {
            self.state.reset_responded();
            return Err(close_error(false));
        };
        if let Err(e) = conn.inner.send_address_assignment(&capsule, restrict_peer) {
            self.state.reset_responded();
            if conn.inner.is_closed().is_none() {
                let _ = conn.close().await;
            }
            return Err(e);
        }
        Ok(())
    }
}

async fn writer_task<S: CapsuleSendStream>(mut send: S, inner: Arc<Inner>) {
    let result: Result<()> = loop {
        // Wait for work or cancellation.
        let write = loop {
            {
                let mut state = inner.state.lock().unwrap();
                if let Some(write) = state.queued_writes.pop_front() {
                    break write;
                }
            }
            if let Some(code) = *inner.cancel_write.lock().unwrap() {
                send.cancel_write(code);
                break StreamWrite {
                    data: Bytes::new(),
                    fin: true,
                    ack: None,
                };
            }
            let notified = inner.write_notify.notified();
            let cancelled = inner.cancel_write_notify.notified();
            tokio::pin!(notified, cancelled);
            notified.as_mut().enable();
            cancelled.as_mut().enable();
            tokio::select! {
                () = &mut notified => {}
                () = &mut cancelled => {}
            }
        };
        if write.fin {
            let result = if inner.cancel_write.lock().unwrap().is_some() {
                Ok(())
            } else {
                send.finish().await
            };
            if let Some(ack) = write.ack {
                let _ = ack.send(result.clone());
            }
            break result;
        }
        let send_result = tokio::select! {
            result = send.send_data(write.data) => result,
            () = wait_cancel(&inner.cancel_write, &inner.cancel_write_notify) => {
                let code = inner.cancel_write.lock().unwrap()
                    .unwrap_or(h3::error::Code::H3_NO_ERROR);
                send.cancel_write(code);
                Err(close_error(inner.is_closed().map(|c| c.remote).unwrap_or(false)))
            }
        };
        if let Some(ack) = write.ack {
            let _ = ack.send(send_result.clone());
        }
        if let Err(e) = send_result {
            break Err(e);
        }
    };
    let closing = inner.is_closed().is_some();
    if let Err(e) = &result
        && !closing
    {
        crate::common::errors::log_info_inner(e, "writing capsules failed");
    }
    if result.is_err() && !closing {
        inner.set_close(true);
        *inner.cancel_read.lock().unwrap() = Some(h3::error::Code::H3_EXCESSIVE_LOAD);
        inner.cancel_read_notify.notify_waiters();
        send.cancel_write(h3::error::Code::H3_EXCESSIVE_LOAD);
    }
    inner.state.lock().unwrap().write_result = Some(result);
    inner.write_notify.notify_waiters();
}

async fn wait_cancel(code: &StdMutex<Option<h3::error::Code>>, notify: &Notify) {
    loop {
        if code.lock().unwrap().is_some() {
            return;
        }
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if code.lock().unwrap().is_some() {
            return;
        }
        notified.await;
    }
}

async fn reader_task<R: CapsuleRecvStream>(
    mut recv: R,
    inner: Arc<Inner>,
    assigned_tx: mpsc::Sender<Vec<AssignedAddress>>,
    requests_tx: mpsc::Sender<AddressRequestCapsule>,
    datagram_tx: Option<mpsc::Sender<Bytes>>,
) {
    let result = read_capsules(
        &mut recv,
        &inner,
        &assigned_tx,
        &requests_tx,
        datagram_tx.as_ref(),
    )
    .await;
    if inner.is_closed().is_some() {
        return;
    }
    inner.set_close(true);
    match result {
        Ok(()) => {
            // Clean EOF: finish our side like Go queueFin.
            inner.queue_fin();
        }
        Err(e) => {
            crate::common::errors::log_info_inner(&e, "reading capsules failed");
            let code = if is_capsule_limit_error(&e) {
                h3::error::Code::H3_EXCESSIVE_LOAD
            } else {
                h3::error::Code::H3_MESSAGE_ERROR
            };
            recv.cancel_read(code);
            inner.cancel_both(code);
        }
    }
}

async fn read_capsules<R: CapsuleRecvStream>(
    recv: &mut R,
    inner: &Arc<Inner>,
    assigned_tx: &mpsc::Sender<Vec<AssignedAddress>>,
    requests_tx: &mpsc::Sender<AddressRequestCapsule>,
    datagram_tx: Option<&mpsc::Sender<Bytes>>,
) -> Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    // Consumed prefix; compacted once per received chunk instead
    // of memmoving on every capsule (drain).
    let mut offset: usize = 0;
    let mut discard_remaining: u64 = 0;
    loop {
        // Process buffered capsules first.
        loop {
            if discard_remaining > 0 {
                let take = (discard_remaining as usize).min(buf.len() - offset);
                offset += take;
                discard_remaining -= take as u64;
                if discard_remaining > 0 {
                    break;
                }
                continue;
            }
            let Some((capsule_type, length, header_len)) = parse_capsule_header(&buf[offset..])
            else {
                break;
            };
            let known = matches!(
                capsule_type,
                CAPSULE_TYPE_ADDRESS_ASSIGN
                    | CAPSULE_TYPE_ADDRESS_REQUEST
                    | CAPSULE_TYPE_ROUTE_ADVERTISEMENT
                    | CAPSULE_TYPE_DATAGRAM
            );
            if !known || length > MAX_BUFFERED_CAPSULE {
                if known && capsule_type != CAPSULE_TYPE_DATAGRAM {
                    return Err(capsule_limit_error(format!(
                        "capsule type {capsule_type} payload too large"
                    )));
                }
                // Unknown capsule, oversized DATAGRAM capsule, or
                // DATAGRAM capsule on HTTP/3: discard streaming.
                if capsule_type == CAPSULE_TYPE_DATAGRAM && inner.datagram.is_some() {
                    let mut state = inner.state.lock().unwrap();
                    if !state.datagram_capsule_warned {
                        state.datagram_capsule_warned = true;
                        drop(state);
                        crate::common::errors::log_warning(
                            "connect-ip: dropping IP packets sent in DATAGRAM capsules, only QUIC DATAGRAM frames are supported",
                        );
                    }
                }
                offset += header_len;
                discard_remaining = length;
                continue;
            }
            if ((buf.len() - offset) as u64) < header_len as u64 + length {
                break;
            }
            let payload_start = offset + header_len;
            let payload_end = payload_start + length as usize;
            // Borrow the payload in place; only DATAGRAM capsules
            // copy (into the queue), the rest parse from the slice.
            let result = handle_capsule(
                capsule_type,
                &buf[payload_start..payload_end],
                inner,
                assigned_tx,
                requests_tx,
                datagram_tx,
            )
            .await;
            offset = payload_end;
            result?;
        }
        if offset == buf.len() {
            buf.clear();
            offset = 0;
        } else if offset > 0 {
            buf.copy_within(offset.., 0);
            buf.truncate(buf.len() - offset);
            offset = 0;
        }
        let chunk = tokio::select! {
            chunk = recv.recv_data() => chunk?,
            () = wait_cancel(&inner.cancel_read, &inner.cancel_read_notify) => {
                let code = inner.cancel_read.lock().unwrap()
                    .unwrap_or(h3::error::Code::H3_NO_ERROR);
                recv.cancel_read(code);
                return Err(close_error(inner.is_closed().map(|c| c.remote).unwrap_or(false)));
            }
        };
        match chunk {
            Some(data) => buf.extend_from_slice(&data),
            None => {
                if buf.is_empty() && discard_remaining == 0 {
                    return Ok(());
                }
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )));
            }
        }
    }
}
async fn handle_capsule(
    capsule_type: u64,
    payload: &[u8],
    inner: &Arc<Inner>,
    assigned_tx: &mpsc::Sender<Vec<AssignedAddress>>,
    requests_tx: &mpsc::Sender<AddressRequestCapsule>,
    datagram_tx: Option<&mpsc::Sender<Bytes>>,
) -> Result<()> {
    match capsule_type {
        CAPSULE_TYPE_ADDRESS_ASSIGN => {
            let capsule = AddressAssignCapsule::parse(payload)?;
            let prefixes: Vec<Prefix> = capsule
                .assigned_addresses
                .iter()
                .filter(|a| !a.rejected())
                .map(|a| a.ip_prefix)
                .collect();
            inner.state.lock().unwrap().assigned_addresses = prefixes;
            assigned_tx
                .try_send(capsule.assigned_addresses)
                .map_err(|_| capsule_limit_error("address assignment queue full".into()))?;
        }
        CAPSULE_TYPE_ADDRESS_REQUEST => {
            let capsule = AddressRequestCapsule::parse(payload)?;
            requests_tx
                .try_send(capsule)
                .map_err(|_| capsule_limit_error("address request queue full".into()))?;
        }
        CAPSULE_TYPE_ROUTE_ADVERTISEMENT => {
            let capsule = RouteAdvertisementCapsule::parse(payload)?;
            *inner.route_update.lock().unwrap() = Some(capsule.ip_address_ranges);
            inner.route_notify.notify_waiters();
        }
        CAPSULE_TYPE_DATAGRAM => {
            if inner.datagram.is_some() {
                // Dropped (warned once in the discard path for large
                // ones; small ones land here).
                let mut state = inner.state.lock().unwrap();
                if !state.datagram_capsule_warned {
                    state.datagram_capsule_warned = true;
                    drop(state);
                    crate::common::errors::log_warning(
                        "connect-ip: dropping IP packets sent in DATAGRAM capsules, only QUIC DATAGRAM frames are supported",
                    );
                }
                return Ok(());
            }
            if payload.len() > 1 + MAX_CAPSULE_PACKET_SIZE {
                crate::common::errors::log_debug_fmt(format_args!(
                    "connect-ip: dropping a {}-byte DATAGRAM capsule",
                    payload.len()
                ));
                return Ok(()); // dropped like Go
            }
            if let Some(tx) = datagram_tx {
                // Blocks when the queue is full, like Go queueDatagram.
                tokio::select! {
                    result = tx.send(Bytes::copy_from_slice(payload)) => {
                        if result.is_err() {
                            return Err(close_error(true));
                        }
                    }
                    () = wait_inner_closed(inner) => {
                        return Err(close_error(
                            inner.is_closed().map(|c| c.remote).unwrap_or(true),
                        ));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn wait_inner_closed(inner: &Arc<Inner>) {
    loop {
        if inner.is_closed().is_some() {
            return;
        }
        let notified = inner.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if inner.is_closed().is_some() {
            return;
        }
        notified.await;
    }
}
