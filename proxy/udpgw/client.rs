use super::codec::Frame;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, PacketConn};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

const MAX_FLOWS: usize = 4096;
const QUEUE_BYTES: usize = 2 * 1024 * 1024;

struct Queued {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

struct Route {
    remote: SocketAddr,
    sender: mpsc::Sender<Queued>,
}

pub struct Gateway {
    sender: mpsc::Sender<Queued>,
    flows: StdMutex<HashMap<u16, Route>>,
    next_id: AtomicU32,
    write_budget: Arc<Semaphore>,
    read_budget: Arc<Semaphore>,
    stopped: CancellationToken,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl Gateway {
    pub fn start(stream: BoxStream, parent: &CancellationToken) -> Arc<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (sender, mut receiver) = mpsc::channel::<Queued>(256);
        let stopped = parent.child_token();
        let gateway = Arc::new(Self {
            sender,
            flows: StdMutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            write_budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            read_budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            stopped: stopped.clone(),
            tasks: StdMutex::new(Vec::new()),
        });
        let weak = Arc::downgrade(&gateway);
        let read_cancel = stopped.clone();
        let read = tokio::spawn(async move {
            let _stop = read_cancel.clone().drop_guard();
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = read_cancel.cancelled() => break,
                    frame = Frame::read(&mut reader) => match frame { Ok(frame) => frame, Err(_) => break },
                };
                if frame.flags & super::codec::KEEPALIVE != 0 {
                    continue;
                }
                let Some(gateway) = weak.upgrade() else { break };
                gateway.deliver(frame);
            }
        });
        let write = tokio::spawn(async move {
            let _stop = stopped.clone().drop_guard();
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.cancelled() => break,
                    packet = receiver.recv() => match packet {
                        Some(packet) => {
                            let result = tokio::select! {
                                biased;
                                _ = stopped.cancelled() => break,
                                result = async {
                                    writer.write_all(&packet.bytes).await?;
                                    writer.flush().await
                                } => result,
                            };
                            if result.is_err() { break; }
                        }
                        None => break,
                    }
                }
            }
        });
        *gateway.tasks.lock().unwrap() = vec![read, write];
        gateway
    }

    pub fn is_closed(&self) -> bool {
        self.stopped.is_cancelled()
    }
    pub fn close(&self) {
        self.stopped.cancel();
    }

    pub fn open_flow(self: &Arc<Self>, remote: SocketAddr) -> Result<BoxPacketConn> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let mut flows = self
            .flows
            .lock()
            .map_err(|_| Error::Other("UDPGW flow lock poisoned".into()))?;
        if flows.len() >= MAX_FLOWS {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "UDPGW flow budget exhausted",
            )));
        }
        // Never reuse ids on a live gateway; delayed replies cannot enter a new flow.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id > u32::from(u16::MAX) {
            self.close();
            return Err(Error::Closed);
        }
        let id = id as u16;
        let (sender, receiver) = mpsc::channel(64);
        flows.insert(id, Route { remote, sender });
        Ok(Arc::new(Flow {
            gateway: self.clone(),
            id,
            remote,
            receiver: Mutex::new(receiver),
            first_send: Mutex::new(true),
            stopped: self.stopped.child_token(),
        }))
    }

    fn deliver(&self, frame: Frame) {
        let Ok(flows) = self.flows.lock() else {
            self.close();
            return;
        };
        let Some(route) = flows
            .get(&frame.id)
            .filter(|route| route.remote == frame.remote)
        else {
            return;
        };
        let Ok(permit) = self
            .read_budget
            .clone()
            .try_acquire_many_owned(frame.payload.len().max(1) as u32)
        else {
            return;
        };
        // UDP drops under pressure rather than blocking all flows sharing this reader.
        let _ = route.sender.try_send(Queued {
            bytes: frame.payload,
            _permit: permit,
        });
    }

    /// Acquire the byte budget before encoding, so a full queue
    /// never pays for a frame it cannot hold.
    async fn send_datagram(
        &self,
        id: u16,
        remote: SocketAddr,
        payload: &[u8],
        rebind: bool,
    ) -> Result<()> {
        let frame_len = payload.len() + if remote.is_ipv6() { 23 } else { 11 };
        tokio::select! {
            biased;
            _ = self.stopped.cancelled() => Err(Error::Closed),
            result = async {
                let permit = self.write_budget.clone().acquire_many_owned(frame_len as u32).await.map_err(|_| Error::Closed)?;
                let bytes = encode_datagram(id, remote, payload, rebind)?;
                self.sender.send(Queued { bytes, _permit: permit }).await.map_err(|_| Error::Closed)
            } => result,
        }
    }

    fn remove_flow(&self, id: u16) {
        let removed = self
            .flows
            .lock()
            .is_ok_and(|mut flows| flows.remove(&id).is_some());
        if !removed || self.is_closed() {
            return;
        }
        // MT-Box teardown: rebind retires the old socket; an empty DNS request
        // does not create a replacement UDP flow on the reference server.
        let Ok(bytes) = encode_datagram(id, SocketAddr::from(([127, 0, 0, 1], 53)), &[], true)
        else {
            return;
        };
        let Ok(permit) = self
            .write_budget
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
        else {
            return;
        };
        let _ = self.sender.try_send(Queued {
            bytes,
            _permit: permit,
        });
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.close();
        if let Ok(tasks) = self.tasks.get_mut() {
            for task in tasks {
                task.abort();
            }
        }
    }
}

struct Flow {
    gateway: Arc<Gateway>,
    id: u16,
    remote: SocketAddr,
    receiver: Mutex<mpsc::Receiver<Queued>>,
    first_send: Mutex<bool>,
    stopped: CancellationToken,
}

#[async_trait]
impl PacketConn for Flow {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > super::codec::max_payload(self.remote) {
            return Err(Error::Protocol("UDPGW payload exceeds frame limit".into()));
        }
        tokio::select! {
            biased;
            _ = self.stopped.cancelled() => Err(Error::Closed),
            result = async {
                let mut first = self.first_send.lock().await;
                self.gateway
                    .send_datagram(self.id, self.remote, payload, *first)
                    .await?;
                *first = false;
                Ok(())
            } => result,
        }
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        tokio::select! {
            biased;
            _ = self.stopped.cancelled() => Err(Error::Closed),
            packet = async { self.receiver.lock().await.recv().await } => packet.map(|packet| packet.bytes).ok_or(Error::Closed),
        }
    }
    fn close(&self) {
        self.stopped.cancel();
        self.gateway.remove_flow(self.id);
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn encode_datagram(
    id: u16,
    remote: SocketAddr,
    payload: &[u8],
    rebind: bool,
) -> Result<Vec<u8>> {
    let mut flags = if remote.is_ipv6() {
        super::codec::IPV6
    } else {
        0
    };
    if rebind {
        flags |= super::codec::REBIND;
    }
    if remote.port() == 53 {
        flags |= super::codec::DNS;
    }
    Frame::encode_parts(flags, id, remote, payload).map_err(Error::Io)
}

pub fn decode_datagram(frame: &[u8]) -> Result<Frame> {
    Frame::decode(frame).map_err(Error::Io)
}
