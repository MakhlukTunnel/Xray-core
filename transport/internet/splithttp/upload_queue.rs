//! Ordered upload reader: bounded producer channel and reader-owned reassembly heap.
use super::http::Reader;
use crate::common::errors::{Error, Result};
use std::{
    cmp::Ordering,
    collections::BinaryHeap,
    sync::{Arc, Mutex as StdMutex},
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Packet {
    pub payload: Vec<u8>,
    pub seq: u64,
    pub offset: usize,
}
impl Ord for Packet {
    fn cmp(&self, other: &Self) -> Ordering {
        other.seq.cmp(&self.seq)
    }
}
impl PartialOrd for Packet {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
type Stream = Arc<Mutex<Reader>>;
struct Pushed {
    packet: Packet,
    stream: Option<Stream>,
    received: Option<oneshot::Sender<()>>,
}
struct State {
    receiver: mpsc::Receiver<Pushed>,
    heap: BinaryHeap<Packet>,
    next_seq: u64,
}
struct Shared {
    sender: mpsc::Sender<Pushed>,
    state: Mutex<State>,
    stream: StdMutex<Option<Stream>>,
    stop: CancellationToken,
    max_packets: usize,
}
#[derive(Clone)]
pub struct UploadQueue {
    shared: Arc<Shared>,
}
impl UploadQueue {
    pub fn new(max_packets: usize) -> Self {
        let (sender, receiver) = mpsc::channel(max_packets.max(1));
        Self {
            shared: Arc::new(Shared {
                sender,
                state: Mutex::new(State {
                    receiver,
                    heap: BinaryHeap::new(),
                    next_seq: 0,
                }),
                stream: StdMutex::new(None),
                stop: CancellationToken::new(),
                max_packets,
            }),
        }
    }
    fn stream(&self) -> Option<Stream> {
        self.shared.stream.lock().unwrap().clone()
    }
    async fn send(&self, payload: Vec<u8>, seq: u64, stream: Option<Stream>) -> Result<()> {
        {
            let mut current = self.shared.stream.lock().unwrap();
            if current.is_some() {
                return Err(Error::Protocol("h.reader already exists".into()));
            }
            if stream.is_some() {
                *current = stream.clone();
            }
        }
        let (received, wait) = if self.shared.max_packets == 0 {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let pushed = Pushed {
            packet: Packet {
                payload,
                seq,
                offset: 0,
            },
            stream,
            received,
        };
        tokio::select! { biased; _ = self.shared.stop.cancelled()=>return Err(Error::Closed), result=self.shared.sender.send(pushed)=>result.map_err(|_|Error::Closed)? }
        if let Some(wait) = wait {
            tokio::select! { _ = self.shared.stop.cancelled()=>return Err(Error::Closed), result=wait=>result.map_err(|_|Error::Closed)? }
        }
        if self.shared.stop.is_cancelled() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    pub async fn push(&self, payload: Vec<u8>, seq: u64) -> Result<()> {
        self.send(payload, seq, None).await
    }
    pub(super) async fn push_stream(&self, stream: Reader) -> Result<()> {
        self.send(Vec::new(), 0, Some(Arc::new(Mutex::new(stream))))
            .await
    }
    pub async fn push_bytes(&self, data: Vec<u8>) -> Result<()> {
        let seq = self.shared.state.lock().await.next_seq;
        self.push(data, seq).await
    }
    async fn stream_read(&self, stream: Stream, buf: &mut [u8]) -> Result<usize> {
        let mut reader = stream.lock().await;
        tokio::select! { biased; _=self.shared.stop.cancelled()=>Err(Error::Eof), result=reader.read(buf)=>match result { Ok(0)=>Err(Error::Eof), Ok(n)=>Ok(n), Err(err)=>Err(err.into()) } }
    }
    async fn receive(&self, state: &mut State) -> Option<Pushed> {
        tokio::select! { biased; _=self.shared.stop.cancelled()=>None, pushed=state.receiver.recv()=>pushed.map(|mut pushed| { if let Some(tx)=pushed.received.take() { let _=tx.send(()); } pushed }) }
    }
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        if let Some(stream) = self.stream() {
            return self.stream_read(stream, buf).await;
        }
        if self.shared.stop.is_cancelled() {
            return Err(Error::Eof);
        }
        let mut state = self.shared.state.lock().await;
        if state.heap.is_empty() {
            let Some(pushed) = self.receive(&mut state).await else {
                return Err(Error::Eof);
            };
            if let Some(stream) = pushed.stream {
                drop(state);
                return self.stream_read(stream, buf).await;
            }
            state.heap.push(pushed.packet);
        }
        while let Some(mut packet) = state.heap.pop() {
            if packet.seq == state.next_seq {
                let available = packet.payload.len() - packet.offset;
                let n = buf.len().min(available);
                buf[..n].copy_from_slice(&packet.payload[packet.offset..packet.offset + n]);
                packet.offset += n;
                if packet.offset < packet.payload.len() {
                    state.heap.push(packet);
                } else {
                    state.next_seq = packet.seq.wrapping_add(1);
                }
                return Ok(n);
            }
            if packet.seq > state.next_seq {
                if state.heap.len() > self.shared.max_packets {
                    return Err(Error::Protocol("packet queue is too large".into()));
                }
                state.heap.push(packet);
                let Some(pushed) = self.receive(&mut state).await else {
                    return Err(Error::Eof);
                };
                state.heap.push(pushed.packet);
            }
        }
        Ok(0)
    }
    pub async fn pop(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0; 65535];
        let n = self.read(&mut buf).await.ok()?;
        if n == 0 {
            None
        } else {
            buf.truncate(n);
            buf.shrink_to_fit();
            Some(buf)
        }
    }
    pub async fn pop_wait(&self) -> Option<Vec<u8>> {
        self.pop().await
    }
    pub async fn close(&self) {
        self.shared.stop.cancel();
    }
    pub async fn is_closed(&self) -> bool {
        self.shared.stop.is_cancelled()
    }
    pub(super) fn reader(&self) -> Reader {
        // Reuse one read buffer across chunks; each yielded Bytes is
        // exact-sized instead of a fresh zeroed 64 KiB allocation.
        let stream = crate::common::stream_ext::unfold(
            (self.clone(), vec![0u8; 65535]),
            |(queue, mut data)| async move {
                loop {
                    match queue.read(&mut data).await {
                        Ok(0) => tokio::task::yield_now().await,
                        Ok(n) => {
                            let chunk = bytes::Bytes::copy_from_slice(&data[..n]);
                            return Some((Ok::<_, std::io::Error>(chunk), (queue, data)));
                        }
                        Err(Error::Eof) => return None,
                        Err(err) => {
                            return Some((
                                Err(std::io::Error::other(err.to_string())),
                                (queue, data),
                            ));
                        }
                    }
                }
            },
        );
        Box::pin(tokio_util::io::StreamReader::new(Box::pin(stream)))
    }
}
