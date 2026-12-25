use crate::common::buf::Buffer;
use crate::common::errors::{Error, Result};
use crate::common::net::Destination;
use crate::common::protocol::udp::UdpPacket;
use crate::transport::link::Link;
use async_trait::async_trait;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

pub type ResponseCallback = Arc<dyn Fn(&UdpPacket) + Send + Sync>;

#[async_trait]
pub trait LinkDispatcher: Send + Sync {
    async fn dispatch(&self, dest: Destination) -> Result<Link>;
}

#[async_trait]
impl<F> LinkDispatcher for F
where
    F: Fn(Destination) -> Result<Link> + Send + Sync,
{
    async fn dispatch(&self, dest: Destination) -> Result<Link> {
        (self)(dest)
    }
}

pub struct ConnEntry {
    pub link: Link,
    pub cancel_tx: Mutex<Option<oneshot::Sender<()>>>,
    pub closed: Arc<AtomicBool>,
}

impl ConnEntry {
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            if let Ok(mut guard) = self.cancel_tx.try_lock()
                && let Some(tx) = guard.take()
            {
                let _ = tx.send(());
            }
            let link = self.link.clone();
            tokio::spawn(async move {
                link.reader.interrupt().await;
                link.writer.interrupt().await;
            });
        }
    }
}

pub struct Dispatcher {
    conn: Arc<RwLock<Option<Arc<ConnEntry>>>>,
    dispatcher: Arc<dyn LinkDispatcher>,
    callback: ResponseCallback,
    call_close: Option<Arc<dyn Fn() + Send + Sync>>,
    closed: Arc<AtomicBool>,
}

pub type UdpDispatcher = Dispatcher;

impl Dispatcher {
    pub fn new(dispatcher: Arc<dyn LinkDispatcher>, callback: ResponseCallback) -> Self {
        Self {
            conn: Arc::new(RwLock::new(None)),
            dispatcher,
            callback,
            call_close: None,
            closed: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn with_call_close<F: Fn() + Send + Sync + 'static>(mut self, call_close: F) -> Self {
        self.call_close = Some(Arc::new(call_close));
        self
    }
    pub async fn remove_ray(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut guard = self.conn.write().await;
        if let Some(entry) = guard.take() {
            entry.close();
        }
    }
    pub async fn get_inbound_ray(&self, dest: Destination) -> Result<Arc<ConnEntry>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Other("dispatcher is closed".into()));
        }
        if let Some(entry) = self
            .conn
            .read()
            .await
            .as_ref()
            .filter(|e| !e.closed.load(Ordering::SeqCst))
        {
            return Ok(entry.clone());
        }
        let mut guard = self.conn.write().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Other("dispatcher is closed".into()));
        }
        if let Some(entry) = guard.as_ref().filter(|e| !e.closed.load(Ordering::SeqCst)) {
            return Ok(entry.clone());
        }
        crate::common::errors::log_info_fmt(format_args!(
            "establishing new connection for {}",
            dest.go_string()
        ));
        let link = self.dispatcher.dispatch(dest.clone()).await?;
        let (cancel_tx, mut cancel_rx) = oneshot::channel();
        let entry = Arc::new(ConnEntry {
            link: link.clone(),
            cancel_tx: Mutex::new(Some(cancel_tx)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        *guard = Some(entry.clone());
        let (callback, call_close, entry_clone) = (
            self.callback.clone(),
            self.call_close.clone(),
            entry.clone(),
        );
        tokio::spawn(async move {
            let reader = link.reader;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => break,
                    res = reader.read_multi_buffer() => match res {
                        Ok(mb) if !mb.is_empty() => {
                            for buf in mb.into_buffers() {
                                callback(&UdpPacket::new(buf, dest.clone(), Destination::default()));
                            }
                        }
                        Ok(_) => break,
                        Err(e) => {
                            if entry_clone.closed.load(Ordering::SeqCst) {
                                crate::common::errors::log_debug_inner(
                                    &e,
                                    "UDP input closed locally",
                                );
                            } else if !matches!(e, Error::Eof) {
                                crate::common::errors::log_info_inner(
                                    &e,
                                    "failed to handle UDP input",
                                );
                            }
                            break;
                        }
                    }
                }
            }
            entry_clone.close();
            if let Some(close_fn) = call_close {
                close_fn();
            }
        });
        Ok(entry)
    }
    pub async fn dispatch(&self, destination: Destination, payload: Buffer) -> Result<()> {
        crate::common::errors::log_debug_fmt(format_args!(
            "dispatch request to: {}",
            destination.go_string()
        ));
        let entry = match self.get_inbound_ray(destination).await {
            Ok(entry) => entry,
            Err(e) => {
                crate::common::errors::log_info_inner(&e, "failed to get inbound");
                return Err(e);
            }
        };
        match entry.link.writer.write_buffer(payload).await {
            Ok(()) => Ok(()),
            Err(e) => {
                crate::common::errors::log_info_inner(&e, "failed to write first UDP payload");
                entry.close();
                Err(e)
            }
        }
    }
}

pub struct DispatcherConn {
    dispatcher: Arc<Dispatcher>,
    cache_rx: Mutex<mpsc::Receiver<UdpPacket>>,
    closed: Arc<AtomicBool>,
}

impl DispatcherConn {
    pub async fn read_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let pkt = self
            .cache_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::Other("dispatcher conn closed".into()))?;
        let bytes = pkt.payload.as_slice();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok((n, pkt.source))
    }
    pub async fn write_to(&self, buf: &[u8], dest: Destination) -> Result<usize> {
        let buffer = Buffer::from_bytes(buf);
        self.dispatcher.dispatch(dest, buffer).await?;
        Ok(buf.len())
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    pub async fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.dispatcher.remove_ray().await;
        }
    }
}

pub async fn dial_dispatcher(dispatcher: Arc<dyn LinkDispatcher>) -> Result<DispatcherConn> {
    let ((tx, rx), closed) = (mpsc::channel(16), Arc::new(AtomicBool::new(false)));
    let c = closed.clone();
    let cb: ResponseCallback = Arc::new(move |pkt: &UdpPacket| {
        if !c.load(Ordering::Relaxed) {
            let _ = tx.try_send(pkt.clone());
        }
    });
    Ok(DispatcherConn {
        dispatcher: Arc::new(Dispatcher::new(dispatcher, cb)),
        cache_rx: Mutex::new(rx),
        closed,
    })
}
