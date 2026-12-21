use crate::app::stats::Counter;
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::features::outbound::DispatchConnection;
use crate::features::outbound::OutboundHandler;
use crate::transport::internet::stat::StatStream;
use async_trait::async_trait;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

pub struct OutboundListener {
    sender: mpsc::Sender<BoxStream>,
    receiver: tokio::sync::Mutex<mpsc::Receiver<BoxStream>>,
    closed: Arc<AtomicBool>,
    close_notify: tokio::sync::Notify,
}

impl OutboundListener {
    pub fn new(capacity: usize) -> Self {
        let (sender, receiver) = mpsc::channel(capacity);
        Self {
            sender,
            receiver: tokio::sync::Mutex::new(receiver),
            closed: Arc::new(AtomicBool::new(false)),
            close_notify: tokio::sync::Notify::new(),
        }
    }
    /// Go add: queue the conn, or close it when the listener is done
    /// or the buffer (4 in Go) is full.
    pub fn add(&self, stream: BoxStream) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.sender.try_send(stream).is_ok()
    }
    pub async fn accept(&self) -> Result<BoxStream> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let notified = self.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let mut rx = self.receiver.lock().await;
        tokio::select! {
            stream = rx.recv() => match stream {
                Some(stream) => Ok(stream),
                None => Err(Error::Closed),
            },
            // Go Accept returns "listen closed" when done fires.
            _ = &mut notified => Err(Error::Closed),
        }
    }
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.close_notify.notify_waiters();
        // Go Close drains and closes queued conns.
        if let Ok(mut rx) = self.receiver.try_lock() {
            while rx.try_recv().is_ok() {}
        }
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

pub struct Outbound {
    pub tag: String,
    pub listener: Arc<OutboundListener>,
    pub closed: Arc<AtomicBool>,
}

impl Outbound {
    pub fn new(tag: impl Into<String>, listener: Arc<OutboundListener>) -> Self {
        Self {
            tag: tag.into(),
            listener,
            closed: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn start(&self) -> Result<()> {
        self.closed.store(false, Ordering::Release);
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.listener.close();
        Ok(())
    }
    async fn connect(&self, _session: &SessionContext) -> Result<BoxStream> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let (client, server) = tokio::io::duplex(4096);
        let boxed_server: BoxStream = Box::pin(server);
        if !self.listener.add(boxed_server) {
            return Err(Error::BufferOverflow);
        }
        Ok(Box::pin(client))
    }
}

pub struct MetricsOutbound {
    inner: Arc<dyn OutboundHandler>,
    read_counter: Arc<Counter>,
    write_counter: Arc<Counter>,
}

impl MetricsOutbound {
    pub fn new(
        inner: Arc<dyn OutboundHandler>,
        read_counter: Arc<Counter>,
        write_counter: Arc<Counter>,
    ) -> Self {
        Self {
            inner,
            read_counter,
            write_counter,
        }
    }
}

#[async_trait]
impl OutboundHandler for MetricsOutbound {
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        let stream = self.inner.connect(session).await?;
        let stat_stream = StatStream::new(
            stream,
            Some(self.read_counter.clone()),
            Some(self.write_counter.clone()),
        );
        Ok(Box::pin(stat_stream))
    }
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        let mut connected = self
            .inner
            .connect_for_dispatch(session, inbound, initial)
            .await?;
        self.write_counter.add(initial.len() as i64);
        connected.stream = Box::pin(StatStream::new(
            connected.stream,
            Some(self.read_counter.clone()),
            Some(self.write_counter.clone()),
        ));
        Ok(connected)
    }
    async fn start(&self) -> Result<()> {
        self.inner.start().await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
}
