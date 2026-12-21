use super::config_pb::ChannelConfig;
use crate::common::errors::{Error, Result};
use std::sync::{Arc, Mutex, Weak};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct Publication<T> {
    value: T,
    cancel: CancellationToken,
}
#[derive(Clone)]
struct Subscriber<T> {
    id: u64,
    sender: flume::Sender<T>,
    closed: CancellationToken,
}
struct State<T> {
    subscribers: Vec<Subscriber<T>>,
    next_id: u64,
    running: bool,
    stop: CancellationToken,
}
struct Inner<T> {
    state: Mutex<State<T>>,
    sender: flume::Sender<Publication<T>>,
    receiver: flume::Receiver<Publication<T>>,
    buffer_size: usize,
    subscriber_limit: usize,
    blocking: bool,
    disposed: CancellationToken,
}

/// Go-style queued publication, including rendezvous channels at buffer zero.
pub struct StatsChannel<T: Clone + Send + Sync + 'static = i64> {
    inner: Arc<Inner<T>>,
}
pub struct Subscription<T: Clone + Send + Sync + 'static> {
    receiver: flume::Receiver<T>,
    _keep_open: flume::Sender<T>,
    closed: CancellationToken,
    id: u64,
    channel: Weak<Inner<T>>,
    close_on_drop: bool,
}
impl<T: Clone + Send + Sync + 'static> Subscription<T> {
    pub fn buffered_len(&self) -> usize {
        self.receiver.len()
    }
    pub async fn recv(&mut self) -> std::result::Result<T, flume::RecvError> {
        if let Ok(value) = self.receiver.try_recv() {
            return Ok(value);
        }
        tokio::select! {
            // A rendezvous send may complete immediately before worker Close.
            // Read that committed value before reporting the close signal,
            // matching a Go channel draining values before its closed state.
            biased;
            value = self.receiver.recv_async() => value,
            _ = self.closed.cancelled() => Err(flume::RecvError::Disconnected),
        }
    }
    pub fn try_recv(&mut self) -> std::result::Result<T, flume::TryRecvError> {
        match self.receiver.try_recv() {
            Err(flume::TryRecvError::Empty) if self.closed.is_cancelled() => {
                Err(flume::TryRecvError::Disconnected)
            }
            value => value,
        }
    }
}
impl<T: Clone + Send + Sync + 'static> Drop for Subscription<T> {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.upgrade() {
            let mut state = channel.state.lock().unwrap();
            state
                .subscribers
                .retain(|subscriber| subscriber.id != self.id);
            if self.close_on_drop && state.subscribers.is_empty() {
                state.running = false;
                state.stop.cancel();
            }
        }
    }
}
impl<T: Clone + Send + Sync + 'static> StatsChannel<T> {
    pub fn new(buffer_size: usize, subscriber_limit: usize) -> Self {
        Self::from_config(&ChannelConfig::new(
            true,
            subscriber_limit as i32,
            buffer_size as i32,
        ))
    }
    pub fn from_config(config: &ChannelConfig) -> Self {
        let buffer_size = config.buffer_size.max(0) as usize;
        let (sender, receiver) = flume::bounded(buffer_size);
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    subscribers: Vec::new(),
                    next_id: 0,
                    running: false,
                    stop: CancellationToken::new(),
                }),
                sender,
                receiver,
                buffer_size,
                subscriber_limit: config.subscriber_limit.max(0) as usize,
                blocking: config.blocking,
                disposed: CancellationToken::new(),
            }),
        }
    }
    pub fn start(&self) -> Result<()> {
        let mut state = self.inner.state.lock().unwrap();
        self.start_locked(&mut state)
    }
    fn start_locked(&self, state: &mut State<T>) -> Result<()> {
        if state.running {
            return Ok(());
        }
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Message("stats channel start requires an async runtime".into()))?;
        state.running = true;
        state.stop = CancellationToken::new();
        let weak = Arc::downgrade(&self.inner);
        let receiver = self.inner.receiver.clone();
        runtime.spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else { break };
                // The primary worker reads the current close signal at each
                // receive, including after Start resets it for another run.
                let stop = inner.state.lock().unwrap().stop.clone();
                let publication = tokio::select! {
                    _ = inner.disposed.cancelled() => break,
                    _ = stop.cancelled() => {
                        let subscribers = inner.state.lock().unwrap().subscribers.clone();
                        for subscriber in subscribers {
                            inner.state.lock().unwrap().subscribers.retain(|s| s.id != subscriber.id);
                            subscriber.closed.cancel();
                        }
                        break;
                    },
                    value = receiver.recv_async() => match value { Ok(value) => value, Err(_) => break },
                };
                let subscribers = inner.state.lock().unwrap().subscribers.clone();
                for subscriber in subscribers {
                    let subscriber = subscriber.sender;
                    let publication = publication.clone();
                    if !inner.blocking {
                        match subscriber.try_send(publication.value.clone()) {
                            Ok(()) | Err(flume::TrySendError::Disconnected(_)) => continue,
                            Err(flume::TrySendError::Full(_)) => {},
                        }
                    }
                    let disposed = inner.disposed.clone();
                    let send = async move {
                        tokio::select! {
                            _ = disposed.cancelled() => {},
                            _ = publication.cancel.cancelled() => {},
                            _ = subscriber.send_async(publication.value) => {},
                        }
                    };
                    if inner.blocking { send.await; } else { tokio::spawn(send); }
                }
            }
        });
        Ok(())
    }
    fn subscribe_inner(&self, runnable: bool) -> Result<Subscription<T>> {
        let mut state = self.inner.state.lock().unwrap();
        if runnable && state.subscribers.is_empty() {
            self.start_locked(&mut state)?;
        }
        if self.inner.subscriber_limit > 0 && state.subscribers.len() >= self.inner.subscriber_limit
        {
            return Err(Error::Message(
                "app/stats: Number of subscribers has reached limit".into(),
            ));
        }
        let (sender, receiver) = flume::bounded(self.inner.buffer_size);
        let id = state.next_id;
        state.next_id += 1;
        let closed = CancellationToken::new();
        state.subscribers.push(Subscriber {
            id,
            sender: sender.clone(),
            closed: closed.clone(),
        });
        Ok(Subscription {
            receiver,
            _keep_open: sender,
            closed,
            id,
            channel: Arc::downgrade(&self.inner),
            close_on_drop: runnable,
        })
    }
    pub fn subscribe(&self) -> Result<Subscription<T>> {
        self.subscribe_inner(false)
    }
    pub fn subscribe_runnable(&self) -> Result<Subscription<T>> {
        self.subscribe_inner(true)
    }
    pub fn unsubscribe(&self, subscriber: &Subscription<T>) {
        if subscriber.channel.ptr_eq(&Arc::downgrade(&self.inner)) {
            self.inner
                .state
                .lock()
                .unwrap()
                .subscribers
                .retain(|entry| entry.id != subscriber.id);
        }
    }
    pub async fn publish_with_cancel(&self, value: T, cancel: CancellationToken) {
        {
            let state = self.inner.state.lock().unwrap();
            if state.stop.is_cancelled() {
                return;
            }
        }
        let publication = Publication {
            value,
            cancel: cancel.clone(),
        };
        let sender = self.inner.sender.clone();
        let publication = if self.inner.blocking {
            publication
        } else {
            match sender.try_send(publication) {
                Ok(()) | Err(flume::TrySendError::Disconnected(_)) => return,
                Err(flume::TrySendError::Full(publication)) => publication,
            }
        };
        let disposed = self.inner.disposed.clone();
        let send = async move {
            tokio::select! {
                _ = disposed.cancelled() => {},
                _ = cancel.cancelled() => {},
                _ = sender.send_async(publication) => {},
            }
        };
        if self.inner.blocking {
            send.await;
        } else {
            tokio::spawn(send);
        }
    }
    /// Compatibility helper for synchronous callers; canonical control over
    /// blocking and cancellation is provided by publish_with_cancel.
    pub fn publish(&self, value: T) -> Result<usize> {
        if !self.is_running() {
            return Err(Error::Closed);
        }
        let publication = Publication {
            value,
            cancel: CancellationToken::new(),
        };
        let count = self.subscriber_count();
        match self.inner.sender.try_send(publication) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(value)) => {
                let sender = self.inner.sender.clone();
                let disposed = self.inner.disposed.clone();
                tokio::spawn(async move {
                    tokio::select! { _=disposed.cancelled()=>{}, _=sender.send_async(value)=>{} }
                });
            }
            Err(_) => return Err(Error::Closed),
        }
        Ok(count)
    }
    pub fn subscriber_count(&self) -> usize {
        self.inner.state.lock().unwrap().subscribers.len()
    }
    pub fn is_running(&self) -> bool {
        self.inner.state.lock().unwrap().running
    }
    pub fn close(&self) {
        let mut state = self.inner.state.lock().unwrap();
        if state.running {
            state.running = false;
            state.stop.cancel();
        }
    }
}
impl<T: Clone + Send + Sync + 'static> Drop for StatsChannel<T> {
    fn drop(&mut self) {
        // Rust ownership disposal releases pending tasks even for a caller
        // that forgot to cancel its publication. Explicit Close above retains
        // the primary worker's asynchronous, context-controlled semantics.
        self.inner.disposed.cancel();
        for subscriber in self.inner.state.lock().unwrap().subscribers.drain(..) {
            subscriber.closed.cancel();
        }
    }
}
pub type Channel<T = i64> = StatsChannel<T>;

#[async_trait::async_trait]
impl crate::features::stats::stats::Channel
    for StatsChannel<crate::features::stats::stats::StatsValue>
{
    fn start(&self) -> Result<()> {
        StatsChannel::start(self)
    }
    fn close(&self) {
        StatsChannel::close(self);
    }
    fn is_running(&self) -> bool {
        StatsChannel::is_running(self)
    }
    fn subscribe(&self) -> Result<crate::features::stats::stats::StatsSubscription> {
        StatsChannel::subscribe(self)
    }
    fn subscribe_runnable(&self) -> Result<crate::features::stats::stats::StatsSubscription> {
        StatsChannel::subscribe_runnable(self)
    }
    fn unsubscribe(&self, subscriber: &crate::features::stats::stats::StatsSubscription) {
        StatsChannel::unsubscribe(self, subscriber);
    }
    async fn publish_with_cancel(
        &self,
        value: crate::features::stats::stats::StatsValue,
        cancel: CancellationToken,
    ) {
        StatsChannel::publish_with_cancel(self, value, cancel).await;
    }
    fn publish(&self, value: i64) {
        let _ = StatsChannel::publish(self, Arc::new(value));
    }
    fn subscriber_count(&self) -> usize {
        StatsChannel::subscriber_count(self)
    }
}
