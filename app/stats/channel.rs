/// Bounded MPMC channel replacing `flume`, including rendezvous
/// semantics at capacity zero: a send completes only once a receiver
/// takes the value.
mod chan {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RecvError {
        Disconnected,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TryRecvError {
        Empty,
        Disconnected,
    }
    #[derive(Debug)]
    pub enum TrySendError<T> {
        Full(T),
        Disconnected(T),
    }

    struct SendWaiter<T> {
        id: u64,
        value: Option<T>,
        waker: Option<Waker>,
        taken: bool,
    }
    struct State<T> {
        queue: VecDeque<T>,
        capacity: usize,
        senders: usize,
        receivers: usize,
        send_waiters: VecDeque<SendWaiter<T>>,
        recv_waiters: VecDeque<(u64, Waker)>,
        next_id: u64,
    }
    pub struct Sender<T> {
        inner: Arc<Mutex<State<T>>>,
    }
    pub struct Receiver<T> {
        inner: Arc<Mutex<State<T>>>,
    }
    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            self.inner.lock().unwrap().senders += 1;
            Self {
                inner: self.inner.clone(),
            }
        }
    }
    impl<T> Clone for Receiver<T> {
        fn clone(&self) -> Self {
            self.inner.lock().unwrap().receivers += 1;
            Self {
                inner: self.inner.clone(),
            }
        }
    }
    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let mut s = self.inner.lock().unwrap();
            s.senders -= 1;
            if s.senders == 0 {
                for (_, w) in s.recv_waiters.drain(..) {
                    w.wake();
                }
            }
        }
    }
    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut s = self.inner.lock().unwrap();
            s.receivers -= 1;
            if s.receivers == 0 {
                for waiter in s.send_waiters.iter_mut() {
                    if let Some(w) = waiter.waker.take() {
                        w.wake();
                    }
                }
            }
        }
    }
    pub fn bounded<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Mutex::new(State {
            queue: VecDeque::new(),
            capacity,
            senders: 1,
            receivers: 1,
            send_waiters: VecDeque::new(),
            recv_waiters: VecDeque::new(),
            next_id: 0,
        }));
        (
            Sender {
                inner: inner.clone(),
            },
            Receiver { inner },
        )
    }
    fn wake_receiver<T>(s: &mut State<T>) {
        if let Some((_, w)) = s.recv_waiters.pop_front() {
            w.wake();
        }
    }
    impl<T> Sender<T> {
        pub fn try_send(&self, value: T) -> Result<(), TrySendError<T>> {
            let mut s = self.inner.lock().unwrap();
            if s.receivers == 0 {
                return Err(TrySendError::Disconnected(value));
            }
            if s.capacity == 0 {
                // Rendezvous: only completes with a waiting receiver.
                if s.recv_waiters.is_empty() {
                    return Err(TrySendError::Full(value));
                }
                s.queue.push_back(value);
                wake_receiver(&mut s);
                return Ok(());
            }
            if s.queue.len() + s.send_waiters.iter().filter(|w| w.value.is_some()).count()
                >= s.capacity
            {
                return Err(TrySendError::Full(value));
            }
            s.queue.push_back(value);
            wake_receiver(&mut s);
            Ok(())
        }
        pub fn send_async(&self, value: T) -> SendFuture<T> {
            SendFuture {
                inner: self.inner.clone(),
                value: Some(value),
                id: None,
            }
        }
    }
    impl<T> Unpin for SendFuture<T> {}
    pub struct SendFuture<T> {
        inner: Arc<Mutex<State<T>>>,
        value: Option<T>,
        id: Option<u64>,
    }
    impl<T> Future for SendFuture<T> {
        type Output = Result<(), TrySendError<T>>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let mut s = this.inner.lock().unwrap();
            if let Some(id) = this.id {
                if let Some(pos) = s.send_waiters.iter().position(|w| w.id == id) {
                    if s.send_waiters[pos].taken {
                        s.send_waiters.remove(pos);
                        return Poll::Ready(Ok(()));
                    }
                    if s.receivers == 0 {
                        let waiter = s.send_waiters.remove(pos).unwrap();
                        return Poll::Ready(Err(TrySendError::Disconnected(waiter.value.unwrap())));
                    }
                    s.send_waiters[pos].waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                return Poll::Ready(Ok(()));
            }
            if s.receivers == 0 {
                return Poll::Ready(Err(TrySendError::Disconnected(this.value.take().unwrap())));
            }
            let pending = s.send_waiters.iter().filter(|w| w.value.is_some()).count();
            if s.capacity > 0 && s.queue.len() + pending < s.capacity && s.send_waiters.is_empty() {
                let value = this.value.take().unwrap();
                s.queue.push_back(value);
                wake_receiver(&mut s);
                return Poll::Ready(Ok(()));
            }
            if s.capacity == 0 && !s.recv_waiters.is_empty() && s.send_waiters.is_empty() {
                // Hand off through the queue; receiver is already waiting.
                let value = this.value.take().unwrap();
                s.queue.push_back(value);
                wake_receiver(&mut s);
                return Poll::Ready(Ok(()));
            }
            let id = s.next_id;
            s.next_id += 1;
            this.id = Some(id);
            let value = this.value.take();
            s.send_waiters.push_back(SendWaiter {
                id,
                value,
                waker: Some(cx.waker().clone()),
                taken: false,
            });
            wake_receiver(&mut s);
            Poll::Pending
        }
    }
    impl<T> Drop for SendFuture<T> {
        fn drop(&mut self) {
            if let Some(id) = self.id {
                let mut s = self.inner.lock().unwrap();
                if let Some(pos) = s.send_waiters.iter().position(|w| w.id == id && !w.taken) {
                    s.send_waiters.remove(pos);
                }
            }
        }
    }
    impl<T> Receiver<T> {
        pub fn len(&self) -> usize {
            self.inner.lock().unwrap().queue.len()
        }
        pub fn try_recv(&self) -> Result<T, TryRecvError> {
            let mut s = self.inner.lock().unwrap();
            if let Some(value) = s.queue.pop_front() {
                promote(&mut s);
                return Ok(value);
            }
            // Rendezvous / full queue: take directly from a waiting sender.
            if let Some(waiter) = s.send_waiters.iter_mut().find(|w| w.value.is_some()) {
                let value = waiter.value.take().unwrap();
                waiter.taken = true;
                if let Some(w) = waiter.waker.take() {
                    w.wake();
                }
                return Ok(value);
            }
            if s.senders == 0 {
                Err(TryRecvError::Disconnected)
            } else {
                Err(TryRecvError::Empty)
            }
        }
        pub fn recv_async(&self) -> RecvFuture<T> {
            RecvFuture {
                inner: self.inner.clone(),
                id: None,
            }
        }
    }
    fn promote<T>(s: &mut State<T>) {
        // Move waiting senders into freed queue slots.
        while s.queue.len() < s.capacity {
            let Some(waiter) = s.send_waiters.iter_mut().find(|w| w.value.is_some()) else {
                break;
            };
            let value = waiter.value.take().unwrap();
            waiter.taken = true;
            if let Some(w) = waiter.waker.take() {
                w.wake();
            }
            s.queue.push_back(value);
        }
    }
    impl<T> Unpin for RecvFuture<T> {}
    pub struct RecvFuture<T> {
        inner: Arc<Mutex<State<T>>>,
        id: Option<u64>,
    }
    impl<T> Future for RecvFuture<T> {
        type Output = Result<T, RecvError>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let receiver = Receiver {
                inner: this.inner.clone(),
            };
            // Avoid counting this temporary in receivers: undo Clone-less
            // construction by forgetting it after use.
            let result = receiver.try_recv();
            std::mem::forget(receiver);
            match result {
                Ok(value) => Poll::Ready(Ok(value)),
                Err(TryRecvError::Disconnected) => Poll::Ready(Err(RecvError::Disconnected)),
                Err(TryRecvError::Empty) => {
                    let mut s = this.inner.lock().unwrap();
                    // Re-check under lock before parking.
                    if !s.queue.is_empty() || s.send_waiters.iter().any(|w| w.value.is_some()) {
                        drop(s);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if s.senders == 0 {
                        return Poll::Ready(Err(RecvError::Disconnected));
                    }
                    let id = match this.id {
                        Some(id) => id,
                        None => {
                            let id = s.next_id;
                            s.next_id += 1;
                            this.id = Some(id);
                            id
                        }
                    };
                    s.recv_waiters.retain(|(i, _)| *i != id);
                    s.recv_waiters.push_back((id, cx.waker().clone()));
                    Poll::Pending
                }
            }
        }
    }
    impl<T> Drop for RecvFuture<T> {
        fn drop(&mut self) {
            if let Some(id) = self.id {
                self.inner
                    .lock()
                    .unwrap()
                    .recv_waiters
                    .retain(|(i, _)| *i != id);
            }
        }
    }
}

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
    sender: chan::Sender<T>,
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
    sender: chan::Sender<Publication<T>>,
    receiver: chan::Receiver<Publication<T>>,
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
    receiver: chan::Receiver<T>,
    _keep_open: chan::Sender<T>,
    closed: CancellationToken,
    id: u64,
    channel: Weak<Inner<T>>,
    close_on_drop: bool,
}
impl<T: Clone + Send + Sync + 'static> Subscription<T> {
    pub fn buffered_len(&self) -> usize {
        self.receiver.len()
    }
    pub async fn recv(&mut self) -> std::result::Result<T, chan::RecvError> {
        if let Ok(value) = self.receiver.try_recv() {
            return Ok(value);
        }
        tokio::select! {
            // A rendezvous send may complete immediately before worker Close.
            // Read that committed value before reporting the close signal,
            // matching a Go channel draining values before its closed state.
            biased;
            value = self.receiver.recv_async() => value,
            _ = self.closed.cancelled() => Err(chan::RecvError::Disconnected),
        }
    }
    pub fn try_recv(&mut self) -> std::result::Result<T, chan::TryRecvError> {
        match self.receiver.try_recv() {
            Err(chan::TryRecvError::Empty) if self.closed.is_cancelled() => {
                Err(chan::TryRecvError::Disconnected)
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
        let (sender, receiver) = chan::bounded(buffer_size);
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
                            Ok(()) | Err(chan::TrySendError::Disconnected(_)) => continue,
                            Err(chan::TrySendError::Full(_)) => {},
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
        let (sender, receiver) = chan::bounded(self.inner.buffer_size);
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
                Ok(()) | Err(chan::TrySendError::Disconnected(_)) => return,
                Err(chan::TrySendError::Full(publication)) => publication,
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
            Err(chan::TrySendError::Full(value)) => {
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
