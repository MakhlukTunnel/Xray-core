use crate::common::buf::MultiBuffer;
use crate::common::errors::{Error, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
    Errord,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PipeOption {
    pub limit: i32,
    pub discard_overflow: bool,
}
impl PipeOption {
    pub fn new() -> Self {
        Self {
            limit: -1,
            discard_overflow: false,
        }
    }
    pub fn is_full(&self, current: usize) -> bool {
        self.limit >= 0 && (current as i32) > self.limit
    }
}
pub struct PipeInner {
    pub data: MultiBuffer,
    pub state: State,
    pub option: PipeOption,
    pub pending_error: Option<Error>,
}
pub struct Pipe {
    pub inner: Arc<Mutex<PipeInner>>,
    pub read_signal: Notify,
    pub write_signal: Notify,
    error_space: Notify,
    error_signal: Notify,
    done: CancellationToken,
}
impl Pipe {
    pub fn new(option: PipeOption) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(Mutex::new(PipeInner {
                data: MultiBuffer::new(),
                state: State::Open,
                option,
                pending_error: None,
            })),
            read_signal: Notify::new(),
            write_signal: Notify::new(),
            error_space: Notify::new(),
            error_signal: Notify::new(),
            done: CancellationToken::new(),
        })
    }
    pub async fn len(&self) -> usize {
        self.inner.lock().await.data.len()
    }
    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.data.is_empty()
    }
    fn check_read_state(inner: &PipeInner) -> Result<()> {
        match inner.state {
            State::Open => Ok(()),
            State::Closed if !inner.data.is_empty() => Ok(()),
            State::Closed => Err(Error::Eof),
            State::Errord => Err(Error::Closed),
        }
    }
    async fn read(&self, errors: bool) -> Result<MultiBuffer> {
        loop {
            let notified = self.read_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().await;
                // Go reads state/data before selecting its one-slot error channel.
                if let Err(error) = Self::check_read_state(&inner) {
                    self.write_signal.notify_one();
                    return Err(error);
                }
                if !inner.data.is_empty() {
                    let data = std::mem::take(&mut inner.data);
                    self.write_signal.notify_one();
                    return Ok(data);
                }
            }
            if errors {
                tokio::select! {_=&mut notified=>{},_=self.done.cancelled()=>{},error=self.take_error()=>return Err(error)}
            } else {
                tokio::select! {_=&mut notified=>{},_=self.done.cancelled()=>{}}
            }
        }
    }
    pub async fn read_multi_buffer(&self) -> Result<MultiBuffer> {
        self.read(true).await
    }
    pub async fn read_multi_buffer_timeout(&self, duration: Duration) -> Result<MultiBuffer> {
        // TimeoutReader deliberately does not consume ReturnAnError's channel.
        tokio::time::timeout(duration, self.read(false))
            .await
            .map_err(|_| Error::Timeout)?
    }
    pub async fn write_multi_buffer(&self, mut data: MultiBuffer) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        loop {
            let notified = self.write_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().await;
                if inner.state != State::Open {
                    self.read_signal.notify_one();
                    return Err(Error::Closed);
                }
                // isFull checks the bytes ALREADY queued, not queued + incoming.
                // Thus equality and the first write into a zero-limit pipe pass.
                if !inner.option.is_full(inner.data.len()) {
                    inner.data.append(&mut data);
                    self.read_signal.notify_one();
                    return Ok(());
                }
                if inner.option.discard_overflow {
                    return Ok(());
                }
            }
            tokio::select! {_=&mut notified=>{},_=self.done.cancelled()=>return Err(Error::Closed)}
        }
    }
    // AsyncWrite adapters wait for admission without retaining the caller's bytes.
    pub(crate) async fn write_guard(&self) -> Result<tokio::sync::OwnedMutexGuard<PipeInner>> {
        loop {
            let ready = self.write_signal.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            let inner = self.inner.clone().lock_owned().await;
            if inner.state != State::Open {
                return Err(Error::Closed);
            }
            if !inner.option.is_full(inner.data.len()) || inner.option.discard_overflow {
                return Ok(inner);
            }
            drop(inner);
            tokio::select! {_=&mut ready=>{},_=self.done.cancelled()=>return Err(Error::Closed)}
        }
    }
    pub async fn close(&self) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.state == State::Open {
            inner.state = State::Closed;
            self.done.cancel();
        }
        Ok(())
    }
    pub async fn interrupt(&self) {
        let mut inner = self.inner.lock().await;
        if !inner.data.is_empty() {
            inner.data.clear();
            if inner.state == State::Closed {
                inner.state = State::Errord;
            }
        }
        if inner.state != State::Open {
            return;
        }
        inner.state = State::Errord;
        self.done.cancel();
    }
    pub async fn return_an_error(&self, error: Error) {
        let mut error = Some(error);
        loop {
            let ready = self.error_space.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut inner = self.inner.lock().await;
                if inner.pending_error.is_none() {
                    inner.pending_error = error.take();
                    self.error_signal.notify_one();
                    return;
                }
            }
            ready.await;
        }
    }
    async fn take_error(&self) -> Error {
        loop {
            let ready = self.error_signal.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(error) = self.recover().await {
                return error;
            }
            ready.await;
        }
    }
    pub async fn recover(&self) -> Option<Error> {
        let error = self.inner.lock().await.pending_error.take();
        if error.is_some() {
            self.error_space.notify_one();
        }
        error
    }
}
