use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus, write_payload};
use super::server::CarrierWriter;
use crate::common::errors::Error;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const FRAME_SIZE: usize = 8 * 1024;
const BATCH_SIZE: usize = 4 * FRAME_SIZE;
pub(super) type WriteJob = Pin<Box<dyn Future<Output = ()> + Send>>;
pub(super) type WriteJobs = mpsc::UnboundedSender<WriteJob>;

/// Carrier-owned sends survive a dropped route write, and are reaped on teardown.
pub(super) async fn run_jobs(
    mut jobs: mpsc::UnboundedReceiver<WriteJob>,
    shutdown: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            Some(job) = jobs.recv() => { tasks.spawn(job); },
            completed = tasks.join_next(), if !tasks.is_empty() => { let _ = completed; },
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

struct ActiveOffer(watch::Sender<bool>);
impl Drop for ActiveOffer {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

type PendingWrite = Pin<Box<dyn Future<Output = io::Result<usize>> + Send + Sync>>;

/// TCP response offers own physical admission. No intermediate response buffer
/// may acknowledge bytes before the carrier writer has accepted them.
pub(super) struct OutputWriter {
    writer: CarrierWriter,
    stopped: CancellationToken,
    sealed: CancellationToken,
    failure: mpsc::UnboundedSender<Error>,
    carrier_shutdown: CancellationToken,
    session_id: u16,
    pending: Option<PendingWrite>,
    jobs: WriteJobs,
    active: watch::Sender<bool>,
}

impl OutputWriter {
    pub(super) fn new(
        writer: CarrierWriter,
        stopped: CancellationToken,
        sealed: CancellationToken,
        failure: mpsc::UnboundedSender<Error>,
        carrier_shutdown: CancellationToken,
        jobs: WriteJobs,
        session_id: u16,
    ) -> Self {
        let (active, _) = watch::channel(false);
        Self {
            writer,
            stopped,
            sealed,
            failure,
            carrier_shutdown,
            session_id,
            pending: None,
            jobs,
            active,
        }
    }

    pub(super) fn active(&self) -> watch::Receiver<bool> {
        self.active.subscribe()
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let result = self
            .pending
            .as_mut()
            .expect("pending output offer")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            self.pending = None;
        }
        result
    }
}

impl AsyncWrite for OutputWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending.is_none() {
            if self.stopped.is_cancelled()
                || self.sealed.is_cancelled()
                || self.carrier_shutdown.is_cancelled()
            {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if bytes.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let length = bytes.len().min(BATCH_SIZE);
            let mut wire = Vec::with_capacity(length + 32);
            for chunk in bytes[..length].chunks(FRAME_SIZE) {
                let mut metadata = FrameMetadata::new(self.session_id, SessionStatus::Keep);
                metadata.option = OPTION_DATA;
                if let Err(error) = metadata
                    .write_to(&mut wire, false)
                    .and_then(|()| write_payload(&mut wire, chunk))
                {
                    return Poll::Ready(Err(io::Error::other(error.to_string())));
                }
            }
            let writer = self.writer.clone();
            let stopped = self.stopped.clone();
            let failure = self.failure.clone();
            let carrier_shutdown = self.carrier_shutdown.clone();
            let (done, completed) = oneshot::channel();
            self.active.send_replace(true);
            let active = ActiveOffer(self.active.clone());
            let job: WriteJob = Box::pin(async move {
                let result = async {
                    let mut writer = writer.lock().await;
                    if stopped.is_cancelled() || carrier_shutdown.is_cancelled() {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    let result = async {
                        writer.write_all(&wire).await?;
                        writer.flush().await
                    }
                    .await;
                    if let Err(error) = result {
                        carrier_shutdown.cancel();
                        let returned = io::Error::new(error.kind(), error.to_string());
                        let _ = failure.send(Error::Io(error));
                        return Err(returned);
                    }
                    Ok(length)
                }
                .await;
                drop(active);
                let _ = done.send(result);
            });
            if self.jobs.send(job).is_err() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.pending = Some(Box::pin(async move {
                completed
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()))
            }));
        }
        self.poll_pending(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            std::task::ready!(self.poll_pending(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
