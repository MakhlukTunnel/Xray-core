use crate::common::errors::{Error, Result};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

type OpenFuture<R> = Pin<Box<dyn Future<Output = Result<R>> + Send>>;
type Activity = Arc<dyn Fn() + Send + Sync>;

/// Lazy response reader, the counterpart of Go `responseReader`: the
/// response side is opened on first read (so a peer that only speaks after
/// seeing the request cannot deadlock the handshake), empty reads are
/// skipped, every non-empty read refreshes the activity timer, and the
/// terminal state is sticky. Interrupting cancels pending and future reads.
pub(super) struct ResponseReader<R> {
    // Mutex-wrapped so the reader is Sync like other carrier streams; the
    // lock is only held while polling the open/cancel futures.
    open: std::sync::Mutex<Option<Box<dyn FnOnce() -> OpenFuture<R> + Send>>>,
    opening: std::sync::Mutex<Option<OpenFuture<R>>>,
    body: Option<R>,
    terminal: Option<io::ErrorKind>,
    interrupt: CancellationToken,
    cancelled: std::sync::Mutex<Pin<Box<dyn Future<Output = ()> + Send>>>,
    activity: Option<Activity>,
}

impl<R> ResponseReader<R> {
    pub(super) fn new<F, Fut>(open: F, interrupt: CancellationToken) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
    {
        Self {
            open: std::sync::Mutex::new(Some(Box::new(move || Box::pin(open())))),
            opening: std::sync::Mutex::new(None),
            body: None,
            terminal: None,
            cancelled: std::sync::Mutex::new(Box::pin(interrupt.clone().cancelled_owned())),
            interrupt,
            activity: None,
        }
    }

    pub(super) fn with_activity(mut self, activity: Activity) -> Self {
        self.activity = Some(activity);
        self
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> bool {
        self.cancelled
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_mut()
            .poll(cx)
            .is_ready()
    }

    /// Go `Interrupt`: cancel the context and expire the activity timer.
    pub(super) fn interrupt(&self) {
        self.interrupt.cancel();
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ResponseReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(kind) = self.terminal {
            return if kind == io::ErrorKind::UnexpectedEof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(kind.into()))
            };
        }
        if self.interrupt.is_cancelled() {
            self.terminal = Some(io::ErrorKind::Interrupted);
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        loop {
            if self.body.is_none() {
                let mut opening_slot = self
                    .opening
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if opening_slot.is_none() {
                    let open = self
                        .open
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .take()
                        .expect("response opened once");
                    *opening_slot = Some(open());
                }
                let opening = opening_slot.as_mut().expect("opening future");
                match opening.as_mut().poll(cx) {
                    Poll::Pending => {
                        drop(opening_slot);
                        // Wake when interrupted while the response opens.
                        if self.poll_cancelled(cx) {
                            self.terminal = Some(io::ErrorKind::Interrupted);
                            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(body)) => {
                        *opening_slot = None;
                        drop(opening_slot);
                        self.body = Some(body);
                    }
                    Poll::Ready(Err(error)) => {
                        *opening_slot = None;
                        drop(opening_slot);
                        let kind = match &error {
                            Error::Io(io_error) => io_error.kind(),
                            _ => io::ErrorKind::InvalidData,
                        };
                        self.terminal = Some(kind);
                        return Poll::Ready(Err(io::Error::new(kind, error.to_string())));
                    }
                }
            }
            let before = output.filled().len();
            let body = self.body.as_mut().expect("response body");
            match Pin::new(body).poll_read(cx, output) {
                Poll::Pending => {
                    if self.poll_cancelled(cx) {
                        self.terminal = Some(io::ErrorKind::Interrupted);
                        return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {
                    if output.filled().len() > before {
                        if let Some(activity) = &self.activity {
                            activity();
                        }
                        return Poll::Ready(Ok(()));
                    }
                    // Empty read: Go loops instead of publishing it; a
                    // zero-length fill here means EOF on a stream reader.
                    self.terminal = Some(io::ErrorKind::UnexpectedEof);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    self.terminal = Some(error.kind());
                    return Poll::Ready(Err(error));
                }
            }
        }
    }
}

/// A link whose read side opens lazily, Go `OpenLink`. The write side is
/// usable immediately; dropping or interrupting the link cancels reads.
pub(super) struct Link<R, W> {
    reader: ResponseReader<R>,
    writer: W,
}

impl<R, W> Link<R, W> {
    pub(super) fn interrupt(&self) {
        self.reader.interrupt();
    }
}

impl<R, W> Drop for Link<R, W> {
    fn drop(&mut self) {
        // Dropping the link interrupts pending response reads, like the
        // context cancel paired with Go's OpenLink.
        self.interrupt();
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for Link<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, output)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for Link<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// Opens a link over an already-established writer; `open_response` runs on
/// first read. A cancelled interrupt fails before the link is handed out,
/// like Go checking `ctx.Err()` in `OpenLink`.
pub(super) fn open_link<R, W, F, Fut>(
    writer: W,
    interrupt: CancellationToken,
    activity: Option<Activity>,
    open_response: F,
) -> Result<Link<R, W>>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
{
    if interrupt.is_cancelled() {
        return Err(Error::Io(io::ErrorKind::Interrupted.into()));
    }
    let mut reader = ResponseReader::new(open_response, interrupt);
    if let Some(activity) = activity {
        reader = reader.with_activity(activity);
    }
    Ok(Link { reader, writer })
}
