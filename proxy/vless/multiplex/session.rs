use super::carrier::ActiveChild;
use super::input::{InputReader, InputSender};
use super::output::OutputWriter;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The first local terminal transition owns the End flag. Closing the response
/// direction also seals input; the accepted route may finish draining it later.
#[derive(Clone)]
pub(super) struct ChildCompletion {
    terminal: watch::Sender<Option<bool>>,
    input_closed: CancellationToken,
    activity: ActiveChild,
    input: InputSender,
}

impl ChildCompletion {
    pub(super) fn new(
        activity: ActiveChild,
        input: InputSender,
    ) -> (Self, watch::Receiver<Option<bool>>) {
        let (terminal, receiver) = watch::channel(None);
        (
            Self {
                terminal,
                input_closed: CancellationToken::new(),
                activity,
                input,
            },
            receiver,
        )
    }

    pub(super) fn input_closed(&self) -> CancellationToken {
        self.input_closed.clone()
    }

    pub(super) fn finish(&self, failed: bool) {
        if self.terminal.send_if_modified(|terminal| {
            if terminal.is_some() {
                return false;
            }
            *terminal = Some(failed);
            true
        }) {
            self.input.seal();
            self.activity.release();
            self.input_closed.cancel();
        }
    }
}

/// Observes explicit output shutdown independently from dropping the stream or
/// the relay returning. Drop alone leaves error classification to its owner.
pub(super) struct ChildStream {
    writer: OutputWriter,
    reader: InputReader,
    completion: ChildCompletion,
}

impl ChildStream {
    pub(super) fn new(
        writer: OutputWriter,
        reader: InputReader,
        completion: ChildCompletion,
    ) -> Self {
        Self {
            writer,
            reader,
            completion,
        }
    }
}

impl AsyncRead for ChildStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, output)
    }
}

impl AsyncWrite for ChildStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.writer).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = &result {
            self.completion.finish(false);
        }
        result
    }
}
