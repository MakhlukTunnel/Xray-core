use crate::{
    common::{
        buf::MultiBuffer,
        errors::{Error, Result},
    },
    transport::pipe::{Writer, impl_::PipeInner},
};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::AsyncWrite;
type Admission =
    Pin<Box<dyn Future<Output = Result<tokio::sync::OwnedMutexGuard<PipeInner>>> + Send + Sync>>;
type Closing = Pin<Box<dyn Future<Output = Result<()>> + Send + Sync>>;

/// Go uploadWriter splits each Write into buf.Size pieces before pipe admission.
pub(super) struct UploadWriter {
    writer: Writer,
    admission: Option<Admission>,
    closing: Option<Closing>,
    closed: bool,
}
impl UploadWriter {
    pub fn new(writer: Writer) -> Self {
        Self {
            writer,
            admission: None,
            closing: None,
            closed: false,
        }
    }
}

// Go buf.SplitSize only splits the first oversized Buffer. Once one or more
// whole buffers fit, it leaves the next buffer intact instead of filling the
// packet to max with a prefix of that next buffer.
pub(super) fn split_packets(batch: MultiBuffer, max: usize) -> Vec<Vec<u8>> {
    let mut buffers = std::collections::VecDeque::from(batch.into_buffers());
    let mut packets = Vec::new();
    while let Some(first) = buffers.front_mut() {
        if first.len() > max {
            packets.push(first.as_slice()[..max].to_vec());
            first.advance(max);
            continue;
        }
        let mut packet = Vec::with_capacity(max.min(first.len() + 8192));
        while buffers
            .front()
            .is_some_and(|buffer| packet.len() + buffer.len() <= max)
        {
            packet.extend_from_slice(buffers.pop_front().unwrap().as_slice());
        }
        if !packet.is_empty() {
            packets.push(packet);
        }
    }
    packets
}
impl AsyncWrite for UploadWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if self.admission.is_none() {
            let pipe = self.writer.pipe.clone();
            self.admission = Some(Box::pin(async move { pipe.write_guard().await }));
        }
        let result = match self.admission.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result,
        };
        self.admission = None;
        match result {
            Err(Error::Closed) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(error) => Poll::Ready(Err(std::io::Error::other(error))),
            Ok(mut inner) => {
                let n = data
                    .len()
                    .min(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE);
                inner.data.append(&mut MultiBuffer::from_bytes(&data[..n]));
                self.writer.pipe.read_signal.notify_one();
                Poll::Ready(Ok(n))
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.closed = true;
        self.admission = None;
        if self.closing.is_none() {
            let writer = self.writer.clone();
            self.closing = Some(Box::pin(async move { writer.close().await }));
        }
        self.closing
            .as_mut()
            .unwrap()
            .as_mut()
            .poll(cx)
            .map(|result| result.map_err(std::io::Error::other))
    }
}
impl Drop for UploadWriter {
    fn drop(&mut self) {
        let writer = self.writer.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = writer.close().await;
            });
        }
    }
}
