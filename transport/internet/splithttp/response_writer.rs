//! HTTP/1 response writes retain the baseline's Write+Flush ordering.
use super::http::Body;
use crate::common::http_body::{BodyExt, StreamBody};
use bytes::Bytes;
use futures_core::Stream;
use hyper::body::Frame;
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
};

type Ack = oneshot::Sender<()>;
#[derive(Default)]
pub(super) struct FlushAcks(Mutex<Vec<Ack>>);
pub(super) struct FlushIo {
    pub inner: crate::common::net::BoxStream,
    pub acks: Arc<FlushAcks>,
}
impl AsyncRead for FlushIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_read(cx, b)
    }
}
impl AsyncWrite for FlushIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                for ack in self.acks.0.lock().unwrap().drain(..) {
                    let _ = ack.send(());
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}
pub(super) struct ResponseWriter {
    // Only one message can be outstanding: every next write first waits for
    // the previous socket flush, independently of the supplied slice size.
    sender: Option<mpsc::UnboundedSender<(Bytes, Ack)>>,
    flushed: Option<oneshot::Receiver<()>>,
}
impl ResponseWriter {
    fn poll_flushed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ack) = &mut self.flushed {
            match std::future::Future::poll(Pin::new(ack), cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Ready(Ok(())) => self.flushed = None,
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ResponseWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_flushed(cx))?;
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (ack, flushed) = oneshot::channel();
        self.sender
            .as_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send((Bytes::copy_from_slice(b), ack))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.flushed = Some(flushed);
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flushed(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_flushed(cx))?;
        self.sender.take();
        Poll::Ready(Ok(()))
    }
}
struct ResponseBody {
    receiver: mpsc::UnboundedReceiver<(Bytes, Ack)>,
    acks: Arc<FlushAcks>,
    stop: tokio_util::sync::CancellationToken,
}
impl Drop for ResponseBody {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
impl Stream for ResponseBody {
    type Item = io::Result<Frame<Bytes>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.receiver.poll_recv(cx) {
            Poll::Ready(Some((bytes, ack))) => {
                self.acks.0.lock().unwrap().push(ack);
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
pub(super) fn pipe(
    acks: Arc<FlushAcks>,
    stop: tokio_util::sync::CancellationToken,
) -> (Pin<Box<dyn AsyncWrite + Send + Sync>>, Body) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (
        Box::pin(ResponseWriter {
            sender: Some(sender),
            flushed: None,
        }),
        StreamBody::new(ResponseBody {
            receiver,
            acks,
            stop,
        })
        .boxed(),
    )
}
