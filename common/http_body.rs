//! Direct HTTP body helpers replacing `http-body-util`, over hyper's
//! `Body` trait: Empty/Full/StreamBody bodies, BoxBody, and the
//! BodyExt combinators the call sites use (collect, frame, boxed,
//! map_err, into_data_stream).

use bytes::{Buf, Bytes, BytesMut};
use futures_core::Stream;
use hyper::body::{Body, Frame, SizeHint};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Empty<D> {
    _marker: std::marker::PhantomData<fn() -> D>,
}

impl<D> Empty<D> {
    pub fn new() -> Self {
        Self {
            _marker: std::marker::PhantomData,
        }
    }
}

impl<D> Default for Empty<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Buf> Body for Empty<D> {
    type Data = D;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, Infallible>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}

pub struct Full<D> {
    data: Option<D>,
}

impl<D> Full<D> {
    pub fn new(data: D) -> Self {
        Self { data: Some(data) }
    }
}

impl<D: Buf + Unpin> Body for Full<D> {
    type Data = D;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, Infallible>>> {
        Poll::Ready(self.get_mut().data.take().map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        match &self.data {
            Some(data) => SizeHint::with_exact(data.remaining() as u64),
            None => SizeHint::with_exact(0),
        }
    }
}

pub struct StreamBody<S> {
    stream: Pin<Box<S>>,
}

impl<S> StreamBody<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream: Box::pin(stream),
        }
    }
}

impl<S, D, E> Body for StreamBody<S>
where
    S: Stream<Item = Result<Frame<D>, E>>,
    D: Buf,
{
    type Data = D;
    type Error = E;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<D>, E>>> {
        self.get_mut().stream.as_mut().poll_next(cx)
    }
}

pub struct BoxBody<D, E> {
    inner: Pin<Box<dyn Body<Data = D, Error = E> + Send + Sync>>,
}

impl<D: Buf, E> Body for BoxBody<D, E> {
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, E>>> {
        self.inner.as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub mod combinators {
    pub use super::BoxBody;
}

pub struct MapErr<B, F> {
    body: Pin<Box<B>>,
    f: F,
}

impl<B, F, E> Body for MapErr<B, F>
where
    B: Body,
    F: FnMut(B::Error) -> E + Unpin,
{
    type Data = B::Data;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, E>>> {
        let this = self.get_mut();
        match this.body.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err((this.f)(error)))),
            other => other.map(|opt| opt.map(|res| res.map_err(|_| unreachable!()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub struct Collected<D> {
    bufs: Vec<D>,
    trailers: Option<http::HeaderMap>,
}

impl<D: Buf> Collected<D> {
    pub fn to_bytes(mut self) -> Bytes {
        if self.bufs.len() == 1 {
            let mut buf = self.bufs.pop().unwrap();
            let len = buf.remaining();
            return buf.copy_to_bytes(len);
        }
        let mut out = BytesMut::with_capacity(self.bufs_len());
        for mut buf in self.bufs {
            while buf.has_remaining() {
                let chunk = buf.chunk();
                out.extend_from_slice(chunk);
                let len = chunk.len();
                buf.advance(len);
            }
        }
        out.freeze()
    }

    fn bufs_len(&self) -> usize {
        self.bufs.iter().map(|buf| buf.remaining()).sum()
    }

    pub fn trailers(&self) -> Option<&http::HeaderMap> {
        self.trailers.as_ref()
    }
}

pub struct Collect<B: Body> {
    body: Option<Pin<Box<B>>>,
    bufs: Vec<B::Data>,
    trailers: Option<http::HeaderMap>,
}

// The body itself stays behind its Pin<Box>; moving Collect moves
// only the box and the collected buffers.
impl<B: Body> Unpin for Collect<B> {}

impl<B: Body> Future for Collect<B> {
    type Output = Result<Collected<B::Data>, B::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            let Some(body) = this.body.as_mut() else {
                return Poll::Ready(Ok(Collected {
                    bufs: std::mem::take(&mut this.bufs),
                    trailers: this.trailers.take(),
                }));
            };
            match body.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.body = None;
                }
                Poll::Ready(Some(Err(error))) => {
                    this.body = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.bufs.push(data),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            this.trailers = Some(trailers);
                        }
                    }
                },
            }
        }
    }
}

pub struct FrameFut<'a, B: ?Sized> {
    body: &'a mut B,
}

impl<B: Body + Unpin + ?Sized> Future for FrameFut<'_, B> {
    type Output = Option<Result<Frame<B::Data>, B::Error>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.body).poll_frame(cx)
    }
}

pub struct DataStream<B> {
    body: Pin<Box<B>>,
}

impl<B: Body> Stream for DataStream<B> {
    type Item = Result<B::Data, B::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.body.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        return Poll::Ready(Some(Ok(data)));
                    }
                    // Trailers are skipped, as in http-body-util.
                }
            }
        }
    }
}

pub trait BodyExt: Body {
    fn collect(self) -> Collect<Self>
    where
        Self: Sized,
    {
        Collect {
            body: Some(Box::pin(self)),
            bufs: Vec::new(),
            trailers: None,
        }
    }

    fn frame(&mut self) -> FrameFut<'_, Self> {
        FrameFut { body: self }
    }

    fn boxed(self) -> BoxBody<Self::Data, Self::Error>
    where
        Self: Sized + Send + Sync + 'static,
    {
        BoxBody {
            inner: Box::pin(self),
        }
    }

    fn map_err<F, E>(self, f: F) -> MapErr<Self, F>
    where
        Self: Sized,
        F: FnMut(Self::Error) -> E,
    {
        MapErr {
            body: Box::pin(self),
            f,
        }
    }

    fn into_data_stream(self) -> DataStream<Self>
    where
        Self: Sized,
    {
        DataStream {
            body: Box::pin(self),
        }
    }
}

impl<B: Body> BodyExt for B {}
