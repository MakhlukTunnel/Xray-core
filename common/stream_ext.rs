//! Small stream/future combinators replacing the `futures` crate
//! (only `futures-core`'s `Stream` trait remains, which tokio-util
//! and hyper-adjacent code already speak).

use futures_core::Stream;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// `futures::stream::unfold`: state + async step producing items.
pub struct Unfold<T, F, Fut> {
    state: Option<T>,
    step: F,
    future: Option<Pin<Box<Fut>>>,
}

pub fn unfold<T, F, Fut, Item>(state: T, step: F) -> Unfold<T, F, Fut>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Option<(Item, T)>>,
{
    Unfold {
        state: Some(state),
        step,
        future: None,
    }
}

impl<T, F, Fut, Item> Stream for Unfold<T, F, Fut>
where
    F: FnMut(T) -> Fut + Unpin,
    Fut: Future<Output = Option<(Item, T)>>,
    T: Unpin,
{
    type Item = Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        loop {
            if self.future.is_none() {
                let Some(state) = self.state.take() else {
                    return Poll::Ready(None);
                };
                self.future = Some(Box::pin((self.step)(state)));
            }
            let future = self.future.as_mut().expect("future set");
            match future.as_mut().poll(cx) {
                Poll::Ready(Some((item, state))) => {
                    self.future = None;
                    self.state = Some(state);
                    return Poll::Ready(Some(item));
                }
                Poll::Ready(None) => {
                    self.future = None;
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// `TryStreamExt::map_ok` / `map_err` for `Stream<Item = Result<..>>`.
pub struct MapOk<S, F> {
    stream: S,
    f: F,
}

pub struct MapErr<S, F> {
    stream: S,
    f: F,
}

pub trait TryStreamExt: Stream {
    fn map_ok<T, E, U, F>(self, f: F) -> MapOk<Self, F>
    where
        Self: Stream<Item = Result<T, E>> + Sized,
        F: FnMut(T) -> U,
    {
        MapOk { stream: self, f }
    }

    fn map_err<T, E, U, F>(self, f: F) -> MapErr<Self, F>
    where
        Self: Stream<Item = Result<T, E>> + Sized,
        F: FnMut(E) -> U,
    {
        MapErr { stream: self, f }
    }
}

impl<S: Stream> TryStreamExt for S {}

impl<S, F, T, E, U> Stream for MapOk<S, F>
where
    S: Stream<Item = Result<T, E>> + Unpin,
    F: FnMut(T) -> U + Unpin,
{
    type Item = Result<U, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.stream).poll_next(cx) {
            Poll::Ready(Some(Ok(value))) => Poll::Ready(Some(Ok((self.f)(value)))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S, F, T, E, U> Stream for MapErr<S, F>
where
    S: Stream<Item = Result<T, E>> + Unpin,
    F: FnMut(E) -> U + Unpin,
{
    type Item = Result<T, U>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.stream).poll_next(cx) {
            Poll::Ready(Some(Ok(value))) => Poll::Ready(Some(Ok(value))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err((self.f)(error)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `FutureExt::now_or_never` for tests.
pub trait FutureExt: Future {
    fn now_or_never(self) -> Option<Self::Output>
    where
        Self: Sized,
    {
        let mut future = std::pin::pin!(self);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
        {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }
}

impl<F: Future> FutureExt for F {}

/// `futures::poll!`: poll once with a noop waker.
#[macro_export]
macro_rules! poll_now {
    ($future:expr) => {{
        use std::future::Future as _;
        #[allow(unused_mut)]
        let mut future = $future;
        future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }};
}
