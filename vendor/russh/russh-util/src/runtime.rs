use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

#[derive(Debug)]
pub struct JoinError;

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JoinError")
    }
}

impl std::error::Error for JoinError {}

pub struct JoinHandle<T>
where
    T: Send,
{
    handle: tokio::sync::oneshot::Receiver<T>,
    #[cfg(not(target_arch = "wasm32"))]
    abort: tokio::task::AbortHandle,
}

pub fn spawn<F, T>(future: F) -> JoinHandle<T>
where
    F: Future<Output = T> + 'static + Send,
    T: Send + 'static,
{
    let (sender, receiver) = tokio::sync::oneshot::channel();
    #[cfg(not(target_arch = "wasm32"))]
    let task = tokio::spawn(async {
        let result = future.await;
        let _ = sender.send(result);
    });
    #[cfg(not(target_arch = "wasm32"))]
    let abort = task.abort_handle();
    #[cfg(not(target_arch = "wasm32"))]
    drop(task);
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(async move {
        let result = future.await;
        let _ = sender.send(result);
    });
    JoinHandle {
        handle: receiver,
        #[cfg(not(target_arch = "wasm32"))]
        abort,
    }
}

impl<T: Send> JoinHandle<T> {
    /// Stop the underlying task instead of detaching it when its owner closes.
    pub fn abort(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.abort.abort();
    }
}

impl<T> Future for JoinHandle<T>
where
    T: Send,
{
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.handle).poll(cx) {
            Poll::Ready(Ok(val)) => Poll::Ready(Ok(val)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(JoinError)),
            Poll::Pending => Poll::Pending,
        }
    }
}
