use crate::common::errors::{Error, Result};
use std::future::Future;
use std::pin::Pin;

pub fn on_success<F, G>(mut f: F, mut g: G) -> impl FnMut() -> Result<()>
where
    F: FnMut() -> Result<()>,
    G: FnMut() -> Result<()>,
{
    move || {
        f()?;
        g()
    }
}

pub async fn parallel_run_boxed(
    tasks: Vec<Pin<Box<dyn Future<Output = Result<()>> + Send>>>,
) -> Result<()> {
    let handles: Vec<_> = tasks.into_iter().map(tokio::spawn).collect();
    for handle in handles {
        match handle.await {
            Ok(Ok(())) => continue,
            Ok(Err(e)) => return Err(e),
            Err(e) => {
                return Err(Error::Io(std::io::Error::other(e.to_string())));
            }
        }
    }
    Ok(())
}

pub async fn parallel_run<F, T>(tasks: Vec<F>) -> Vec<T>
where
    F: Future<Output = T>,
{
    // Own join_all: poll every task until all complete, keeping
    // results in submission order.
    let mut tasks: Vec<Option<Pin<Box<F>>>> =
        tasks.into_iter().map(|task| Some(Box::pin(task))).collect();
    let mut results: Vec<Option<T>> = (0..tasks.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut all_done = true;
        for (task, result) in tasks.iter_mut().zip(results.iter_mut()) {
            if let Some(future) = task {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(output) => {
                        *result = Some(output);
                        *task = None;
                    }
                    std::task::Poll::Pending => all_done = false,
                }
            }
        }
        if all_done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    results.into_iter().map(|r| r.expect("completed")).collect()
}
