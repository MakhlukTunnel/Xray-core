use crate::common::errors::{Error, Result};
use std::sync::Mutex;

/// Port of Go `task.ParallelForN` (common/task/parallel.go).
///
/// Runs `f(0..n-1)` in parallel across `available_parallelism` worker
/// threads (the `runtime.GOMAXPROCS(0)` analog). Indices are partitioned
/// into contiguous chunks so the number of spawned threads stays bounded
/// regardless of `n`: `workers = min(max(parallelism, 1), n)`,
/// `chunk = ceil(n / workers)`, worker `w` covers
/// `[w * chunk, min((w + 1) * chunk, n))`, and workers whose start is
/// past `n` (possible when the chunk rounding overshoots) do not run.
///
/// `f` must be safe to call concurrently from different threads (each
/// call receives its own unique index). Collecting output by writing to
/// indexed slots in a pre-allocated vector is a common safe pattern.
///
/// Returns the first error reported by `f`, recorded once like
/// `errgroup.Group`'s `sync.Once`: the worker that hit an error stops
/// its own chunk there, the other workers are not cancelled and run
/// their chunks to completion (or to their own first error), and the
/// call returns only after every worker has finished, as
/// `errgroup.Wait` does. A panic in `f` propagates to the caller after
/// the remaining workers finish, mirroring a goroutine panic crashing
/// the Go process rather than being swallowed as an error.
///
/// `n == 0` returns `Ok(())` without calling `f` (Go also accepts
/// negative `n` as a no-op; a `usize` length cannot express that).
pub fn parallel_for_n<F>(n: usize, f: F) -> Result<()>
where
    F: Fn(usize) -> Result<()> + Sync,
{
    let workers = std::thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(1);
    parallel_for_n_with_workers(n, workers, f)
}

/// [`parallel_for_n`] with an explicit worker count, split out so the
/// chunking arithmetic can be tested deterministically.
pub(crate) fn parallel_for_n_with_workers<F>(n: usize, workers: usize, f: F) -> Result<()>
where
    F: Fn(usize) -> Result<()> + Sync,
{
    if n == 0 {
        return Ok(());
    }
    let workers = workers.max(1).min(n);
    let chunk = n.div_ceil(workers);
    let first_error: Mutex<Option<Error>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for w in 0..workers {
            let start = w * chunk;
            let end = (start + chunk).min(n);
            if start >= end {
                break;
            }
            let f = &f;
            let first_error = &first_error;
            scope.spawn(move || {
                for i in start..end {
                    if let Err(err) = f(i) {
                        // errgroup records only the first error.
                        let mut slot = first_error.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(err);
                        }
                        return;
                    }
                }
            });
        }
    });
    match first_error.into_inner().unwrap() {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
