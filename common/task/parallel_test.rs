#[cfg(test)]
mod tests {
    use super::super::parallel::{parallel_for_n, parallel_for_n_with_workers};
    use crate::common::errors::Error;
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    /// Go `TestParallelForN_Empty`.
    #[test]
    fn test_parallel_for_n_empty() {
        let called = AtomicBool::new(false);
        let err = parallel_for_n(0, |_| {
            called.store(true, Ordering::SeqCst);
            Ok(())
        });
        assert!(err.is_ok());
        assert!(
            !called.load(Ordering::SeqCst),
            "fn should not be called when n=0"
        );
    }

    /// Go `TestParallelForN_AllIndicesCovered`.
    #[test]
    fn test_parallel_for_n_all_indices_covered() {
        const N: usize = 10000;
        let seen: Vec<AtomicI32> = (0..N).map(|_| AtomicI32::new(0)).collect();
        let err = parallel_for_n(N, |i| {
            seen[i].fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert!(err.is_ok());
        for (i, count) in seen.iter().enumerate() {
            assert_eq!(
                count.load(Ordering::SeqCst),
                1,
                "index {i} called {} times, expected 1",
                count.load(Ordering::SeqCst)
            );
        }
    }

    /// Go `TestParallelForN_Error`: the exact error value comes back.
    #[test]
    fn test_parallel_for_n_error() {
        let err = parallel_for_n(1000, |i| {
            if i == 42 {
                return Err(Error::Config("boom".into()));
            }
            Ok(())
        });
        match err {
            Err(Error::Config(message)) => assert_eq!(message, "boom"),
            other => panic!("expected boom error, got {other:?}"),
        }
    }

    /// Chunking arithmetic from parallel.go: contiguous chunks of
    /// `ceil(n / workers)`, one thread per non-empty chunk, and
    /// workers past the end (chunk rounding overshoot) never spawn.
    #[test]
    fn test_parallel_for_n_contiguous_chunks() {
        // n=10, workers=4 -> chunk=3 -> [0,3) [3,6) [6,9) [9,10).
        let per_thread: Mutex<Vec<(std::thread::ThreadId, Vec<usize>)>> = Mutex::new(Vec::new());
        parallel_for_n_with_workers(10, 4, |i| {
            let id = std::thread::current().id();
            let mut guard = per_thread.lock().unwrap();
            match guard.iter_mut().find(|chunk| chunk.0 == id) {
                Some(chunk) => chunk.1.push(i),
                None => guard.push((id, vec![i])),
            }
            Ok(())
        })
        .unwrap();
        let mut chunks: Vec<Vec<usize>> = per_thread
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|(_, indices)| indices)
            .collect();
        chunks.sort();
        assert_eq!(
            chunks,
            vec![vec![0, 1, 2], vec![3, 4, 5], vec![6, 7, 8], vec![9]]
        );

        // n=5, workers=4 -> chunk=2 -> [0,2) [2,4) [4,5); the fourth
        // worker's start (6) is past n and must not run.
        let threads: Mutex<HashSet<std::thread::ThreadId>> = Mutex::new(HashSet::new());
        parallel_for_n_with_workers(5, 4, |_| {
            threads.lock().unwrap().insert(std::thread::current().id());
            Ok(())
        })
        .unwrap();
        assert_eq!(threads.lock().unwrap().len(), 3);

        // More workers than indices clamps to n workers.
        let threads: Mutex<HashSet<std::thread::ThreadId>> = Mutex::new(HashSet::new());
        parallel_for_n_with_workers(3, 64, |_| {
            threads.lock().unwrap().insert(std::thread::current().id());
            Ok(())
        })
        .unwrap();
        assert_eq!(threads.lock().unwrap().len(), 3);
    }

    /// errgroup semantics: a worker stops its own chunk at its first
    /// error, other workers are not cancelled and finish their
    /// chunks, and only the first recorded error is returned.
    #[test]
    fn test_parallel_for_n_error_stops_own_chunk_only() {
        // workers=2, n=100 -> chunks [0,50) and [50,100). Error at
        // i=10 must skip 11..50 in its chunk while 50..100 all run.
        let seen: Vec<AtomicBool> = (0..100).map(|_| AtomicBool::new(false)).collect();
        let err = parallel_for_n_with_workers(100, 2, |i| {
            seen[i].store(true, Ordering::SeqCst);
            if i == 10 {
                return Err(Error::Config("boom".into()));
            }
            Ok(())
        });
        assert!(matches!(err, Err(Error::Config(message)) if message == "boom"));
        for i in 0..=10 {
            assert!(seen[i].load(Ordering::SeqCst), "index {i} should have run");
        }
        for i in 11..50 {
            assert!(
                !seen[i].load(Ordering::SeqCst),
                "index {i} should be skipped"
            );
        }
        for i in 50..100 {
            assert!(seen[i].load(Ordering::SeqCst), "index {i} should have run");
        }
    }

    /// Interop: run testing/interop/task/parallel.go built from the
    /// Go baseline; it pins GOMAXPROCS per scenario and prints the
    /// error plus seen-index ranges through task.ParallelForN,
    /// compared here against parallel_for_n_with_workers on the
    /// same scenarios. Error probes pin the chunk boundaries.
    #[test]
    #[ignore = "needs Go interop driver via XRAY_TASK190_GO"]
    fn parallel_for_n_interop_go() {
        // Keep in sync with testing/interop/task/parallel.go.
        const SCENARIOS: &[(&str, usize, usize, Option<usize>)] = &[
            ("empty", 4, 0, None),
            ("cover10", 4, 10, None),
            ("err0", 4, 10, Some(0)),
            ("err4", 4, 10, Some(4)),
            ("err9", 4, 10, Some(9)),
            ("overshoot-cover", 4, 5, None),
            ("overshoot-err4", 4, 5, Some(4)),
            ("clamp-err1", 64, 3, Some(1)),
            ("single-err3", 1, 8, Some(3)),
        ];
        fn ranges(seen: &[AtomicBool]) -> String {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < seen.len() {
                if !seen[i].load(Ordering::SeqCst) {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < seen.len() && seen[i].load(Ordering::SeqCst) {
                    i += 1;
                }
                parts.push(format!("{}-{}", start, i - 1));
            }
            if parts.is_empty() {
                "none".into()
            } else {
                parts.join(",")
            }
        }
        let driver = std::env::var("XRAY_TASK190_GO").unwrap();
        let output = std::process::Command::new(driver).output().unwrap();
        assert!(output.status.success(), "driver failed: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines();
        for (name, workers, n, err_at) in SCENARIOS {
            let seen: Vec<AtomicBool> = (0..*n).map(|_| AtomicBool::new(false)).collect();
            let err = parallel_for_n_with_workers(*n, *workers, |i| {
                seen[i].store(true, Ordering::SeqCst);
                if Some(i) == *err_at {
                    return Err(Error::Config("boom".into()));
                }
                Ok(())
            });
            let err_text = match &err {
                Ok(()) => "nil".to_string(),
                Err(Error::Config(message)) => message.clone(),
                Err(other) => panic!("unexpected error {other:?}"),
            };
            let expected = format!("{name} {err_text} {}", ranges(&seen));
            assert_eq!(lines.next(), Some(expected.as_str()), "scenario {name}");
        }
        assert_eq!(lines.next(), None, "driver printed extra lines");
    }

    /// Indexed-slot collection, the pattern the Go doc comment
    /// recommends and the infra/conf user builders use.
    #[test]
    fn test_parallel_for_n_indexed_slots() {
        let slots: Vec<Mutex<Option<usize>>> = (0..100).map(|_| Mutex::new(None)).collect();
        parallel_for_n(100, |i| {
            *slots[i].lock().unwrap() = Some(i * i);
            Ok(())
        })
        .unwrap();
        for (i, slot) in slots.iter().enumerate() {
            assert_eq!(*slot.lock().unwrap(), Some(i * i));
        }
    }
}
