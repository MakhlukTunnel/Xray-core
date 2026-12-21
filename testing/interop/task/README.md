# common/task ParallelForN interop (increment 190)

`parallel.go` is an independent Go peer built from the read-only
Xray-core baseline. Each scenario pins `runtime.GOMAXPROCS` so the
contiguous-chunk partitioning of `task.ParallelForN` is
deterministic, then prints the error and the seen-index ranges; an
error probe inside a chunk reveals that chunk's boundaries because
the erroring worker stops there while the other chunks run to
completion before `errgroup.Wait` returns.

Build and run from the baseline checkout:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-task190-go \
  ~/workspace/projects/xray-rs/testing/interop/task/parallel.go
/tmp/xray-task190-go
```

The ignored Rust test `parallel_for_n_interop_go` runs the driver
itself under `XRAY_TASK190_GO`, computes the same scenarios through
`parallel_for_n_with_workers`, and compares every line.
