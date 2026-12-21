# Metrics interop

`metrics_config.py` runs the same JSON configs on the Rust binary and
the official Go binary (built read-only from the baseline):

```sh
cd ~/workspace/projects/baselines/Xray-core && go build -o /tmp/xray-go ./main
cargo build -j 1 --bin xray
python3 testing/interop/metrics/metrics_config.py \
  target/debug/xray /tmp/xray-go
```

Cases per binary: `metrics {"listen": ...}` with stats/policy counters
and observatory (traffic through socks first, then `/debug/vars` and
the pprof surface), and `metrics {"tag": "metrics_out"}` reached
through a dokodemo inbound routed to the metrics outbound.

Compared: `/debug/vars` keys and stats nesting, observatory presence,
pprof status codes and the `goroutine profile: total` header.
Memstats/cmdline values and profile bodies are runtime-specific; Go
pprof profiles have no exact Rust equivalent (see
`app/metrics/metrics.rs`).
