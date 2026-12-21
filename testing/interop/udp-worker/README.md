# UDP worker and Shadowsocks lifecycle baseline

The fixture calls the unchanged primary baseline at
`/root/Xray-core`, commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.
A Go test overlay adds test files without writing to the baseline checkout.

```sh
python3 testing/interop/udp-worker/generate.py
python3 testing/interop/udp-worker/generate.py --check
cargo test --offline --lib udp_worker
cargo test --offline --lib udp_ray_interval_idle
cargo test --offline --lib independent_go_peer_ -- --ignored --nocapture
```

The overlay calls `udpWorker.getConnection`, `udpConn.ReadMultiBuffer`,
`udpWorker.clean`, the actual periodic checker, `signal.ActivityTimer`, and
`shadowsocks.Server.handleUDPPayload` with real Shadowsocks AEAD packets and
pipe-backed links. Go `testing/synctest` advances virtual time; production
constants and timer implementations are unchanged. A synchronous no-op log
handler keeps the global asynchronous logger outside the virtual-clock test.
No socket or Freedom firewall is involved in the fixtures. The separate opt-in
peer tests cover actual loopback traffic.

The fixture establishes:

- Admission checks bytes already queued: 8192 + 8192 + 8192 bytes pass the
  16 KiB pipe; the next byte is dropped. Boundaries survive the batch read.
- Uplink remains zero until the read drains 24,576 bytes. A successful
  eight-byte reply advances downlink to eight. A subsequent failed write
  with zero bytes leaves both totals unchanged.
- Source cleanup retains idle ages 119 and 120 seconds, and removes 121.
- With no activity, the periodic minute sweeps retire the source on sweep 3.
- A ray timer updated at second 10 remains active at seconds 60 and 110,
  then expires at second 120; this is an interval flag, not a sliding deadline.
- Shadowsocks pins account/email/level and the first routing destination for
  its source. After idle expiry and deletion from the registry, a packet using
  the second account does not open a new ray. A packet using the first account
  and a different destination opens a ray still routed using the first target.

Rust consumes the generated fixture in worker and server lifecycle tests. The
Rust tests additionally verify same-key replacement cleanup, shutdown/restart
generations and activity updates on admission even if overflow drops a packet.
These are extra Rust lifecycle checks, not independent Go race proof.

Remaining differences include subsecond wall-clock quantization (Go stores Unix
seconds; Rust uses monotonic time), concurrent scheduling/dial cancellation,
other policy/statistics/sniffing paths, worker teardown draining, and empty/raw
packet behavior. The standalone generic UDP dispatcher remains separate.
Shadowsocks now uses the shared activity timer; its additional independent
traces and limitations are in [activity-timer](../activity-timer/README.md).
