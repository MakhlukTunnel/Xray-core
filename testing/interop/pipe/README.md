# Pipe state, capacity and cancellation parity

Baseline: `/root/Xray-core` commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`,
`transport/pipe/{impl,pipe,reader,writer,pipe_test}.go`, plus
`common/signal/notifier.go` and `common/protocol/dns/io.go` for DNS framing.
Required repositories and exclusions are in
[REFERENCE_BASELINES.md](../../../md/REFERENCE_BASELINES.md).

```sh
python3 testing/interop/pipe/generate.py --check
cargo test --locked --lib transport::pipe::
cargo test --locked --lib proxy::dns:: -- --include-ignored
```

The read-only overlay runs the baseline pipe tests, plus 1,760 state scripts
containing 5,320 operations. It calls actual public writes/close/interrupt and
internal nonblocking reads. Writes that would block are classified using Go's
own state check, so fixture generation never waits for a missing consumer.
Rust polls its real operations without Tokio's cooperative scheduling budget;
otherwise a scheduler yield could be mistaken for pipe capacity backpressure.
The test compares write/read acceptance, drained bytes, pending byte counts,
EOF/closed results and internal state for limits -1/0/1/4, both discard modes,
empty writes, equality, overshoot, close, interrupt and repeated operations.

The capacity rule is `queued_bytes > limit` before appending, so a zero-limit
pipe accepts one nonempty write; a queue exactly at its limit accepts another
complete write. DiscardOverflow discards only after that threshold has been
crossed. A blocked writer resumes after a read drains the MultiBuffer. Close
preserves queued data for readers; interrupt discards it. Interrupt after a
drained close keeps EOF. Stored notifications and a persistent close token
avoid losing wakeups between checking state and waiting.

A separate Go overlay test and Rust test cover the one-slot ReturnAnError
channel: a second injector waits, queued data precedes the injected error,
Recover frees the slot, and TimeoutReader leaves injected errors untouched.
A read already waiting selects data, done and error notifications separately,
like the baseline channel select; data priority applies to its initial state check.
Additional Rust liveness tests drain 1,024 writes from eight producers, wake
64 blocked writers and 32 readers on termination, and cancel a pending reader.
These are targeted behavior/liveness checks, not a formal proof of all schedules.

DNS responses now use this byte-policy pipe. TCP prefix/body enter together and
UDP keeps one buffer per datagram; receiving a batch caches individual packets
like UDPReader. Return awaits capacity, while Hijack tasks may wait concurrently
as Go goroutines do. Close/shutdown cancels blocked sends and interrupts the
response pipe. Tests verify zero-limit Return backpressure, batched packet
boundaries, and release of 32 pending Hijack writers on shutdown. The incoming
SessionContext buffer policy selects the limit; DNS outbound userLevel continues
to select timeout only.

Remaining gaps include the existing extra 8 KiB Tokio duplex stage in the TCP
connection adapter, full incoming handler propagation of buffer policies,
architecture/environment-dependent policy defaults, exact error strings,
interfaces not yet shared across every transport, and full caller context and
process error/cancellation parity. The queue is bounded by queued bytes plus
one whole accepted write, not by message count. Tasks blocked on capacity can
still hold a response buffer, matching the baseline concurrency model; this is
not a total process memory cap. No claim of complete pipe or DNS parity follows
from these fixtures.
