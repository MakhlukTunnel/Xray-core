# CNC pipe stream adapter parity

Reference: `/root/Xray-core/common/net/cnc/connection.go`,
`common/buf/reader.go`, `common/buf/multi_buffer.go`, and `transport/pipe` at
commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Required references and
exclusions remain in [REFERENCE_BASELINES.md](../../../md/REFERENCE_BASELINES.md).

```sh
python3 testing/interop/cnc/generate.py --check
cargo test --locked --lib common::net::cnc::
cargo test --locked --lib proxy::dns:: -- --include-ignored
```

The read-only Go overlay executes real NewConnection, BufferedReader and pipe
operations, producing 36 scripts across payload sizes 1/7/8191/8192/8193/16385,
three read-size sequences, and optional Close after the first read. Rust compares
read bytes, queued byte counts and EOF/closed outcomes. Already cached reader
bytes survive Close as in the Go BufferedReader; pipe data not yet cached is
interrupted. This verifies those scripts, not all CNC interfaces and options.

PipeStream implements Tokio AsyncRead/AsyncWrite directly on the shared pipe.
Reading drains a MultiBuffer into a reader cache, then copies only the caller's
requested bytes. A write submits the complete input as 8 KiB buffers atomically;
there is no fixed byte-stream staging buffer. A pending write stores an admission
future only. Cancelling it and polling with a new input cannot replay an old
payload. Flush commits no pending input. Tokio shutdown closes the write side
while allowing reads; explicit close interrupts input and closes output.
Drop schedules the same pipe cleanup when a Tokio runtime is available.

Rust tests cover cancelled writes/reads, flush after cancellation, a 32,769-byte
atomic write through a zero-limit pipe, buffer segmentation, partial reads,
half close and Drop cleanup. DNS TCP now uses request/response pipes with this
adapter. Its Return/Hijack/Direct responses go directly into the response pipe,
removing both the 8 KiB duplex and the extra response-forwarding batch in that
connector. Normal termination closes the output writer (EOF after draining);
malformed framing interrupts it (BrokenPipe), following proxyman/outbound.
A zero-limit test pipelines two Return queries followed by an A
query and verifies the A lookup cannot begin before the first reply is consumed.

Remaining gaps: non-Tokio Drop cleanup, synchronous Go interfaces/address/deadline
options, propagation from every inbound, architecture/environment buffer defaults,
full process error/caller-context behavior, and upstream response termination
supervision. Public DNS process(stream) and dispatcher dispatch_link still have
separate stream adapters; this change covers the DNS OutboundHandler TCP
connector. Tokio half-close is a Rust API extension, not a Go CloseWrite claim.
