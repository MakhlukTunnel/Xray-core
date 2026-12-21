# VLESS Multiplex lifecycle probes

The generator runs unchanged `/root/Xray-core/proxy/vless/multiplex` using a Go
test overlay. It writes no files in the baseline checkout. The overlay is kept
in this project; temporary overlay/output files are removed on exit.

```sh
python3 testing/interop/vless-multiplex/generate.py
python3 testing/interop/vless-multiplex/generate.py --check
```

`testdata/xray_failures.json` records eight observations:

- With 1, 8193, and 65535 bytes of TCP DATA, an input destination that rejects
  its first offer causes the parser to discard the rest. The next bytes remain
  intact, and the carrier stays open. These probe `copyFramePayload` and the
  session's actual input/error handling; they do not establish UDP semantics.
- Failure to write response DATA or scheduled End closes the worker, preserves
  the injected physical error, and makes exactly one failed physical write.
  The input is blocked inside a DATA frame with its tail withheld. Dispatch
  returns nil, excluding admission rejection as the cause of carrier shutdown.
- A dispatch callback that rejects admission closes the worker with its original
  cause while another child is active and an input DATA tail is withheld.
- An accepted backend that interrupts its output emits error End for that child,
  preserves the carrier, and permits a later child after the DATA tail is drained.
- Closing the child response seals input and sends normal End before its dispatch
  callback returns. An old callback's later interrupt cannot change that terminal
  flag or affect another child that reuses its wire ID.

The corresponding Rust regressions live in
`proxy/vless/multiplex/server_test.rs`. They exercise the full Rust worker for
New/Keep while a child closes, plus injected response DATA/End write failures
while input waits for a payload tail. They also distinguish admission rejection
from an accepted relay failure and verify sibling cleanup or preservation.
The response-shutdown worker scenario waits for input EOF while the carrier's
DATA tail is still withheld, then lets the old relay report a late error only
after the same wire ID has been reused. It reads the Go response-close fixture.
The live test `missing_route_and_backend_failure_match_go_without_closing_siblings_when_enabled`
uses the same configuration against Go and Rust: a missing route yields normal
End, a refused TCP backend yields error End, and the original XOR child and a
new child both remain usable. Set `XRAY_GO_PEER` to a binary built from the
primary baseline to enable live interop tests in `interop_test.rs`.

The live test `backend_response_shutdown_matches_go_before_the_input_tail_when_enabled`
also compares actual TCP backend output shutdown and reset. Graceful shutdown
sends the final response and normal End; reset sends error End. Both must happen
before the peer releases the input tail, and the ID must remain reusable.

The baseline commit for increments92–97 is
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. The fixture does not prove all admission
races, every backend error normalization, all half-close interleavings, scheduler or
backpressure equivalence, or UDP/XUDP/reverse mux support.

`testdata/xray_idle.json` records eight additional idle traces from the real Go
carrier using `testing/synctest` virtual time. The overlay leaves all production
code unchanged and passes the server's 60-second interval. It checks empty
carriers, local completion before the first sample, active children followed by
peer End, new admissions between empty samples, duplicate-ID replacement,
idempotent terminal calls, overlapping children, and uint16 admission wrapping.
Every event records active children, admission count and closed state.

`proxy/vless/multiplex/carrier_test.rs` compares these traces with the Rust
counter and actual async monitor under paused Tokio time. Full Rust worker tests
also check that KeepAlive/unknown Keep/partial metadata do not postpone an empty
carrier timeout, that a live child survives idle samples, and that local response
completion makes a carrier idle while both its input DATA tail and accepted
relay remain pending. These are time/state-machine probes, distinct from the
real socket interop tests; they do not establish all idle timer races or native
queue/backpressure parity.

`testdata/xray_input.json` records five native `inboundFlow` request traces from
the Go overlay: zero-limit admission, equality at a positive soft limit,
unlimited negative limits, normal sealing with an offer waiting for capacity,
and interruption with a waiting offer. Each event records queued bytes,
completed offer results, and read bytes/errors. Rust's `input_test.rs` compares
these events with the request queue used by the actual worker. An additional
byte-stream adaptation test verifies that claiming the queue releases capacity
even when a one-byte read retains the rest of that claim. A full worker test
uses limit zero to ensure a blocked second offer prevents parsing the next
child until the route reads, and normal shutdown drains accepted bytes.
This does not establish attempted-uplink statistics, every producer/reader
race, native read timeout equivalence, packet/XUDP ownership, or equality of
Go and Rust transport read boundaries and resulting offer sizes.

`testdata/xray_output.json` records three direct TCP response observations from
Go's actual Session.WriteMultiBuffer: a gated successful physical write and a
gated physical failure, and local interruption during a gated DATA send. The call remains pending until the gate opens; failure
returns its original cause and closes the carrier. Rust's `output_test.rs`
compares pending/completed/error states and decoded wire metadata/payload, and
checks four-frame batches with 8 KiB payloads and empty writes. The worker test
`tcp_route_write_waits_for_physical_capacity_before_normal_end` uses a 128-byte
physical pipe and a 1024-byte response to verify that route success cannot
precede physical capacity, and normal End follows DATA. These probes concern
TCP's direct writer; UDP flow output still needs its native mailbox/scheduler.

A queued-sibling regression verifies that physical failure cancels the carrier
under its writer gate: a waiting second child must not make another physical
attempt after the first one fails. Existing DATA/End failure worker regressions
continue to require exactly one failed physical attempt and the original cause.

The third Go output observation verifies that local interruption retains a
DATA turn already admitted physically and queues error End behind it. The Rust
worker reads a response prefix, cancels its route while the physical pipe is
full, then requires a complete payload and error End. Carrier-owned send jobs
outlive the route's pending write future and are reaped at carrier teardown.
