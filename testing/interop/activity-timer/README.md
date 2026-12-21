# ActivityTimer baseline traces

Source: `/root/Xray-core/common/signal/timer.go` and
`common/task/periodic.go`, commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.
The Go overlay runs the original implementations with `testing/synctest`;
it does not modify the reference checkout or replace the clock in production.

```sh
python3 testing/interop/activity-timer/generate.py --check
cargo test --offline --lib interval_checks_and_timeout_changes_match_go_traces
cargo test --offline --lib udp_ray_interval_idle
```

Eight traces record the callback count after each wait/update/SetTimeout event.
They cover a timer without activity; the one-token-per-interval semantics;
256 coalesced updates; preserving an update across SetTimeout; restarting the
check schedule; synchronous zero-timeout completion; no rearming after completion;
and timeout after the caller releases its last handle. Rust executes those same
traces with Tokio virtual time and compares every observation to the Go fixture.
The Shadowsocks lifecycle fixture and network peer tests cover the timer's
integration separately.

`ActivityTimer::new` without arming is retained as an elapsed-time observation
helper for existing Rust callers. Go has no corresponding API; the helper is not
used to decide production timeout callbacks. Callback timers use interval tokens.

The traces do not prove all concurrent races or scheduler ordering at the exact
check/update boundary. Rust invokes the callback after releasing its state lock;
Go invokes it under its mutex. This permits Rust callback reentry and must not be
interpreted as proof of identical lock behavior. Tokio runtime shutdown differs
from Go process lifetime. Generic UDP/DNS implementations still have independent
lifecycle code; these traces do not establish their full parity.
