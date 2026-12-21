# Policy probes

`generate.py` runs a test-only overlay against unchanged
`/root/Xray-core/features/policy`. It records 47 environment cases using the
host Go architecture, including primary/uppercase precedence, empty and invalid
primary values, signed int32 parsing, the -17 default sentinel, unlimited zero,
MiB multiplication with int32 wrap, and cached values before/after reload.
The overlay writes no baseline files; its temporary files are removed on exit.

```sh
python3 testing/interop/policy/generate.py
python3 testing/interop/policy/generate.py --check
```

The checked fixture was captured on amd64 at primary commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. `--check` includes the host architecture
and intentionally fails when run on a different architecture; regenerate and
review that fixture on that host. It is not proof of execution on ARM/MIPS.
Rust `features/policy/policy_test.rs` launches a separate test process per
fixture row, passing environment only at process creation. This checks actual
EnvFlag lookup, Buffer/Session/protobuf defaults, explicit reload, and instance
construction's reload. Cache reload is tested by seeding the atomic cache with
a stale value in the isolated child, avoiding unsafe process-global environment
mutation. Architecture defaults are source-derived Rust tests, distinct from
independent host Go execution. Existing level policy overrides remain separate.

When the recorded default wraps to zero, the isolated child also runs the
native Multiplex worker without a session buffer override. A queued offer must
block the next frame until the route reads, then resume and drain normally.
On other Rust architectures only sentinel/default expectations are remapped
using the source-derived architecture rules; the Go fixture remains host-only.

This does not prove all environment-backed Go packages, reload error identity,
concurrent reload ordering, full policy manager parity, or propagation of every
buffer policy to every transport/dispatcher path. Rust built-in registration is
lazy before the first policy read or core construction; Go registers at package
init time. Core construction reloads before building handlers in both.

`manager_cases.json` supplies 53 additional inputs to a read-only overlay of
Go `app/policy`. Its recorded `xray_manager.json` covers direct timeout
conversion (including absent members and maximum uint32 seconds), all session
and system stats flags, buffer overrides, successive overrides, manager level
fallbacks, lifecycle/type checks and system zero-value buffers. It distinguishes
the built-in default manager's level-1 idle timeout (600 seconds) from an app
manager's missing level-1 fallback (300 seconds).

For both managers the Go probe changes the default from 2 MiB to 7 MiB and
reloads it after construction. Configured levels retain defaults captured at
construction; absent levels and the built-in manager read the latest default.
Rust runs a separate child per fixture row with the initial 2 MiB environment,
then seeds its refreshed atomic cache for the second observation. This tests
manager snapshots, not an additional Rust environment mutation/reload path.

Four rows record baseline panics for malformed protobuf-level objects: a system
policy without its stats message (directly and through a manager), and member
overrides on an absent timeout receiver. Rust checks an equivalent panic
boundary; JSON policy builders create the expected stats/timeout messages.
An empty override on an absent timeout does not panic or create a message.
Stats use the first non-absent block, while buffer and supplied timeout members
use later overrides. Rust owns cloned stats/config values; Go pointer-alias
mutation after manager construction or override remains unverified/different.
Nil Policy/config pointers and nil map values are not represented by this Rust
API. No claim of complete policy parity follows from these cases.

Four additional `xray_core.json` observations build actual Go core instances
from JSON with omitted, null, empty, or configured policy. Omitted/null policy
selects the built-in manager; empty policy selects the app manager. Rust checks
the built manager, registered core feature, and dispatcher packet timeout lookup
for levels 0, 1 and 7 against those observations, including an explicit level-1
idle override and the system zero buffer. This verifies manager wiring and
timeout lookup, not a connection held open for the full idle interval.
