# Statistics channel lifecycle comparison

Primary read-only baseline: /root/Xray-core at commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. channel.go imports the actual
app/stats.Channel; it does not reproduce the channel implementation.

Regenerate the observations from the primary Go module:

    go run /root/proyek/xray-rs/testing/interop/stats_channel/channel.go > /root/proyek/xray-rs/testing/interop/stats_channel/channel.json

The Rust test channel_lifecycle_matches_independent_go_fixture executes the same
operations and compares all twelve observations. They cover Close before Start,
publication queued before Start, deferred subscriber removal, a blocked broadcast
still delivering to both subscribers after Close, closure after delivery, restart
after cleanup, a publisher already waiting when Close occurs, independent context
cancellation, draining buffered values before EOF and nonblocking ready-buffer
delivery with an already-cancelled context. Bounded observation waits
also fail if a receive or cleanup never completes.

Close signals the worker; it does not cancel the active publication or close
subscriber receivers synchronously. Publications admitted after an initial open
check wait for their own context even if Close happens in the meantime. Nonblocking
publication/broadcast first attempts an immediate send and only spawns a task if
the channel is full, following the primary helpers.

The separate routing_api/stats.go probe exercises actual Go-generated gRPC clients
against both injected-channel services. It covers streaming, cancellation, restart,
malformed events, limits and large-message flow control. Regular runtime service
registration still has no routing statistics channel, matching the primary.

Concurrent Start before an old worker finishes can leave multiple workers in the
primary (its worker rereads the current close signal). Rust follows that signal
lookup but all scheduler/race outcomes remain unverified. Go can panic when a
nonblocking broadcast sends to a subscriber closed concurrently; Rust's cancellation
and flume handles do not reproduce that process panic. Ownership Drop explicitly
releases Rust tasks, while explicit Close retains context-controlled delivery.
The synchronous compatibility publish helper still has a different contract.
The feature/manager channel integration is covered separately below. Remaining
gaps stay in scope; this fixture does not establish full stats or core parity.

The manager.go fixture separately imports primary app/stats.Manager and its
NoopManager interface. Regenerate manager.json by running that file individually
from /root/Xray-core. The Rust manager_channels_match_independent_go_fixture test
compares duplicate-registration errors, identity reuse, 64 pre-start queued values,
start/close, registration during/after running, unregister-close, active online-user
filtering, counter retention at shutdown, empty names, concurrent atomic registration
and noop behavior. The fixture suppresses primary diagnostic stdout so JSON stays
machine readable. Runtime and application channel managers now use one registry
implementation and the canonical channel implementation; no tokio broadcast fallback
remains. The feature interface accepts arbitrary owned values and supports context,
subscription and lifecycle. Increment119 also reconciles their counter and online-map registries as described
below.

Routing stats.py --managed uses a primary manager-created channel and skips the
single-subscriber limit check (manager defaults are unlimited). It passes 29 checks;
the explicit limited injected channel still passes 30. The ignored Rust test
independent_go_client_streams_from_runtime_manager_channel runs that same managed
peer against a manager-created Rust channel. Regular startup registration remains
stats-disabled exactly as the primary service registration does.

RegisterChannel preserves primary publication order on Start failure: Register
retains its map entry, while GetOrRegister starts before exposing a new entry.
A Rust failure-path test uses the absence of a Tokio runtime to exercise both
branches; this error itself is Rust-specific, and the independent Go fixture
covers the normal running-manager behavior. Core Instance now explicitly starts
and closes its statistics feature so channels registered before and during startup
follow the same runtime manager state. Additional counter and online-map observations are covered by registry.go below.


The registry.go fixture imports the primary Manager, Counter, OnlineMap and
NoopManager. Run that file individually from /root/Xray-core to regenerate
registry.json. Its 28 observations cover duplicate errors, identity reuse,
registration with empty names, get-or-register concurrency, signed counter
wraparound, unregister retaining external values, noop failures and queries,
online refcounts, literal loopback filtering, Unix timestamps and refresh,
visitor early termination, Count during ForEach, shared manager lock exclusion
across counter/online-map mutations, and online-map mutation exclusion during
ForEach. Five independent runs matched the checked-in observations. The Rust
manager_counter_online_contract_matches_independent_go_fixture test performs the
same operations and compares the entire result object. Timestamp assertions
compare Unix-second bounds and a subsequent clock tick, rather than recording
nondeterministic absolute wall-clock values. Lock observations use a bounded
negative wait after the mutation thread announces its attempt, and join both
threads after release; they do not prove all possible scheduler outcomes.

Application and runtime module paths now expose the same concrete manager,
counter and online-map implementation. The manager protects all three registries
and running state with one read/write lock; visitors retain its read lock and
stop when the callback returns false. OnlineMap Count uses an atomic value so it
remains callable from ForEach, whose callback retains the map mutex. The primary
literally excludes only 127.0.0.1 and [::1]; raw ::1, mapped IPv6 and invalid/empty
strings are tracked. Runtime callers format IPv6 with Address before AddIP, as
the primary does. Counter Add returns the new value despite the stale interface
comment saying previous value, and signed overflow wraps even in debug builds.
Noop registration returns the canonical not-implemented error instead of
creating detached values. Relay callers use atomic GetOrRegister and continue
when optional counters/maps are unavailable; a real TCP/UDP echo test exercises
the noop manager path. StatsService helper queries and MetricsHandler now see
the same manager values as runtime callers.

This does not enable the StatsService wire RPCs, which remain rejected by the
regular API configuration. Its full query/error/reset/users/system contracts,
policy-controlled runtime counter creation and online tracking lifetime still
need independent service/runtime coverage. Existing channel restart, panic,
synchronous publish and deadline differences remain open. No complete stats or
core parity is implied by the registry observations.
