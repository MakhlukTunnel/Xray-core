# Canonical routing mutation interop

Primary baseline: read-only `/root/Xray-core`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. The Go probe imports its generated
RoutingService client, router config messages and TypedMessage builder.

```sh
(cd /root/Xray-core && go build -o /tmp/xray-routing-client /root/proyek/xray-rs/testing/interop/routing_api/client.go)
(cd /root/Xray-core && go build -o /tmp/xray-routing-go ./main)
python3 testing/interop/routing_api/compare.py --go /tmp/xray-routing-go --rust /path/to/xray --client /tmp/xray-routing-client
```

Each real core starts with an empty rule set, SOCKS/VLESS/HTTP inbounds,
default Freedom and blackhole outbound. The probe checks append/replace/clear, first-match
order, Unicode/empty labels, duplicate-label and empty-condition rejection,
missing balancer, wrong typed config and malformed protobuf. Rejected batches
must leave the list unchanged. SOCKS TCP echo verifies that successful mutation
changes actual routing. An empty target must terminate selection instead of
falling through to a later/default outbound. An explicit empty routing config
installs the primary router (omitting it selects Go's default no-op router).
Live probes also check local IP/port on accepted SOCKS TCP connections and on
the separate SOCKS UDP ASSOCIATE socket, VLESS UUID route bytes, sniffed HTTP
attributes, and PlainHTTP attributes/protocol. Every condition has a matching
blocked request and a nonmatching forwarded request. The UDP probe keeps the
control TCP connection open and compares the relay socket port returned by
ASSOCIATE. Process and fixture cleanup is automatic; remove test build targets
after they are terminal.

`conditions.go` independently produces `conditions.json` by calling the primary
RoutingRule.BuildCondition and applying its result to protobuf routing contexts:

```sh
(cd /root/Xray-core && go run /root/proyek/xray-rs/testing/interop/routing_api/conditions.go) > testing/interop/routing_api/conditions.json
```

The Rust fixture test checks 49 rule builds and 2,400 condition outcomes, including
case-sensitive protocol prefixes, empty inbound/user/protocol items, user regex
handling, custom domain types with case and trailing dots, port wrapping/empty
lists, source/target/local IP inversion, local ports, VLESS route values,
attribute key case/regex/conjunction/absent keys, TCP/UDP, and condition conjunction.
The generator discards primary diagnostic logs so stdout contains JSON only. This is
static matcher evidence; it does not prove DNS/geodata refresh or all live
metadata propagation. Rust's regex engine differs from Go's engine.

Startup routing JSON now builds the same canonical RoutingRule and compiles it
through the AddRule path. localIP/localPort/vlessRoute/attrs therefore apply at
startup. Domain/source aliases retain primary precedence, string lists accept
arrays or comma-separated strings, and port lists retain primary numeric-zero,
uint32 wrapping and descending-range behavior. Invalid fields, missing targets,
ineffective conditions and duplicate labels fail the startup build.

Regenerate the 42 JSON fixtures and geosite asset by running json.go individually
from the primary checkout, with this testdata directory as its argument. Write
stdout to json.json. Run startup.py with --go and --rust executable paths to
compare 15 actual routing decisions and 14 validation cases on both cores.
The Rust test compares canonical builder protobuf values and errors against Go.
The asset includes attribute keys whose bool value is false: key presence still
satisfies the filter. Geosite attribute conjunction, invalid entry skipping and
empty filtered results are covered. Whole-file protobuf decoding differs from
the primary streaming loader; registry sharing, transactional reload and memory
behavior remain gaps.

This proves the exercised RPC and runtime conditions only. Observatory-dependent balancer strategies, geodata registry reload and webhook
lifecycle are still gaps.
Webhook and unsupported startup balancer strategies/Lua scripts return explicit
errors rather than silently changing routing. Runtime metadata across all other protocol/transport paths
remains unverified. Wildcard UDP listeners retain the listen IP, like the primary.
Invalid attribute regex returns a Rust config error where the primary calls
regexp.MustCompile; full Go regex syntax, non-UTF8 attributes, duplicate case
variants and percent-decoded PlainHTTP URL paths remain gaps. The existing
HTTP sniffer protocol label is still http rather than the primary http1.
Full condition matching, error text and concurrent lifecycle parity remain
unproven. Routing CLI coverage is described below.

Routing mutation CLI probes use cli.py with --go, --rust and --server (the
independent testing/interop/api_cli/server.go executable). They compare 41 cases
for help/flags, files/stdin/comments/trailing JSON, HTTP/redirect/gzip sources,
replace/append across files, missing routing, empty config, build/RPC errors,
source-IP rule construction, reset order and shared deadlines. A timing probe
requires an earlier AddRule response to be printed while the next RPC is still
blocked. Four invalid sib source/target inputs separately prove rejection before
mutation; their complete diagnostic text is still a gap.

The Go capture server decodes and deterministically re-encodes the nested
TypedMessage Config only for capture comparison. Go writes protobuf oneofs last
and Prost writes them in field order; direct opaque-byte comparison would reject
valid equivalent messages. All nested config values remain in the comparison.
Each CLI is exercised against that independent service. Rust adrules/sib/reset
then run against both real cores: SOCKS echo switches to blackhole and back,
and the Go CLI verifies final rule order after multiple input files.

CLI builders preserve routing domainStrategy/script and canonical balancer
messages for random, roundrobin and leastping. The Rust server builds random
and roundrobin balancers; Lua and observatory-dependent strategies are still
unsupported. leastload config building remains unsupported.
Malformed JSON/type diagnostics, unrelated root-config validation, file read
error spelling, leastload settings and all source-loading timing combinations
still need parity work.

Runtime balancer probes use GetBalancerInfo and OverrideBalancerTarget from the
primary generated client against both real cores. AddRule constructs random
and roundrobin pools transactionally with its rules; append preserves existing
overrides, invalid batches and duplicate pool tags leave the previous snapshot
intact, and replacement removes earlier pools. Unknown override target strings
are accepted and fail during dispatch rather than reverting to default.
Clearing the override restores strategy selection. Both gRPC service aliases
are covered by the Rust service test.

Candidates come from the live outbound manager, using literal, case-sensitive
prefixes and sorted tags. The Go probe removes/re-adds a blackhole outbound
through HandlerService and checks the roundrobin cursor through candidate shrink
and expansion. Missing prefixes and literal asterisk selectors yield no
candidates; failed selection terminates rule matching and dispatcher uses its
default, even if a later matching rule selects blackhole. An empty prefix selects
all named outbounds. The CLI probe separately adds/removes a prefixed outbound
and checks principleTarget using both CLIs.

Observatory filtering, leastping/leastload construction, fallback integration,
concurrent replacement/override races and all strategy settings remain incomplete
or unverified. This coverage does not establish full routing or core parity.


TestRoute RPC probes use test_route.py with --go, --rust and --client, where
--client is built by running Go build on test_route.go individually from the
primary module. The generated Go gRPC client compares responses to the primary
AsRoutingContext/AsProtobufMessage helpers: 197 checks cover all/prefix/subset/
unknown field selectors, ports wrapping to uint16, raw context/IP retention,
multiple IPs and mapped IPv4 matching, canonical network enum values, metadata,
empty/missing targets, aliases, live balancer override and disabled stats errors.
Six more checks per core cover IPOnDemand and IPIfNonMatch with a static DNS host,
including domain resolution taking precedence over supplied target IPs when the
DNS wrapper is active. Runtime routing and API results share the same router.

The runtime registers RoutingService without a routing-statistics channel, like
the primary service registration: PublishResult is a no-op and subscription
returns the canonical disabled-statistics error. Injecting a statistics channel
through RoutingService::with_stats enables the separate primary unit-test mode.
Invalid network
values that cause Go's fixed-array network matcher to panic are not tested;
Rust retains their protobuf value and matches configured values without panic.
DNS resolver choice/lifecycle beyond the static hosts cases, webhook effects,
Lua routing, full geodata reload and all upstream scenarios remain open.

Injected-channel statistics use stats.go, built individually from the primary
module. Run stats.py --probe /path/to/stats-peer to exercise the real primary
NewRoutingServer with its real stats.Channel, then run the ignored Rust test
independent_go_client_subscribes_publishes_and_cancels_routing_stats with
XRAY_ROUTING_STATS_PEER set to that executable. The exact same primary-generated
client checks both services. Thirty checks cover multiple streamed publications,
prefix/all/unknown selectors independent from unary selectors, publish=false,
subscriber limits, both service aliases, explicit outbound groups, cancellation,
last-subscriber stop, restart, upstream close/malformed errors and 100 KiB
attributes crossing HTTP/2 flow-control windows.

TestRoute publishes the selected route with a four-second background deadline.
The owned route retains the lazy DNS cache shared by matching, unary projection
and stream projection. Selecting outbound alone does not resolve DNS even when
publishing; a later IP projection resolves once. Unit coverage also exercises
zero-buffer rendezvous, blocking publication cancellation, nonblocking delivery,
restart, and unsubscribe preserving an already captured broadcast while excluding
later publications. Unsubscribe alone does not close a subscriber receiver.

Increment117 follows primary asynchronous Close: a current broadcast and an
already waiting publisher remain controlled by their publication context, and
the worker removes/closes subscribers after delivery or cancellation. The
stats_channel fixture compares twelve actual Go observations, including
pre-start publication and buffered drain before EOF. Concurrent stop/restart
races, all four-second deadline races and manager/feature-channel integration
still need independent comparison. The synchronous publish compatibility helper is
not the canonical blocking/cancellable API; canonical tests use publish_with_cancel.
This increment does not enable routing statistics by default or prove every
upstream stats or RPC scenario.

Increment118 uses the shared feature-channel interface for injected routing
statistics. Channel payloads can contain arbitrary owned values; an actual wrong
type, rather than only a sentinel enum, now exercises the primary malformed-event
error. The managed-channel Go probe can be run with stats.py --managed (29 checks,
no single-subscriber limit). The corresponding ignored Rust test is
independent_go_client_streams_from_runtime_manager_channel. Explicit channel
configuration still uses the original 30-check test. Both paths use the same
runtime channel implementation, publication context and streaming service.

Increment 148 compares ordered MPH indices, values and AC matches, including
repeated failure-chain hits, plus the three MatchAny results. Regenerate the
fixture from the repository root against primary Go 4d0bfb4d with

```sh
go -C /root/Xray-core run -mod=readonly /root/proyek/xray-rs/testing/interop/routing_api/strmatcher.go > testing/interop/routing_api/strmatcher.json
```

Run `cargo test --lib common::geodata::strmatcher`. The live startup.py
comparison includes leading dots, label boundaries and keyword case.

Increment 149 extends the same strmatcher fixture to ordered linear matches,
values and boolean membership. Regenerate the mixed domain rules with
`python3 -B testing/interop/routing_api/domain_oracle.py`. It uses a temporary
Go overlay in the primary geodata package to run both factories, serialize
nine DomainRule messages and record ten inputs. The probe checks failed and
successful reloads on two live handles. It uses the local routing-geosite.dat
because the primary checkout lacks resources/geosite.dat. Rust consumes
these messages in `cargo test --lib common::geodata`. Tests use both factories
on Linux. Native Android and iOS builds have not been verified.

Run `startup.py --go PATH_TO_GO_CORE --rust PATH_TO_RUST_CORE` for real TCP
traffic and startup validation. The script creates a local GeoIP entry, tests
reverse matching, and checks GeoSite selection amid damaged adjacent entries.


### GeoIP bulk matcher

From the Rust root, run the primary Go registry probe without changing the
baseline. Each reverse operation is followed by a registry reload.

```sh
work=$(mktemp -d)
XRAY_LOCATION_ASSET="$PWD/testing/interop/freedom-firewall/testdata" go -C /root/Xray-core run -mod=readonly "$PWD/testing/interop/routing_api/ip_matcher.go" "$work/ip.json"
cmp "$work/ip.json" testing/interop/routing_api/ip_matcher.json
rm "$work/ip.json"
rmdir "$work"
cargo test --offline --locked --lib common::geodata::ip_matcher_test
```

The probe records 405 any/all results and compares sorted lists without
removing duplicates. Only the specific negative capacity panic in the
primary multi-set filter is recorded as `Panic` (25 rows). Rust returns an
error there. All other panic messages abort fixture generation.
