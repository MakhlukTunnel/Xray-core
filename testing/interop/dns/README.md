# DNS dispatch and wire interop

Reference: `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Remote TCP and DoH nameservers in `app/dns/nameserver_tcp.go` and
`nameserver_doh.go` adapt `Dispatcher.Dispatch` links using `cnc.NewConnection`.
Remote UDP uses `udp.NewDispatcher`; the `+local` constructors use system dial.
TCP sets content protocol `dns`, DoH sets `https`, and both set
`SkipDNSResolve`. `app/router/router.go` suppresses recursive route DNS lookup
when that flag is set. The Rust tests exercise both router interfaces.

`peer.go` supplies independent DNS-over-TCP, UDP, H2C and TLS/HTTP2 endpoints using
Go's `miekg/dns` and `net/http` libraries. Its A/AAAA and ECS answers follow
`staticHandler` in upstream `app/dns/dns_test.go`. The DoH endpoint rejects
requests that are not HTTP/2 POSTs carrying `application/dns-message`.
The peer expects eight HTTP/2 sessions. Each carries four messages with ID zero,
100 to 299 padding bytes and the same EDNS padding length for both families
of the final lookup. The peer does not run the upstream Xray DNS client.

```sh
cargo test --locked --lib app::dns::
cargo test --locked --lib independent_go_dns_peer -- --ignored --nocapture
cargo test --locked --lib skip_dns_resolve_prevents_recursive_resolution
cargo test --locked --lib dispatched_link_preserves_half_close
```

The opt-in test builds the peer from the reference Go module without writing
into that checkout. It performs 48 lookup combinations across four transports,
remote/local mode, ECS presence, and IPv4/IPv6/dual options. It checks returned
addresses and TTL, selected session metadata (including generated `xray.system.<UUID>` tags and
own-link recognition), remote outbound counters, local
bypass, and release of the dispatcher after instance shutdown. Regular runtime
tests check dynamic default replacement, absent explicit tags, uninitialized or
dropped dispatchers, and fragmented TCP replies. SSH's existing DNS-over-TCP
packet adapter has a separate regression.

The UDP implementation now shares one accepted ray between queries. It demultiplexes
out-of-order replies by sequential 16-bit IDs, drops unknown/malformed replies,
retries TC once with a new ID and EDNS when the request had no additional section,
and retires the ray after one minute without input. Accepted UDP rays can outlive
outbound removal; the next ray checks the current manager. TCP, UDP, and DoH run
A/AAAA queries concurrently with one nameserver deadline. The TCP deadline test
uses a reply whose separate length/body stages each fit the timeout but whose
combined duration exceeds it. Tokio test-util is enabled only as a dev dependency
to verify the real one-minute and request-cleanup intervals with virtual time.

Direct baseline differential fixtures can be verified or regenerated with:

```sh
python3 testing/interop/dns/generate.py --check
python3 testing/interop/dns/generate.py
```

The script uses a temporary Go overlay to add `testdata/generate_test.go` to
baseline package dns. It calls the actual private `parseResponse`, `buildReqMsgs`
`genEDNS0Options` and `merge` functions, then runs `Test_parseResponse`, `Test_buildReqMsgs`,
`Test_genEDNS0Options` and an actual baseline UDP client test for TC/retry/ECS.
It never copies a file into the baseline. `testdata/xray_wire.json` contains
95 response cases and 144 query configurations, including partial/malformed
messages, compression pointers, inconsistent RDLENGTH, CNAME TTL minima, zero
TTL, mapped IPv6 filtering, RCodes, ECS and padding. Wire query/response helpers
live in Rust `dnscommon.rs`; compatibility exports in `nameserver.rs` now share
the real implementations rather than maintaining duplicate protocol paths.

The Go peer creates an ephemeral CA and an IP leaf. A separate Rust test
process loads the public CA via SSL_CERT_FILE to isolate its root cache.
Run `python3 -Bu testing/interop/dns/doh_tls.py --go /path/to/go-core --rust /path/to/xray`
with Python cryptography and h2 installed. The independent OpenSSL server
checks TLS 1.2 and 1.3, SNI for localhost and its absence for an IP, negotiated
h2, trust via a file or a directory list, two DNS POSTs per accepted session,
and fatal alerts on untrusted issuers, name mismatch, expiry and client-only
EKU. Both local and routed modes must pass. The probe prints alert codes
because Go emits bad_certificate for all four errors and rustls distinguishes
three of them. It requires actual alerts and rejects abrupt EOF.

Remaining work includes full deadline propagation, domain names in TCP/UDP
server URLs, config/error aggregation and the exact uTLS ClientHello.
HTTP/2 reuse also means an accepted connection can outlive outbound removal.


Cache/merge coverage (increment 18): `testdata/xray_merge.json` stores 512
outcomes from the actual private Go `merge`, including missing/empty/negative
records, both family flags, expired TTL, and extra errors. Rust compares IP order,
signed TTL, full error text (including package prefixes), and RCode extraction.
The overlay also runs the actual Go `queryIP`, cache/pubsub and cleanup paths for
positive/negative hits, stale refresh, and publishing a valid cached counterpart.

Runtime caches now belong to each nameserver and retain raw A/AAAA responses,
including negative answers. Normal queries merge cached families, age TTL,
coalesce concurrent fetches by FQDN plus family flags even with caching disabled,
and return stale results at TTL 1 while refreshing in the background. Virtual
clock tests cover finite/infinite stale policy, cleanup and cancellation; a
loopback UDP test builds JSON config through `Instance` to check per-server
`disableCache` overrides and preferred-server/expectIPs ordering. The shared
pubsub helper accepts typed records and uses independent 16-entry subscriber
buffers that drop incoming events when full, matching the Go buffer direction.

The configured server deadline reaches the shared cache fetch, including
DoH retries. A second waiter shares the first deadline. A background refresh
of a stale entry has an independent eight-second deadline. The Go overlay
checks expiration for single and dual lookups and a waiter whose shorter
context expires before the first response. Late UDP responses, transport
limits and cancellation races still need comparison. Root DNS serial error
aggregation is covered separately below.

Serial lookup coverage (increment 20): `testdata/xray_resolution.json` adds
585 results from actual Go `mergeQueryErrors`, 768 results from `DNS.sortClients`,
2,800 results from `Client.QueryIP`, and 21 signed TTL conversions from
`IPRecord.getIPs`. The Rust comparisons include complete error text, wrapper
identity, sentinel classification, RCode extraction, selected server order,
family flags, whether the server was called, returned IP order, and TTL.
IP filter fixtures use precise address matches, avoiding assumptions about
heuristic GeoIP bucket ordering. Full geodata matcher parity is still open.
Contradictory root/server query strategies are also checked against actual Go
`DNS.New` and rejected by the Rust runtime config builder.

The serial runtime now retains error causes, ignores missing-record errors when
combining server failures, preserves homogeneous RCodes through wrappers, and
keeps heterogeneous multi-errors opaque to RCode extraction. It selects matched
servers before fallbacks, honors `finalQuery`, uses the first server if no
candidate survives selection, and prioritizes system resolver local-domain
rules. Root and server family strategies intersect. Expected/unexpected IP
filters run in Go's hard-filter/soft-preference order. Set `*` inside
`expectedIPs` (alias `expectIPs`) or `unexpectedIPs` for a preference.
The JSON loader ignores `actPrior` and `actUnprior` as in Go. The flags
remain available in the internal configuration. Empty
domain and no-enabled-family/static-host-mismatch errors use the corresponding
DNS errors. TTL tests capture the checked Go/amd64 conversion at signed-32-bit
limits and fractional expiry; this is not cross-architecture verification.

A separate loopback UDP runtime test builds real `Instance` configurations and
checks policy order, RCode preservation, final-query termination, fallback, and
contradictory strategy rejection. The independent Go TCP/UDP/HTTP2 peer remains
part of the opt-in DNS suite. Lua script execution, caller cancellation,
late responses and the other gaps described above still require work.
Proxy DNS outbound response/framing has separate coverage in
[the proxy interop tests](../dns-proxy/README.md); root DNS tests do not establish
that protocol's parity.


Run `python3 -B testing/interop/dns/ip_filters.py --go /path/to/go-core --rust /path/to/xray`
with binaries built from the two checkouts. Each core receives DNS over TCP
through a loopback Dokodemo inbound and a DNS outbound. A local UDP server
supplies two A records. The probe compares answer multiplicity and TTL for
19 cases including priority between servers, GeoSite attributes and inverted
GeoIP, and checks seven invalid configurations. It uses synthetic local
assets. DNS answer order within a hash map is unspecified.

Eight additional parallel cases hold replies until every expected upstream
has received a query. They exercise races, adjacent policy boundaries,
normalization, legacy IP fields, queued successes and a silent first group.
The peers are loopback UDP sockets. The client checks the selected IP and TTL.

Ten static-host cases check answers without querying the upstream, including
TTL 10, empty replies, NXDOMAIN, overlapping rules, domain aliases, a GeoSite
entry, regex matching, duplicate addresses and family filtering. An invalid
RCode adds one rejection case for eight invalid configurations overall.

Four additional cases test A and AAAA for root and server `UseSystem`.
The probe checks local route availability and expects no upstream datagram
when the requested family is unavailable.

`python3 -B testing/interop/dns/generate.py --check` also runs the primary
Go builder via `testdata/config.go`. The 23 cases in `testdata/config.json`
include 12 deterministic protobuf messages and 11 configuration errors.
`primary_dns_builder_and_runtime_wire` compares Rust output byte for byte
and passes decoded Go messages to the runtime. Script execution and invalid
host RCodes are rejected at the runtime stage.

### Cleartext HTTP/2

Run `python3 -B testing/interop/dns/h2c.py --go /path/to/go-core --rust /path/to/xray`
with Python h2 installed. The same loopback peer checks six sessions per core
across local and routed modes with no ECS, IPv4 ECS and IPv6 ECS. Each session
uses one cleartext connection for A, AAAA, HTTP 503 and a successful AAAA.
The routed endpoint is a bound port without a listener. Only a matching rule
for the tag, protocol, network and port redirects the request to the peer.
In local mode the same rule drops any dispatched traffic. The peer checks the
HTTPS pseudo-header, authority, path, message ID, EDNS options and padding,
fragmented replies, TTL and EOF. Six malformed URLs must fail at startup.
The Go peer and Rust recorder separately check dual-family queries, metadata,
connection reuse and dispatcher release. The pending-stream unit test checks
cancellation before response headers and rejects a new query after shutdown.

### HTTP/2 lifecycle

Run the following loopback check against the two executables. Omit
`--timers` to skip the five-minute wall-clock checks.

```sh
python3 -Bu testing/interop/dns/h2c_lifecycle.py --go /path/to/go-core --rust /path/to/xray --timers
```

The peer runs nine scenarios each for local and routed H2C. They cover
GOAWAY with and without a processed stream, nonzero GOAWAY errors on an
initial or later stream, one or two REFUSED_STREAM resets, CANCEL, a reset
after response headers and expiration during backoff. Retried POSTs must
retain their original headers and bodies. The deadline test uses 450 ms
and inspects the next question after 1.25 seconds. A stray A retry would
occupy the stream reserved for AAAA.

The timer cases observe local H2C with a silent peer and a peer acknowledging
PING. They check PING intervals of 45 seconds and connection closure around
60 and 300 seconds respectively. The tests do not establish TLS certificate
verification, Chrome ClientHello equivalence or all concurrent GOAWAY races.

### Cache cleanup and stale refresh

Run `python3 -B testing/interop/dns/cache_flow.py --go /path/to/go-core --rust /path/to/xray`
for eight loopback sessions per binary. Each uses a one-second A answer,
an immediate hit and a lookup after expiration. Local and routed sessions
cover disabled stale serving and stale windows of zero, one and 30 seconds.
For a usable stale answer the peer waits longer than the configured 750 ms
query deadline. Three hits must share one refresh and the next AAAA request
must use stream 5. The new A answer must replace the old address.

The Go overlay in `testdata/generate_test.go` exercises actual private cache
functions. Run `python3 -B testing/interop/dns/generate.py --check`. Six peak
and retained-size pairs check the 512-entry empty rebuild threshold and
strict reductions greater than both 10,240 entries and 65 percent of peak.
The overlay also updates an entry between cleanup passes and checks lookup,
publication and merge during migration. Rust exercises the same boundaries,
two migration batches and the periodic timer with a virtual clock. No
wall-clock stress test of memory consumption or scheduler fairness is implied.

## H2C through Freedom RAW TLS

Run `python3 -Bu testing/interop/dns/freedom_tls.py --go "$XRAY_GO_BIN" --rust "$XRAY_RS_BIN"`
with Python h2 and cryptography installed. A local TLS peer receives routed
H2C via Freedom redirect. Five positive cases check session SNI, suffix
expansion, fixed SNI, a fallback verification name and a leaf pin. Each
session carries two DNS POSTs on the same HTTP/2 connection. A wrong name
must trigger five TLS alerts. Negotiating HTTP/1.1 instead of the requested
h2 must close each of five connections before any HTTP/2 data is written.

## Local DNS over QUIC

Use a fresh temporary directory outside the projects. Build the normal Go and
Rust executables from the primary checkout and the working tree. Set XRAY_GO_BIN
and XRAY_RS_BIN to those binaries. Install Python h2 and cryptography, and cache
the locked Rust dependencies for offline builds. The tests use both loopback
address families. Run the commands below from the Rust project root.

```sh
work=$(mktemp -d)
python3 -B testing/interop/dns/doq_build.py "$work/interop"
python3 -Bu testing/interop/dns/doq.py "$work/interop" --go "$XRAY_GO_BIN" --rust "$XRAY_RS_BIN"
python3 -Bu testing/interop/dns/doq_mtbox.py "$work/interop" --target "$work/mt-target"
```

The two normal binaries check startup and reject the generated CA even when
SSL_CERT_FILE points to it. To exercise successful requests without changing
production trust settings, the build script uses a Go overlay and a temporary
Rust source copy. Only the DoQ trust store changes. The independent quic-go
peer reads through FIN before reporting exact request bytes and stream IDs.
The matrix checks A and AAAA, EDNS client subnet, SNI, ALPN, rejection,
handshake retry, caching, reconnection, invalid frames and a stalled stream.

The last command builds a separate driver against MT-Box's xray-transport
library using its own patched dependencies and a local root. It provides
raw DNS questions to the public exchange function and checks the same peer's
observations, including a network change. This tests the transport layer only.
MT-Box offers doq alone and rejects bytes following a complete response.
The official Xray client offers http/1.1, h2 and doq and consumes the declared
message without checking for trailing bytes. The Rust port follows Xray here.
Remove the temporary build directory after all processes have exited.

## System resolver and socket controllers

From the Rust project root, use a private work directory and the official checkout.

```sh
work=$(mktemp -d)
root=$PWD
(cd /root/Xray-core && go build -mod=readonly -o "$work/localdns" "$root/testing/interop/dns/localdns.go")
XRAY_LOCALDNS_GO="$work/localdns" cargo test --locked --lib -- --ignored --test-threads=1 localdns_matches_official controlled_dns_over_loopback
python3 -B testing/interop/dns/localdns_mtbox.py "$work/localdns" --target "$work/mt"
```

The Rust tests compare ordered results from LookupIP and QueryIP for 80 cases,
then query the Go DNS peer on IPv4 and IPv6 over UDP and TCP after truncation.
The optional MT-Box comparison checks address sets and destination port, reports
order differences and does not assume that the client exposes TTLs. Remove the
private directory once the commands finish.

## DNS scripts

Use the official checkout for the independent feature driver. Build the MT-Box
parser separately with the toolchain and lockfile selected by its workspace.

```sh
work=$(mktemp -d)
root=$PWD
(cd /root/Xray-core && go build -mod=readonly -o "$work/script" "$root/testing/interop/dns/script.go")
XRAY_SCRIPT_GO="$work/script" cargo test --locked --lib -- --ignored independent_go_dns_script
python3 -B testing/interop/dns/script_mtbox.py "$work/mt"
```

Both cores receive identical script and configuration files. The first matrix
checks four startup failures and 24 lookups, including one six-second timeout,
state reuse and replacement, family masks, TTL validation, and static hosts.
Errors are compared by category. The second matrix uses two fresh UDP servers
per core, checks all four questions and compares three answers and TTLs.
The development client probe checks parser diagnostics only. It never sends
traffic to the example address. Remove the work directory when the tests exit.
