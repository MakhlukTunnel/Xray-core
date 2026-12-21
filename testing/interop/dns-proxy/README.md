# DNS outbound response and transport interop

Baseline: `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`, principally `proxy/dns/dns.go`,
`proxy/dns/dns_test.go`, `common/protocol/dns/io.go`, and `common/signal/timer.go`.
The four required reference repositories and feature exclusions remain defined
in [REFERENCE_BASELINES.md](../../../md/REFERENCE_BASELINES.md).

```sh
python3 testing/interop/dns-proxy/generate.py --check
python3 testing/interop/dns-proxy/generate_config.py --check
cargo test --locked --lib proxy::dns:: -- --include-ignored
```

The generator overlays a test into the original Go package without writing the
reference tree. It runs the actual private `parseQuery`, `handleIPQuery`,
`rejectNonIPQuery`, and public TCPReader/TCPWriter, then runs the original
`TestUDPDNSTunnel` and `TestTCPDNSTunnel`. The resulting fixture has 54 query
parser cases, 290 IP responses, 60 reject responses, and 22 TCP frame sequences,
plus a TCP writer sample. Rust compares response bytes, silent drops, connection
termination on oversized replies, TTL, and frame errors. Inputs include malformed
later sections, non-IN questions, invalid UTF-8 labels, compression loops,
zero TTL, mapped IPv4/IPv6, wrapped RCodes, opaque multi-errors, and RCodes that
set upper header bits. Those upper bits are preserved because the checked Go
builder ORs the complete RCode into the header; they are not normalized to a
four-bit value in the Rust port.

The runtime tests exercise the actual TCP and packet connectors. AAAA queries
resolve on a cold cache; both families request FakeDNS, preserve the resolver's
TTL, and distinguish empty answers, RCodes and failures that produce no reply.
TCP queries run concurrently and serialize responses through one writer.
Partial input frames survive responses to other outstanding queries. The tests
cover 32 pipelined queries, zero-length frames, the 8 KiB frame limit, partial
EOF, connection close/shutdown during pending lookups, oversized response
termination, and periodic inactivity checks.

`peer.go` supplies an independent Go UDP upstream and drives real TCP/UDP
frontends with miekg/dns. The opt-in Rust test builds an `Instance` with DNS as
the default outbound and a remote UDP nameserver. The nameserver's own traffic
therefore passes through the dispatcher and DNS outbound, which must recognize
its own tag and forward it to the upstream. The peer checks ten requests:
cold AAAA, A, empty AAAA, NXDOMAIN and default non-IP rejection over both source
networks, including normalized response flags/class and TTL. The TCP/UDP
frontends are small test adapters; this does not claim production UDP inbound
listener parity. Separate own-link tests check unparsed payload forwarding,
lazy TCP dial, empty-frame handling, shutdown and absence of a resolver cycle.

The second generator runs the real JSON builder and private Handler.applyRules
with a read-only overlay: 84 configurations compare acceptance and successful
protobuf bytes, and 46 handler configurations supply 3,375 rule results. Parser
error strings are retained as diagnostic evidence; Rust currently asserts
rejection, not byte-identical error text. Temporary paths in Go missing-asset
errors are normalized for reproducibility. The UINT32_MAX numeric qType is not
executed: the Go builder's inclusive uint32 loop wraps on that endpoint.
Original upstream DNS configuration tests, rules and UDP-to-TCP tunnel tests
also execute. The rule cases deliberately include the restricted AC substring
alphabet: non-LDH bytes share a class in the Linux baseline. Rust uses the
ported substring MatchAny path rather than ordinary string search.

The runtime builder now applies rules, first-match action selection, custom
domains/qTypes/rcode, rewrite network/address/port, alias precedence, and legacy
nonIPQuery/blockTypes. The selected userLevel reads configured connIdle through
the policy manager. Both directions of network conversion are exercised for
all four TCP/UDP source/destination pairs, including lazy connection creation,
opaque Direct payloads, two requests on one upstream and reverse reply order.
Hijack only resolves A/AAAA, while non-IP Hijack uses the configured return code.
Own-link forwarding bypasses rules and does not retain the root resolver.

Response buffering now uses the shared byte-policy pipe; see
[pipe parity](../pipe/README.md) for the 5,320-operation Go differential fixtures,
zero-limit admission rule, blocked writers and shutdown checks.

The TCP connector now uses CNC pipes directly, without the extra duplex stage.
Its process supervisor observes upstream response termination separately from
the response data pipe. EOF drains the last queued reply and ends the request
loop; framing errors interrupt output before cancelling outstanding lookups.
The two `upstream_tcp_*` runtime tests use an injected in-memory byte stream,
retain production DNS framing, and require no OS sockets. `with_dialer` supplies
an outbound connector for Direct/own-link; the default remains Freedom. This
does not yet propagate the complete caller context or select a dispatcher dialer.

The overlay also runs `TestXrayRustDNSUpstreamTermination` against the actual
Go Handler.Process, task.Run, activity timer and lazy outboundConn. A controlled
connection supplies EOF, partial prefix/body and oversize frames while client
input stays open. It verifies process completion and upstream close. Go can
select cancellation or the response error; this test does not claim exact error
selection or full goroutine lifecycle equivalence.

In a sandbox that blocks sockets, run the narrower checks explicitly:

```sh
GOCACHE=/tmp/xray-rs-go-build python3 testing/interop/dns-proxy/generate.py --check --without-network
cargo test --locked --lib proxy::dns::runtime_test::upstream_tcp_
```

Use a writable Go build cache; the path above is an example. `--without-network`
prints which two upstream tunnel tests it skips. It still compares the canonical
fixtures and runs all four in-memory Go termination cases. It does not establish
TCP/UDP network interoperability for the current revision.

Remaining work includes full incoming buffer-policy propagation, complete process
error and caller-context semantics, Unix destination support, full geodata
registry/streaming loader and platform matcher parity, and exact Go RE2 syntax
and error behavior. Custom regex matching uses Rust regex; the tested expressions
agree, which does not establish general regexp compatibility. GeoSite loading
currently decodes complete protobuf files instead of streaming the selected code.
The app/policy protobuf is still handwritten; adding its JSON build path does
not establish complete policy parity. Full DNS outbound parity is not established.
