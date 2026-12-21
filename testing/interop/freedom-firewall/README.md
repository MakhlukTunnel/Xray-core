# Freedom firewall contract baseline

Read-only reference: `/root/Xray-core`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Go test overlays call the original
`conf.FreedomConfig.Build`, `freedom.buildRule`, `Handler.matchRule`, and
`getDefaultRule`. No baseline source is changed.

```sh
python3 testing/interop/freedom-firewall/generate.py --check
cargo test --offline --lib firewall_
```

The fixture contains 33 JSON configurations, including errors. Each valid config
records its canonical protobuf bytes, reply bytes, delay bounds, and ordered-rule
selection for 1,377 queries. Queries cover every boundary of the baseline's 44
private IP ranges, mapped IPv4, domain inputs, TCP/UDP/Unix/unknown networks,
ports, and inbound names. Configs cover positive/negative unions, mixed address
families, explicit allow before block/default, external GeoIP, legacy finalRules
and blockDelay, network/port formats, custom base64 replies, HTTP replies,
zero/negative delays, invalid inputs, and empty-rule precedence.

The generator creates a small canonical GeoIPList asset in its temporary asset
directory. Rust loads the identical checked-in fixture asset through an explicit
asset directory; tests do not mutate process-wide environment variables. External
GeoIP entries are matched by code; CIDRs are grouped into four unions (positive
custom, negative custom, positive GeoIP, negative GeoIP), following the baseline.
Inversion applies only to address families present in the union.

The fixture tests establish rule construction and selection. Runtime explicit
rules are now connected through JSON and the Handler API. Additional tests:

```sh
cargo test --offline --lib firewall_api_and_domain_predial
cargo test --offline --lib firewall_tcp_and_packet_blackhole
cargo test --offline --lib independent_go_freedom_firewall_live_tcp_and_udp -- --ignored --nocapture
cargo test --offline --lib independent_go_default_firewall_and_explicit_override -- --ignored --nocapture
```

The opt-in test builds the Go instance peer, starts real Go and Rust instances
with identical configuration, then checks the same TCP block reply via SOCKS,
absence of a TCP target connection, UDP uplink drop, UDP source filtering, and
continued allowed traffic on the same source ray after drops. Local tests also
cover the one-second reply hold, packet deadlines and the protobuf Handler API
with a localhost DNS precheck. Default private-IP filtering now uses the protocol
identity carried by authenticated inbounds (Shadowsocks TCP/UDP, VMess, VLESS,
Trojan and Hysteria). The default opt-in test checks Go/Rust with identical configs:
Shadowsocks TCP to an IP and localhost, and UDP to loopback, are blocked without
rules and relayed with explicit allow. SOCKS carrying the tag "shadowsocks" is
unaffected, demonstrating that tags do not determine the default rule.
The TCP comparison accepts EOF or ConnectionReset after verifying reply bytes:
Go can reset a zero-delay blocked link with pending uplink data. Exact TCP close
flags and drain cancellation remain an explicit parity gap.
The generic classifier recognizing a protocol name does not enable that protocol;
the user-requested protocol exclusions remain enforced elsewhere.

Open work includes full blackhole cancellation/drain behavior, byte-stream UDP
filters, sockopt DNS strategy/retry/rebinding, mux/reverse metadata propagation,
dialerProxy for non-Freedom protocols, logging/stats, full IPMatcher bulk APIs and
cache/performance behavior. The canonical GeoIP loader now selects one entry
before decoding its CIDRs, as in Go. Malformed
asset/error details and JSON key casing are not proven equivalent. Invalid
protobuf network indices return an error in Rust rather than reproducing a Go
array-index panic. Random delay distribution and scheduler timing are not tested
by bounds alone. The live test uses custom replies and explicit rules; it does
not establish all HTTP reply, default firewall or resolver behavior.

Default enforcement uses `SessionContext.inbound_name`, set after authentication
by each implemented inbound. Tags, sniffed protocol and caller labels do not
substitute for this identity. UDP packet connectors retain the selected default
for the source ray, applying it alongside explicit rules on packet destinations
and response sources. Legacy metadata-free sends retain the Go writer's separate
branch; byte-stream UDP still needs its own per-packet integration.

The ordinary loopback relay/auth/transport tests now supply explicit allow rules,
as the baseline requires. Default-block tests remain separate and use no allow.
Runtime MASQUE and VLESS reverse/multiplex identity propagation remain incomplete;
classifying these names in the matcher does not implement those runtime paths.

Freedom dialerProxy has a separate live comparison:

```sh
cargo test --offline --lib independent_go_dialer_proxy -- --ignored --nocapture
```

It starts Go and Rust with identical entry/exit Freedom configuration, checks
that the entry firewall is bypassed while the exit retains inbound identity and
its default/explicit rules, and checks UDP sequential-writer target pinning.
JSON and protobuf API builders support this Freedom path; Shadowsocks also supports SenderConfig, and raw Shadowsocks/SOCKS/HTTP
clients support JSON dialerProxy; additional sockopt fields remain unsupported. Direct
connector error timing, per-hop stats and Go WithoutCancel/drain behavior remain
gaps. Rust also rejects tag cycles rather than reproducing unbounded recursion.

Client transport chaining is checked with:

```sh
cargo test --offline --lib independent_go_protocol_clients -- --ignored --nocapture
```

For Shadowsocks, SOCKS and HTTP, a real Go proxy server receives requests from
both Go and Rust client instances using identical configuration. Each client
uses an invalid transport hostname redirected by the final Freedom handler to
the Go server; the requested target still reaches a local TCP endpoint and
returns bytes. Shadowsocks also carries UDP request/reply through this chain.
The matrix includes raw VMess/VLESS/Trojan and the same three protocols with
TLS, using identical configured CA files rather than allowInsecure (the primary
Go baseline rejects true). Other transports, SOCKS UDP, other protocols and
multi-server selection/races remain open. VLESS testpre with dialerProxy is
explicitly unsupported. TLS custom-root negative tests check hostname and trust;
full TLS pinning/name options remain gaps. Rust intentionally retains
allowInsecure=true at the user's request, although Go rejects it; identical-config
interop uses CA verification instead.

The client-chain test covers VLESS WebSocket, WebSocket ?ed=64 and HTTPUpgrade
with and without TLS. Increment 44 adds the same six WebSocket/early-data/
HTTPUpgrade combinations for both VMess and Trojan. The full matrix now has 27
combinations and 54 Go/Rust client instances. A local lazy-dial test verifies that a handler
added after connect is found during the first transport write/flush and receives
the original inbound identity/source and the proxy server destination. Explicit
VLESS testpre with dialerProxy remains unsupported. Chained WebSocket and
HTTPUpgrade remain incomplete for SOCKS/HTTP/SSH and other clients; rawRequest,
exact failure timing, every header combination and other ED sizes remain
unproven.


The default runtime uses the GeoIP registry shared with routing and DNS.
A supplied test asset directory uses its own registry. The multi-address
probe in [routing_api](../routing_api/README.md#geoip-bulk-matcher) and the
[DNS filter probe](../dns/ip_filters.py) both reuse `testdata/fixture.dat`.
