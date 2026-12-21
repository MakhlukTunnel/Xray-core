# HTTPUpgrade rawRequest interop

Run from xray-rs:

```sh
cargo test --offline --lib raw_request -- --nocapture
cargo test --offline --lib independent_go_httpupgrade_raw_request_protocol_clients -- --ignored --nocapture
```

`raw_peer.go` imports and builds the actual read-only supplemental baseline at
`/root/proyek/Xray-core`, with `-mod=readonly`. The protocol matrix uses its
real inbound/outbound runtime: VMess/VLESS/Trojan/Shadowsocks, ordinary/enhanced rawRequest,
plain TCP/TLS with CA verification, Go/Rust clients and Go/Rust servers using identical JSON.
Each of 64 clients sends a request to an independent TCP target through SOCKS
and receives a response. Compilation and peer artifacts are temporary.

Example outbound stream settings:

```json
{
  "network": "httpupgrade",
  "httpupgradeSettings": {
    "host": "server.example",
    "path": "/tunnel",
    "rawRequest": {
      "template": "GET / HTTP/1.1[crlf]Host: front.example[crlf][crlf][split_delay=60]",
      "responseTimeoutMs": 10000
    }
  }
}
```

Raw templates may contain sensitive payloads; errors identify handshake phase
without echoing the template. Per user instruction, inline delay semantics use
the Rust client baseline: `[split]` is zero delay; `[split_delay=N]` accepts
0..2000 ms, case-insensitively. Legacy splitDelayMs and bare/alias delay tokens
are rejected. Unknown tokens remain literal. The Go matrix omits delay tokens
because the supplemental Go baseline uses different legacy timing. Rust tests
check inline timing separately with a virtual clock and bounded duplex stream.

This does not prove full wire/error/lifecycle parity or implement rawRequest
for WebSocket. Enhanced HTTPUpgrade inbound and its boundaries are documented
in increment 46 of the roadmap. Explicit Freedom allow rules permit the local
test target on both servers; Rust retains the primary baseline private-address
firewall default.
