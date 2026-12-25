# WebSocket rawRequest interop

```sh
cargo test --offline --lib raw_request -- --nocapture
cargo test --offline --lib independent_go_websocket_raw_request_frames -- --ignored --nocapture
cargo test --offline --lib independent_go_websocket_inbound_handshakes -- --ignored --nocapture
cargo test --offline --lib independent_go_websocket_metadata_heartbeat_and_client_validation -- --ignored --nocapture
```

Client behavior comes from the Rust baseline's stream/websocket.rs and shared
payload_split module. Ordinary mode sends a prelude, drains its body, sends
RFC6455 GET, skips at most three extra prelude/tunnel responses, and validates
status, header tokens and accept key. Enhanced mode sends GET then PATCH+marker,
consumes the PATCH response, and starts framed traffic. The reference intentionally
hides that response from the RFC6455 validator. Both modes use an eight second
handshake timeout and inline delay markers.

The supplemental Go baseline supports enhanced WebSocket on the server through
transport/internet/websocket/prelude.go and dharak36/websocket/server.go. The
listener answers prelude requests with 301. The forked Upgrader accepts PATCH
and lazily removes the marker before reading the first frame. Its client fork
also supports custom method/opaque request target via path parsing, while its
JSON WebSocket config does not expose a rawRequest template field.

The peer imports these actual read-only baseline packages with -mod=readonly.
Eight frame cases use the real PATCH-capable Upgrader with a fixture prelude
response, covering ordinary/enhanced × plain/TLS CA verify × early data.
Sixty-four Rust-client protocol cases run Go and Rust VMess/VLESS/Trojan/Shadowsocks
WebSocket inbounds (32 per implementation); Go instances run directly: no PATCH-to-GET conversion, intermediate tunnel, or synthetic
upgrade response. The Rust config/parser, outbound integrations, lazy ?ed=64,
TLS CA verification, target connection and bidirectional payload are exercised.
Readiness parsing skips startup messages and accepts only a socket address.

The inbound differential test runs 33 wire scenarios per server and imports the actual Go ListenWS listener (including
prelude.go) and forked Upgrader. It sends the same wire scenarios to Go and Rust:
GET/PATCH/POST, mismatched configured host/path, mixed-case header token lists,
early data, camouflage counts, invalid upgrade headers, initial markers, lazy
fragmented/post-101 markers, exact 8191/8192-byte head limits, a coalesced 32 KiB
frame, invalid marker, and a four-second deadline covering multiple preludes. It also verifies text/binary
stream payloads and exactly one pong for each ping.
Go's actual Dialer also connects after a camouflage GET to both servers using
GET/PATCH/POST. No method/header rewrites or synthetic upgrade responses are used.
The Rust inbound uses the same handshake in the standalone hub and core worker.

The metadata differential uses the same Go ListenWS with heartbeat enabled and
checks ten XFF cases per server, preserving duplicate-header order and the first
hop even when it is a domain/invalid. Two empty pings must arrive periodically,
with no immediate first ping. A separate core routing matrix proves source-based
outbound selection (six connections across Go/Rust), and a configured Rust SOCKS
inbound test checks both source metadata and heartbeat JSON wiring. Seven HTTP
response fixtures run against Go and Rust clients, each with ED on/off (28
cases): status/accept/header failures, token lists, arbitrary reason phrase and
optional/unsolicited subprotocol. The fixture uses actual Go Dialer validation.

Remaining boundaries include browser headers, complete HTTP parser and frame
error/lifecycle parity (including invalid UTF-8 text), the loopback-only X-Forwarded-For policy
(deliberate deviation from the primary baseline's marker list), rawRequest protobuf/API and other protocols. Passing these cases is not proof
of full WebSocket or project parity.
