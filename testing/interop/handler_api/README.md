# Xray Handler API interop

The Rust API uses HTTP/2 gRPC framing and Xray-core's HandlerService schema.
Runtime methods include `ListInbounds`, `ListOutbounds`, `RemoveInbound`,
`RemoveOutbound`, `AddInbound`, and `AddOutbound`. The Add builders currently
cover HTTP, SOCKS, SSH, ordinary Shadowsocks and Trojan over raw TCP in both
directions, plus Freedom outbound. Increment 204 adds the websocket and
httpupgrade transports, REALITY security (RAW/XHTTP/gRPC, matching Go),
full splithttp fields including downloadSettings, and hysteria/masque hub
inbound/outbound. They return explicit errors for settings that are not yet implemented. Both the `xray.app.proxyman.command` and
`v2ray.core.app.proxyman.command` service names are accepted. `AlterInbound`
(AddUserOperation/RemoveUserOperation), `GetInboundUsers`, and
`GetInboundUsersCount` use the live ordinary Shadowsocks and Trojan registries.
Unsupported protocol handlers reject user operations rather than modifying a
separate metadata list. `AlterOutbound` remains UNIMPLEMENTED. Add and remove
handler operations use the live managers.

SSH and SlowDNS extensions follow Xray's API model, not rust_proxy's API.
SlowDNS now uses `xray.transport.internet.slowdns.Config` inside the canonical
`StreamConfig.transport_settings` envelope. AddInbound supports SlowDNS for
the stream handlers already covered by its protobuf builder (HTTP/SOCKS/SSH/
ordinary Shadowsocks/Trojan). AddOutbound supports HTTP, SOCKS, SSH, ordinary Shadowsocks and Trojan over
this carrier. The stored SenderConfig/ReceiverConfig retain the original
TypedMessage bytes for List calls. These extension messages are not provided
by the primary Go Xray runtime.

The extension schema is copied from the currently available secondary Go
snapshot; this does not attribute those additions to the user's original Go
version. The same field numbers are retained. UDP resolver mode is supported;
non-UDP/uTLS, explicit incoming byte-budget overrides, different smux send
buffers, SlowDNS socket/security/address/mask options and dialerProxy are
rejected. Server defaults still use the existing Rust limits (64 sessions /
256 streams), not secondary Go's dynamic RAM defaults. Some schema options
remain unsupported, rather than being silently discarded. Existing JSON
SlowDNS settings have a protobuf builder; wiring the full JSON detour builders
and all transports/protocols into API CLI Add commands remains work.

```sh
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-slowdns-go-client /root/proyek/xray-rs/testing/interop/handler_api/extensions_client.go)
XRAY_EXTENSION_API_CLIENT=/tmp/xray-rs-api-slowdns-go-client \
  CARGO_TARGET_DIR=/tmp/xray-rs-api-slowdns-target \
  CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --offline --locked --lib official_go_handler_api_adds_ssh_shadowsocks_trojan_over_slowdns -- --ignored --nocapture
```

The official generated Go HandlerService client constructs Add requests using
primary Xray envelope types; protoc descriptors and Go dynamicpb encode the
SSH/SlowDNS extension payloads independently of the Rust types. It checks a
wrong extension type is rejected without registering a handler, adds and lists
SSH, ordinary Shadowsocks, Trojan and SOCKS configurations over SlowDNS,
waits while Rust sends two
concurrent 65,537-byte TCP echoes through each added outbound/inbound, then
removes both through gRPC. Rust checks the UDP listener is released immediately.
The proxy peers in this test are Rust; this proves independent API/wire
interoperability and real routing, not independent SSH/SlowDNS protocol parity.
Separate rust_proxy/MT-Box/Go carrier tests remain required for that claim.
UDPGW management is configured at startup and does not require its own RPCs
or HandlerService Add/Remove support. SSH outbound gateway options remain
part of the SSH configuration; UDPGW wire interoperability remains in scope.

Run the Trojan probe against the primary Go and Rust executables.

```sh
XRAY_GO_BIN=/path/to/go-core XRAY_RS_BIN=/path/to/xray-rs python3 -B testing/interop/handler_api/trojan.py
```

Each CLI manages the opposite core. The probe adds the inbound and outbound,
checks the named account count, email lookup and TypedMessage types, then
removes the account while the connection carries traffic. Finally it removes
the handlers and checks the lists. This probe uses raw TCP.

Trojan fallback configuration, API TypedMessage serialization, and relay
behavior are covered by a separate probe. Run it with XRAY_GO_BIN and
XRAY_RS_BIN pointing at the primary Go and Rust executables. It checks startup
JSON and API Add/List, TCP, UDP and Unix backends, initial bytes, TLS SNI/ALPN/
path selection, and PROXY v1/v2 headers in both directions.

Enable the listener through the normal JSON config:

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:10085",
    "services": ["HandlerService"]
  },
  "outbounds": [{"tag": "direct", "protocol": "freedom"}]
}
```

The API listener starts with `Instance::start` and stops with instance shutdown.
Embedding callers can use `Instance::start_handler_api(address)` and retain the
returned `HandlerApi` guard. Port 0 is supported; `local_addr` (or
`Instance::handler_api_addr` for JSON configuration) exposes the actual port.

The transport currently accepts uncompressed unary messages up to 4 MiB. It
returns explicit gRPC errors for malformed/truncated frames, unsupported
compression, unknown methods and oversized messages, and uses HTTP/2 flow
control for larger responses. Routed Commander outbound listeners, reflection,
other API services, per-call deadline handling, complete protobuf builders and
user operations for other protocols remain work to complete. RoutingService
may be enabled independently or with HandlerService; its current runtime RPCs
include AddRule, ListRule and RemoveRule. Both canonical and v2ray compatibility paths expose the same
configured rule order and labels. Balancer rules return an empty outbound tag
as in the primary core. Removal matches ruleTag, rejects an empty label and
succeeds when no matching label exists. It updates the router used by the
dispatcher; already selected connections retain their chosen outbound. Other
RoutingService RPCs are still UNIMPLEMENTED. AddRule decodes the canonical
xray.app.router.Config TypedMessage and publishes a validated append or replace
batch. The independent probe and current unsupported condition/balancer gaps
are documented in ../routing_api/README.md. CLI adrules/sib remain work.
The routing command messages are generated from the primary schema with
testing/parity/protobuf; having their wire types does not implement the methods.
Full handler settings in list responses
are available only when the handler exposes stored protobuf settings.

Run the independent Go client regression against an Xray-core checkout:

```sh
cargo test --locked --lib independent_xray_go_client -- --ignored --nocapture
```

The ignored test is opt-in because it requires Go and `/root/Xray-core`. It was
run successfully against baseline commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.
It starts a configured HTTP inbound, calls the official generated Go client,
checks the compatibility alias and error codes, removes runtime inbound/outbound
handlers and verifies that the inbound port is closed. Normal transport tests
run without Go and additionally check fragmented envelopes and a list response
larger than the initial HTTP/2 flow control window.

The Go client can also run manually from the Xray-core checkout, against a test
instance containing inbound `http` and outbound `direct`. It **removes both**:

```sh
go run /root/proyek/xray-rs/testing/interop/handler_api/client.go 127.0.0.1:10085
```

A separate Rust service test adds protobuf Shadowsocks inbound/outbound handlers,
relays real TCP traffic through the instance dispatcher, lists stored settings,
and removes the listening port. This does not extend the official Go client
test above to successful Add calls.

## Shadowsocks user RPC parity

Baseline: `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`,
`app/proxyman/command/command.go`, `common/protocol/user.go`, and
`proxy/shadowsocks/{validator,config,server}.go`.

```sh
GOCACHE=/tmp/xray-rs-go-build python3 testing/interop/handler_api/generate_users.py --check
cargo test --locked --lib app::proxyman::command::user_test::
GOCACHE=/tmp/xray-rs-go-build cargo test --locked --lib official_go_user_client_over_stdio -- --ignored
```

Use any writable Go cache. The generator overlays a test into the original Go
command package and invokes its actual private handlerServer methods with the
real Shadowsocks server/validator. The 35 sequential cases compare successful
protobuf responses byte-for-byte, including four ciphers, duplicate email order,
Unicode case folding, swap-remove, canonical accounts (ivCheck omitted), empty
password at the protobuf layer, and count independent of the request email.
Negative cases compare rejection, not exact error strings. For a missing email,
Go marshals its repeated nil user as one empty User (`0a00`); Rust preserves that
wire behavior. The overlay leaves the baseline tree unchanged.

The independent `users_client.go` uses the official generated Go gRPC client.
Its HTTP/2 connection runs over stdio into the same Rust `serve` function used
by the TCP listener. It checks Add/Remove/Get/count, canonical account metadata,
missing users, error status, and the compatibility service alias without OS
sockets. This verifies real protobuf/gRPC interoperability, not TCP listener
availability or per-call deadlines.

Rust service tests traverse dynamic StoredInbound/sniffing/ListeningGroup wrappers
and the static JSON sniffing/ListeningInbound wrappers. A removed user cannot
complete a new AEAD handshake; a stream authenticated before removal still
receives data. ListInbounds retains creation settings, following the baseline's
stored config, while user RPCs expose the current registry.

Ordinary Shadowsocks and Trojan servers built from protobuf/JSON supply the
UserManager capability. VLESS and VMess user managers remain unwired.
Generic typed-message registry error distinctions, panic paths for incompatible
registered account types, exact error wrappers and all concurrent mutation races
remain unaudited; rejection tests do not establish equivalence for those cases.

The SOCKS outbound HandlerService probe uses the primary Go CLI and Rust CLI
against the opposite core. It checks Add/List/Remove, Xray SOCKS account
TypedMessages, flat and nested account levels/emails, and routed TCP exchanges
in both directions:

```sh
XRAY_GO_BIN=/path/to/go-core XRAY_RS_BIN=/path/to/xray-rs python3 -B testing/interop/handler_api/socks_outbound.py
```

The same outbound probe checks configured level-7 handshake timeouts for JSON
startup and dynamic HandlerService Add in both cores.

Run the TLS detour matrix with OpenSSL and ssh-keygen installed.

```sh
XRAY_GO_BIN=/path/to/go-core XRAY_RS_BIN=/path/to/xray-rs python3 -B testing/interop/handler_api/tls.py
```

The opposing CLI adds, lists and removes handlers. SOCKS, HTTP, Trojan and
ordinary Shadowsocks relay traffic in both core directions using inline PEM
and file-backed certificates. SSH uses Rust on both sides. The SOCKS tests
also probe ALPN and negotiated versions with Python's TLS client, require
rejection of the wrong peer name and compare native TLS and HelloGolang
version handling. The Trojan fallback script also exercises dynamic TLS.

## TLS system roots

Set XRAY_GO_BIN, XRAY_RS_BIN and XRAY_MT_BOX_BIN to the primary Go, xray-rs
and MT-Box executables. Run `python3 -Bu testing/interop/handler_api/system_ca.py`
with OpenSSL on PATH. The test creates a private loopback CA and verifies
five cases per direction at startup and via AddOutbound, ListOutbounds and
RemoveOutbound. They cover default trust, useSystemCA, name mismatch,
disableSystemRoot precedence and explicit trust. Both CLIs read each RPC
configuration. A successful relay must exchange data both ways. Rejections
must close the SOCKS connection without reaching the destination.

Two startup cases also compare allowInsecure false and true. MT-Box connects
to each server and xray-rs connects to Go. On rejection MT-Box replies with
SOCKS status 1 while both Xray implementations acknowledge before EOF.

## TLS pins and alternative names

With the same executable variables, OpenSSL and Python cryptography, run
`python3 -Bu testing/interop/handler_api/tls_pin.py`. Each SOCKS direction
checks 12 configurations twice, via startup and live HandlerService, for
TLS 1.2 with a leaf only and TLS 1.3 with the issuer also presented. Both
CLIs must list the DER digests as byte arrays and preserve the alternative
names. MT-Box drives eight startup cases per version against xray-rs.

The TLS 1.3 authority matrix reissues the same CA with five sets of dates
and key usage constraints, checking CA-only and simultaneous leaf pins.
The Freedom RPC checks connect both clients to Python TLS, inspect SNI,
exchange data over HTTP/1.1 ALPN and count five alerts on rejection. A
SOCKS close can be EOF or a reset when the request payload is still queued.

## Inbound lifecycle

From the xray-rs root, set XRAY_GO_BIN and XRAY_RS_BIN to the two built
executables. Run the production manager probe and loopback matrix on Linux.

```sh
probe="$PWD/testing/interop/handler_api/inbound_manager.go"
(cd /root/Xray-core && go run -mod=readonly "$probe")
python3 -Bu testing/interop/handler_api/listener_lifecycle.py
```

The probe exercises ordering, cleanup and error reporting in the upstream
manager. Each executable then controls its peer over HandlerService on IPv4
and IPv6 loopback. The 24 scenarios combine startup and RPC registration
with single, shared and grouped listeners. They check established CONNECT
streams after removal, sibling survival, failed second binds, exact Linux
RPC diagnostics, release and reuse. The group includes repeated ports and
an inclusive range. The untagged startup entry with numeric zero owns no
worker and must precede the tagged entry in the list.


Builder websocket/REALITY probe (increment 204): the official Go gRPC
client (`ws_reality_client.go`, built inside an Xray-core checkout) adds
trojan inbound+outbound over websocket or REALITY to the Rust server;
`ws_reality.py` then moves 17,000-byte echoes both directions between
the Go and Rust cores. REALITY needs a reachable TLS dest, so the probe
starts a local TLS dest server.

```sh
(cd /root/Xray-core && go build -o /tmp/ws-reality-client \
  /root/proyek/xray-rs/testing/interop/handler_api/ws_reality_client.go)
XRAY_GO_BIN=/path/to/go-core XRAY_RS_BIN=/path/to/xray-rs \
  WS_REALITY_CLIENT=/tmp/ws-reality-client \
  python3 -B testing/interop/handler_api/ws_reality.py
```
