# Independent SlowDNS peers

The baselines remain read-only. Build outputs and source hash metadata are stored
in `target/interop/`. These tests are opt-in; ordinary library tests do not count
ignored live tests as evidence.

## Complete client carrier against Go

```sh
python3 testing/interop/slowdns/build_carrier_peer.py
XRAY_SLOWDNS_CARRIER_PEER="$PWD/target/interop/slowdns-carrier-peer" \
  cargo test --offline --lib go_listener_all_qtypes_bulk_multiplex_and_shutdown -- --ignored --nocapture
```

`carrier_peer.go` imports the additional Xray baseline's exported
`ListenSlowDNS` and supplies an echo handler. DNS handling, KCP, Noise and smux
are all the original Go implementation. No protocol code is copied or mocked.
The builder records all non-test SlowDNS Go sources' SHA-256 hashes and the Git
revision when the baseline has Git metadata. It uses `go build -mod=readonly`.

The Rust test drives all 16 QTYPEs the Go peer supports (SVCB/64 is xray-rs-only, proven rust-to-rust by `listener_svcb_qtype_bulk_echo`), three concurrent smux streams per
carrier and 224 KiB in each direction per stream, checking exact payload bytes.
It also verifies shutdown of an active stream and refusal to open new streams.
This proves UDP carrier interoperability, not the outbound proxy handshakes,
resolver DoT/DoH, recursive resolver behavior, auto-QTYPE fallback, or the Rust
server ingress.

## SSH through rust_proxy

```sh
XRAY_RUST_PROXY_BIN="$PWD/target/ref-rust-proxy/debug/rust_proxy" \
  cargo test --offline --lib slowdns_ssh_outbound_interoperates_with_rust_proxy_across_concurrent_sessions -- --ignored --nocapture
```

This optional test needs the independently built baseline binary and its normal
production license helper available in the environment. It does not replace that
helper. The test passed with the baseline's license check intact: two independent
SSH sessions, each carrying two concurrent forwarding channels, relayed four
distinct payloads through the SlowDNS/SSH inbound to a loopback echo server.
The baseline binary was built from the read-only checkout into `/tmp`; no
baseline source was changed.

## MT-Box client against rust_proxy

Build both read-only baselines into external `/tmp` targets, then run the live
baseline-pair check:

```sh
cargo build --locked --offline --manifest-path /root/proyek/rust_proxy/Cargo.toml \
  --bin rust_proxy --target-dir /tmp/xray-rust-proxy-target
cargo build --locked --offline --manifest-path /root/proyek/xray-rust/Cargo.toml \
  -p xray-cli --bin mt-box --target-dir /tmp/xray-rust-mtbox-target
XRAY_RUST_PROXY_BIN=/tmp/xray-rust-proxy-target/debug/rust_proxy \
XRAY_MT_BOX_BIN=/tmp/xray-rust-mtbox-target/debug/mt-box \
  python3 testing/interop/slowdns/mtbox_rust_proxy_interop.py
```

The runner generates temporary Noise keys, starts the production `rust_proxy`
SSH/SlowDNS listeners and an `mt-box` SOCKS ingress, then opens four concurrent
SOCKS TCP relays to a loopback echo server. It leaves license enforcement
enabled and changes neither baseline checkout. This verifies the required
reference client/server pair; it is not evidence that xray-rs itself
interoperates with the MT-Box client.

## MT-Box client against xray-rs

```sh
cargo build --offline --locked --manifest-path /root/proyek/xray-rs/Cargo.toml \
  --bin xray --target-dir /tmp/xray-rs-server-target
cargo build --offline --locked --manifest-path /root/proyek/xray-rust/Cargo.toml \
  -p xray-cli --bin mt-box --target-dir /tmp/xray-rust-mtbox-target
XRAY_RS_BIN=/tmp/xray-rs-server-target/debug/xray \
XRAY_MT_BOX_BIN=/tmp/xray-rust-mtbox-target/debug/mt-box \
  python3 testing/interop/slowdns/mtbox_xray_rs_interop.py
```

The runner generates temporary SSH and Noise keys, starts the xray-rs SSH
SlowDNS inbound and MT-Box SOCKS5 inbound, then sends four concurrent SOCKS
CONNECT streams to a loopback echo server. All returned payloads must match
exactly. This proves MT-Box client interoperability with the xray-rs SSH
SlowDNS ingress for concurrent TCP forwarding; it does not prove other Xray
protocols, carrier modes, packet loss behavior or full parity. Both executables
are built outside their checkouts, and the baseline license enforcement remains
enabled.

## Noise layer only

`build_noise_peer.py` builds the actual baseline Noise source, with only its
package declaration changed to expose private functions to `noise_peer.go`.
Its metadata records the original source hash. This smaller peer tests Noise
framing/authentication separately and is not a substitute for the full carrier.

## Go client against the Rust listener

```sh
python3 testing/interop/slowdns/build_carrier_peer.py
XRAY_SLOWDNS_CARRIER_PEER="$PWD/target/interop/slowdns-carrier-peer" \
  cargo test --offline --lib go_client_to_rust_listener_all_qtypes_and_teardown -- --ignored --nocapture
```

Client mode calls the baseline's exported `DialSlowDNS` without modifying it.
For every QTYPE it creates three independent authenticated carrier sessions,
each transferring 224 KiB in both directions through the Rust listener's echo
adapter. The test closes the listener and binds its UDP port again. It does not
prove proxy protocol authentication or configured ingress dispatch.

`server_reference.json` records hashes of the rust_proxy sources consulted for
server admission, output scheduling, KCP transport queues and client lifecycle.
The Rust server emits `AcceptedStream` instead of forwarding it to a fixed SSH
backend. A standard Mutex/HashMap replaces DashMap without adding dependencies.

## Configured proxy inbounds against Go proxy clients

```sh
python3 testing/interop/slowdns/build_carrier_peer.py
XRAY_SLOWDNS_CARRIER_PEER="$PWD/target/interop/slowdns-carrier-peer" \
  cargo test --offline --lib configured_slowdns_five_protocols_from_go_clients -- --ignored --nocapture
```

Proxy mode starts an actual Go core instance using the given JSON configuration
and calls `core.Dial`. The configured Rust ingress is exercised for SOCKS5, HTTP,
VMess (AES-128-GCM), VLESS and Trojan. Each case relays three concurrent 224 KiB
payloads in both directions. The first default outbound is blackhole; an
inboundTag routing rule must select freedom for the test to pass. A successful
echo therefore requires the configured inbound decoder and routing to work.
The Go peer does not implement SSH or the local Shadowsocks case. Local
seven-protocol tests additionally cover SSH, ordinary Shadowsocks TCP, and
wrong-account rejection for SSH/VMess/VLESS/Trojan/Shadowsocks; SOCKS/HTTP use
noauth.

Latest proxy matrix result (increment 32): SOCKS5, HTTP, VMess, VLESS and
Trojan passed. VMess uses the primary baseline's AuthID, nested KDF, header AEAD,
response-header AEAD and masked AES-128-GCM body records; the matrix remains an
opt-in test because it builds and runs an external Go baseline peer.

## Ordinary Shadowsocks over SlowDNS against Go Xray

Build both executables outside their source checkouts, then run both directions:

```sh
cd /root/proyek/Xray-core
go build -mod=readonly -o /tmp/xray-rs-slowdns-go-reference ./main
cd /root/proyek/xray-rs
cargo build --offline --locked --bin xray --target-dir /tmp/xray-rs-ss-slowdns-target
XRAY_RS_BIN=/tmp/xray-rs-ss-slowdns-target/debug/xray \
XRAY_GO_BIN=/tmp/xray-rs-slowdns-go-reference \
  python3 testing/interop/slowdns/shadowsocks_go_client_interop.py
```

The runner uses ordinary `aes-128-gcm` Shadowsocks with temporary credentials
and a SlowDNS keypair. Four concurrent TCP SOCKS CONNECT streams pass in each
direction: Go Xray client to xray-rs inbound, then xray-rs client to Go Xray
inbound. Every echoed byte must match. This proves stream/TCP interoperability;
it does not verify UDP, UOT, other Shadowsocks ciphers, resolver transports or
Shadowsocks 2022.

## xray-rs client protocols against the Go SlowDNS inbound

Build the supplemental Go Xray baseline outside its checkout and xray-rs into a
temporary target, then run the independent peer matrix:

```sh
cd /root/proyek/Xray-core
go build -mod=readonly -o /tmp/xray-rs-slowdns-five-go ./main
cd /root/proyek/xray-rs
cargo build --offline --locked --bin xray --target-dir /tmp/xray-rs-slowdns-outbound-target
XRAY_RS_BIN=/tmp/xray-rs-slowdns-outbound-target/debug/xray \
XRAY_GO_BIN=/tmp/xray-rs-slowdns-five-go \
  python3 testing/interop/slowdns/rust_clients_go_server.py
```

For each of SOCKS5, HTTP, VMess, VLESS and Trojan, the runner starts a Go Xray
inbound on SlowDNS and an xray-rs SOCKS ingress whose selected outbound uses
SlowDNS to that peer. Three concurrent TCP CONNECT relays per case return
distinct 16 KiB payloads byte-for-byte through a loopback echo server. SOCKS5
and HTTP each run no-auth, nested `servers[].users[]` credentials, and flat
`user`/`pass` credentials; the Go inbound requires the configured account in
both authenticated cases. Go settings follow its
`transport/internet/slowdns/transport_integration_test.go`; the Go checkout
stays read-only. The primary `/root/Xray-core` baseline does not provide this
SlowDNS transport, so this carrier-specific check uses the documented
supplemental fork and does not establish interoperability with primary Go on
SlowDNS. It does not cover SSH, ordinary Shadowsocks, UDP/UOT, other QTYPEs,
DoT/DoH, or remaining client options.
