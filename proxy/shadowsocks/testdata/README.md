# Xray-core Shadowsocks reference data

`xray_aead.json` was generated using the actual `MemoryAccount.Cipher` stream
and packet writers in `/root/Xray-core` at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

The four vectors cover AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and
XChaCha20-Poly1305. They use a deterministic salt, Xray's password key, an IPv4
request header, `test string`, and a payload spanning several Go buffer chunks.
The test inputs follow upstream `TestTCPRequest`, `TestUDPEncodingDecoding`,
`TestUDPDecodingWithPayloadTooShort`, and `TestAEADCipherUDP`. Additional Rust
tests exercise async fragmentation, partial frame failures and half-close.
These tests cover codec behavior, not every upstream scenario or policy.

Regenerate without changing the baseline checkout:

```sh
cd /root/Xray-core
go run /root/proyek/xray-rs/proxy/shadowsocks/testdata/generate.go > /tmp/xray_aead.json
cmp /tmp/xray_aead.json /root/proyek/xray-rs/proxy/shadowsocks/testdata/xray_aead.json
```

`peer.go` builds a real network peer using Xray's `WriteTCPRequest`,
`ReadTCPSession`, `ReadTCPResponse`, `WriteTCPResponse`, `EncodeUDPPacket`, and
`DecodeUDPPacket`. The opt-in tests check Rust client → Go server, Go client →
Rust server, Rust UDP client → Go UDP peer for all four ciphers, and a Go UDP
client → configured Rust UDP inbound relay. The UDP runtime test starts both Go
and Rust servers, alternates two destinations on one client socket, and checks
that both reuse one outbound socket and retain the first destination's route.
It also checks Rust's `send_to`/`recv_from` against both servers. The Go test
configuration explicitly allows loopback in Freedom's firewall; Rust does not
yet implement that firewall or the upstream default private-address block.
This is a UDP ray scenario, not evidence of firewall parity:

```sh
cargo test --locked --lib proxy::shadowsocks::
cargo test --locked --lib independent_go_peer_accepts_rust -- --ignored --nocapture
cargo test --locked --lib independent_go_peer_sends_udp_to_configured_rust_inbound -- --ignored --nocapture
```

`xray_config.json` contains 35 actual Go JSON-builder results (protobuf bytes or
errors). `xray_registry.json` records 25 actions against Go's real Validator,
including duplicates, removal ordering, missing users and Unicode email matching.
Regenerate these without redirecting stdout, because Go may emit config warnings:

```sh
cd /root/Xray-core
go run /root/proyek/xray-rs/proxy/shadowsocks/testdata/config.go /tmp/xray_config.json
cmp /tmp/xray_config.json /root/proyek/xray-rs/proxy/shadowsocks/testdata/xray_config.json
go run /root/proyek/xray-rs/proxy/shadowsocks/testdata/registry.go /tmp/xray_registry.json
cmp /tmp/xray_registry.json /root/proyek/xray-rs/proxy/shadowsocks/testdata/xray_registry.json
```

The peer test now builds Rust clients through the root JSON builder; the Rust
server uses protobuf configuration with two users and checks selected email/level.
Runtime tests also check that deleting an account prevents new handshakes while
accepted streams remain usable, then re-add the password with changed metadata.
The root JSON builder and Add Handler API both wire the regular protocol.

Remaining work includes the full upstream UDP dispatcher semantics (including
all policy/statistics, lifecycle and anti-probing behavior), Freedom firewall,
all stream transports, and the complete upstream scenario
matrix. Shadowsocks 2022 is intentionally excluded. These tests do not prove
complete protocol parity.
