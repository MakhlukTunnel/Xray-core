# Xray-core (Rust) 26.11.9

**XTLS/Xray-core 26.11.9, ported 1:1 to Rust — no GC, same configs, same wire behavior.**

[![CI](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/MakhlukTunnel/Xray-core)](https://github.com/MakhlukTunnel/Xray-core/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) | [Bahasa Indonesia](README.id.md)

> **Not an official XTLS project.** This is an independent Rust port,
> forked from [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs),
> tracking official [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
> 26.11.9 as the parity reference. All protocol design credit belongs
> to the XTLS project and the original xray-rs author.

## Why

Xray-core in Go is the reference anti-censorship platform. This port
keeps its package/file structure, control flow, config format, and
wire protocols, and reimplements them in safe Rust: predictable
memory, no garbage-collector pauses, a single static binary, and
`#![forbid(unsafe_code)]` in the core crate.

## Features

| Area | Supported |
|---|---|
| Protocols | VLESS (+ XTLS Vision, ML-KEM-768 encryption), VMess, Trojan, Shadowsocks (AEAD), SOCKS5, HTTP, dokodemo-door/tproxy, TUN, mixed, loopback, blackhole, freedom, DNS |
| Transports | RAW/TCP, UDP, WebSocket, HTTPUpgrade, XHTTP (H1/H2/H3), gRPC, KCP/mKCP, Hysteria2, MASQUE (CONNECT-IP), finalmask (header/custom, xdns, noise, salamander, gecko, drop, realm, udphop) |
| Security | TLS (uTLS fingerprints: Chrome/Firefox/Safari/Edge/Android/iOS/360/QQ + all version variants, random/randomized), REALITY (ML-DSA-65 verify, spider crawl, unix/abstract dest), ECH (client + server keys, DNS/DoH config fetch) |
| Extensions | SSH client+server (tcp / httpcustom prelude / slowdns networks), SlowDNS carrier, HTTP-custom, UDPGW, dns-router |
| Core | Routing + balancers (leastping/leastload), observatory + burst observatory, DNS/FakeDNS/Lua, geodata, stats, policy, gRPC API (Handler/Stats/Routing/Observatory/Logger + reflection), metrics, protobuf config + `convert` |
| Config | Full JSON config compatibility, 282 client+server example pairs in [`examples/config-matrix/`](examples/config-matrix/) |

Explicit exclusions (rejected with a clear error, matching the
project scope): WireGuard, Shadowsocks 2022, XDrive, and the
Sudoku/XICMP/XMC finalmask types.

Two deliberate deviations from upstream, by maintainer decision:
VLESS/Trojan without TLS are accepted, and `allowInsecure=true`
is accepted (CertificateVerify is still genuinely verified).

## Parity status (honest)

- **Structure: 1,097/1,097 required paths (100%)** — every Go
  source/test/generated/schema file has a Rust counterpart. That
  is structure coverage, not a claim of finished behavior parity.
- **Behavior is verified against the official Go binary** in both
  directions (Rust client ↔ Go server and Go client ↔ Rust
  server) for wire protocols: REALITY, ECH, uTLS ClientHello
  shape (JA3-identical), VLESS encryption, XUDP/GlobalID, SSH
  prelude, finalmask carriers, gRPC API, config matrix
  (564/564 JSON run-test, 563/564 protobuf roundtrip — the one exception is the deliberate `allowInsecure` deviation, which has no protobuf field).
- Test suite: **1,700 passed / 0 failed / 90 ignored** (Linux).
- Known remaining gaps are tracked openly in
  [`md/COMPATIBILITY_ROADMAP.md`](md/COMPATIBILITY_ROADMAP.md) and
  [`md/SYSTEM_STATUS.md`](md/SYSTEM_STATUS.md) — e.g. `tls-360`
  legacy ciphers rustls cannot negotiate, remaining logger
  call-site coverage, SSH outbound with tcp header http.

## Quick start

```sh
cargo build --release -j 1
./target/release/xray version
./target/release/xray run -test -c config.json
./target/release/xray run -c config.json
```

Minimal client (SOCKS inbound → VLESS+REALITY outbound); see the
[config matrix](examples/config-matrix/) for every valid
protocol × transport × security combination:

```json
{
  "inbounds": [{ "tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks" }],
  "outbounds": [{
    "tag": "proxy", "protocol": "vless",
    "settings": { "vnext": [{ "address": "example.com", "port": 443,
      "users": [{ "id": "00000000-0000-4000-8000-000000000001", "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
    "streamSettings": { "network": "tcp", "security": "reality",
      "realitySettings": { "serverName": "www.example.com",
        "publicKey": "<server-public-key>", "shortId": "0123456789abcdef" } }
  }]
}
```

## Credits

- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — upstream
  protocol design and the Go reference implementation.
- [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs)
  — the original Rust port this repository is forked from.
- Vendored crates under `vendor/` keep their upstream licenses;
  local patches are documented in `vendor/README.md`.

## License

MIT OR Apache-2.0, same as the original xray-rs. Upstream
Xray-core is MPL-2.0; see `LICENSE-XRAY-CORE`.
