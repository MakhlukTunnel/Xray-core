# Xray-core (Rust) 26.12.22

**XTLS/Xray-core 26.12.22, ported 1:1 to Rust — no GC, same configs, same wire behavior.**

[![CI](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml)
[![Build and Release](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/MakhlukTunnel/Xray-core)](https://github.com/MakhlukTunnel/Xray-core/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) | [Bahasa Indonesia](README.id.md)

> **Not an official XTLS project.** This is an independent Rust port,
> forked from [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs),
> tracking official [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
> 26.12.22 as the parity reference. All protocol design credit belongs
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
| Protocols | VLESS (+ XTLS Vision, ML-KEM-768 encryption), VMess, Trojan, Shadowsocks (AEAD + 2022), WireGuard, XDrive, SOCKS5, HTTP, dokodemo-door/tproxy, TUN, mixed, loopback, blackhole, freedom, DNS |
| Transports | RAW/TCP, UDP, WebSocket, HTTPUpgrade, XHTTP (H1/H2/H3), gRPC, KCP/mKCP, Hysteria2, MASQUE (CONNECT-IP), finalmask (header/custom, xdns, noise, salamander, gecko, drop, realm, udphop, sudoku, xicmp, xmc, turn), httpcustom (all stream protocols) |
| Security | TLS (uTLS fingerprints: Chrome/Firefox/Safari/Edge/Android/iOS/360/QQ + all version variants, random/randomized), REALITY (ML-DSA-65 verify, spider crawl, unix/abstract dest), ECH (client + server keys, DNS/DoH config fetch) |
| Extensions | SSH client+server (email+password, usermanage/gRPC, tcp/ws/httpupgrade/grpc/httpcustom/slowdns), SlowDNS carrier (key optional), HTTP-custom, UDPGW, dns-router, OneRing TLS |
| Core | Routing + balancers (leastping/leastload), observatory + burst observatory, DNS/FakeDNS/Lua, geodata, stats, policy, gRPC API (Handler/Stats/Routing/Observatory/Logger + reflection), metrics, protobuf config + `convert` |
| Config | Full JSON config compatibility, 313 client+server example pairs in [`examples/config-matrix/`](examples/config-matrix/) |

Three deliberate deviations from upstream, by maintainer decision:
VLESS/Trojan without TLS are accepted, `allowInsecure=true`
is accepted (CertificateVerify is still genuinely verified), and
SlowDNS defaults to no key (Noise NN, no server authentication).

## Parity status (honest)

- **Structure: 1,097/1,097 required paths (100%)** — every Go
  source/test/generated/schema file has a Rust counterpart. That
  is structure coverage, not a claim of finished behavior parity.
- **Behavior is verified against the official Go binary** in both
  directions (Rust client ↔ Go server and Go client ↔ Rust
  server) for wire protocols: REALITY, ECH, uTLS ClientHello
  shape (JA3-identical), VLESS encryption, XUDP/GlobalID, SSH
  prelude, finalmask carriers, gRPC API, config matrix
  (313 pairs / 626 JSON).
- Test suite: **1,768 passed / 1 flake (rerun green) / 90 ignored** (Linux);
  CI (format/lint + Ubuntu/Windows/macOS) is green.
- Known remaining gaps, stated openly: `tls-360` legacy ciphers
  rustls cannot negotiate, remaining logger call-site coverage,
  XDrive Drive WAL slot-ring interop, two-way interop of the new
  modules against Go v26.12.22 not yet probed.

## Download

Prebuilt binaries for 8 targets are on the
[Releases page](https://github.com/MakhlukTunnel/Xray-core/releases),
each with a `.dgst` hash file. Compatibility baselines:

- **Linux** (x86_64, arm64, armv7, riscv64): glibc 2.28 ceiling
  (Debian 10 era), built with cargo-zigbuild — runs on old distros.
- **Windows** (x86_64, arm64): static CRT, no VCRedist needed.
- **macOS**: deployment target 11.0 (arm64) / 10.13 (x86_64).

A Docker image is published to
`ghcr.io/makhluktunnel/xray-core` on release.

## Quick start

```sh
cargo build --release -j 3
./target/release/xray version
./target/release/xray run -test -c config.json
./target/release/xray run -c config.json
```

Full examples: [`examples/client.json`](examples/client.json) and
[`examples/server.json`](examples/server.json) (see
[`examples/README.md`](examples/README.md)), plus the
[config matrix](examples/config-matrix/) for every valid
protocol × transport × security combination.

Minimal client (SOCKS inbound → VLESS+REALITY outbound):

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
