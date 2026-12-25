<div align="center">

# Xray-core (Rust)

### XTLS/Xray-core 26.12.22, ported 1:1 to Rust

**No GC. Same configs. Same wire behavior. One static binary.**

[![CI](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml)
[![Build and Release](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml)
[![Docker](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/docker.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/docker.yml)
[![Release](https://img.shields.io/github/v/release/MakhlukTunnel/Xray-core)](https://github.com/MakhlukTunnel/Xray-core/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) · [Bahasa Indonesia](README.id.md) ·
[Releases](https://github.com/MakhlukTunnel/Xray-core/releases) ·
[Config matrix](examples/config-matrix/) ·
[Examples](examples/)

</div>

> [!IMPORTANT]
> **Not an official XTLS project.** This is an independent Rust port,
> forked from [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs),
> tracking official [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
> **26.12.22** as the parity reference. All protocol design credit
> belongs to the XTLS project and the original xray-rs author.

## Why

Xray-core in Go is the reference anti-censorship platform. This port
keeps its package/file structure, control flow, config format, and
wire protocols — and reimplements them in safe Rust:

- **Predictable memory**, no garbage-collector pauses
- **A single static binary**, client and server in one executable
- **`#![forbid(unsafe_code)]`** in the core crate
- **Drop-in configs** — your existing Xray JSON just works
- **Verified against the official Go binary**, in both directions

## Highlights

| | |
|---|---|
| 🧬 **1:1 parity target** | 1,097/1,097 required paths; behavior probed against Go v26.12.22 |
| 🔐 **Modern security** | REALITY + ML-DSA-65, ECH client/server, uTLS fingerprints (JA3-identical), VLESS ML-KEM-768 encryption |
| 🧩 **Everything in core** | Shadowsocks 2022, WireGuard, XDrive, finalmask Sudoku/XICMP/XMC/TURN |
| 🚀 **Extensions** | SSH, SlowDNS, HTTP Custom for every stream protocol, OneRing TLS |
| 🎯 **Accurate client IP** | PROXY protocol on global listen, `x-forwarded-for` behind localhost proxy |
| 📚 **312 example pairs** | Complete protocol × transport × security [config matrix](examples/config-matrix/) (624 JSON) |

## Features

| Area | Supported |
|---|---|
| **Protocols** | VLESS (+ XTLS Vision, ML-KEM-768 encryption), VMess, Trojan, Shadowsocks (AEAD + 2022), WireGuard, XDrive, SOCKS5, HTTP, dokodemo-door/tproxy, TUN, mixed, loopback, blackhole, freedom, DNS |
| **Transports** | RAW/TCP, UDP, WebSocket, HTTPUpgrade, XHTTP (H1/H2/H3), gRPC, KCP/mKCP, Hysteria2, MASQUE (CONNECT-IP), finalmask (header/custom, xdns, noise, salamander, gecko, drop, realm, udphop, sudoku, xicmp, xmc, turn), **httpcustom** (all stream protocols) |
| **Security** | TLS with uTLS fingerprints (Chrome/Firefox/Safari/Edge/Android/iOS/360/QQ + all version variants, random/randomized), REALITY (ML-DSA-65 verify, spider crawl, unix/abstract dest), ECH (client + server keys, DNS/DoH config fetch) |
| **Extensions** | SSH client+server, SlowDNS carrier, HTTP Custom transport, UDPGW, dns-router, OneRing TLS |
| **Core** | Routing + balancers (leastping/leastload), observatory + burst observatory, DNS/FakeDNS/Lua, geodata, stats, policy, gRPC API (Handler/Stats/Routing/Observatory/Logger + reflection), metrics, protobuf config + `convert` |
| **Config** | Full JSON compatibility — 312 client+server example pairs in [`examples/config-matrix/`](examples/config-matrix/) |

## Extensions

Things upstream Xray does not have, built on the same config/API
concepts so they feel native:

### SSH — email + password, managed like any Xray account

A modular SSH client and server. Accounts are plain
`xray.common.protocol.User` entries — **email + password only**, no
public/private key fields — managed through the standard gRPC
usermanage API. Removing a user via gRPC **force-closes their live
connections across every protocol**, no restart needed. Email is a free-form label, never format-validated — same for
VLESS/VMess client `id`, which may be any password-like string
(hashed deterministically when not a UUID). Optional
`sshId` sets the RFC 4253 identification string. Transports:
TCP (incl. HTTP header), WebSocket, HTTPUpgrade, gRPC, HTTP Custom,
SlowDNS.

### HTTP Custom — rawRequest for every stream protocol

A generic transport: templated raw HTTP payloads
(`[split]`, `[split_delay=N]`, host/path markers, …) in front of
**any** stream protocol — VLESS, VMess, Trojan, Shadowsocks, SOCKS,
HTTP, SSH — inbound and outbound, with its own `config.proto`.

### Accurate client IP behind CDN / reverse proxy

Simple by design: a **global/public listen** gets the accurate
client address from the **PROXY protocol** header at the listener
layer (`acceptProxyProtocol`, e.g. HAProxy `send-proxy`) for every
stream protocol. Behind the **Cloudflare CDN**, `cf-connecting-ip`
is trusted **only** from a peer in Cloudflare's published ranges.
A **localhost listen** behind nginx recovers it on WS,
HTTPUpgrade, XHTTP, gRPC, and HTTP Custom from `x-forwarded-for`
— trusted **only** from a loopback peer, so direct clients
cannot spoof either header.

### SlowDNS — DNS tunnel carrier, key optional

Carries stream protocols over UDP DNS + KCP + Noise + smux.
No key configured means Noise **NN** (encrypted, no server
authentication); setting keys returns to authenticated **NK**.
Adaptive EDNS accepts small or missing EDNS and caps each response
to what the resolver advertised; downstream size probing starts at
the 512-byte budget and grows the KCP MTU only after larger
responses are proven to arrive, so mixed-EDNS provider resolvers
(e.g. XL TXT) do not stall. Throughput tuning:
`parallelPolls` (client, default 8) keeps several DNS polls
outstanding, `kcpWindow` sizes the KCP window on either side.

### OneRing TLS

`serverName: "onering:REAL:BUG"` puts `REAL` in the SNI and `BUG`
in a private TLS extension, for the generic TLS client across
TCP/WS/HTTPUpgrade/XHTTP.

> Three deliberate deviations from upstream, by maintainer
> decision: VLESS/Trojan without TLS are accepted,
> `allowInsecure=true` is accepted (CertificateVerify is still
> genuinely verified), and SlowDNS defaults to no key.

## Parity status — honestly

Structure coverage is not behavior parity, and we do not pretend
otherwise:

- **Structure: 1,097/1,097 required paths (100%)** — every Go
  source/test/generated/schema file has a Rust counterpart.
- **Behavior is verified against the official Go binary** in both
  directions (Rust client ↔ Go server, Go client ↔ Rust server):
  REALITY, ECH, uTLS ClientHello shape, VLESS encryption,
  XUDP/GlobalID, SSH, finalmask carriers, gRPC API, and the full
  config matrix.
- **Test suite: 1,768 passed / 1 flake (rerun green) / 90 ignored**
  on Linux; CI (format/lint + Ubuntu/Windows/macOS) is green.
- **Known gaps, stated openly:** `tls-360` legacy ciphers rustls
  cannot negotiate, remaining logger call-site coverage, XDrive
  Drive WAL slot-ring interop, and two-way interop of the newest
  modules against Go v26.12.22 not yet probed.

## Download

Prebuilt binaries for **8 targets** are on the
[Releases page](https://github.com/MakhlukTunnel/Xray-core/releases),
each with a `.dgst` hash file:

| Platform | Targets | Compatibility baseline |
|---|---|---|
| Linux | x86_64, arm64, armv7, riscv64 | glibc 2.28 ceiling (Debian 10 era) via cargo-zigbuild — runs on old distros |
| Windows | x86_64, arm64 | Static CRT, no VCRedist needed |
| macOS | arm64, x86_64 | Deployment target 11.0 / 10.13 |

```sh
# Docker (published to GHCR on release)
docker pull ghcr.io/makhluktunnel/xray-core:latest

# Or build from source
cargo install --git https://github.com/MakhlukTunnel/Xray-core -j 3
```

> Vendored crates under `vendor/` carry local patches, so the
> supported install paths are the release binaries, Docker, and
> `cargo install --git` (which keeps the patches) — not crates.io.

## Quick start

```sh
cargo build --release -j 3
./target/release/xray version
./target/release/xray run -test -c config.json   # validate
./target/release/xray run -c config.json         # run
```

Complete, runnable examples live in
[`examples/client.json`](examples/client.json) and
[`examples/server.json`](examples/server.json)
(see [`examples/README.md`](examples/README.md)), and the
[config matrix](examples/config-matrix/) covers every valid
protocol × transport × security combination.

<details>
<summary><b>Minimal client — SOCKS inbound → VLESS + REALITY outbound</b></summary>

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

</details>

## Support

If this project helps you, consider supporting its development:

- [Saweria](https://saweria.co/MakhlukTunnel)
- [Ko-fi](https://ko-fi.com/makhluktunnel)

## Credits

- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — upstream
  protocol design and the Go reference implementation.
- [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs)
  — the original Rust port this repository is forked from.
- Vendored crates under `vendor/` keep their upstream licenses;
  local patches are documented in [`vendor/README.md`](vendor/README.md).

## License

MIT OR Apache-2.0, same as the original xray-rs. Upstream
Xray-core is MPL-2.0; see `LICENSE-XRAY-CORE`.
