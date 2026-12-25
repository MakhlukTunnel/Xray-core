# Xray-core (Rust) 26.12.22

**XTLS/Xray-core 26.12.22, diport 1:1 ke Rust — tanpa GC, config sama, perilaku wire sama.**

[![CI](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml)
[![Build and Release](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/MakhlukTunnel/Xray-core)](https://github.com/MakhlukTunnel/Xray-core/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#lisensi)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) | [Bahasa Indonesia](README.id.md)

> **Bukan proyek official XTLS.** Ini port Rust independen, fork
> dari [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs),
> mengikuti [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
> 26.12.22 official sebagai referensi parity. Semua kredit desain
> protokol milik proyek XTLS dan author asal xray-rs.

## Kenapa

Xray-core versi Go adalah platform anti-sensor referensi. Port ini
mempertahankan struktur package/file, alur kontrol, format config,
dan protokol wire-nya, lalu mengimplementasikannya ulang di Rust
yang aman: memori terprediksi, tanpa jeda garbage collector,
binary statis tunggal, dan `#![forbid(unsafe_code)]` di crate inti.

## Fitur

| Area | Didukung |
|---|---|
| Protokol | VLESS (+ XTLS Vision, enkripsi ML-KEM-768), VMess, Trojan, Shadowsocks (AEAD + 2022), WireGuard, XDrive, SOCKS5, HTTP, dokodemo-door/tproxy, TUN, mixed, loopback, blackhole, freedom, DNS |
| Transport | RAW/TCP, UDP, WebSocket, HTTPUpgrade, XHTTP (H1/H2/H3), gRPC, KCP/mKCP, Hysteria2, MASQUE (CONNECT-IP), finalmask (header/custom, xdns, noise, salamander, gecko, drop, realm, udphop, sudoku, xicmp, xmc, turn), httpcustom (semua protokol stream) |
| Security | TLS (fingerprint uTLS: Chrome/Firefox/Safari/Edge/Android/iOS/360/QQ + semua varian versi, random/randomized), REALITY (verifikasi ML-DSA-65, spider crawl, dest unix/abstract), ECH (client + server keys, ambil config via DNS/DoH) |
| Ekstensi | SSH client+server (email+password, usermanage/gRPC, tcp/ws/httpupgrade/grpc/httpcustom/slowdns), carrier SlowDNS (key optional), HTTP-custom, UDPGW, dns-router, OneRing TLS |
| Core | Routing + balancer (leastping/leastload), observatory + burst observatory, DNS/FakeDNS/Lua, geodata, stats, policy, API gRPC (Handler/Stats/Routing/Observatory/Logger + reflection), metrics, config protobuf + `convert` |
| Config | Kompatibilitas config JSON penuh, 313 pasangan contoh client+server di [`examples/config-matrix/`](examples/config-matrix/) |

Tiga deviasi sadar dari upstream atas keputusan maintainer:
VLESS/Trojan tanpa TLS diterima, `allowInsecure=true`
diterima (CertificateVerify tetap diverifikasi asli), dan SlowDNS
default tanpa key (Noise NN, tanpa autentikasi server).

## Status parity (jujur)

- **Struktur: 1.097/1.097 jalur wajib (100%)** — setiap file
  source/test/generated/schema Go punya padanan Rust. Itu
  cakupan struktur, bukan klaim parity perilaku selesai.
- **Perilaku diverifikasi lawan binary Go official** dua arah
  (client Rust ↔ server Go dan client Go ↔ server Rust) untuk
  protokol wire: REALITY, ECH, bentuk ClientHello uTLS (JA3
  identik), enkripsi VLESS, XUDP/GlobalID, prelude SSH, carrier
  finalmask, API gRPC, matrix config (313 pasangan / 626 JSON).
- Suite tes: **1.768 lulus / 1 flake (rerun hijau) / 90 ignored** (Linux);
  CI (format/lint + Ubuntu/Windows/macOS) hijau.
- Gap tersisa, dinyatakan terbuka: cipher legacy `tls-360`
  yang tak bisa dinegosiasi rustls, sisa cakupan call-site
  logger, interop slot-ring XDrive Drive WAL, interop dua arah
  modul baru lawan Go v26.12.22 belum diprobe.

## Unduh

Binary siap pakai 8 target ada di
[halaman Releases](https://github.com/MakhlukTunnel/Xray-core/releases),
masing-masing dengan file hash `.dgst`. Baseline kompatibilitas:

- **Linux** (x86_64, arm64, armv7, riscv64): ceiling glibc 2.28
  (era Debian 10), dibangun cargo-zigbuild — jalan di distro tua.
- **Windows** (x86_64, arm64): CRT statis, tanpa VCRedist.
- **macOS**: deployment target 11.0 (arm64) / 10.13 (x86_64).

Image Docker diterbitkan ke `ghcr.io/makhluktunnel/xray-core`
saat release.

## Quick start

```sh
cargo build --release -j 3
./target/release/xray version
./target/release/xray run -test -c config.json
./target/release/xray run -c config.json
```

Contoh lengkap: [`examples/client.json`](examples/client.json)
dan [`examples/server.json`](examples/server.json) (lihat
[`examples/README.md`](examples/README.md)), plus
[matrix config](examples/config-matrix/) untuk semua kombinasi
valid protokol × transport × security.

Client minimal (inbound SOCKS → outbound VLESS+REALITY):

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

## Kredit

- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — desain
  protokol upstream dan implementasi referensi Go.
- [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs)
  — port Rust asal yang jadi fork repo ini.
- Crate vendored di `vendor/` mempertahankan lisensi upstream;
  patch lokal didokumentasikan di `vendor/README.md`.

## Lisensi

MIT OR Apache-2.0, sama seperti xray-rs asal. Xray-core upstream
berlisensi MPL-2.0; lihat `LICENSE-XRAY-CORE`.
