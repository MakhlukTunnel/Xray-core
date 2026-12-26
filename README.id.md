<div align="center">

# Xray-core (Rust)

### XTLS/Xray-core 26.12.22, diport 1:1 ke Rust

**Tanpa GC. Config sama. Perilaku wire sama. Satu binary statis.**

[![CI](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/test.yml)
[![Build and Release](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/release.yml)
[![Docker](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/docker.yml/badge.svg)](https://github.com/MakhlukTunnel/Xray-core/actions/workflows/docker.yml)
[![Release](https://img.shields.io/github/v/release/MakhlukTunnel/Xray-core)](https://github.com/MakhlukTunnel/Xray-core/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#lisensi)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) · [Bahasa Indonesia](README.id.md) ·
[Releases](https://github.com/MakhlukTunnel/Xray-core/releases) ·
[Instalasi](#instalasi) ·
[Matrix config](examples/config-matrix/)

</div>

> [!IMPORTANT]
> **Bukan proyek official XTLS.** Ini port Rust independen, fork
> dari [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs),
> mengikuti [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
> **26.12.22** official sebagai referensi parity. Semua kredit
> desain protokol milik proyek XTLS dan author asal xray-rs.

## Kenapa

Xray-core versi Go adalah platform anti-sensor referensi. Port ini
mempertahankan struktur package/file, alur kontrol, format config,
dan protokol wire-nya — lalu mengimplementasikannya ulang di Rust
yang aman:

- **Memori terprediksi**, tanpa jeda garbage collector
- **Satu binary statis**, client dan server dalam satu executable
- **`#![forbid(unsafe_code)]`** di crate inti
- **Config drop-in** — JSON Xray yang sudah ada langsung jalan
- **Diverifikasi lawan binary Go official**, dua arah

## Sorotan

| | |
|---|---|
| 🧬 **Target parity 1:1** | 1.097/1.097 jalur wajib; perilaku diprobe lawan Go v26.12.22 |
| 🔐 **Security modern** | REALITY + ML-DSA-65, ECH client/server, fingerprint uTLS (JA3 identik), enkripsi VLESS ML-KEM-768 |
| 🧩 **Semua di core** | Shadowsocks 2022, WireGuard, XDrive, finalmask Sudoku/XICMP/XMC/TURN |
| 🚀 **[Ekstensi](examples/config-matrix/#extensions)** | SSH, SlowDNS, HTTP Custom semua protokol stream, OneRing TLS |
| 🎯 **IP client akurat** | PROXY protocol di listen global, `x-forwarded-for` di belakang proxy localhost |
| 📚 **313 pasangan contoh** | [Matrix config](examples/config-matrix/) lengkap protokol × transport × security (626 JSON) |

## Fitur

| Area | Didukung |
|---|---|
| **Protokol** | VLESS (+ XTLS Vision, enkripsi ML-KEM-768), VMess, Trojan, Shadowsocks (AEAD + 2022), WireGuard, XDrive, SOCKS5, HTTP, dokodemo-door/tproxy, TUN, mixed, loopback, blackhole, freedom, DNS |
| **Transport** | RAW/TCP, UDP, WebSocket, HTTPUpgrade, XHTTP (H1/H2/H3), gRPC, KCP/mKCP, Hysteria2, MASQUE (CONNECT-IP), finalmask (header/custom, xdns, noise, salamander, gecko, drop, realm, udphop, sudoku, xicmp, xmc, turn), **httpcustom** (semua protokol stream) |
| **Security** | TLS fingerprint uTLS (Chrome/Firefox/Safari/Edge/Android/iOS/360/QQ + semua varian versi, random/randomized), REALITY (verifikasi ML-DSA-65, spider crawl, dest unix/abstract), ECH (client + server keys, ambil config via DNS/DoH) |
| **[Ekstensi](examples/config-matrix/#extensions)** | SSH client+server, carrier SlowDNS, transport HTTP Custom, UDPGW, dns-router, OneRing TLS |
| **Core** | Routing + balancer (leastping/leastload), observatory + burst observatory, DNS/FakeDNS/Lua, geodata, stats, policy, API gRPC (Handler/Stats/Routing/Observatory/Logger + reflection), metrics, config protobuf + `convert` |
| **Config** | Kompatibilitas JSON penuh — 313 pasangan contoh client+server di [`examples/config-matrix/`](examples/config-matrix/) |

## Status parity — jujur

Cakupan struktur bukan parity perilaku, dan kami tidak
berpura-pura sebaliknya:

- **Struktur: 1.097/1.097 jalur wajib (100%)** — setiap file
  source/test/generated/schema Go punya padanan Rust.
- **Perilaku diverifikasi lawan binary Go official** dua arah
  (client Rust ↔ server Go, client Go ↔ server Rust): REALITY,
  ECH, bentuk ClientHello uTLS, enkripsi VLESS, XUDP/GlobalID,
  SSH, carrier finalmask, API gRPC, dan matrix config penuh.
- **Suite tes: 1.768 lulus / 1 flake (rerun hijau) / 90 ignored**
  di Linux; CI (format/lint + Ubuntu/Windows/macOS) hijau.
- **Gap yang diketahui, dinyatakan terbuka:** cipher legacy
  `tls-360` yang tak bisa dinegosiasi rustls, sisa cakupan
  call-site logger, interop slot-ring XDrive Drive WAL, dan
  interop dua arah modul terbaru lawan Go v26.12.22 belum
  diprobe.

## Unduh

Binary siap pakai **8 target** ada di
[halaman Releases](https://github.com/MakhlukTunnel/Xray-core/releases),
masing-masing dengan file hash `.dgst`:

| Platform | Target | Baseline kompatibilitas |
|---|---|---|
| Linux | x86_64, arm64, armv7, riscv64 | Ceiling glibc 2.28 (era Debian 10) via cargo-zigbuild — jalan di distro tua |
| Windows | x86_64, arm64 | CRT statis, tanpa VCRedist |
| macOS | arm64, x86_64 | Deployment target 11.0 / 10.13 |

## Instalasi

**Linux (systemd)** — satu baris, layout sama seperti
[XTLS/Xray-install](https://github.com/XTLS/Xray-install):

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install
```

Opsi (`--version`, `--local`, `--proxy`, `--logrotate`, `remove`,
`check`, banyak instance, ...) didokumentasikan di
[`install/`](install/README.id.md).

**Docker**

```sh
docker pull ghcr.io/makhluktunnel/xray-core:latest
```

**Cargo (dari source)**

```sh
cargo install --git https://github.com/MakhlukTunnel/Xray-core -j 3
```

> Crate vendored di `vendor/` membawa patch lokal, jadi jalur
> install yang didukung adalah binary release, Docker, dan
> `cargo install --git` (patch ikut) — bukan crates.io.

## Quick start

```sh
cargo build --release -j 3
./target/release/xray version
./target/release/xray run -test -c config.json   # validasi
./target/release/xray run -c config.json         # jalankan
```

Contoh lengkap yang bisa langsung jalan ada di
[matrix config](examples/config-matrix/): satu pasangan client +
server untuk setiap kombinasi valid protokol × transport ×
security, plus carrier, layer finalmask, fitur top-level, dan
varian settings.

<details>
<summary><b>Client minimal — inbound SOCKS → outbound VLESS + REALITY</b></summary>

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

## Dukungan

Kalau proyek ini bermanfaat buatmu, pertimbangkan mendukung
pengembangannya:

- [Saweria](https://saweria.co/MakhlukTunnel)
- [Ko-fi](https://ko-fi.com/makhluktunnel)

## Kredit

- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — desain
  protokol upstream dan implementasi referensi Go.
- [abc15018045126/xray-rs](https://github.com/abc15018045126/xray-rs)
  — port Rust asal yang jadi fork repo ini.
- Crate vendored di `vendor/` mempertahankan lisensi upstream;
  patch lokal didokumentasikan di [`vendor/README.md`](vendor/README.md).

## Lisensi

MIT OR Apache-2.0, sama seperti xray-rs asal. Xray-core upstream
berlisensi MPL-2.0; lihat `LICENSE-XRAY-CORE`.
