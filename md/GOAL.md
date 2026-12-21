# Goal aktif xray-rs

Gunakan teks berikut untuk memulai goal di sesi baru setelah restore.
Status goal Codex dan percakapan tidak ikut berpindah bersama source.

> Complete /root/proyek/xray-rs with 1:1 package/file structure, logic flow, behavior, wire protocols and test scenarios against /root/Xray-core, excluding only Shadowsocks 2022, WireGuard, XDrive, and Sudoku/XICMP/XMC masks; ordinary Shadowsocks remains in scope. Include modular client/server SSH, optional UDPGW, shared SlowDNS transport for SSH/SOCKS5/HTTP/VMess/VLESS/Trojan, and SSH-only HTTP Custom. Mandatory read-only baselines: /root/Xray-core (primary Xray); /root/proyek/rust_proxy (SSH server/inbound, UDPGW, SlowDNS); /root/proyek/Xray-core (Xray SlowDNS, WebSocket/HTTPUpgrade rawRequest); /root/proyek/xray-rust (all Xray clients and SSH client). Follow md/REFERENCE_BASELINES.md and md/COMPATIBILITY_ROADMAP.md, implement and verify reviewable increments with independent baseline interoperability, and preserve honest documentation of remaining gaps. Do not equate passing subsets or matching filenames with full completion. Also include ordinary Shadowsocks over shared SlowDNS. Apply the project decisions and batch verification strategy in md/GOAL.md. Continue from the latest verified state in md/SYSTEM_STATUS.md. Use the separately supplied MT-Box checkout for client comparisons. If missing, record the gap and continue independent work with the other three baselines.

## Keputusan proyek

- Checkout resmi `/root/Xray-core` adalah acuan produksi. MT-Box masih dalam pengembangan dan wajib diuji sebagai pembanding klien. Bila keduanya berbeda pada fitur inti Xray, ikuti upstream resmi dan catat selisihnya. Pertahankan keputusan eksplisit proyek untuk ekstensi.
- Utamakan /root/Xray-core versi 26.11.9. Fork /root/proyek/Xray-core berbasis 25.10.15 hanya melengkapi fitur yang dijelaskan dalam [pembagian baseline](REFERENCE_BASELINES.md). Gunakan kedua referensi Rust sesuai perannya. Semua referensi hanya dibaca.
- Pertahankan satu executable universal `xray` untuk client, server, atau keduanya. SSH client dan server tetap modular. UDPGW opsional tanpa kebutuhan RPC terpisah. Gunakan model API Xray untuk ekstensi yang perlu dikelola melalui RPC.
- Pertahankan `allowInsecure` dan delay inline `rawRequest` sesuai client Rust. HTTP Custom khusus SSH. Verifikasi juga Shadowsocks biasa pada transport bersama, termasuk SlowDNS dan XHTTP/SplitHTTP.
- Untuk dependensi yang menyediakan fitur, gunakan `default-features = false` dan aktifkan hanya fitur yang dibutuhkan. Simpan patch dependensi yang diperlukan dalam vendor. Hindari panel debug yang tidak dibutuhkan.

## Cara kerja per kelompok

1. Baca [status](SYSTEM_STATUS.md) dan [roadmap](COMPATIBILITY_ROADMAP.md). Periksa perubahan lokal dan bandingkan jalur yang akan dikerjakan dengan baseline. Pertahankan pekerjaan yang belum di-commit.
2. Pilih satu alur yang bisa direview dari konfigurasi sampai runtime. Kerjakan perubahan terkait sekaligus. Siapkan seluruh kasus uji positif dan negatif dalam satu matriks.
3. Pakai satu direktori build sementara per kelompok. Gunakan ulang binary Go dan hasil kompilasi Rust selama inputnya sama. Jalankan tes terarah dulu dan uji interoperabilitas dengan baseline independen. Jalankan pemeriksaan yang tidak saling bergantung secara paralel.
4. Jalankan suite lengkap dan pemeriksaan semua target saat menutup kelompok atau saat perubahan lintas modul membutuhkannya. Ulangi pemeriksaan jika ada perubahan relevan, kegagalan atau keraguan yang belum terjawab. Bersihkan hanya artefak tes milik pekerjaan ini di /tmp dan target/debug setelah kelompok selesai.
5. Tulis bukti per alur, kegagalan, dan sisa gap. Pisahkan hitungan struktur, tes lulus, tes diabaikan, dan skenario interop. Hindari perkiraan persentase perilaku tanpa daftar skenario yang lengkap. Sebelum menutup goal, audit seluruh persyaratan dan baseline.

## Titik lanjut pada 14 Desember 2026

Increment 153 telah diuji. Masih ada 217 padanan jalur yang belum ada. Periksa status terbaru sebelum memulai perubahan. Kelompok berikut yang disarankan adalah DNS H2C lokal dan routed. Bandingkan `app/dns/nameserver_doh.go` dan `nameserver.go`, lalu uji startup, query A/AAAA, ECS, metadata dispatcher, reuse koneksi dan shutdown terhadap peer independen. Lua DNS, helper dialer/cache, dan pekerjaan lintas protokol di roadmap masih terbuka.

