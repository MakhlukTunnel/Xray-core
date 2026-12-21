# Baseline referensi kompatibilitas

Semua pekerjaan parity harus dibandingkan dengan baseline berikut. Baseline
menjadi sumber perilaku, alur kontrol, format wire, dan skenario pengujian;
kode produksi dan perubahan tetap dibuat di repository `xray-rs`.

## Prioritas produksi dan pengembangan

Sesuai penegasan pengguna pada 15 Desember 2026, checkout resmi
`/root/Xray-core` dari `github.com/XTLS/Xray-core` adalah acuan produksi.
MT-Box di `/root/proyek/xray-rust` masih dalam pengembangan. Tetap bandingkan
semua klien terhadap snapshot MT-Box dan catat identitasnya pada pengujian.
Jika perilaku Xray berbeda, ikuti upstream resmi dan dokumentasikan perbedaan
yang terukur. Keputusan eksplisit proyek untuk ekstensi, termasuk SSH,
`allowInsecure` dan delay inline `rawRequest`, tetap berlaku. Keberhasilan
uji MT-Box saja belum membuktikan kesetaraan dengan upstream resmi.

| Baseline | Peran | Aturan penggunaan |
| --- | --- | --- |
| `/root/Xray-core` | Clone upstream resmi, versi 26.11.9 menurut konfirmasi pengguna | Sumber utama untuk struktur paket, konfigurasi, protokol Xray, lifecycle, control plane, flow logic, dan test behavior. |
| `/root/proyek/rust_proxy` | Baseline server SSH/inbound | Sumber referensi untuk SSH server, inbound, UDPGW, dan transport SlowDNS. |
| `/root/proyek/Xray-core` | Fork modifikasi berbasis 25.10.15 menurut konfirmasi pengguna | Sumber referensi tambahan untuk transport SlowDNS Xray, WebSocket, HTTPUpgrade, dan `rawRequest`. |
| `/root/proyek/xray-rust` | Baseline client | Sumber referensi untuk seluruh client Xray dan implementasi SSH client. |

## Versi dan identitas checkout

Versi `/root/Xray-core` (26.11.9) dan basis `/root/proyek/Xray-core`
(25.10.15) dicatat sesuai konfirmasi pengguna pada 2026-12-13. Pemeriksaan
lokal pada tanggal itu menunjukkan `/root/Xray-core` memakai remote resmi
`https://github.com/XTLS/Xray-core.git`, branch `main`, HEAD
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` (commit 2026-11-26), dan working
tree bersih. Checkout lokal tersebut tidak memiliki tag persis `26.11.9`;
karena itu versi yang dikonfirmasi pengguna dibedakan dari identitas commit
yang diperiksa. `/root/proyek/Xray-core` tidak memiliki metadata Git lokal;
25.10.15 adalah informasi basis dari pengguna, bukan versi yang dapat
diturunkan dari metadata checkout.

Pada 14 Desember 2026, saat increment 157, snapshot MT-Box sudah tersedia di
`/root/proyek/xray-rust` tanpa metadata Git. Manifest menyebut versi 0.10.1.
Klien `mt-box` dibangun dengan Cargo --locked dan target sementara di luar
baseline. Identitas SHA-256 untuk perbandingan TLS dan DNS berikut diambil
dari snapshot tersebut.

| Berkas | SHA-256 |
| --- | --- |
| Cargo.toml | bde88dfa318ed304e128ca2398cadfd3516a23df5e85e720d9ca6c692e6830ea |
| Cargo.lock | d27f3610d195576869c45154e5b9c2b933549887b9798c41b119f08ec3183b72 |
| crates/xray-config/src/parser/stream.rs | 6bff7c737426d58ea035db1bbd1105ce4e7a9e9918aad207c6b0c58d91d5bd0e |
| crates/xray-transport/src/dns.rs | 79bf041d3e87cb749a59b892db951466f3dc1d10e4aeb572fc5cd2b44babd989 |
| crates/xray-transport/src/tls.rs | 6b31cbc66f183fe9ac203f256ec7da7f97b2df0b886a6825664daa77613eecd7 |
| crates/xray-core-rs/src/outbound/carrier.rs | 7e7dc19efc80451d03b57a87021e35ab802bd7153a4160f8f60c54bb5fa16fb6 |

## Kontrak API untuk fitur tambahan

Atas penegasan pengguna, SSH, SlowDNS, HTTP Custom dan rawRequest dalam
xray-rs wajib memakai pola konfigurasi/API Xray. Perilaku handshake, framing,
autentikasi dan relay dapat mengacu ke rust_proxy/MT-Box; bentuk API rust_proxy
bukan kontrak API proyek ini. Proxy memakai InboundHandlerConfig/OutboundHandlerConfig
dengan TypedMessage, transport memakai StreamConfig.transport_settings, dan
pengelolaan handler memakai HandlerService Xray beserta manager runtime yang sama.
JSON, protobuf, RPC Add/List/Remove dan lifecycle harus tersambung, bukan parser
terpisah atau payload JSON yang disisipkan menggantikan message protobuf.

UDPGW tetap modul opsional melalui konfigurasi startup; atas instruksi pengguna,
tidak perlu service/RPC khusus ataupun penambahan/penghapusan listener UDPGW
melalui HandlerService. Opsi koneksi UDPGW pada konfigurasi outbound SSH tetap
dipertahankan. API paket internal (`connect_packet`) adalah antarmuka runtime,
bukan RPC pengelolaan UDPGW. Perilaku/wire dan interop UDPGW tetap dalam goal.

SSH/SlowDNS/rawRequest adalah ekstensi terhadap API primer; jangan
mengklaim field tersebut sudah tersedia pada Xray resmi. Pertahankan nomor
field/service primer. Schema tambahan dan perilakunya perlu dokumentasi dan
verifikasi sendiri; peer primer tetap membuktikan envelope/service Xray, bukan
implementasi fitur ekstensi yang tidak dimilikinya.

Pengguna menjelaskan Go modifikasi lama belum menyediakan implementasi fitur
tersebut. Snapshot direktori yang tersedia saat inspeksi 2026-12-12 berbeda:
`/root/proyek/Xray-core/transport/internet/slowdns` berisi client/listener dan
config.proto; HTTPUpgrade config.proto memiliki raw_request tag 7 serta opsi
tag 8/9 dan builder JSON. WebSocket config.proto tidak memiliki rawRequest;
Go primer juga tidak memilikinya pada WS/HTTPUpgrade. Tidak ditemukan proxy
SSH/UDPGW pada Go modifikasi. Direktori Go modifikasi tidak memiliki metadata
Git; asal perubahan tambahannya belum dipastikan. Ini catatan keadaan disk,
bukan atribusi bahwa pengguna telah mengimplementasikannya pada versi asal.
Gunakan snapshot itu hanya untuk bukti tambahan yang dinyatakan dan dibatasi
secara eksplisit; rust_proxy/MT-Box tetap acuan SSH/UDPGW/SlowDNS sesuai perannya.

## Urutan pembandingan

1. Cocokkan struktur paket/file dan kontrak protobuf dengan `/root/Xray-core`.
2. Cocokkan flow lifecycle, error, framing, handshake, dan relay dengan baseline
   yang memiliki implementasi tersebut.
3. Cocokkan test upstream atau skenario ekuivalen, lalu jalankan interop nyata
   bila baseline menyediakan peer yang dapat dijalankan.
4. Bila baseline berbeda, catat sumber yang dipilih dan alasan perbedaannya di
   increment roadmap sebelum mengubah perilaku.

## Pengecualian parity

Target parity tidak mencakup protokol Shadowsocks 2022 dan WireGuard, transport
XDrive, atau mask Sudoku, XICMP, dan XMC. Protokol Shadowsocks biasa tetap
berada di dalam target parity. Parser/runtime untuk fitur yang dikecualikan
tersebut harus tetap ditolak atau ditandai non-target; keberadaan file atau test lama
tidak boleh dianggap sebagai dukungan.

SlowDNS, SSH, dan SSH-only HTTP Custom adalah tambahan xray-rs. Implementasinya
harus dibandingkan dengan baseline SSH/SlowDNS yang tercantum di atas dan
memiliki test interop tersendiri.

## Ekstensi TLS yang dipertahankan

Atas instruksi eksplisit pengguna, xray-rs tetap menerima `allowInsecure: true`
dan mempertahankan bypass verifikasi TLS terkait. Baseline utama masih mempunyai
field JSON itu tetapi menolak true saat build; perbedaan ini disengaja dan tidak
perlu dihapus untuk mengejar parity. Tes konfigurasi identik dengan Go memakai
CA verify/pengaturan yang diterima kedua sisi. Sejak increment 158, outbound
TLS menerima `pinnedPeerCertSha256` dan `verifyPeerCertByName`. Seperti
MT-Box, startup menolak kombinasi allowInsecure aktif dengan pin atau nama
verifikasi nonkosong. Ekspansi `fromMitm` memakai konteks Freedom RAW dari
Go. Parser MT-Box menolak penanda ini pada daftar nama verifikasi.

## Delay inline rawRequest

Atas instruksi pengguna, delay rawRequest mengikuti client Rust, khususnya
`crates/xray-transport/src/stream/payload_split.rs` dan
`crates/xray-config/src/contract/raw_request.rs` di `/root/proyek/xray-rust`.
`[split]` tanpa delay; `[split_delay=N]` memakai N integer 0–2000 ms per batas,
case-insensitive. Field `splitDelayMs`, marker bare `[split_delay]`, dan alias
`[delay_split]`/`[delay_split=N]` ditolak. Token lain tetap literal.
Ini sengaja berbeda dari timing legacy baseline Go tambahan; baseline Go tetap
menjadi peer independen untuk pertukaran HTTPUpgrade rawRequest.

## HTTPUpgrade server dengan camouflage

Alur server rawRequest mengikuti `transport/internet/httpupgrade/hub.go` dari
baseline Go tambahan: maksimal delapan head, total deadline 10 detik, camouflage
GET dibalas 200, PATCH menguras marker opsional dalam 200 ms sambil menulis 101.
Ini ekstensi disengaja dibanding server utama yang menolak path/host salah pada
request pertama. Upgrade biasa tetap mengirim Sec-WebSocket-Accept bila ada key,
sesuai baseline utama. Metadata X-Forwarded-For/trusted proxy belum disamakan.

## WebSocket rawRequest client dan enhanced server

Gunakan implementasi client Rust `crates/xray-transport/src/stream/websocket.rs`
untuk rawRequest WebSocket (prelude, enhanced PATCH, fixed deadline delapan detik,
response hiding pada enhanced, early data). Go tambahan sudah menerima enhanced
melalui `transport/internet/websocket/prelude.go` dan fork
`dharak36/websocket/server.go`; uji client langsung terhadap inbound Go itu.
Client fork `dharak36/websocket/client.go` juga mendukung method/request target
khusus melalui parsing path. Parser JSON WebSocket Go belum mempunyai field
rawRequest template. Bedakan kemampuan wire enhanced dari keberadaan field JSON.
Ini berbeda dari HTTPUpgrade yang memvalidasi status upgrade dengan ketat.

Server WebSocket xray-rs mengikuti listener/hub Go tambahan beserta Upgrader
`dharak36`, bukan hanya library upgrade-nya: empat attempt termasuk marker awal,
head kurang dari 8192 byte, deadline baca empat detik untuk seluruh prelude,
301 keep-alive untuk request non-WS, validasi token Connection/Upgrade/versi dan
key nonempty, serta marker opsional yang dibaca lazy setelah 101. Buffer setelah
head tetap dipertahankan. GET/PATCH/POST diterima dan host/path konfigurasi tidak
difilter, sama seperti pengecekan yang dinonaktifkan pada hub Go tambahan.
Ini perbedaan disengaja dari Go primer yang memfilter host/path dan memakai
Gorilla standar; skenario valid primer tetap diuji. Error prelude/limit memberi
400 seperti net/http; timeout/EOF awal menutup tanpa response. Kesetaraan semua
varian parser HTTP dan lifecycle belum terbukti; metadata XFF/heartbeat inbound
diverifikasi tersendiri pada increment50.

Metadata WS mengikuti Go tambahan: header X-Forwarded-For pertama, hop pertama
saja, IP non-domain mengganti remote menjadi IP:0; IP mapped IPv6 dinormalisasi
ke IPv4. Kebijakan trustedXForwardedFor primer belum dipakai pada mode ini.
HeartbeatPeriod inbound diteruskan dari JSON ke bridge (ping kosong periodik).
Payload text valid diteruskan seperti binary sesuai NextReader Go; pong tidak
dikirim manual karena tungstenite sudah membalas otomatis. Jalur client biasa
serta ED memakai pemeriksaan respons yang sama dengan rawRequest ordinary:
101, token-list Connection/Upgrade dan accept key; echo subprotocol tidak wajib.
Respons enhanced rawRequest tetap memakai response hiding client Rust.
