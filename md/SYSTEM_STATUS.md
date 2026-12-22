# Status parity xray-rs

Target aktif adalah parity **1:1 struktur paket/file, flow logic, perilaku,
wire protocol, dan skenario test** terhadap `/root/Xray-core`, ditambah SSH,
SlowDNS, dan HTTP Custom khusus SSH. Goal belum selesai.

## Baseline wajib

Gunakan [REFERENCE_BASELINES.md](REFERENCE_BASELINES.md) untuk pembagian sumber:

| Checkout | Acuan |
| --- | --- |
| `/root/Xray-core` | Xray utama: struktur, flow, perilaku, test |
| `/root/proyek/rust_proxy` | SSH server/inbound, UDPGW, SlowDNS |
| `/root/proyek/Xray-core` | SlowDNS Xray, WebSocket/HTTPUpgrade `rawRequest` |
| `/root/proyek/xray-rust` | Seluruh client Xray dan SSH |

Baseline parity primer tetap /root/Xray-core, clone upstream resmi versi
26.11.9 menurut konfirmasi pengguna; identitas commit checkout dan versi dasar
fork tambahan dicatat di REFERENCE_BASELINES.md.

Pengecualian: **Shadowsocks 2022, WireGuard, XDrive, Sudoku, XICMP, XMC**.
Shadowsocks biasa tetap target. Semua perubahan dibuat di xray-rs; baseline
lain dipakai sebagai referensi baca-saja.

## Aturan pembuktian

- Jangan menyatakan seluruh port selesai sebelum semua komponen target dan
  skenario upstream yang relevan benar-benar dibandingkan dan diverifikasi.
- Jumlah file Rust, kesamaan nama file, parser config, mock, atau tes roundtrip
  internal tidak membuktikan parity runtime.
- Setiap komponen harus memiliki codec, state machine, lifecycle, dan jalur
  jaringan sebenarnya. Catat perbedaan serta test yang belum diport.
- Kaitkan test dengan sumber upstream dan sertakan peer independen untuk
  klaim interop. Catat commit atau hash konten baseline yang diuji.
- Kehadiran modul pengecualian dalam daftar historis tidak mengaktifkannya.

## Keadaan saat ini

Lanjutkan dengan [goal dan strategi kerja](GOAL.md). Xray-core resmi adalah
acuan produksi. MT-Box masih dalam pengembangan dan menjadi pembanding klien.

Increment 174 memport paket `finalmask/mkcp/header` persis Go
(10 berkas: config/config.pb prost, conn in-place tanpa I/O
seperti `headerConn` Go, trait Header + HeaderID, dan header
dns/dtls/srtp/utp/wechat/wireguard dengan state awal nol —
berbeda dari `finalmask/header/*` lama yang mengacak state).
`packDomainName` termasuk escaped dot dan teks galat Go
(`bad rdata`, `buffer size too small`); galat ID membawa prefix
caller Go. HeaderConn mengimplementasikan `HeaderMask`
sehingga bisa ditumpuk `HeaderManager` dengan semantik
headerManagerConn Go (headroom Size, serialize in-place, strip
tanpa validasi). Konfigurasi `mkcp-legacy` kini di-build di
`infra/conf` mengikuti `MkcpLegacy.Build` (original/aes128gcm/
header, domain dns default `www.baidu.com`, header tak dikenal
gagal saat build konfigurasi). Interop vektor byte lawan driver
Go resmi (`testing/interop/finalmask`) cocok untuk semua ID
termasuk domain escaped-dot; suite VPS 1.354/0/61, struktur
976/1.097 (89,0%). Sisa jujur: runtime transport mKCP/finalmask
UDP penuh belum ter-wire dari konfigurasi (baru fragment +
validasi/build mkcp-legacy), jadi traffic mkcp dua arah belum
dibuktikan. Kelompok terbesar berikutnya: `infra/conf` 8,
finalmask realm 8, header/custom 7, xdns 7.

Increment 173 melengkapi `proxy/tun` jalur Linux: port
`packet.go` menjadi `packet.rs` (parse IPv4/IPv6 + extension
header, verifikasi checksum TCP/UDP/ICMP, header/checksum,
fragmentasi tulis dan reassembly dengan batas 64 paket/30 detik
persis Go) yang kini dipakai `TunHandler::parse_ip_packet`
(IPv6 ikut terparse; paket total-length 0 ditolak seperti Go),
port `tun_fd.go` menjadi `tun_fd.rs` (read/write packet,
read_parts, virtio_net_hdr + GSO write_segment, aman tanpa
unsafe lewat nix), dan wiring TUN fd dari env
`xray.tun.fd`/`XRAY_TUN_FD` di runner Linux (Go `openFromEnv`:
fd diserahkan pemanggil, tanpa setup alamat/route/DNS).
Tes baru handler/stack/tun_fd/udp_fullcone 9 lulus lokal
(socketpair SEQPACKET untuk fd, injeksi paket UDP ke ipstack,
fragmentasi MTU 576 IPv4+IPv6 round-trip reassembly); suite VPS
1.351/0/60, struktur 966/1.097 (88,1%). Sisa tun:
`tcp_lightweight.go` (stack TCP Go; padanan Rust ipstack yang
sudah ada), `tun_windows_wfp.go`, dan tes darwin/freebsd/
windows. TUN device nyata tidak dibuat di sandbox/VPS pada
increment ini (hindari ganggu jaringan); jalur fd dibuktikan
lewat socketpair dan stack lewat injeksi paket.

Increment 172 mengimplementasikan proxy MASQUE +
`infra/conf/masque` sehingga protokol `masque` bisa dipakai
ujung-ke-ujung dari konfigurasi: account/validator, pool alamat,
client outbound (pool tunnel xmux, stack IP user-space, DNS
remote di dalam tunnel, forwarding TCP/UDP), server inbound
(auth Basic 401, assign alamat + advertise route penuh,
forwarding client-to-client antrean 512, dispatch flow ke
routing dengan user/sniffing), dan wiring JSON inbound/outbound
dengan urutan galat Go (`not masque transport` lalu
`MASQUE requires "security": "tls"`). Stack IP Go (gVisor
netstack) dipetakan ke ipstack proyek yang diperluas active-open
TCP/UDP + packet device. Loopback HTTP/2 TCP+UDP dan password
salah ditolak lulus lokal; interop proxy dua arah lawan instance
Go resmi (client Rust↔server Go dan client Go↔server Rust,
traffic TCP 256KiB + UDP) lulus HTTP/3 dan HTTP/2 di VPS;
suite VPS 1.342/0/60, struktur 959/1.097 (87,4%). Sisa masque:
`connectip/cert_test.go` + `testing/scenarios/masque_test.go`.

Increment 171 mengimplementasikan transport MASQUE di atas
binding connectip: dialer (QUIC+HTTP/3 atau ALPN h2, TLS
settings proyek, keepalive xmux bertanda, WARP client cert +
pinning SPKI), hub listener (HTTP/3+HTTP/2, path matcher,
validasi CONNECT-IP, `ServerConn` accept/reject), conn adapter
paket IP, dan HTTP/2 client/server di atas crate h2 vendored
dengan SETTINGS/window/keepalive Go. Loopback dialer↔hub
HTTP/3 dan HTTP/2 serta interop transport dua arah lawan
dialer/hub Go resmi lulus di VPS; suite VPS 1.328/0/58,
struktur 948/1.097 (86,4%). `network: "masque"` pada protokol
non-masque kini galat persis Go; protokol `masque` masih
Unsupported jujur sampai proxy masque dikerjakan.

Increment 170 mengimplementasikan binding runtime connectip di
atas h3/h2 vendored: `Conn` (task reader/writer capsule, antrean
128, datagram QUIC dengan router quarter-stream-ID per koneksi
atau DATAGRAM capsule HTTP/2, validasi paket masuk
assigned/route/peer, TTL/hop-limit + checksum, ICMP Packet Too
Big saat datagram terlalu besar, close remote/local), client
HTTP/3 `Dial` (validasi peer SETTINGS Extended CONNECT/datagram,
draft-00 + `cf-connect-ip` WARP), proxy server HTTP/3+HTTP/2
(200 + Capsule-Protocol, validasi request), client HTTP/2
(Extended CONNECT, varian header Cloudflare bare) dan
`StreamBuffer`. Loopback client↔proxy Rust HTTP/3 dan HTTP/2,
interop client Rust↔proxy Go dan proxy Rust↔client Go lulus di
VPS; suite VPS 1.309/0/56, struktur 937/1.097 (85,4%).
Transport dialer/hub dan proxy MASQUE belum dikerjakan;
`network: "masque"` masih Unsupported jujur.

Increment 169 mem-vendor h3 0.0.9 + h3-quinn 0.0.12 (checksum
crates.io terverifikasi, `[patch.crates-io]`, konvensi
`vendor/*/XRAY-PATCH.md`) sebagai prasyarat runtime MASQUE HTTP/3,
sesuai arah pengguna untuk patch di folder vendor. Upstream sudah
menyediakan Extended CONNECT, setting datagram, dan `:protocol
connect-ip`; patch menambah token `cf-connect-ip` WARP, akses peer
SETTINGS, additional settings (mis. datagram-draft-00 `0x276`), dan
handle datagram QUIC mentah dengan max datagram size di h3-quinn.
Loopback Extended CONNECT + capsule + datagram dan interop melawan
proxy connectip Go resmi lulus di VPS (UDP terblokir di sandbox);
suite VPS 1.296/0/54, struktur 930/1.097 (84,8%). Runtime
dialer/hub/proxy MASQUE belum dikerjakan; `network: "masque"` masih
Unsupported jujur.

Increment 168 memulai paket MASQUE (`transport/internet/masque`),
satu-satunya direktori paket yang sebelumnya hilang, dengan fondasi
konfigurasi dan lapisan protokol CONNECT-IP. `masqueSettings` JSON
di-build persis `MasqueConfig.Build` Go (path bawaan
`/.well-known/masque/ip/*/*/`, substitusi variabel
`{target}`/`{ipproto}`, validasi host/header, Authorization Basic
dari user/pass, xmux dengan default maxConnections 1 dan
hMaxReusableSecs 1800-3000, serta WARP: kunci privat ECDSA P-256
PKCS#8/SEC 1 di-marshal ulang ke PKCS#8, kunci publik PKIX, alamat
maksimal satu IPv4 dan satu IPv6, host/path bawaan Cloudflare).
Settings di-build kapan pun hadir seperti Go; memilih
`network: "masque"` saat ini mengembalikan Unsupported jujur karena
runtime dialer/hub belum diimplementasikan, bukan jatuh ke transport
lain. Lapisan `connectip` mengimplementasikan codec capsule
ADDRESS_ASSIGN/ADDRESS_REQUEST/ROUTE_ADVERTISEMENT/DATAGRAM dengan
batas 8192 entri dan validasi urutan route, penanganan
address-request (penolakan `0.0.0.0/32`/`::/128`, assignment
tambahan, anti-jawab-dua-kali), konversi range IP ke prefix,
checksum IPv4, komposisi ICMP Packet Too Big IPv4/IPv6, dan
validasi request CONNECT-IP sisi client maupun proxy. Driver Go
mandiri membandingkan output proto konfigurasi byte demi byte.
Suite di VPS lulus 1.295 dengan 53 diabaikan. Ada 929 dari 1.097
padanan jalur (84,7%) dan 168 masih kurang; tidak ada lagi direktori
paket yang hilang. Angka struktur bukan bukti parity perilaku.

## Riwayat verifikasi

Increment 171 menambahkan
`transport/internet/masque/{conn,dialer,hub,http2,http2_server,warp}.rs`
beserta tes padanannya dan driver interop Go transport
`testing/interop/masque/transport/main.go`. Perbedaan jujur:
HTTP/2 di atas crate h2 (Go hand-rolled), QuicParams/congestion/
FinalMask/sockopt/fingerprint UClient belum diport, User-Agent
safari/curl statis, xmux pooling antar-dial belum ada. Rincian
ada di roadmap.

Increment 170 menambahkan `connectip/{conn,client,proxy,http2}.rs`
beserta tes padanannya dan driver interop Go client
`testing/interop/masque/h3client/main.go`. Perbedaan jujur:
router datagram per koneksi menggantikan demux quic-go di dalam
RequestStream (antrean 128 per stream, kelebihan dibuang);
`MaxPacketSize` HTTP/3 dari `max_datagram_size` quinn, bukan
probe datagram 64KiB Go; error stream HTTP/2 tidak membawa kode
reset H3; `Dial` menunggu respons seperti Go sehingga server
yang tidak mem-flush header sebelum capsule pertama (driver Go
lama) akan menggantung — server MASQUE asli assign/advertise
saat accept sehingga header ter-flush. Interop konfigurasi
`independent_go_masque_config` flaky karena urutan header map Go
pada byte proto (sudah ada sebelum increment ini). Rincian ada
di roadmap.

Increment 169 menambahkan `vendor/h3` dan `vendor/h3-quinn`
beserta patch CONNECT-IP di atas, tes
`transport/internet/masque/connectip/client_test.rs`, dan driver
interop Go `testing/interop/masque/h3/main.go`. Rincian versi,
checksum, patch, dan bukti tes ada di roadmap dan
`vendor/h3/XRAY-PATCH.md`/`vendor/h3-quinn/XRAY-PATCH.md`.

Increment 168 menambahkan `transport/internet/masque/config.rs` dan
`config.pb.rs` (prost mengikuti config.proto, termasuk xmux
splithttp) serta paket `connectip` (capsule, address, iprange,
checksum, icmp, request beserta tes padanannya dan LICENSE
upstream). Peta paket Go: konsumennya adalah `masqueSettings` di
streamSettings, proxy `masque` (client/server, belum ada), dan
transport dialer/hub HTTP/3+HTTP/2 dengan WARP. Yang belum dikerjakan
dan dicatat eksplisit: `connectip` conn/client/proxy/http2 (binding
stream HTTP/3 dan HTTP/2, datagram QUIC, antrean capsule), masque
conn/dialer/hub/http2/http2_server/warp (sertifikat client WARP,
pinning SPKI), proxy masque account/client/pool/server, dan
`infra/conf/masque` untuk proxy tersebut. Dependensi yang sudah ada
(quinn untuk QUIC, h2 vendored untuk HTTP/2) belum menyediakan
HTTP/3 Extended CONNECT/datagram; itu prasyarat increment runtime
berikutnya. Driver Go mandiri di `testing/interop/masque`
membandingkan proto hasil build konfigurasi dan teks galat untuk
delapan kasus, validasi request, dan prefix route; tes paket
upstream connectip yang murni (capsule/address/route/icmp/checksum/
request) lulus di baseline, sedangkan tes QUIC upstream gagal di
sandbox karena UDP EPERM. Rincian ada di roadmap.

Increment 167 menambahkan runtime burst di
`app/observatory/burst/healthping.rs`/`ping.rs` dan mode burst pada
`Observatory`: konfigurasi `burstObservatory` di-parse dan di-build
(durasi harus string Go; nilai non-string/tidak valid ditolak),
instance memulai dan menutup kedua observer, dan
`Observatory::check` menjalankan satu ronde segera seperti
`BurstObservatory.Check` Go (di Rust sesudah start, karena dispatcher
tiba saat start; Go membuat HealthPing dengan dispatcher sejak
konstruksi). Urutan status burst Rust deterministik first-seen,
sedangkan Go mengiterasi map sehingga urutannya acak; tie-breaking
leastping dan urutan API dapat berbeda pada delay yang sama persis.
API ObservatoryService tanpa observatory/burst terkonfigurasi gagal
saat start API di Rust; di Go resolusi feature non-opsional dapat
tertunda. Proto observatory/command kini prost dengan tag .proto
sehingga health-ping benar-benar terkirim di wire. Driver Go mandiri
di `testing/interop/observatory/burst.go` membandingkan status,
status API gRPC, dan pilihan leastping/leastload dengan konfigurasi
identik; delay terukur tidak dibandingkan karena bergantung waktu.
Rincian ada di roadmap.

Increment 166 menambahkan `common/lua/privileged.rs` mengikuti
`privileged.go` Go resmi: dekode Base64URL tanpa padding yang ketat
(termasuk penolakan bit tak terpakai nonzero), penandatanganan digest
SHA-256 body ter-trim Unicode, penggantian header tanda tangan yang
sudah ada termasuk bentuk terindentasi/CRLF, serta setter kunci publik
sekali-saja dan verifikasi tanda tangan. Perintah `lua sign`
(`-key`/`-o`, semantik flag Go, ekstensi `.lua` case-insensitive,
tulis atomik via berkas sementara dengan mode berkas dipertahankan)
dan `ed25519` (`-i` untuk memulihkan pasangan kunci dari seed) ada di
`main/commands/all/lua` dan `main/commands/all/ed25519.rs`. Sesuai
keadaan upstream, keduanya tidak didaftarkan di root, flag
`--lua-privileged-pubkey` tidak ada, dan `Program::compile` tidak
memanggil verifikasi privileged sehingga semua skrip tetap sandbox;
entry biner menolak `lua`/`ed25519`/`help lua` persis pesan dan exit
code biner Go resmi. Driver Go mandiri di `testing/interop/lua`
membandingkan output sign byte demi byte dan teks galat seed tidak
valid. Rincian ada di roadmap.

Increment 165 menambahkan loop probing `app/observatory` mengikuti
`observer.go` Go resmi: selektor subjek, URL probe bawaan
`https://www.google.com/generate_204`, interval bawaan 10 detik,
mode sekuensial terurut dan konkuren, batas waktu total 5 detik,
header penyamaran browser "nav", redirect tidak diikuti, status mati
berdelay 99999999 dengan `lastSeenTime` lama dipertahankan, dan status
outbound yang hilang dibersihkan tiap putaran. Balancer kini dibangun
lewat satu builder bersama untuk startup dan reload dinamis:
`leastping`/`leastload` selalu mewajibkan observatory,
`random`/`roundrobin` hanya bila `fallbackTag` terisi (tanpa fallback
mereka tidak pernah membaca observatory), persis aturan injeksi Go;
konfigurasi yang kekurangan observatory gagal saat build seperti
kegagalan dependensi Go. `leastload` membaca settings JSON
(costs/baselines/expected/maxRTT/tolerance) dengan normalisasi Go,
biaya `value * sqrt(cost)`, penyaringan maxRTT dan toleransi
health-ping, serta pemilihan acak dari node terpilih. Parser durasi
kini mengikuti `time.ParseDuration` Go. Driver Go mandiri di
`testing/interop/observatory` membandingkan status dan pilihan
balancer; nilai delay terukur tidak dibandingkan karena bergantung
waktu. Burst observatory tingkat atas dan API ObservatoryService
belum di-wire; data health-ping pada strategi leastload tidak
membuktikan parity burst. Rincian ada di roadmap.

Increment 164 menambahkan binding `app/router/lua.rs` dan engine
`app/router/script.rs` mengikuti `app/router/lua.go`/`script.go` Go resmi:
argumen `HandleRoute` dengan domain huruf kecil, konteks
`GetSourceIPs`/`GetTargetIPs`/`GetLocalIPs`/`GetAttributes` baca-saja,
konstanta jaringan, `PickOutbound` ke balancer aktif termasuk override,
serta `FindProcess` yang kini benar-benar mencari pemilik soket di Linux
lewat `/proc` (juga mengaktifkan aturan proses Linux). Skrip mengambil
alih pemilihan route dari aturan; hasil kosong menjadi ErrNoClue yang
jatuh ke outbound default seperti dispatcher Go, sedangkan galat skrip
lain terminal. `xray.dns` pada skrip routing menyediakan `Query` dan
daftar `Servers` dari klien DNS terkonfigurasi. Konteks routing adalah
snapshot per panggilan, berbeda dari nilai interface hidup di Go; daftar
IP kosong selalu userdata, sedangkan Go dapat mengembalikan nil.
Driver Go mandiri di `testing/interop/router` membandingkan 11
permintaan; rincian dan batasnya ada di roadmap.

Increment 163 menambahkan pemuatan berkas Lua, pembatasan fungsi, batas
waktu dan pembatalan, pool state, serta modul `xray.dns`, `xray.geodata` dan
`xray.log` untuk `HandleDNSQuery`. State yang rusak dibuang, jawaban kosong
tetap memakai state yang sama seperti Go, dan penutupan pool menghentikan
skrip yang masih berjalan. Pemilihan server lewat ID, opsi IPv4/IPv6/Fake,
TTL dan hasil kosong `FilterIPs` dibandingkan dengan driver Go resmi;
rincian matriks dan batasnya ada di roadmap dan `testing/interop/dns`.
Kegagalan suite pada tes gRPC AddInbound (status 2) ditelusuri ke artefak
tes, bukan lifecycle produksi: reservasi port yang dilepas sebelum bind
bisa ditahan proses hasil fork atau diambil tes paralel lain. Reservasi
kini memakai SO_REUSEPORT dan dipegang sampai inbound terikat, lalu dilepas
sebelum trafik; isolasi proses anak tetap dipakai untuk assertion
pelepasan port segera. Tes gRPC lulus 20 pengulangan dan di dalam suite
paralel penuh. Suite sandbox Muse mencatat 1.197 lulus, 35 gagal,
48 diabaikan dan satu tes UDP WireGuard menggantung; kegagalan itu berasal
dari kiriman UDP soket terikat yang ditolak sandbox dengan EPERM, bukan dari
perubahan increment ini, dan suite yang sama lulus penuh di VPS. Interop
skrip DNS utama lulus di sandbox; matriks fallback UDP gagal di driver Go
karena batas UDP yang sama dan sebelumnya lulus di VPS. Audit struktur
tetap 905 dari 1.097 jalur (568 sumber, 182 tes, 73 generated, 77 skema,
5 lainnya) dan 77 skema terverifikasi identik. Goal tetap aktif.

Increment 161–162 menghubungkan resolver sistem, pengendali soket dan DNS TUN
Linux. Go resmi dan Rust cocok pada 80 kasus resolver, 64 konfigurasi TUN
dan sepuluh skenario kernel per binary dengan resolvectl simulasi. Urutan
localhost mengikuti Go. Perbedaan MT-Box dan batas uji dicatat di roadmap.
Suite lulus 1.220 dengan 46 diabaikan, lima di antaranya lulus terpisah.
Ada 889 dari 1.097 padanan jalur dan 208 masih kurang pada titik itu.

Increment 160 menyelaraskan lifecycle manager inbound, tag kosong, daftar
port saat startup dan RPC, serta penutupan soket API. Probe manager Go dan
24 skenario HandlerService dua arah lulus. Setelah isolasi tes listener dan
perbaikan penutupan API, sembilan tes lulus dalam 30 pengulangan dua thread.
Suite paralel lulus 1.207 dengan 43 diabaikan. Empat di antaranya lulus
terpisah dengan peer Go. Semua target Linux dan 77 skema lulus. Masih ada
216 jalur tanpa padanan. Lihat roadmap untuk batas verifikasi dan kegagalan
sebelum perbaikan. Berikutnya periksa localdns dan pemilihan resolver sistem.

Increment 159 menghubungkan quic+local ke DNS-over-QUIC. Go dan Rust sepakat
pada 13 konfigurasi serta penolakan CA lokal oleh binary produksi. Dengan CA
uji pada build sementara, 36 kueri per core, framing, retry, cache, reconnect
dan deadline lulus terhadap peer Go. MT-Box berhasil pada enam pertukaran dan
perubahan jaringan. Pilihan ALPN dan penerimaan data tambahan mengikuti Go.

Suite satu thread lulus 1.203 dengan 43 diabaikan. Dua dari 43 lulus terpisah
dengan peer Go. Dua suite paralel gagal pada lifecycle listener TCP. Lihat
roadmap untuk reproduksi dan batas uji DoQ. Semua target Linux dan 77 skema
lulus. Masih ada 216 jalur tanpa padanan, termasuk Lua DNS dan helper resolver.
Goal tetap aktif.

Increment 158 mengaktifkan
pin SHA-256 sertifikat, nama verifikasi alternatif dan TLS Freedom RAW.
SOCKS lintas Go dan Rust lulus 48 kasus startup dan 48 RPC, ditambah 20
kasus batasan CA. MT-Box ke Rust lulus 16 kasus startup. Per core, Freedom
lulus empat kasus RPC dan tujuh skenario DNS H2C melalui TLS. Rincian
pengulangan setelah benturan port, timeout dan kegagalan RPC ada di roadmap.

Suite library lulus 1.199 tes dengan 43 diabaikan. Enam dari 43 lulus
terpisah dengan peer Go. Semua target Linux dan 77 skema lulus. Uji struktur
ketat masih gagal untuk 216 jalur. Ekspansi fromMitm baru terhubung pada
Freedom RAW. Pekerjaan lain termasuk helper dialer, Lua DNS,
fingerprint TLS, kesetaraan X.509 dan seluruh client MT-Box. Goal tetap aktif.

Increment 157 mengaktifkan
verifikasi sertifikat DoH berdasarkan host URL dan menyambungkan useSystemCA
ke startup serta HandlerService. Per executable, Go dan Rust lulus 16 sesi
tepercaya dan 32 penolakan pada TLS 1.2 dan 1.3. Kode alert untuk tiga penyebab
masih berbeda. MT-Box 0.10.1 sudah tersedia dan diuji pada allowInsecure serta
empat relay serentak SSH lewat SlowDNS. Identitas ada di REFERENCE_BASELINES.md.

Suite library lulus 1.191 tes dengan 43 diabaikan. Empat dari 43 lulus terpisah
dengan peer Go. Pemeriksaan semua target pada Linux dan 77 skema lulus. Masih
ada 216 jalur tanpa padanan pada increment 157.

Increment 156 menambahkan
penyusutan dan migrasi cache DNS. Delapan skenario cache H2C lulus per binary.
Overlay Go serta tes Rust memeriksa enam kasus ambang penyusutan, pembaruan
selama migrasi dan pemeriksaan ulang saat penghapusan. Rust lulus 67 tes DNS
terarah dengan satu diabaikan. Suite library lulus 1.187 dengan 43 diabaikan.
Empat dari 43 lulus terpisah. Masih ada 216 jalur tanpa padanan. Prioritas
berikutnya mencakup validasi sertifikat DoH, helper dialer, DoQ dan Lua DNS.
MT-Box belum tersedia saat verifikasi increment 156.

Increment 155 menyelaraskan
retry, PING dan idle HTTP/2 DNS serta tenggat bersama dan padding EDNS.
Go dan Rust masing-masing lulus 18 skenario retry dan dua pengukuran waktu
nyata. EOF dengan ACK terjadi pada detik 300,00 untuk kedua binary. Rust
lulus 1.183 tes library dengan 43 diabaikan. Empat uji interop lulus terpisah.
Masih ada 216 jalur tanpa padanan. Verifikasi sertifikat DoH, fingerprint,
DoQ, pembatalan dan beberapa batas waktu transport masih terbuka.

Increment 154 menambahkan
DNS H2C lokal dan routed serta pemeriksaan MayUseSystemResolver. Per binary,
Go dan Rust lulus 6 sesi H2C dengan 24 POST, 6 penolakan URL rusak, 41 skenario
DNS sebelumnya dan 8 konfigurasi negatif. Rust lulus 1.179 tes library dengan
43 diabaikan. Empat tes interop lulus terpisah. Tersisa 216 jalur tanpa padanan.

Pada 14 Desember 2026, /root/proyek/xray-rust (MT-Box) belum tersedia.
Perbandingan client tertunda. Lanjutkan alur independen dari primary Go,
termasuk Lua DNS, helper cache dan dialer. Rincian bukti
dan gap ada di [roadmap](COMPATIBILITY_ROADMAP.md). Goal tetap aktif.

Pada increment 153,
builder DNS dan runtime Rust memakai protobuf. Sebanyak 12 pesan cocok byte
demi byte dengan Go dan 11 konfigurasi ditolak kedua builder. Setiap binary
lulus 41 skenario DNS langsung dan 8 konfigurasi negatif. Tes library Rust
lulus 1.176, dengan 43 diabaikan. Empat uji interop juga lulus terpisah.
Masih ada 217 jalur tanpa padanan. Persentase parity perilaku belum terukur.

Increment 152 menyambungkan dns.hosts ke registry domain, termasuk alias,
RCode, entri kosong dan useSystemHosts. Go dan Rust lulus 37 skenario DNS
langsung dan 8 validasi negatif per binary. Suite Rust lulus 1.174 tes,
43 diabaikan. Empat uji interop juga lulus terpisah.

Increment 151 menambahkan DNS paralel dengan prioritas kelompok dan batas
waktu per server. Delapan skenario paralel lulus pada kedua binary. Satu uji
pelepasan port gagal sekali saat suite paralel lalu lulus saat diuji sendiri
dan saat suite diulang. Penyebabnya belum pasti.

Increment 150 menyatukan registry GeoIP untuk routing, firewall dan DNS.
Pemilihan server DNS memakai registry domain. Dari 405 kasus Go, 380 hasil
filter cocok termasuk duplikat. Pada 25 kasus Go panic karena dua kelompok
menghitung alamat yang sama. Rust mengembalikan error. Kedua binary lulus
19 skenario DNS dan 7 validasi negatif. Masih ada 218 jalur tanpa padanan.

Increment 149 menambahkan matcher linear dan compact, cache lemah, registry
domain dengan reload bertahap serta pembacaan GeoSite per blok 64 KiB.
Router dan proxy DNS berbagi registry. Mode compact diuji di Linux memakai
aset lokal karena checkout primer tidak menyertakan resources/geosite.dat.
Go dan Rust lulus 23 skenario routing langsung dan 19 validasi per core.
Pemeriksaan struktur masih menemukan 220 jalur tanpa padanan. Uji bind TCP
sempat gagal satu kali secara paralel. Uji kini menunggu EOF sebelum rebind.
Penyebabnya belum pasti. Rincian ada di COMPATIBILITY_ROADMAP.md.

Increment 148 menyatukan pencocokan domain MPH untuk DNS dan router.
Perbandingan Go mencakup 153 aturan, 411 masukan dan urutan hasil termasuk
duplikat. Uji penghapusan inbound HTTP pernah gagal sekali. Pengulangan
terpisah 30 kali lulus, penyebabnya belum diketahui.

Increment 142–147 mencakup interop SlowDNS, SOCKS outbound dan UDP, perbaikan
reset H2 setelah EOF serta TLS TCP melalui HandlerService. Batas dukungan TLS
dan rincian skenario peer ada di COMPATIBILITY_ROADMAP.md.

Increment 141 menyambungkan fallback Trojan ke startup JSON, protobuf dan
HandlerService. Lima kasus raw TCP/UDP, PROXY v1/v2 serta tiga TLS SNI/ALPN
berhasil pada kedua arah Go/Rust. Jalur fallback memakai backend TCP, UDP
dan Unix; uji TLS memverifikasi data awal dan relay dua arah.

Increment 140 menyambungkan konfigurasi dan akun Trojan ke HandlerService.
CLI Go dan Rust mengelola core lawan dan menguji relay TCP dua arah. Pada
SlowDNS, klien API Go mengelola SSH, Shadowsocks biasa dan Trojan dengan
kedua ujung relay di Rust. Pengujian ini belum membuktikan interoperabilitas
transport SlowDNS dengan peer independen.

Increment 141 diuji melalui fallback API dan TLS pada listener konfigurasi.
Peringkat nama, ALPN, dan path diverifikasi bersama PROXY v1/v2.

Increment 139 memeriksa timeout akun TCP VMess, VLESS, Trojan dan Shadowsocks
biasa. Enam belas kasus lintas Go dan Rust lulus. Pada Trojan dan Shadowsocks,
timer server dan outbound bekerja terpisah. Setelah satu kiriman dan balasan,
aplikasi SOCKS menerima EOF sekitar detik 2, 4 atau 6 sesuai timer pertama
yang kedaluwarsa. Ini belum mencakup UDP, multiplex, batas buffer saat macet
atau semua variasi payload pertama.

Increment 138 memakai userLevel Freedom untuk timeout TCP dan membatasi
splice Linux ke jalur TCP langsung yang sesuai. Pengujian StatsService lintas
core memeriksa kedua penghitung unduhan sebelum dan sesudah EOF. Perilaku
Android dan perpindahan jalur Vision masih perlu diverifikasi.

Increment 137 memeriksa pembacaan respons HTTP/1 CONNECT secara bertahap.
Go dan Rust menolak empat respons rusak lalu menerima header sepanjang
21.116 byte beserta data awal pada percobaan kelima.

Increment 136 menyamakan frame pembuka SETTINGS dan WINDOW_UPDATE untuk
HTTP/2 CONNECT dengan Go primer. Tujuh skenario lulus pada kedua pengirim.
Pembaca kini mengambil sisa DATA meski koneksi sudah selesai saat GOAWAY.
Sepuluh pengulangan GOAWAY lulus. Tes library lulus 1.132 dengan 43 diabaikan.
Probe XHTTP untuk lima blok header dan 72 kombinasi protokol juga lulus.
Kesamaan HPACK CONNECT dan semua kondisi reset belum terbukti.

Increment 135 menyambungkan level akun HTTP outbound ke timer relay TCP.
JSON servers[].users[] mempertahankan level dan email. Timer kini memeriksa
aktivitas berkala dan mengganti interval saat satu arah selesai. Dengan level
outbound 7 dan connIdle 1 detik, sesi ditutup setelah satu greeting dalam
1,971 detik pada Go dan 2,003 detik pada Rust. Tes library lulus 1.131 dengan
43 diabaikan. Dua tes interop dari kelompok tersebut dijalankan terpisah dan
lulus, termasuk dialerProxy dan 72 kombinasi XHTTP dua arah. Level outbound
protokol lain dan interaksi dengan timer inbound masih perlu diverifikasi.

Increment 134 menyamakan retry HTTP dengan jeda setelah setiap kegagalan,
termasuk 400 ms setelah kegagalan kelima. HTTP membaca payload awal sekali
hingga 500 ms bila sniffing belum menghasilkan data. Probe HTTP/2 Rust dan Go
lulus untuk pemakaian ulang koneksi, dua tunnel bersamaan pada batas 1 dan 2,
GOAWAY, penolakan koneksi cache, serta pengiriman ulang payload saat empat
atau lima percobaan ditolak. Kesetaraan semua frame dan race belum dibuktikan.

Increment 133 menambah jalur TLS/ALPN HTTP/2 CONNECT untuk HTTP outbound dan
reuse koneksi berdasar destination seperti cache pada primary
proxy/http/client.go. Probe peer Go net/http2 menguji Rust dan Go Xray sebagai
sender: sertifikat CA/SAN sementara, Basic auth, bytes server-first dan payload
dua arah lulus. Probe juga memastikan dua CONNECT berurutan dari tiap sender
berbagi peer TCP yang sama; HTTP/1 CONNECT Rust -> Go dan Go -> Rust juga
lulus. Tes HTTP client lulus 5/5, builder TLS API 2/2, cargo check
locked/offline all-targets, binary build, dan format lulus. Pool SlowDNS tetap
session-local untuk mencegah cache destination lintas-carrier.

Increment 132 menutup interop HTTP CONNECT outbound dua arah terhadap primary
Go. Parser JSON inbound HTTP menerima bentuk Go accounts/users sebagai array
akun {user, pass} serta bentuk map lama yang sudah dipakai Rust; accounts tetap
memiliki prioritas saat kedua field hadir. Probe autentikasi Basic di kedua
inbound, greeting server-first, dan payload TCP dua arah melalui origin loopback
lulus pada Rust -> Go dan Go -> Rust.

Increment 131 menutup slice konfigurasi dan handshake HTTP outbound yang
sebelumnya belum tersambung. Protobuf proxy/http/config.proto kini memiliki
counterpart Rust yang dihasilkan dari schema primer, termasuk Account, Header,
dan ClientConfig.server/header. Builder JSON dan API Xray menerima flat
settings maupun satu servers entry, mempertahankan kredensial, level, email,
serta header custom. Handler runtime membaca TypedMessage tersebut, merender
.Source/.Target pada header, menerapkan default navigation headers yang sama
dengan Go, memaksa Proxy-Connection: Keep-Alive, menolak UDP, dan
mempertahankan early bytes setelah respons CONNECT. Carrier SlowDNS dan
dialerProxy kini juga dapat dipakai pada HTTP client path.

Verifikasi 77 schema/descriptor dan generator protobuf juga lulus. Inventaris
saat ini tetap 842/1.097 path (76,8% keberadaan path saja); angka itu bukan
persentase parity perilaku. HTTP concurrent stream admission, GOAWAY dan
recovery seluruh race, retry/policy lifecycle, HTTP Custom khusus SSH,
server-side HTTP edge lengkap, serta matriks test upstream HTTP lebih luas
masih terbuka.
Increment 130 memverifikasi pinning route SOCKS UDP melintasi kedaluwarsa ray
idle. Probe mengirim ke target IPv6 kedua yang normalnya diroute ke blackhole
setelah menunggu 62 detik; target tetap menerima paket melalui outbound yang
dipilih dari tujuan pertama, pada primary Go dan Rust. `proxy/socks/server.go`
mempertahankan `dest` awal untuk setiap `Dispatch`, sedangkan packet metadata
membawa target per-datagram. Tidak ada perubahan runtime; komentar Rust dan probe
interop diperbarui. Tes SOCKS Rust lulus 10/10, paket Go SOCKS/signal/buf lulus,
binary dibangun, dan probe live penuh lulus pada keduanya. Ini hanya bukti
asosiasi IPv6 loopback serta rute dua tujuan, bukan parity SOCKS penuh.

Increment 129 menambah regresi timeout untuk failed UDP reply write. Baseline
memanggil `Timer.Update()` sebelum `PacketConn.WriteTo`; Rust telah memanggil
update sebelum `send_to`, jadi tidak diperlukan perubahan perilaku. Tes memakai
socket IPv4 dengan tujuan IPv6 agar write gagal, lalu memastikan association
tidak berakhir pada deadline awal. Tes targeted lulus; full library lulus 1.113
tes (0 gagal, 43 ignored). Paket Go `proxy/socks`, `common/signal`, dan
`common/buf`, formatter, serta baseline read-only juga lulus/terjaga.

Increment 128 menambahkan interop live SOCKS5 UDP ASSOCIATE IPv6 pada inbound
`::1`. Probe menahan koneksi kontrol TCP, membaca endpoint relay IPv6, mengirim
paket bertujuan IPv6 ke echo UDP nyata, lalu memeriksa payload dan header sumber
balasan. Binary Go primer dan Rust sama-sama lulus seluruh probe SOCKS. Ini
memverifikasi kasus loopback tersebut; idle timeout, malformed datagram, dan
matriks destination/flow IPv6 lain masih terbuka.

Increment 127 menyamakan parsing domain SOCKS5: literal IP dalam ATYP DOMAIN
dinormalisasi menjadi alamat IP dan karakter domain di luar ASCII alfanumerik,
titik, tanda hubung, dan underscore ditolak. Relay live lewat rule `full:` dan
destination TCP membuktikan routing serta payload pada Go dan Rust; nama ilegal
ditutup sebelum port dibaca. Ada perbedaan edge yang disengaja: Go mengindeks
byte pertama untuk domain kosong, sementara Rust mengembalikan error tanpa panic.
Probe Go tidak mengirim kasus itu. Go `proxy/socks`/`common/protocol` lulus; full
library Rust lulus 1.112 tes (0 gagal, 43 ignored), binary build, formatter,
schema/descriptor, dan inventaris lulus.

Increment 126 menyesuaikan urutan parsing command SOCKS5 dengan Go: BIND,
UDP-disabled, dan command tak dikenal membalas status 7 segera setelah header
request tiga byte, sebelum address dibaca. Command Tor resolve/PTR (0xF0 dan
0xF1) dipetakan ke CONNECT TCP seperti primer. Tes live untuk kedua command
mengirim payload melalui tujuan TCP nyata; tiga penolakan memeriksa reply 10
byte dan EOF tanpa mengirim ATYP. Probe lulus pada binary Go dan Rust. Full
library serial lulus 1.110 tes (0 gagal, 43 ignored); binary build, tes Go
terpilih, dan formatter juga lulus.

Increment 125 memperluas probe SOCKS live dengan CONNECT IPv6 penuh: client
IPv6 ke listener `::1`, destination IPv6 loopback, validasi reply IPv6 yang
memuat alamat dan port listener, serta relay payload dua arah. Probe lulus pada
binary primer Go dan Rust. Ini memperluas bukti perilaku yang sudah ada pada
parser; belum menambah implementasi Rust.

Increment 124 menyamakan pembacaan kredensial SOCKS5 dengan vector tes Go,
perlakuan parser request terhadap version/RESERVED, penutupan tanpa reply untuk
ATYP tak dikenal, serta alamat dan port gateway pada reply CONNECT. Probe
loopback independen lulus di binary primer Go dan Rust, termasuk payload relay
pada listener `0.0.0.0`; tes Go `proxy/socks` dan `common/protocol` juga lulus.
Suite library serial lulus 1.109 tes (0 gagal, 43 ignored), build binary, check
semua target, formatter, dan verifikasi 77 schema beserta descriptor set lulus.

Increment 123 memakai pemilih protokol SOCKS yang sama untuk konfigurasi
socks dan mixed; byte awal selain SOCKS4/5 dikembalikan ke handler HTTP.
Akun HTTP Basic hanya aktif jika auth bernilai password, mengikuti konfigurasi
inbound Go; daftar akun bersama auth noauth tidak mengaktifkan autentikasi.
Empat skenario CONNECT HTTP loopback (kredensial hilang, salah, benar, dan
akun pada mode noauth) lulus di binary Go dan Rust. Suite library serial
lulus 1.107 tes, 0 gagal, 43 ignored setelah perubahan ini.

Increment 122 menambahkan CONNECT SOCKS4 dan SOCKS4a pada inbound SOCKS.
Delapan skenario loopback lulus pada binary Go dan Rust, termasuk payload
yang dikirim bersama handshake, domain localhost, alamat IPv4-mapped,
batas buffer 8.192 byte, serta penolakan BIND dan autentikasi password.
Suite library serial lulus 1.107 tes tanpa kegagalan, dengan 43 ignored.
Lihat [prosedur interop SOCKS](../testing/interop/socks/README.md).

Increment 121 menambahkan counter inbound UDP yang mengikuti policy system,
read, write, dan pipe overflow worker primer. Tes loopback lawan CLI pada core
Go dan Rust menyeberangkan UDP dokodemo-door, SOCKS5, dan Shadowsocks AES-128-GCM
di kedua arah. Skenario menguji setiap arah policy, manager noop, query/reset,
handshake SOCKS, source-port pertama, source asing, fragment, reserved bytes,
body kosong, truncation 8.192 byte, respons oversized, dan socket keluar yang
sama untuk tujuan SOCKS kedua. Balasan oversized menjadi datagram kosong sesuai
perilaku buffer Go. Transfer TCP StatsService tetap lulus enam skenario pada
setiap core. Tes Go upstream terpilih lulus. Suite library serial lulus
1.105 tes, 43 ignored. Dua tes sempat gagal dengan AddrInUse pada run paralel
dan lulus saat diisolasi. Pemeriksaan formatter dan whitespace lulus. Batas
yang belum diverifikasi mencakup SOCKS IPv6 serta timeout dan backpressure,
selain accounting pada transport dan protokol lain.

Increment 120 menambahkan enam RPC StatsService pada listener API dan memakai
manager yang sama dengan runtime. Objek stats mengaktifkan manager. Nilai null
atau field yang tidak ada memilih NoopStatsManager. Policy sistem mengatur
counter per arah. Klien Go lulus 1.720 pemeriksaan pada masing-masing server
Go dan Rust. CLI kedua implementasi juga lulus enam skenario TCP per core,
termasuk registrasi awal dan reset setelah EOF. Library lulus 1.105 tes tanpa
kegagalan, 43 diabaikan secara default. Empat dari 43 tes dijalankan terpisah
dengan peer Go dan lulus. GetSysStats, waktu pembaruan saat splice, accounting
UDP inbound serta batas framing transport masih terbuka. Lihat
[prosedur interop](../testing/interop/stats_api/README.md).

Inventaris 13 Desember 2026 mencatat 842 dari 1.097 path wajib (76,8%
keberadaan path), termasuk 536/651 source, 151/254 tes, 73/83 hasil generator,
77/77 schema dan 5/32 file lain. Angka ini bukan persentase penyelesaian
perilaku; ukuran berbobot untuk parity seluruh goal belum tersedia.


Increment119 menyatukan seluruh manager, counter dan online-map aplikasi/runtime.
Registrasi duplikat, get-or-register atomik, noop, visitor di bawah lock bersama,
Unix timestamp/refcount IP dan signed counter overflow kini mengikuti primer.
Fixture independen Go berisi 28 observasi yang cocok seluruhnya pada Rust dan
stabil lima run Go; kelompok manager Rust lulus sepuluh pengulangan. Tes relay
nyata membuktikan TCP/UDP tetap berjalan dengan manager noop. Full library final
1101 lulus, 0 gagal, 42 ignored; dua interop streaming Go dijalankan eksplisit dan
lulus 30/29 pemeriksaan. Tes padding XTLS lama yang menolak nilai acak nol dikoreksi
sesuai range primer dan lulus seratus pengulangan. StatsService wire RPC, policy
counter/runtime accounting serta gap channel/protokol/transport/struktur/test
masih terbuka. Build/check seluruh target, 155 kasus CLI berikut probe live,
203 pemeriksaan TestRoute per core serta schema/dependency audit lulus.
Goal penuh tetap aktif.

Increment118 menyatukan channel manager aplikasi dan feature runtime ke registry
serta implementasi channel yang sama. Channel memakai nilai bertipe bebas,
buffer 64, registrasi atomik, error duplikat dan Start/Close sesuai primer;
Instance kini menjalankan lifecycle feature statistik. Fixture manager Go asli
cocok untuk 18 observasi; kelompok tes manager Rust lulus 20 pengulangan.
Client Go independen lulus 30 pemeriksaan channel terbatas dan 29 pemeriksaan
channel buatan manager pada masing-masing service Go/Rust. Full library final
1099 lulus, 0 gagal, 42 ignored; dua tes ignored interop itu dijalankan eksplisit.
Build/check seluruh target, 203 pemeriksaan TestRoute per core dan regresi API
CLI lulus. Run awal library mengalami konflik port fixture dokodemo; run awal
CLI timeout pada echo forwarding setelah RemoveRule. Pengulangan lulus tanpa
perubahan implementasi, sehingga kedua kegagalan tetap dicatat sebagai belum
terjelaskan. Kontrak counter/online-map, visitor, integrasi statistik lengkap
dan gap protokol/transport/struktur/test tetap terbuka. Goal penuh masih aktif.

Increment117 menyamakan Close channel statistik dengan worker primer: broadcast
yang berjalan dan publisher yang sudah menunggu tetap dikendalikan konteksnya;
subscriber ditutup setelah worker selesai. Publikasi sebelum Start, drain buffer
sebelum EOF dan jalur nonblocking dengan buffer siap juga disamakan. Fixture
independen menjalankan channel Go asli: 12 observasi stabil dalam 10 pengulangan
dan seluruhnya cocok pada Rust. Tes itu menemukan dan memperbaiki race EOF yang
mendahului pesan rendezvous yang sudah terkirim. Full library final 1096 lulus,
0 gagal, 41 ignored; interop Go ke Rust lulus 30 pemeriksaan streaming dan
fixture Rust lulus 20 pengulangan. Race restart serentak, integrasi manager/feature channel dan
skenario deadline/panic Go belum sepenuhnya setara; goal penuh tetap aktif.

Increment116 menambahkan PublishResult dan SubscribeRoutingStats saat channel
statistik disuntikkan, sesuai mode unit-test primer. Kedua alias service memakai
stream HTTP/2 dengan flow control, selector, error, cancel, batas subscriber,
stop/restart dan groups. Konteks DNS lazy dibagikan antara matcher, respons RPC
dan stream. Probe Go yang sama lulus 30 pemeriksaan pada service Go dan Rust.
Full library final 1095 lulus, 0 gagal, 41 ignored; tes interop baru yang ignored
dijalankan eksplisit dan lulus. TestRoute lulus 203 pemeriksaan per core, mutasi
routing/forwarding TCP/UDP, startup 15 live/14 invalid per core dan 155 kasus CLI
beserta probe live lulus. Build/check seluruh target, schema dan audit dependency lulus. Close saat
broadcast masih lebih cepat daripada Go; race restart/deadline dan integrasi
manager channel belum setara penuh. Reguler runtime tetap stats-disabled seperti
Go. Gap observatory/Lua/geodata, struktur dan protokol/transport/test lain serta
race listener intermiten tetap terbuka; goal penuh masih aktif.

Increment115 menyambungkan TestRoute ke matcher/router/balancer runtime yang
sama dengan API mutasi. Selector field mengikuti prefix Go; port dibungkus ke
uint16, enum network kanonis dipertahankan, dan VlessRoute tidak diproyeksikan
sesuai fieldMap primer. Konteks DNS lazy dipakai bersama oleh pencocokan dan
respons. Probe Go independen lulus 197 pemeriksaan kontrak/kondisi serta enam
kasus DNS pada masing-masing core. PublishResult tetap no-op dan subscription
mengembalikan error statistik disabled, sesuai registrasi service primer;
streaming dengan channel statistik yang disuntikkan belum diimplementasikan.
Full library 1093 lulus, 0 gagal, 40 ignored; build/check semua target, regresi
AddRule/balancer TCP/UDP, 15 routing startup/14 validasi pada kedua core, 155
kasus CLI, schema dan audit dependency lulus. Run awal sempat gagal pemeriksaan
TCP listener Shadowsocks setelah removal; run full berikutnya lulus tanpa
perubahan kode listener. Penyebabnya dan konflik SlowDNS intermiten sebelumnya
belum terbukti selesai. Goal penuh tetap aktif.

Increment114 menyambungkan GetBalancerInfo/OverrideBalancerTarget ke router
runtime bersama dan AddRule ke konstruksi pool random/roundrobin transaksional.
Kandidat memakai manager outbound hidup, prefix literal dan urutan tag tersortir;
override diterapkan langsung, sedangkan target override tak terdaftar gagal saat
dispatch. Balancer kosong menghentikan pencocokan rule lalu memakai default.
Probe Go independen pada kedua core membuktikan mutasi pool, override, kandidat
add/remove dan cursor roundrobin ketika jumlah kandidat berubah. Full library
1092 lulus, 0 gagal, 40 ignored; 155 kasus API CLI, 41 kasus routing CLI serta
probe forwarding kedua core lulus. Build binary, check seluruh target, 77 schema/
descriptor dan audit dependency lulus. Observatory/fallback, leastping/leastload, TestRoute,
statistik routing dan gap lain tetap terbuka. Run full awal sempat gagal rebind
UDP SlowDNS; dua run full berikutnya lulus tanpa perubahan SlowDNS. Penyebab
intermiten itu belum terbukti selesai. Goal penuh tetap aktif.

Increment113 menyambungkan CLI adrules dan sib ke RoutingService. adrules
memuat semua input sebelum mutasi, memakai replace/append sesuai flag pada file
pertama dan append pada file berikutnya. sib membangun rule source-IP kanonis;
reset menghapus label lalu menambahkan rule dalam deadline yang sama. Sebanyak
41 kasus CLI pembanding Go lulus untuk output/status/payload, ditambah uji output
progres dan empat penolakan input invalid sebelum RPC. Probe live pada kedua
core membuktikan blokir/echo SOCKS berubah dan CLI Go membaca urutan rule akhir.
Full library 1090 lulus, 0 gagal, 40 ignored; check seluruh target dan 155 kasus
regresi API CLI juga lulus. Builder leastload, validasi root config di luar
routing dan teks diagnostik invalid belum lengkap. Seluruh 23 command kini punya
jalur eksekusi, tetapi kesetaraan semua opsi/skenarionya belum terbukti. Goal
penuh tetap aktif.

Increment112 menyatukan builder routing JSON startup dengan RoutingRule
protobuf dan compiler AddRule. localIP/localPort/vlessRoute/attrs kini bekerja
saat startup; alias domains/source, StringList dan batas port dibandingkan
dengan 42 fixture builder Go. Rule tanpa target/kondisi efektif, label duplikat,
IP/port/regex salah kini menggagalkan build. Geosite mendukung filter semua
atribut berdasarkan keberadaan key; entry asset invalid dilewati dan hasil
filter kosong tidak cocok dengan tujuan apa pun. Registry reload/streaming
loader belum setara Go. Interop kedua core lulus 15 skenario routing hidup dan
14 validasi startup, probe mutasi AddRule TCP/UDP, serta 155 kasus API CLI dan
suite live handler/routing. Full library 1090 lulus, 0 gagal, 40 ignored;
check semua target, 77 schema/descriptor dan audit dependency lulus. Struktur
source 535/651 dan test 151/254 hadir, dengan 256 counterpart wajib masih hilang;
ini jumlah path, bukan persentase parity perilaku. Goal penuh tetap aktif.

Increment111 menyambungkan local IP/port, VLESS route dari byte UUID wire,
dan attributes HTTP ke konteks serta matcher AddRule kanonis. Listener membawa
alamat lokal per koneksi tanpa membagikan metadata antar koneksi; SOCKS UDP
memakai socket ASSOCIATE sendiri. PlainHTTP mengisi method/path/header dan
protokol, sementara sniffer mengisi attributes untuk HTTP di dalam tunnel.
Fixture Go kini mencakup 49 build rule dan 2.400 hasil pencocokan. Probe Go
independen pada kedua core nyata memverifikasi blokir/forward SOCKS TCP/UDP,
VLESS route, attributes HTTP tersniff dan PlainHTTP. Full library lulus 1087
tes, 0 gagal, 40 ignored; setelah koreksi metadata SOCKS UDP, lima tes SOCKS,
build binary dan probe kedua core kembali lulus. Check seluruh target, 77
schema/descriptor dan audit dependency juga lulus. Pada increment111 builder
JSON startup belum menyambungkan metadata tersebut; ditindaklanjuti increment112.
Dynamic balancer, geodata reload, webhook, RPC routing lain dan kesetaraan seluruh
metadata/protokol/transport belum selesai. Detail bukti dan batas increment111
ada di COMPATIBILITY_ROADMAP.md. Goal penuh tetap aktif.

Increment110 menambahkan AddRule dengan Config/TypedMessage protobuf kanonis,
append/replace/clear dan publikasi batch ke snapshot router bersama. Batch yang
gagal tidak mengubah state. Kompilasi rule memakai lock mutasi terpisah sehingga
pembaca tetap memakai snapshot sebelumnya saat geodata dibaca. Matcher untuk
kondisi yang didukung dibandingkan dengan Go melalui 39 build rule dan 1.368
hasil pencocokan independen. Prefix protokol peka huruf besar/kecil, item kosong,
user regexp dan domain bertitik akhir kini mengikuti kasus primer yang diuji.
Target kosong pada rule kanonis menghentikan pemilihan dan tidak melanjutkan
ke rule berikutnya. Pada increment110, dynamic balancer, geosite, local IP/port,
VLESS metadata, attributes dan webhook masih ditolak pada AddRule; sebagian
ditindaklanjuti pada increment111 di atas.
CLI adrules/sib dan RPC routing lain juga belum lengkap.
Verifikasi increment110: full library 1086 lulus, 0 gagal, 40 ignored;
probe AddRule independen pada kedua core nyata dan check semua target lulus.
Sebanyak 77 schema/descriptor, regenerasi protobuf dan audit 72 deklarasi
dependency ber-features juga lulus. Ini belum membuktikan parity seluruh core.

Increment109 menyambungkan RemoveRule ke router runtime bersama. Penghapusan
memakai ruleTag, menolak label kosong, dan sukses tanpa perubahan bila label
tidak ditemukan. Snapshot rule/balancer dibagi oleh dispatcher dan kedua
antarmuka router; evaluasi/DNS tidak memegang lock mutasi. Uji live pada core
Go dan Rust membuktikan penghapusan rule blackhole memulihkan echo SOCKS TCP.
Shutdown webhook pada penghapusan tetap gap karena webhook belum tersambung
ke Rule runtime. Pada increment109, AddRule dan RPC lain masih terbuka;
dukungan AddRule berikutnya dijelaskan pada increment110.
Full library lulus 1084 tes, 0 gagal, 40 ignored; uji konkurensi mempertahankan
snapshot lama ketika rule dihapus saat DNS berjalan. Check seluruh target dan
interop API CLI tetap lulus.

Increment108 menambahkan RPC ListRule pada RoutingService memakai router yang
sama dengan dispatcher. RuleTag, urutan rule, label kosong/Unicode, dan tag
outbound kosong untuk target balancer mengikuti baseline primer. RoutingService
bisa diaktifkan sendiri atau bersama HandlerService. Message command dihasilkan
dari schema primer; pada increment108 RPC lain, termasuk AddRule/RemoveRule dan
override balancer, tetap belum tersambung. Uji kedua core nyata dengan CLI Go
dan Rust menghasilkan output ListRule identik untuk matriks yang diuji. Full
library lulus 1082 tes, 0 gagal, 40 ignored.

Increment106 memperluas builder `adu` agar juga menerima user VLESS dengan
account protobuf kanonis, email, level, UUID, dan flow yang dimodelkan. Runtime
VLESS kini menyimpan flow untuk otorisasi; Vision menolak request UDP sebelum
mengirim response header, sesuai baseline Go. Konfigurasi server mewajibkan
`decryption: "none"`. Reverse VLESS, akun yang lebih luas, dan perilaku
konfigurasi lainnya tetap belum lengkap.
Builder `adi`/`ado`/`adu` berjalan di atas HandlerService Xray standar.
AddInbound mendukung HTTP, SOCKS, Shadowsocks biasa, SSH, dan Dokodemo;
AddOutbound mendukung Freedom, Shadowsocks biasa, dan SSH. Stream yang dibangun
terbatas pada raw TCP dan SlowDNS, dengan penolakan eksplisit untuk field yang
belum terwakili. Interop memakai kedua core nyata: Add/List/Remove handler,
Shadowsocks user dan VLESS user berhasil; CLI pasangan membandingkan state, dan
listener HTTP yang dihapus berhenti menerima koneksi. Ini belum membuktikan
semua konfigurasi, protokol, atau transport Xray.
Tidak ada RPC terpisah untuk mengelola UDPGW; UDPGW tetap modul opsional dari
konfigurasi startup, dan opsi gateway pada SSH tetap bagian konfigurasi SSH.
rawRequest melalui API, HTTP Custom, serta builder API untuk protokol/transport
lain masih menjadi gap.
Increment107 juga menyelesaikan forwarding DNS-flag UDPGW melalui resolver
sistem sambil mempertahankan routing dari tujuan client; interop langsung dengan
MT-Box/rust_proxy masih terbuka.

Validasi API CLI (increment106): 21 perintah sudah mengirim RPC nyata; `adrules`
dan `sib` masih belum diimplementasikan. 155 skenario CLI mencocokkan output,
status, dan request protobuf; uji live tambahan memverifikasi `adi`/`ado`/`adu`
terhadap kedua core nyata. Urutan map handler dinormalisasi dan satu warning
timestamped Go saat `adu` difilter, sehingga dua perbedaan output itu tidak
diklaim byte-identik.
Perbandingan deadline menerima dua pesan DeadlineExceeded yang berbeda akibat
race Go sendiri; kesetaraan teks error untuk race itu belum terbukti.
Go mengamati perubahan state, termasuk user VLESS, dan listener inbound yang ditutup. Fixture
Stats/Logger dan method Routing selain ListRule hanya membuktikan client,
bukan implementasi server Rust.
Pada core Go nyata, override balancer dari CLI Rust memutus echo TCP melalui
blackhole dan penghapusannya memulihkan echo; query Go mengamati state sama.
Output bi/rmu juga diuji terlihat sebelum RPC berikutnya selesai. Invocation
bo tanpa target masih berbeda: Go panic, Rust memberi diagnosis; gap dicatat.
Satu run awal gagal rebind UDP SlowDNS; run terpisah dan full berikutnya lulus,
namun penyebab konflik port intermiten belum terbukti selesai.
Pada 13 Desember 2026, full library lulus 1078 tes, 0 gagal, 40 ignored;
tes Vision/UDP khusus, probe API CLI 155 kasus dengan kedua core nyata,
`cargo check --all-targets`, schema API, audit feature dependency, inventory
struktur/schema, formatting, dan whitespace check lulus.
Regresi 75 skenario Base64 lulus pada increment103. Inventaris path masih 534/651 source dan 151/254
test upstream, dengan 257 counterpart wajib belum ada. Persentase keberadaan
file bukan persentase parity perilaku; batas lengkap dicatat di roadmap.

Riwayat hitungan 844 file Go, 1.118 file Rust, 148 paket, dan klaim 385 test
"100% selesai" telah ditarik: angka tersebut bukan audit terhadap checkout
baseline saat ini dan tidak membuktikan struktur ataupun perilaku 1:1.

[COMPATIBILITY_ROADMAP.md](COMPATIBILITY_ROADMAP.md) mencatat increment yang
sudah diuji beserta batasnya. Masih ada gap pada struktur, perakitan config,
service API, transport, protokol, dan test upstream. SlowDNS runtime sudah
terhubung pada tujuh protokol termasuk Shadowsocks TCP, dengan batas interop
yang dirinci di roadmap. Dukungan parsial SSH/UDPGW dan API tidak membuktikan
parity seluruh core. Shadowsocks biasa kini tersedia melalui JSON dan builder Add Handler API
untuk TCP/UDP inbound dan outbound. Pemilihan akun multi-user dan perubahan
registry diuji dengan fixture Go; metadata email/level diteruskan ke session.
Interop SSH-over-SlowDNS xray-rs client ke `rust_proxy` berlisensi lulus untuk
dua sesi SSH independen dengan dua channel forwarding serentak per sesi.
Matriks Go/Rust XHTTP juga telah diverifikasi untuk Shadowsocks TCP: seluruh 72
kombinasi empat protokol, tiga mode, plain/TLS-H1/TLS-H2 dan kedua arah lulus.
UDP Shadowsocks dan opsi XHTTP lain masih merupakan gap. HTTP proxy juga
memiliki uji runtime 100-Continue, CONNECT pipelined, Basic auth/407, user
level, `allowTransparent`, serta rewrite absolute-form ke origin-form. Live
interop dengan Go sekarang mencocokkan respons close-delimited dan malformed;
chunked framing dan beberapa request keep-alive Go masih belum diparitasikan.
Paket VLESS Multiplex kini memiliki codec metadata dan prefix panjang payload
yang diuji dengan fixture wire Go untuk endpoint, UDP GlobalID, target per
datagram, dan batas payload. Server worker TCP dan integrasi command Mux pada
inbound sudah diuji melalui dua child TCP bersamaan pada koneksi nyata. Pembaca
metadata streaming kini satu jalur dengan codec frame dan diuji terhadap EOF
parsial. Helper client TCP satu-child kini melakukan handshake, frame DATA, dan End;
helper diuji terhadap inbound/dispatcher Rust nyata. Increment87–91 kemudian
menambahkan wiring outbound/config, pool multi-child, interop Go dua arah,
pembacaan parsial, dan lifecycle peer End/penggantian ID TCP. XUDP binding dan
GlobalID lifecycle, scheduling/backpressure, reverse mux, serta seluruh kombinasi
transport/flow masih belum diparitasikan.
Audit dependency seluruh 14 manifest lokal/vendor kini memeriksa 72 deklarasi
features eksplisit dan memastikan semuanya memakai `default-features = false`;
Mio dan socket2 vendored juga sudah dipatch untuk target Windows.
Baseline MT-Box client ke `rust_proxy` dan ke ingress SSH/SlowDNS xray-rs
masing-masing lulus empat SOCKS TCP bersamaan. Outbound SSH HTTP Custom xray-rs
ke TCP front `rust_proxy` juga lulus empat channel TCP serentak dengan inline
delay 1 ms; protokol, carrier, dan skenario interop lain tetap perlu dibuktikan.
UDP inbound mem-pin akun pertama per source dan memakai satu ray dengan metadata
tujuan per paket. Worker kini memakai pipe discard-overflow 16 KiB dan sweep
per menit dengan batas idle >120 detik; ray timer memakai flag aktivitas per
interval melalui ActivityTimer bersama. Delapan trace timer Go memeriksa
coalesced update, pergantian timeout, timeout nol dan drop handle. Fixture worker
dan reopen/pinning Go dibandingkan dengan tes Rust.
Tes Go/Rust membuktikan reuse socket dan pemilihan outbound oleh
tujuan pertama; wrapper AddInbound API juga meneruskan datagram. API mutasi user
sudah terhubung ke registry. Anti-probing drain, policy/statistics penuh, firewall
Freedom dan lifecycle dispatcher UDP lengkap tetap terbuka.

Kontrak firewall Freedom kini memiliki builder protobuf canonical dan engine
pemilihan aturan yang dibandingkan dengan Go (33 config, 1377 kueri per config
valid), termasuk union IP negatif, GeoIP eksternal dan default private-IP.
Aturan eksplisit kini diterapkan dari JSON dan Handler API: TCP blackhole/reply,
filter UDP dua arah serta system-DNS precheck dan peer postcheck. Session kini
membawa nama protokol terpisah dari tag; default private-IP aktif pada inbound
Shadowsocks/VMess/VLESS/Trojan/Hysteria, dengan explicit Allow sebagai override.
Tes default Go/Rust memeriksa Shadowsocks TCP/UDP dan identitas vs tag SOCKS.
Freedom JSON/API kini mendukung sockopt.dialerProxy melalui manager runtime,
termasuk bypass firewall entry dan hilangnya metadata tujuan UDP seperti Go.
Tes instance Go/Rust memakai konfigurasi identik. Dialer bersama juga dipasang pada client Shadowsocks TCP/UDP, SOCKS TCP
dan HTTP CONNECT melalui JSON; Shadowsocks tersedia melalui SenderConfig API.
Rantai client Go/Rust memakai server proxy Go nyata dan alamat transport invalid
yang dialihkan handler akhir. VMess/VLESS/Trojan juga menerima dialerProxy pada raw TCP dan TLS, dengan CA
verify terkonfigurasi dan interop peer Go; testpre VLESS berantai ditolak.
VMess/VLESS/Trojan dapat memakai dialerProxy pada WebSocket/HTTPUpgrade none/TLS;
early data `?ed=64` juga diuji untuk ketiganya. Interop Go↔Rust mencakup jalur
itu. Dukungan transport berantai ini belum tersedia untuk SOCKS/HTTP/SSH dan
transport/protokol lain.
Field allowInsecure=true tetap diterima Rust atas instruksi pengguna sebagai
ekstensi sengaja, sedangkan Go menolaknya; pinning dan verifikasi nama khusus
Go belum lengkap. DialerProxy protokol/transport lain, metadata
mux/reverse, logging, sockopt resolver/retry dan
teardown/cancellation penuh masih terbuka; lihat increment 40–43.

Dispatcher TCP/UDP kini memakai default manager runtime saat rule miss, termasuk
handler tanpa tag dan perubahan Add/Remove API. Tag forced/rule yang hilang
menghasilkan error. DNS remote TCP/UDP/DoH kini melewati dispatcher yang sama;
mode +local memakai dial sistem. Parser/query/EDNS dibandingkan langsung dengan fungsi Go. UDP memakai
ray bersama, demultiplexing ID, retry TC/EDNS dan idle timeout satu menit. TLS
DoH, context caller, config/error aggregation dan seluruh skenario test upstream
masih belum parity. Cache per nameserver, merge A/AAAA/negative, singleflight dan
serve-stale telah diperbaiki pada increment 18 dengan 512 fixture merge dari Go;
propagasi context, respons terlambat, migrasi map dan seluruh race cache tetap
belum lengkap.


Audit struktur aktual tersedia di [PARITY_STRUCTURE.md](PARITY_STRUCTURE.md).
Inventaris terakhir menunjukkan 267 padanan path wajib masih hilang.
Semua 77 `.proto` dalam lingkup kini
identik dengan baseline serta lolos perbandingan descriptor; implementasi Rust
handwritten dan test behavior belum otomatis setara. Jangan menyamakan gate
kesegaran inventory dengan gate kelengkapan atau parity runtime.


Increment 20 memperbaiki lookup DNS serial, pemilihan/finalQuery server,
expected/unexpected IP hard filter dan soft preference, irisan query strategy,
serta penyebab error/RCode setelah fallback. Bukti mencakup 4.174 kasus baru dari
fungsi Go asli dan 55 tes DNS, termasuk runtime UDP dan peer Go TCP/UDP/HTTP2.
Ini belum mencakup parallel query, UseSystem, script, full geodata/hosts,
context/deadline caller, atau response/framing proxy DNS. Rincian ada di roadmap.


Increment 21 memperbaiki respons default proxy DNS dan framing TCP/UDP: AAAA
cold-cache, TTL/RCode, silent failure, packet connector, query pipeline dan own-link
forwarding telah diuji. Ada 426 kasus diferensial tambahan plus satu sampel writer
dari fungsi Go dan peer Go yang menjalankan sepuluh query lewat dispatcher Rust.
Pada akhir increment 21 rules/settings belum terhubung; increment 22 di bawah
menyambungkannya. Dukungan ini tetap bukan parity penuh protokol.


Increment 22 menyambungkan settings/rules outbound DNS, Direct/Drop/Return/Hijack,
rewrite TCP/UDP, legacy fields, userLevel dan policy connIdle. Protobuf outbound
DNS dan Endpoint kini dihasilkan dari schema kanonik. Ada 84 kasus builder dan
3.375 hasil matcher dari Go asli; substring matcher mempertahankan kelas byte
LDH baseline. Empat kombinasi jaringan, lazy single upstream dan wire Direct
opaque diuji. Bounded backpressure, Unix, semua context/error, full geodata dan
regex lintas engine masih gap; hasil ini belum membuktikan parity penuh.


Increment 23 memperbaiki pipe shared (limit nol/equality/overshoot, discard,
close/interrupt, wakeup dan error slot) lalu memakainya untuk antrean respons DNS.
Ada 5.320 operasi diferensial Go, liveness concurrent writer/reader, dan test
backpressure/shutdown DNS. Adapter TCP masih memiliki buffer duplex tambahan;
propagasi seluruh inbound, default env/arsitektur dan context/error penuh tetap
gap. Rincian dan perintah reproduksi ada di roadmap dan testing/interop/pipe.


Increment 24 menghapus duplex 8 KiB tambahan pada konektor TCP DNS melalui
adapter CNC langsung di atas shared pipe. Ada 36 script diferensial Go untuk
read/close/cache dan tes cancellation, atomic write serta backpressure TCP DNS.
Public process(stream), dispatcher adapter, full lifecycle/error supervision dan
propagasi buffer semua inbound masih membutuhkan parity lanjutan.

Increment 25 menutup race error framing pada supervisi terminasi upstream TCP
DNS dengan tes Rust/Go tanpa socket. Increment 26 menyambungkan RPC user
HandlerService ke registry handshake Shadowsocks biasa melalui wrapper statis/
dinamis. Bukti baru mencakup 35 kasus service Go dan client Go gRPC resmi melalui
HTTP/2 stdio. Mutasi user protokol lain, AlterOutbound, deadline/error penuh,
dan seluruh parity tetap belum selesai; UDP inbound Shadowsocks kini memiliki
increment runtime terpisah dengan batas yang dirinci di roadmap.


## Executable dan Cargo workspace

Rilis memakai satu executable universal `xray` untuk client/server deployment,
sesuai model upstream. Wrapper `xray-client`/`xray-server` dihapus karena sama-
ukuran dan tetap mengompilasi seluruh core. Cargo workspace dipertahankan untuk
build/dependency, bukan untuk memecah modul core berdasarkan role. Build khusus
protokol belum tersedia; parity 1:1 tetap aktif dan belum selesai.

Verifikasi library terkini: `cargo test --offline --lib` lulus
dengan 980 passed, 34 ignored dan 0 failed (increment 58). Tes yang diabaikan masih memerlukan
peer/reference eksternal; hasil ini bukan klaim bahwa target parity selesai.

Increment 49 menyamakan alur handshake inbound WebSocket dengan prelude listener
Go tambahan dan Upgrader dharak36: camouflage 301, PATCH, validasi header, ED,
batas head/attempt/deadline, serta lazy optional marker. Differential menguji
31 skenario yang sama pada masing-masing server Go/Rust dan tiga method Dialer
Go ke keduanya; matriks rawRequest membawa empat protokol ke kedua server dalam
64 kombinasi plus delapan kasus frame Go. XFF, heartbeat inbound dan seluruh
error/parser/lifecycle belum terbukti; xhttp/splithttp tetap tindak lanjut wajib.

Increment50 meneruskan XFF ke alamat sumber sesi/routing sesuai Go tambahan,
menghubungkan heartbeatPeriod inbound dari JSON, memvalidasi accept/header
pada client biasa/early-data, meneruskan text valid dan menghapus pong ganda.
Verifikasi independen menambah 28 response-validation cases, enam koneksi
routing, sepuluh kasus metadata per server dan ping periodik; differential
handshake/frame kini 33 kasus per server. Trusted proxy primer serta seluruh
error/parser/lifecycle masih belum terbukti setara. Rincian dan satu kegagalan
reservasi port ephemeral pada harness primer dicatat di roadmap increment50.

Increment51 menghubungkan XHTTP H1/H2 packet-up, stream-up dan stream-one
ke VMess/VLESS/Trojan/Shadowsocks biasa. Interop Go primer memeriksa 72 kasus
transport dan 72 kasus core protocol dua arah, dengan plain/TLS-H1/TLS-H2
serta CA verify, ditambah 34 kasus konfigurasi dan 75 skenario inbound per
server. Tes menemukan dan memperbaiki deadlock keep-alive stream-one H1,
CORS pada penolakan host/path dan OPTIONS tanpa preflight. Tes lokal juga
memeriksa h2c. Ini masih dukungan parsial: H3, REALITY XHTTP, XMUX reuse,
downloadSettings, h2Params, serverMaxHeaderBytes, browser/masquerade/gzip,
trusted-XFF dan lifecycle/queue lengkap belum setara; rincian di roadmap.
Jalur dialerProxy XHTTP tetap ditolak dan helper formatting legacy bukan
jalur wire runtime. Passing interop ini bukan bukti seluruh XHTTP 1:1 selesai.

Increment52 memperbaiki upload queue bounded/heap dan admission stream-up,
serta menghubungkan XMUX dan reuse H1/H2 ke client. Dua puluh tes XHTTP lulus
termasuk peer Go: 11 trace queue, pemilihan/retirement slot, 30 skenario reuse
fisik dengan enam flow, 37 konfigurasi, 75 skenario inbound per server,
72 kasus transport dan 72 kasus protokol. Hitungan koneksi H2 cocok pada
skenario tersebut; H1 packet-up masih berbeda karena pipeline/retry Go belum
disamakan. Manager lintas handler, downloadSettings, H3/REALITY, settings dan
keepalive H2 serta lifecycle lengkap tetap terbuka. rawRequest WebSocket
masih memiliki timeout intermiten menuju Go; run yang lulus tidak membuktikan
penyebabnya sudah diperbaiki. Bukti dan batas lengkap ada di roadmap.

Increment53 mengganti upload H1 packet dengan socket raw yang disimpan setelah
write, dan retry byte request yang sama bila write socket pooled gagal. Audit
Go menunjukkan counter unread tidak pernah dinaikkan, sehingga respons H1
normal tidak dibaca; implementasi sekarang mengikuti perilaku itu. Framing,
header dan error diuji melalui PostPacket Go asli memakai overlay read-only,
serta TCP nyata yang menerima beberapa request sebelum mengirim respons.
Pool Rust belum meniru eviction/per-P/GC sync.Pool Go; hitungan koneksi H1 pada
enam flow tetap berbeda. Batching/WroteRequest H2, downloadSettings, H3/REALITY
dan default browser headers/gzip tetap terbuka. Ini belum parity penuh XHTTP.

Increment54 memisahkan penyelesaian write request H2 dari respons upload,
sehingga packet berikutnya dapat dikirim setelah END_STREAM di-flush.
Upload kini memakai pipe bounded dengan admission buffer 8192 byte dan split
yang mempertahankan batas buffer Go. Error upload meng-interrupt pipe agar
writer terblokir terbangun. Peer Go/Rust memverifikasi 24 packet sebelum respons
dan 48 skenario SplitSize; tes tambahan memeriksa flow-control 2 MiB, response
200/503, header CONTINUATION parsial dan error writer. Semua race/reset/close,
peer H2 berkapasitas rendah, SETTINGS/HPACK/keepalive serta gap increment53
yang tidak digantikan bukti baru tetap terbuka. Rincian ada di roadmap.

Increment55 menambah pool koneksi H2 berdasarkan kapasitas stream peer dan
mengalokasikan stream sebelum tugas response dijadwalkan. Enam stream yang
ditahan pada batas 1/2/3 memakai 6/3/2 koneksi pada Go maupun Rust; lima stream
lain tetap bertukar payload sesudah satu stream ditutup. Parser membedakan
extra absen dan extra:null seperti Go; serializer menghilangkan extra absen.
Perbandingan builder independen mencakup 44 kasus. Tes baru memperlihatkan
kesalahan fixture extra:null dan penanganan close peer, yang diperbaiki sebelum
hasil final: 32 tes XHTTP termasuk interop, 973 library/31 ignored,
check all-targets, rustfmt dan 77 schema lulus. Limit SETTINGS dinamis/default tanpa limit, reset/PING,
GOAWAY/retry, idle/coalescing dan semua gap yang belum digantikan bukti baru
masih terbuka. H2 memakai default-features=false dengan hanya fitur unstable
untuk observasi active stream. Lihat increment55 di roadmap untuk hasil akhir.

Increment56 menghubungkan endpoint downloadSettings XHTTP terpisah (alamat,
TLS/CA/SNI/ALPN, host/path/query, metadata dan XMUX masing-masing leg) pada
VMess/VLESS/Trojan/Shadowsocks biasa. Matriks independen Go↔Rust lulus 144 kasus
packet-up/stream-up dengan pasangan plain/TLS-H1/TLS-H2 dan target menutup setelah
echo terakhir. Tes itu menemukan kehilangan data akhir dan deadlock; server H1
kini menunggu flush socket, response inbound dipertahankan sampai full close,
adapter VMess menunggu kedua arah dan Shadowsocks meneruskan wakeup read/write.
Suite XHTTP lulus 38 tes, builder Go/Rust 59 kasus, library 979/32 ignored,
serta 10 tes Shadowsocks termasuk interop TCP/UDP Go. Schema tetap 77 identik,
277 path wajib masih hilang. Download non-XHTTP/REALITY/H3/sockopt/dialerProxy,
validasi nested canonical, global pool key, pool H1 dan seluruh gap yang belum
digantikan bukti baru tetap terbuka. WebSocket rawRequest intermiten belum diuji
ulang atau dianggap selesai. Hasil subset ini belum menuntaskan parity 1:1.

Kontrol fixture increment56 memakai dua core Go juga lulus 144 kasus;
check offline all-targets lulus. Lihat increment56 di roadmap untuk perintah,
hash baseline dan rincian bukti.

Increment57 menyamakan syarat marker, interval tetap/negatif, header SSE dan
EOF respons stream-up ketika GET ditutup. Observer H1/H2 Go membandingkan
14 skenario per server; tes waktu virtual memeriksa interval dan cancellation.
Increment58 memasang patch h2 0.4.20 lokal dari MT-box, dengan checksum archive,
diff rekonstruksi dan verifier. XHTTP mengaktifkan pilihan HPACK/pseudo-header
Go, opening SETTINGS/kredit koneksi primer serta threshold update stream 4 KiB.
Pembandingan wire SETTINGS/WINDOW_UPDATE/lima blok HPACK identik dengan Go;
70 unit vendor lulus (382 fixture yang tidak ada di archive di-skip, satu tes
upstream ignored). Check all-targets dan library 980/34 ignored lulus.
Matriks downloadSettings standalone lulus 144, tetapi suite paralel masih
mengalami AddrInUse saat start listener walaupun reservasi/isolasi alamat
diperbaiki. Run serial juga mengalami EOF sebelum payload pertama pada satu
varian Shadowsocks stream-up; dua matriks standalone lulus 144 kasus. Masalah
bind/EOF belum terpecahkan pada increment58; lihat hasil investigasi increment59 berikut.
Rincian kegagalan serta scope bukti ada di roadmap. H3 belum tersedia, dan patch
dependency bukan bukti parity penuh.

Increment59 memperbaiki readiness fixture downloadSettings: warning deprecated
Shadowsocks pada stdout Go sebelumnya dianggap siap, sebelum core selesai
membuka listener. Kini helper menunggu marker ready. Trace syscall sebelum fix
menghubungkan satu EOF 0/8192 dengan backend yang belum listen; bukan bukti
framing h2 rusak. Run serial dengan strace sesudah fix lulus seluruh 41 tes
(120,87 detik), termasuk matriks 144 kasus; kontrol Go-ke-Go lulus 144 kasus
(15,12 detik). Run paralel masih 40 passed/1 failed karena AddrInUse pada VLESS;
penyebab bind tetap belum terbukti. Check all-targets, fmt, diff, provenance h2
dan 77 schema/descriptor lulus. Tidak ada perubahan runtime/vendor baru;
H3 dan parity penuh tetap belum selesai.
Run serial biasa tanpa strace/GODEBUG juga lulus 41/41 (62,82 detik).

Increment60 menelusuri AddrInUse paralel ke port reservasi fixture yang masih
terbuka pada child tes lain sebelum exec (CLOEXEC belum berlaku). Reproducer
terpisah dan syscall trace dengan penundaan exec mencocokkan mekanismenya.
Dua matrix core kini diisolasi per proses; suite dan matriks tetap paralel,
tanpa retry bind/payload. Run paralel sesudah fix lulus 41/41 (37,55 detik),
termasuk 144 downloadSettings. Perbedaan SO_REUSEPORT listener Go vs Rust
masih merupakan gap runtime yang terpisah. H3/parity penuh belum selesai.
Validasi dengan penundaan exec yang mereproduksi konflik sebelum fix juga
lulus 41/41 sesudah isolasi (101,34 detik), tanpa EADDRINUSE pada trace.


Increment61 menghubungkan listener sistem dan runtime inbound TCP/UDP ke socket2
lalu Tokio. Kebijakan reuse-port mengikuti pemanggil DefaultListener Go yang
mengabaikan error opsi; alias TCP/UDP, gRPC, XHTTP, hub UDP dan KCP memakai
helper yang sama. Interop Linux dengan listener primer Go lulus pada IPv4/IPv6:
TCP/UDP berbagi port, payload identik sebelum/sesudah Go ditutup, dan penolakan
pemilik eksklusif. Tes manager memeriksa sibling removal serta pelepasan port.
Isolasi fixture increment60 tetap berlaku. Tidak ada dependency/fitur baru.
Cabang Darwin/FreeBSD belum dieksekusi; backlog, controller, UDP sockopt penuh
dan lifecycle/config listener lain belum parity penuh. Source final library
lulus 981/0 failed/35 ignored (11,69 detik). H3, rawRequest WebSocket intermiten
dan seluruh gap yang belum ditutup bukti baru tetap terbuka; 277 counterpart
masih hilang, 77 schema/descriptor identik. Hasil akhir suite XHTTP/check dan
cleanup dicatat pada increment61 roadmap.

Verifikasi XHTTP source final increment61 memberi **40 passed/1 failed**
(25,28 detik): assertion h2 Store::drop self.slab.is_empty() pada matriks
VLESS/stream-one/TLS-H2. Standalone dengan backtrace kemudian lulus 72 kasus
(5,67 detik), sehingga pemicu intermiten belum dianggap selesai. Assertion
unstable upstream dan lifecycle/cancellation perlu ditelusuri; tidak ada patch
yang menonaktifkannya. Ini berbeda dari bind race fixture increment60.
Check final all-targets lulus (18,48 detik), provenance/fmt/schema tetap lulus.


Increment62 mereproduksi kelas panic h2 Store::drop secara deterministik:
response body melepas kredit sesudah driver dihentikan dan queue dibersihkan.
Patch vendor mencegah antrean WINDOW_UPDATE baru untuk receive side yang sudah
tertutup; kredit tetap diperbarui, release berlebihan tetap ditolak dan assertion
cleanup tetap aktif. Tes empat skenario memeriksa payload, kredit nol dan wired
stream nol setelah shutdown, lulus; library 982/0 failed/35 ignored dan XHTTP
paralel 42/42 lulus, termasuk Go↔Rust 144 downloadSettings/72 transport/72 protocol
cases. Check all-targets, provenance 69 file, fmt dan 77 schema/descriptor lulus.
Kegagalan increment61 tidak dihapus dari catatan; bukti baru menutup mekanisme
late release ini, bukan seluruh lifecycle/cancellation H2. Detail patch/hash,
perintah serta batas bukti ada di increment62 roadmap. H3 dan parity penuh
masih terbuka; 277 counterpart wajib belum ada.


Increment63 menghubungkan inbound Linux sockopt mark, keepalive idle/interval
dan congestion dari JSON/protobuf ke listener TCP/UDP serta accepted TCP.
Error penerapan opsi dicatat nonfatal seperti getControlFunc Go; kombinasi
keepalive dengan product int32 negatif ditolak sebelum TCP bind, UDP mengabaikan
field khusus TCP. Observer baseline primer read-only cocok 56 kasus live
IPv4/IPv6, termasuk nilai default kernel, mark negatif, enable/disable keepalive,
congestion valid/tidak tersedia dan overflow validasi int32. Tes konfigurasi
melewati wrapper TCP/WS/HTTPUpgrade/XHTTP serta StoredInbound protobuf; tes manager
memeriksa SO_MARK UDP dan rollback bind keepalive invalid. Field sockopt inbound
lain ditolak eksplisit; outbound, original-destination UDP, platform lain dan
seluruh socket policy lain masih parsial. Ada 276 counterpart wajib hilang dan
77 schema/descriptor identik. Rincian verifikasi akhir/batas ada di roadmap63;
nama file baru transport_sockopt.rs tidak membuktikan builder lengkap 1:1.

Verifikasi source final increment63: library 985/0 failed/36 ignored, XHTTP
paralel 42/42, opsi socket 8/8 (56 kasus Go/Rust), all-targets/fmt/provenance/
inventory/schema lulus. Tidak ada perubahan dependency/vendor; field dan platform
yang belum didukung tetap gap parity yang dicatat, bukan dianggap selesai.

Increment64 menghubungkan recvmsg/control bytes dan original-destination UDP
Linux melalui patch kecil vendor socket2 0.5.10, default-features=false,
fitur all yang sudah dipakai. Root tetap melarang unsafe; libc tetap internal
dependency. 80 kasus socket Go/Rust lulus termasuk IPv4/IPv6, truncation payload
dan control, 46 kasus parser mencatat satu penolakan aman versus panic Go;
malformed cmsg lain juga dapat berbeda karena kapasitas slice Go. Ini belum
full parser parity. Library 985/0 failed/37 ignored, sockopt 8/8 (56 Go/Rust),
XHTTP 42/42 dan all-targets lulus pada produksi final. Provenance vendor socket2
13 file dan h2 69 file exact; 77 schema identik, 276 counterpart masih hilang.
Hub buffer size, antrean penuh/kapasitas0 dan close/read-error lifecycle masih
gap konkret, serta transparent inbound umum/protobuf/TProxy belum terhubung.
Rincian dan bukti peer final/cleanup ada pada roadmap increment64.

Peer UDP final juga lulus empat pertukaran Go/Rust dua arah IPv4/IPv6;
80 socket dan 46 parser cases lulus 1,46 detik. Cleanup increment64: 14 path target/debug dan /tmp milik pengujian dihapus setelah semua proses terminal; 2.56 GiB apparent, ruang bebas 51.69 -> 54.25 GiB. Cache dan baseline tetap dipertahankan.

Increment65 memperbaiki UDP Hub: buffer8192, drop-new saat cache penuh,
rendezvous kapasitas0/cancellation, close/Drop melepas fd sinkron, buffered
packets tetap dapat dikuras dan read error menutup cache. Patch vendor Mio
1.2.5 mengubah pemetaan EPOLLERR ke read-ready seperti Go; real ICMP read error
yang sebelumnya timeout kini lulus. 14 case Go/Rust IPv4/IPv6 membuktikan alur
queue/close/read-error/WriteTo, ditambah cancellation/drop regression Rust.
Library987/0failed/38ignored, XHTTP42/42, original-dest80+46+4 peer exchanges,
shared bind Go/Rust dan all-targets lulus. Clippy all-targets masih gagal pada
35 lib/40 lib-test lint lama; bukan gate hijau. Mio71/socket2 13/h2 69 file exact,
77 schema identik dan 276 counterpart masih hilang. Multi-consumer channel Go,
custom masks/transparent inbound/TProxy/non-Linux dan gap besar lainnya tetap
terbuka. Hasil final serta cleanup dicatat pada roadmap65.


Cleanup increment65 setelah semua test/build handle terminal: 28 path target/debug dan /tmp milik pengujian dihapus; 4.43 GiB apparent, ruang bebas 49.70 -> 54.10 GiB. Cache, baseline dan artefak proyek lain dipertahankan.

Increment66 menambahkan Dokodemo TCP/UDP pada listener runtime, rewrite/
port-map, dispatcher UDP, dan metadata followRedirect. Differential peer primer
lulus 27 config/protobuf, 12 FakeUDP socket, serta 16 instance relay Go/Rust
IPv4/IPv6. Metadata redirect diuji dengan destination injection, belum dengan
aturan TProxy/NAT kernel sungguhan. Unix Dokodemo, FakeUDP OpenBSD dan platform
non-Linux masih gap. Library final lulus 989/0 gagal/39 ignored, check semua
target, generated protobuf dan inventory 77 schema/descriptor; 276 padanan
path masih hilang. Lihat increment66 roadmap untuk hash baseline dan batas tes.
Setelah seluruh proses berhenti, target/debug dan `/tmp/xray-inc66-*` dibersihkan;
2.7 GiB artefak debug dilepas (ruang tersedia 63 GiB).


Increment67 menambahkan endpoint Unix pathname dan abstract `@name` dari parser
config sampai listener managed. socket2 membangun socket Unix nonblocking, Tokio
menangani accept, dan path filesystem dibersihkan saat close/drop. Dokodemo
stream dapat memakai listener ini; UDPGW serta SlowDNS+Unix ditolak eksplisit.
Tes config dan listener Rust lulus. Eksperimen live relay Go Unix yang sempat
reset tidak dihitung sebagai bukti; interop Go Unix, abstract live exchange,
dan perilaku platform non-Linux masih gap.

Verifikasi lanjutan WebSocket inbound terhadap peer Go `dharak36` juga lulus:
33 skenario handshake pada masing-masing server Go dan Rust, ditambah Go
Dialer GET/PATCH/POST setelah camouflage ke kedua server. Tidak ada perubahan
baseline; target/debug dibersihkan setelah proses terminal.

Follow-up increment68 menyelesaikan forwarding Unix inbound ke handler dan
Dokodemo: fallback destination `localhost`, source `0.0.0.0:0`, dan `portMap`
key kosong cocok dengan baseline. Live relay nyata lulus terhadap satu peer Go
dan satu instance Rust; penyebab uji Go sebelumnya gagal adalah pathname socket
melewati batas panjang Linux. HTTP, VMess, VLESS, Trojan, dan Dokodemo dengan
network TCP/UNIX yang relevan kini memilih jalur Unix eksplisit; SOCKS ditolak
saat build config. Full library 994/0 gagal/39 ignored, 27 config, 12 FakeUDP,
16 TCP/UDP plus 2 Unix Go/Rust live relays, fmt dan check all-targets lulus.
Interop abstract socket dengan Go serta dukungan non-Linux belum diverifikasi;
parity paket/file secara menyeluruh tetap belum tercapai.

HTTP inbound kini juga memvalidasi header respons origin plain HTTP, meneruskan
respons 1xx, mengubah header malformed menjadi 503, membuang field proxy-auth,
`TE`, trailer, dan upgrade, serta mengganti `Connection` menjadi `close`. Ia
mempertahankan extension header yang juga diteruskan baseline Go walau disebut
dalam `Connection`. Transfer-Encoding chunked dipertahankan dengan frame mentah
karena belum ada dechunk/rechunk; parity chunked belum diverifikasi. Respons HTTP menyatakan
`Connection: close` karena routing request berikutnya pada koneksi client yang
sama belum diimplementasikan; loop keep-alive Go masih menjadi gap. Interop
dengan baseline Go mencocokkan respons close-delimited dan malformed, tetapi
belum mencakup chunk decoding atau multi-request per koneksi.
Interop SlowDNS dengan Shadowsocks biasa diverifikasi ulang dua arah terhadap
baseline `/root/proyek/Xray-core`: masing-masing empat aliran TCP bersamaan
lulus echo byte-exact. Shadowsocks UDP/UOT tetap belum dicakup.

Increment87 menambahkan pool client VLESS Multiplex TCP, wiring `multiplex.concurrency`
ke outbound builder, pembagian carrier sampai 1024 sesi, timeout payload awal,
dan idle close. Tes protokol membuktikan dua child berbagi satu carrier; tes
runtime melewati outbound VLESS konfigurasi, inbound VLESS, dispatcher, dan
dua reply XOR. Grup Multiplex lulus 13/13. Ini hanya interop Rust-ke-Rust:
XUDP/UDP GlobalID, reverse mux, scheduler/backpressure penuh, serta peer Go
masih belum diverifikasi. `xudpConcurrency > 0` ditolak agar konfigurasi tidak
diam-diam mengklaim fitur yang belum tersedia. Lihat roadmap increment87.


Increment88 memverifikasi VLESS Multiplex TCP dua arah terhadap binary baseline
Go primer `4d0bfb4d`: Rust outbound ke Go inbound dan Go outbound ke Rust inbound.
Masing-masing dua child serentak lulus reply XOR dan penghitung relay membuktikan
tepat satu carrier fisik. Uji Go menemukan deadlock response-header tertunda;
client kini membaca header pada jalur baca tanpa menahan pengiriman New. Timer
idle client mengikuti sampel 16 detik Go dan tidak mempertahankan ownership
carrier. VLESS 34/34 (termasuk Multiplex 18), config 2/2, serta tes paket Multiplex
Go lulus. Interop ini hanya TCP tanpa flow addon pada carrier TCP; Vision,
transport lain, XUDP/UDP, reverse, cancellation/error/half-close, dan
scheduler/backpressure penuh tetap belum terbukti. Goal parity penuh tetap aktif.
Setelah seluruh proses tes/build terminal, target sementara Multiplex dan target
single-child lama, binary Go peer, serta config Go yang tertinggal telah dibersihkan.
`target/debug` tidak ada; ruang kosong setelah pembersihan sekitar 25 GiB.


Increment89 memperbaiki hilangnya metadata parsial VLESS Multiplex ketika child
selesai atau upload menjadi siap. Server mempertahankan future pembacaan selama
housekeeping, dan single-child client memisahkan future kirim/terima. Payload
DATA pada End/KeepAlive serta frame yang diabaikan kini dikuras; Keep ID tak
dikenal dibalas End biasa. Empat regresi terbukti gagal sebelum patch. Skenario
wire yang sama lulus pada Go primer lalu gagal/reset pada Rust lama, dan kini
lulus pada keduanya. VLESS 39/39, termasuk Multiplex 23 serta interop dua arah,
lulus dengan peer Go diaktifkan. Audit fitur dependency dan format lulus.
Parity End/duplicate-ID, streaming payload parsial, scheduler/backpressure,
XUDP/UDP, reverse, dan kombinasi transport/flow lain masih terbuka; lihat roadmap
increment89. Goal 1:1 penuh tetap aktif.
Setelah proses tes/build berhenti, target sementara increment89, binary Go peer,
dan sisa config pengujian dibersihkan. `target/debug` tidak ada.


Increment90 mengganti pembacaan DATA TCP VLESS Multiplex yang menunggu seluruh
frame menjadi pembacaan bertahap dengan batas panjang wire, dipakai bersama oleh
server dan kedua client. Skenario menahan tail sampai prefix mendapat reply XOR
lulus pada baseline Go dan Rust (New, Keep, serta child berikutnya); Rust lama
timeout. VLESS 46/46, termasuk Multiplex 30 dengan interop Go aktif, lulus.
Panjang 0/65535, EOF parsial, dan child tutup di tengah payload turut diuji.
Paket Multiplex Go, format, whitespace, audit fitur dependency lulus. UDP/XUDP,
reverse, terminal ownership End/duplicate-ID, idle server, scheduler/backpressure,
dan kombinasi transport/flow lengkap tetap gap; lihat roadmap increment90.
Setelah proses pengujian terminal, target sementara increment90, binary Go peer,
dan config sementara dibersihkan; `target/debug` tidak ada. Goal penuh tetap aktif.


Increment91 membedakan peer abort dan local End pada VLESS Multiplex TCP.
Peer End/penggantian ID membatalkan dispatch serta output lama tanpa membalas
End; penulisan frame terantre memeriksa token child di bawah lock writer.
Local completion tetap mengirim DATA terakhir lalu End. Client lokal menutup
child dan melepas slot pool tanpa menunggu acknowledgment. Skenario backend
nyata membuktikan penutupan koneksi lama, penggantian tujuan pada ID sama,
dan carrier tetap dapat dipakai pada Go primer serta Rust. VLESS 50/50,
termasuk Multiplex 34 dengan peer Go aktif, lulus; tes paket Go, format,
whitespace, audit dependency dan struktur/schema juga lulus. Admission/error
handling penuh, semua race/half-close, UDP/XUDP, reverse, idle server,
scheduler/backpressure dan kombinasi transport/flow lengkap tetap gap.
Lihat roadmap increment91; goal penuh tetap aktif.
Setelah proses tes terminal, target sementara increment91 dan binary Go peer
dibersihkan. Tidak ada sisa config Go multiplex atau `target/debug`; ruang
kosong setelah pembersihan sekitar 24 GiB.


Increment92 memperbaiki pemisahan child selesai dan physical write failure pada
server VLESS Multiplex TCP. Tail DATA pada New/Keep dikuras ketika child telah
selesai, tanpa menutup carrier atau mengirim End kedua. Kegagalan physical DATA
atau End kini membatalkan pembacaan carrier yang menunggu payload tail dan
mengembalikan error asal; tidak mencoba End sesudah write DATA gagal. Dua
regresi worker penuh gagal sebelum patch dan lulus sesudahnya. VLESS 53/53,
termasuk Multiplex 37 dengan peer Go aktif, lulus. Lima observasi fungsi/worker
Go asli tersedia di testing/interop/vless-multiplex, dengan fixture yang dibaca
tes Rust. Paket Go, fixture --check, format, whitespace, audit dependency dan
struktur/schema lulus. Kontrak dispatch admission terpisah dari relay lifetime,
input interruption sebelum local completion, seluruh race/half-close,
UDP/XUDP, reverse, idle server, scheduler/backpressure dan seluruh kombinasi
transport/flow masih membutuhkan parity. Lihat roadmap increment92.
Setelah proses tes/build terminal, target sementara increment92 dan binary Go
peer dibersihkan. Tidak ada config Go VLESS mux yang tersisa; `target/debug`
tidak ada. Goal parity penuh tetap aktif.


Increment93 memisahkan admission dan lifetime relay pada VLESS Multiplex TCP.
Rejection admission membatalkan carrier dengan cause asal; kegagalan relay
hanya mengirim error End pada child terkait. Dispatcher accepted-link menutup
route ke handler hilang secara normal, mempertahankan kegagalan backend,
dan meneruskan copy error sesudah cleanup statistik. Konfigurasi identik pada
Go dan Rust membuktikan End normal untuk missing route, error End untuk backend
TCP refusal, serta sibling lama dan child baru tetap bekerja pada carrier sama.
VLESS 55/55, termasuk Multiplex 39 dengan peer Go aktif, lulus. Full library
1043 lulus/0 gagal/39 ignored; tujuh observasi fixture Go serta tes paket Go,
format, whitespace, dependency-feature audit dan struktur/schema lulus.
Semua ignored test, output half-close, normalisasi seluruh cause/error race,
input interruption sebelum relay selesai, native flow/queue/policy/statistics,
idle server, UDP/XUDP, reverse dan kombinasi flow/transport lengkap tetap gap.
Lihat roadmap increment93; goal penuh tetap aktif.
Check all-targets offline/locked juga lulus. Sesudah semua proses terminal,
target sementara increment93, binary Go peer dan log sementara dibersihkan;
config Go VLESS mux tidak tersisa dan `target/debug` tidak ada.


Increment94 memisahkan response shutdown dari akhir relay VLESS Multiplex TCP.
Session mencatat flag terminal pertama; output shutdown normal menutup admission
input lalu menguras input yang sudah diterima, tanpa membatalkan route yang
sedang menyelesaikan bacaan. End terkirim sesudah data respons terakhir meski
relay belum kembali. Error relay terlambat tidak mengubah End atau child yang
memakai ulang ID. Accepted-link copy tidak lagi memanggil normal shutdown pada
copy error. Regresi worker lama timeout; skenario jaringan Go lulus sementara
Rust lama salah mengirim error End untuk backend yang shutdown secara normal.
Sesudah patch, live graceful shutdown dan TCP reset cocok dengan Go, termasuk
tail DATA yang ditahan dan reuse ID. VLESS 57/57 (Multiplex 41) dan full library
1045 lulus/0 gagal/39 ignored. Delapan observasi Go --check, paket Go, format,
whitespace, audit dependency dan schema/struktur lulus. Inventaris source kini
526/651 padanan path; kehadiran path tidak membuktikan parity logic.
Input-only interrupt, seluruh interleaving/error normalization, native flow
queue/accounting, scheduler, idle server, UDP/XUDP, reverse dan semua kombinasi
flow/transport masih gap. Satu intermediate test peer Go gagal ConnectionRefused
dengan sebab belum terbukti; run VLESS dan full library berikutnya lulus.
Lihat roadmap increment94; goal penuh tetap aktif.
Check all-targets offline/locked lulus. Sesudah proses terminal, target
sementara increment94, binary peer Go dan log sementara dibersihkan; tidak ada
sisa config Go VLESS mux atau `target/debug`.

Increment175 menutup 8 berkas `infra/conf` terakhir (geodata,
transport_finalmask, transport_method + 5 berkas tes) dan
`app/geodata/config.pb.rs`. Konfigurasi `geodata` dan `env` root
kini di-build/diterapkan seperti Go (env lewat registry override
proses, bukan `os.Setenv` nyata — crate melarang unsafe); setiap
layer finalmask, `quicParams`, dan settings tcp/raw/kcp/hysteria
divalidasi saat build konfigurasi dengan teks galat Go, Sudoku/
XMC/XICMP tetap Unsupported. Interop driver Go resmi dari baseline
read-only membuktikan byte proto dan teks galat identik untuk
geodata/filter/fragment/noise/realm/quicParams/kcp/hysteria/dll.
Tes lokal terarah 40 lulus, `infra::conf::` 107 lulus, check+fmt
bersih; suite penuh VPS 1.367/0/62. Inventaris struktur
985/1.097 (89,8%). Runtime download/cron geodata serta runtime
realm/xdns/header-custom belum ada; lihat roadmap increment175.

Increment176 menutup 8 berkas `finalmask/realm` (client, config,
config.pb, http, portmap, punch, server, stun): runtime realm
lengkap — STUN discovery (XOR-MAPPED/MAPPED), signaling HTTP
register/heartbeat/events/connect, hole punching obfuscated
(HYRLMv1 + SHA256 XOR), kandidat symmetric-NAT, port mapping
NAT-PMP + UPnP langsung (padanan go-nat), dan build konfigurasi
kini membawa tlsConfig + portMapping ke `realm::Config`.
Interop dua arah lawan Go resmi di VPS lulus (client Rust <->
server Go, client Go <-> server Rust, echo data sesudah punch).
Tes lokal realm 5 lulus/1 ignored, check+fmt bersih; suite penuh
VPS 1.372/0/63. Inventaris struktur 993/1.097 (90,5%).
Wiring runtime finalmask UDP dari konfigurasi (manager) masih
belum ada; lihat roadmap increment176.

Increment 177 menutup finalmask header/custom: evaluator DSL
penuh (variabel, metadata endpoint, semua operasi + error
Go), state store TTL, config prost asli, conn TCP
lazy-handshake, UDP prefix + standalone, dan wiring
infra/conf ke tipe runtime. Interop Go resmi di VPS lulus
TCP/UDP prefix/UDP standalone dua arah. Tes lokal
header::custom 22/1 ignored, infra/conf finalmask 6; check
dan fmt bersih; suite penuh VPS 1.394/0/64. Inventaris
struktur 1.000/1.097 (91,2%). Wiring manager finalmask dari
streamSettings masih belum ada; lihat roadmap increment 177.

Increment 178 menutup finalmask xdns (7 berkas: domain, frag,
resolver, resolver_doh, resolver_tcp, resolver_udp, resp):
runtime DNS tunnel penuh mengikuti Go — encode base32 label
+ alphabet kustom, fragmentasi uplink, resp A/CNAME/TXT/AAAA,
client poll + extraPoll, server piggyback max delay 1s,
resolver UDP/TCP/DoH (H2 + H3 bila ALPN persis ["h3"], 429
Retry-After cooldown), dan build konfigurasi infra/conf
diperdalam sesuai Go XDNS.Build (validasi NewDomain, worker
default 32, skema resolver tcp/udp/https + port 53,
tlsConfig/quicConfig, extraPoll). Protokol xdns lama yang
menyimpang diganti port Go. Interop Go resmi di VPS lulus
dua arah (client Rust <-> server Go, client Go <-> server
Rust; payload kecil + 600 byte terfragmentasi, edns0 4096),
loopback Rust<->Rust juga lulus. Tes lokal xdns 14/2 ignored,
check lib+bins dan fmt bersih; suite penuh VPS 1.397/0/66.
Inventaris struktur 1.007/1.097 (91,8%). Wiring manager
finalmask dari streamSettings masih belum ada; lihat roadmap
increment 178.

Increment 179 menutup finalmask noise (5 berkas: conn_test,
lua, lua_benchmark_test, script, script_test): runtime noise
penuh mengikuti Go — item statis segment
bytes/timestamp/counter/nonce/random/ascii/digit + legacy
rand/packet, reset per peer, dan script Lua HandleNoise
dengan plan Add/AddRandom, limit 64 paket/65535 byte, modul
xray.finalmask.noise Random/RandomBetween, engine bersama
per Config, kegagalan script tidak menggagalkan payload
(return error mempertahankan state, exception membuangnya).
Noise lama yang menyimpang diganti; BuiltMask::Noise kini
memegang noise::Config runtime langsung. Interop Go resmi
di VPS lulus dua arah mode statis + script. Tes lokal noise
38 lulus/2 ignored, check+fmt bersih; suite penuh VPS
1.423/0/67. Inventaris struktur 1.012/1.097 (92,3%).
Wiring manager finalmask dari streamSettings masih belum
ada; lihat roadmap increment 179.

Increment 180 menutup proxy/vless/multiplex (5 berkas:
connection, writer, xudp, multiplex_test, session_test):
XUDP runtime dua sisi — server menerima frame UDP dengan
asosiasi GlobalID persisten (rebind antar-carrier tanpa
redispatch, expiry 60 detik, response terantre), client
pool XUDP terpisah dengan xudpConcurrency/xudpProxyUDP443
ter-wire dari konfigurasi, outbound vless connect_packet,
dan encodeBatch/responseReader mengikuti Go. Interop Go
resmi di VPS lulus dua arah (client Rust -> server Go dan
client Go socks-UDP -> server Rust, satu carrier).
Suite penuh VPS 1.435/0/67. Inventaris struktur
1.017/1.097 (92,7%). Lihat roadmap increment 180 untuk
sisa jujur (hash GlobalID, single-XUDP non-mux).

Increment 181 menutup proxy/vless/reverse (4 berkas:
config, config.pb, intranet, public): reverse proxy VLESS
penuh mengikuti Go — portal PublicEndpoint terdaftar
sebagai outbound non-default saat carrier Rvs pertama,
heartbeat ACTIVE/DRAIN, admission ACTIVE-dulu/paling sepi,
bridge intranet maintenance 2 detik rata-rata >16, sesi
kontrol UDP reverse:0, frame New membawa source/local
eksternal, wiring konfigurasi inbound user reverse +
outbound flat reverse (+sniffing), penolakan forward-proxy
dan legacy reverse. Interop Go resmi di VPS lulus dua arah
(bridge Rust <-> portal Go, bridge Go <-> portal Rust;
probe + 1K/8K/64K + 4x64KiB konkuren), filter reverse VPS
13/0/0, skenario lokal lulus, check+fmt bersih. Suite
penuh VPS 1.439/0/67. Inventaris struktur 1.021/1.097
(93,1%). Lihat roadmap increment 181 untuk sisa jujur
(Vision/UDP reverse belum teruji interop, sniffing
excluded belum diteruskan).

Increment 182 menutup sisa proxy/tun (5 berkas:
tcp_lightweight, tun_windows_wfp, tes darwin/freebsd/
windows) sejauh bisa diverifikasi di Linux:
tcp_lightweight.rs adalah state machine koneksi TCP stack
ringan Go (negosiasi opsi SYN/SYN-ACK MSS/window-scale/
SACK/timestamp, receive in-order + held out-of-order +
blok SACK, akuntansi window/cwnd, dup-ACK, retransmit
unacked, FIN/RST) di atas packet.rs, belum ter-wire ke
data path (runner tetap ipstack proyek, timer Go jadi
panggilan retransmit eksplisit); tun_windows_wfp.rs
memport logika pemilihan filter leak (newLeakFilters,
lanWithin, dnsOutsideTUN, bobot, GUID/kondisi) dan layout
repr(C) struktur fwpuclnt persis tabel tes Go, dengan
wfp_block.rs ditulis ulang ke tipe Leak Go — panggilan
engine WFP sendiri belum diport dan block_leaks/
flush_dns_cache mengembalikan Unsupported di semua
platform; tun_darwin.rs/tun_freebsd.rs memport keputusan
murni (gateway, build system routes, default-route
family, resolvconf applied) dan tes platform menjalankan
skenario Go yang murni logika, sedangkan device
utun/kqueue, escape FIB/resolvconf(8), dan filter WFP
elevated tidak diklaim. Tes terarah lokal 38 lulus
(filter tun lokal 69 lulus/2 gagal UDP EPERM sandbox),
filter tun VPS 71/0/1, check lib+bins dan fmt bersih.
Suite penuh VPS 1.476/0/67. Inventaris struktur
1.026/1.097 (93,5%), 71 kurang, 77 skema identik.
Lihat roadmap increment 182 untuk sisa jujur.

Increment 183 menutup common/net (4 berkas:
find_process_ios, find_process_darwin.s, tes darwin,
tes linux): FindProcess darwin (!ios) diport penuh —
matcher socket_fdinfo libproc dengan ranking
exact/local/remote/port, seleksi best/ambiguous, teks
galat dan urutan validasi Go — dengan enumerasi
descriptor macOS lewat helper crate
xray-rs-darwin-libproc (FFI terisolasi karena crate
utama melarang unsafe, pola xray-rs-window); iOS dan
others mengembalikan teks unsupported Go persis;
dispatch find_process mengikuti build tag baseline
dan ProcessFinder by-socket kini aktif juga di macOS
sehingga rule process routing/Lua FindProcess hidup
di sana. net.rs memport IsLocal Go (alamat interface
persis, cache 1 menit) + ErrNotLocal, dipakai jalur
linux dan darwin. Tes darwin menjalankan tabel
matcher Go murni di semua host plus skenario live
cfg macOS; tes linux IPv4-mapped (TCP+UDP) lulus di
VPS sama seperti tes Go baseline di VPS (di sandbox
keduanya gagal: socket v6-mapped tidak terlihat di
/proc/net sandbox). Filter find_process VPS 12/0/0,
check lib+bins dan fmt bersih, helper ter-type-check
dengan cfg macOS dipaksa. Suite penuh VPS
1.484/0/67. Inventaris struktur 1.030/1.097 (93,9%),
67 kurang, 77 skema identik. Lihat roadmap increment
183 untuk sisa jujur (backend libproc belum pernah
jalan di Mac nyata).

Increment 184 menutup finalmask/filter (4 berkas:
config, config.pb prost, filter, filter_test):
runtime source-IP filter mengikuti Go — listener TCP
menutup koneksi tertolak sebelum mask berikutnya,
packet conn UDP membuang datagram tertolak tanpa
menutup socket, unknown/missing ditolak hanya dengan
allowlist, filter kosong mempertahankan listener/
socket, matcher lewat registry geodata IP_REG;
BuiltMask::Filter kini memegang filter::Config
runtime langsung. Tes lokal filter 6 lulus, interop
Go dua arah TCP+UDP di VPS lulus (blocked loopback
tanpa echo, allowed echo). Suite penuh VPS
1.490/0/68. Inventaris struktur 1.034/1.097
(94,3%), 63 kurang, 77 skema identik. Lihat roadmap
increment 184 untuk sisa jujur (wiring manager
finalmask dari streamSettings masih gap lintas
kelompok; parsing PROXY nyata milik proxyprotocol).

Increment 185 menutup app/geodata (3 berkas: geodata,
download, download_test): runtime download/scheduler
geodata mengikuti Go — validasi konstruksi persis
(cron kosong = instance no-op, maks 100 asset, ekstensi
.dat, ResolveAsset lokal+reguler, interval @every
minimal 1 menit, dispatcher wajib bila ada asset),
scheduler cron ParseStandard robfig di waktu lokal
(TZif /etc/localtime + zoneinfo + aturan POSIX, DST
fall-back fire dua kali dan spring-forward lompat hari
seperti robfig), downloader HTTPS/HTTP2 lewat dispatcher
dengan outbound ter-pin (skip DNS resolve), header Lua
guard, sniffing gzip multistream + verifikasi CRC,
batas 256 MiB, redirect https-only maks 20, idle
timeout 30 detik, transaksi swap/rollback/commit, dan
reload registry IP/domain dengan rollback bila reload
gagal. Konfigurasi `geodata` kini dikonsumsi lifecycle
Instance (feature terdaftar, start/close mengikuti
instance), menutup sisa catatan increment 175. Tes
lokal download_test 9 lulus + conf geodata 3 lulus,
interop Go (cron next 20 kasus + teks validasi) lulus
di UTC/Asia-Jakarta/America-New_York lokal dan VPS.
Suite penuh VPS 1.499/0/69. Inventaris struktur
1.037/1.097 (94,5%), 60 kurang, 77 skema identik.
Lihat roadmap increment 185 untuk sisa jujur.

Increment 186 menutup finalmask/proxyprotocol (3 berkas:
config, config.pb, config_test): runtime PROXY protocol
v1/v2 mengikuti Go + go-proxyproto v0.16.0 — client menulis
header (versi 0 = 2, selain 1/2 ditolak) dengan source
dialer atau alamat lokal, inferensi keluarga kedua ujung
(v4 hanya bila keduanya v4, selain itu v6 mapped, jenis
tak cocok LOCAL/UNSPEC); server policy REQUIRE dengan
timeout header 10 detik, pemrosesan lazy sekali, galat
sticky, alamat remote/local dari header; parsing v1
(maks 107 byte, utuh dalam satu buffer baca) dan v2
(command/transport terdaftar, validasi panjang, LOCAL
di-skip+dinormalisasi, batas 4096, TLV mentah
dipertahankan) dengan teks galat go-proxyproto;
BuiltMask::ProxyProtocol kini memegang config runtime
langsung dan ProxyConn menjadi SourceConn filter
(sumber header yang dinilai, pasangan increment 184).
Tes lokal 7 lulus + conf 6 lulus, interop Go dua arah
(v0/1/2 x sumber kosong/IPv4/IPv6 + penolakan REQUIRE)
lulus lokal dan VPS. Suite penuh VPS 1.506/0/70.
Inventaris struktur 1.040/1.097 (94,8%), 57 kurang, 77
skema identik. Lihat roadmap increment 186 untuk sisa
jujur (wiring manager finalmask dari streamSettings
masih gap lintas kelompok).

Increment 187 menutup finalmask/udphop (3 berkas: config,
config.pb, conn): runtime client-only mengikuti Go — server
ditolak `udphop: client only`, interval <5 ditolak, draw
remote/remote_once memutasi dest sebelum dial, ticker hop
acak RandBetween(min, max+1) detik, hop remote menggambar
ulang IP dalam prefix/port dari daftar, hop local redial
lewat dialer dengan socket sebelumnya tetap terbaca (pre)
dan gagal dial memulihkan alamat, write selalu ke remote
terkini, deadline terbawa ke socket hasil hop;
BuiltMask::UdpHop kini memegang config runtime langsung.
Tes lokal 5 lulus + conf 6 lulus, interop Go dua arah di
VPS lulus (client Rust hop local+remote lawan echo Go,
client Go hop socket lokal lawan echo Rust). Suite penuh
VPS 1.511/0/71. Inventaris struktur 1.043/1.097 (95,1%),
54 kurang, 77 skema identik. Lihat roadmap increment 187
untuk sisa jujur (wiring manager finalmask dari
streamSettings masih gap lintas kelompok).

Increment 188 menutup common/geodata/strmatcher (3 berkas
tes: benchmark_indexmatcher_test, benchmark_matchers_test,
matchers_regex_test): gap fungsional nyatanya prefilter
regex Go yang belum ada — Matcher::Regex kini memegang
RegexMatcher dengan required literals (terpanjang dulu,
termasuk prefix bersama alternation hasil factoring
syntax.Simplify Go) dan tail guard 8 posisi + rest
(tailBudget 100000 hanya untuk repeat bersarang) yang
diport dari matchers.go lewat HIR regex-syntax (dep
langsung baru, sudah ada di lockfile), termasuk
translasi \Q...\E RE2 yang tidak didukung crate regex.
Benchmark Go menjadi loop kebenaran atas skenario yang
sama (group full/domain/substr/AC/MPH, index linear/MPH,
regex geosite bare vs prefilter), fuzz Go menjadi
korpus seed deterministik dengan sampleMatch. Tes lokal
filter strmatcher 43 lulus termasuk interop, interop Go
resmi (matriks 16 pola x 20 input lewat Regex.New) lulus
lokal dan VPS. Suite penuh VPS 1.521/0/72. Inventaris
struktur 1.046/1.097 (95,4%), 51 kurang, 77 skema
identik. Lihat roadmap increment 188 untuk sisa jujur.

Increment 189 menutup transport/internet/grpc/encoding
(2 berkas: remoteaddr, remoteaddr_test): port
remoteAddrFromContext/parseTrustedXForwardedFor/
localAddrFromContext mengikuti Go — peer address
dioverride hop pertama X-Forwarded-For (port 0) hanya
bila header marker trustedXForwardedFor hadir di
metadata (marker bisa X-Forwarded-For itu sendiri,
kunci metadata case-insensitive seperti grpc-go),
header tak terpercaya di-log warning/error persis Go
dan diabaikan, tanpa peer alamat 0.0.0.0:0, dan
ParseAddress diport persis (bracket hanya bila
membungkus utuh, trim hanya bila ujung non-alfanumerik,
mapped IPv6 menjadi IPv4). Wiring pemakai nyata:
HunkConnection/MultiConnection menyelesaikan
remote/local addr dari GrpcPeerContext saat konstruksi
seperti NewHunkConn/NewMultiHunkConn,
GrpcListener memegang daftar trusted dari
SocketOptions (bind_with_socket_options, tun/tun_multi),
dan sockopt.trustedXForwardedFor kini dibangun dari
JSON maupun protobuf ke SocketOptions. Tes lokal
remoteaddr 5 lulus termasuk interop + sockopt 2 lulus,
interop Go resmi (matriks ParseAddress 16 input +
TestRemoteAddrFromContext baseline) lulus lokal dan
VPS. Suite penuh VPS 1.525/0/73. Inventaris struktur
1.048/1.097 (95,5%), 49 kurang, 77 skema identik.
Lihat roadmap increment 189 untuk sisa jujur (framing
HTTP/2 gRPC transport belum aktif, network grpc belum
ter-wire sebagai carrier dari streamSettings).

Increment 190 menutup common/task (2 berkas: parallel,
parallel_test): port task.ParallelForN mengikuti Go —
indeks dipartisi chunk kontigu ceil(n/workers) ke
available_parallelism worker thread (padanan
GOMAXPROCS), worker yang error menghentikan chunk-nya
sendiri, worker lain tidak dibatalkan dan menyelesaikan
chunk-nya, error pertama yang tercatat dikembalikan
setelah semua worker selesai seperti errgroup.Wait,
panic diteruskan ke pemanggil. Wiring pemakai nyata
seperti Go: build users vless, shadowsocks, dan trojan
di infra/conf kini memproses client/user paralel ke
slot terindeks (vmess/hysteria/wireguard Go juga
memakai ParallelForN; builder vmess/hysteria Rust belum
punya jalur users yang sama, wireguard pengecualian).
Tes lokal parallel_for_n 7 lulus termasuk interop,
conf vless/shadowsocks/trojan 16 lulus, interop Go
resmi (driver testing/interop/task/parallel.go, 9
skenario GOMAXPROCS ter-pin termasuk probe error yang
mengunci batas chunk dan overshoot) lulus lokal dan
VPS, tes Go baseline TestParallelForN lulus di kedua
tempat. Suite penuh VPS 1.531/0/74. Inventaris struktur
1.050/1.097 (95,7%), 47 kurang, 77 skema identik.
Lihat roadmap increment 190 untuk sisa jujur.

Increment 191 menutup common/utils (2 berkas:
unixsocket, weak_cache): resolve_socket_path dan
split_http_unix_url memport unixsocket.go persis
(@@ di-pad NUL 108 byte di Linux/Android, pemisah :/
pertama, filepath.IsAbs per platform) dan WeakCacheMap
memport weak_cache.go di atas Arc/Weak (load hanya nilai
hidup, store tidak memperpanjang umur, range snapshot
tanpa lock; entri mati dibersihkan malas karena Rust
tidak punya cleanup callback Arc). Wiring pemakai nyata:
webhook router delegasi ke utils, bind_unix menyelesaikan
@@ ter-pad seperti listener Go, confloader external
menjadi FetchHTTPContent nyata (HTTP/HTTPS/Unix socket
filesystem/abstrak/@@, timeout 30 detik, redirect maks
10, hanya 200) plus isRemoteSource dan bentuk deprecated
http+unix://, dan factory/registry geodata memakai
WeakCacheMap ber-kunci UUID seperti Go. Tes lokal terarah
32 lulus termasuk interop dan fetch abstrak @/@@ lawan
bind_unix, interop Go resmi (matriks 16 input +
WeakCacheMap driver) lulus lokal dan VPS, filter VPS 18
lulus. Suite penuh VPS 1.541/0/75. Inventaris struktur
1.052/1.097 (95,9%), 45 kurang, 77 skema identik.
Lihat roadmap increment 191 untuk sisa jujur.

Increment 192 menutup proxy/hysteria (2 berkas:
client_test, protocol_test) dan mengganti stub palsu di
belakangnya dengan implementasi nyata: protocol TCP
request/response + UDPMessage/frag/defrag persis Go,
account Validator UUID/VR, transport QUIC dialer/hub
dengan auth HTTP/3 manual (QPACK stateless kapasitas 0,
status 233, frame TCP 0x401, sesi UDP + cleanup idle),
proxy client (cache satu koneksi, TCP + UDP
writer/reader fragmentasi) dan server (validator,
UserManager, hook listener-owning sejajar masque,
dispatch TCP/UDP dengan replay paket pertama), wiring
infra/conf outbound+inbound (version 2, clients menimpa
users via ParallelForN, wajib network hysteria + tls +
hysteriaSettings). Tes lokal hysteria 16 lulus, interop
wire dua arah VPS lawan Go resmi 26.11.9 lulus TCP
7.000 byte + UDP + UDP besar terfragmentasi kedua arah
(rust/rust dan go/go kontrol, auth salah ditolak).
Suite penuh VPS 1.547/0/75. Inventaris struktur
1.054/1.097 (96,1%), 43 kurang, 77 skema identik.
Lihat roadmap increment 192 untuk sisa jujur (congestion
brutal/bbr belum diterapkan ke quinn, masquerade proxy
502, client manager disederhanakan).

Increment 193 menutup common/lua (2 berkas: lua,
geodata_security_watchdog_test). lua.go Go hanya doc
paket; padanannya lua.rs memuat doc yang sama plus pintu
parse chunk teks bersama (parse(source, name) -> bytecode,
SyntaxError dengan baris yang dilaporkan parser) yang kini
dipakai Program::compile menggantikan compile inline-nya,
seperti watchdog Go mencapai gopher-lua/parse.Parse
langsung. Watchdog: header guard geodata \x12\x01\x00 di
depan skrip HandleRoute ditolak parser pada baris 1 dengan
byte guard itu sendiri (char(18)) sebagai unexpected
symbol, dan skrip sama tanpa guard ter-parse; privileged
Lua tetap nonaktif seperti upstream (increment 166).
Tes lokal filter lua 39 lulus termasuk interop, check
lib+bins bersih, fmt berkas berubah bersih, compile tes
lokal -j 1. Interop Go resmi (driver
testing/interop/lua_guard/guard.go dibangun read-only dari
baseline) lulus lokal dan VPS: Go melaporkan posisi
1 1, Rust menolak di baris yang sama, tes Go baseline
TestGeodataLuaGuard lulus di kedua tempat. Suite penuh
VPS -j 1 1.548/0/76. Inventaris struktur
1.054 -> 1.056/1.097 (96,3%), 41 kurang, 77 skema
identik. Lihat roadmap increment 193 untuk sisa jujur
(parser Lua tertanam tidak melaporkan kolom seperti
parse.Error gopher-lua).

Increment 194 menutup common/geodata (2 berkas:
geodat.pb, rule_parser_test). geodat.pb.rs kini definisi
tunggal pesan geodat.proto (Domain/GeoSite/GeoIP/rule,
tag prost persis .proto) di package-nya seperti
geodat.pb.go Go; core::wire::common::geodata
me-re-export tipe itu untuk pesan config generated yang
merujuk xray.common.geodata, dan salinan lama
core/wire/xray.common.geodata.rs dihapus. rule_parser
ditulis ulang mengikuti rule_parser.go (cutReversePrefix,
parseGeoIPRule/parseCustomIPRule/parseCIDR lewat
net.ParseAddress, ParseDomainRule singular +
ParseDomainRules, konstanta DefaultGeoIPDat/
DefaultGeoSiteDat) termasuk rantai galat persis Go
"common/geodata: illegal ip/domain rule: <rule> >
common/geodata: <base>" (syntax error/empty file/empty
code/empty attr/unsupported address family/invalid CIDR
prefix length + teks strconv.ParseUint, prefix +24
ditolak seperti Go) dan keanehan upstream ParseDomainRule
yang menamai rule hasil rewrite ext: di galatnya.
geodat_loader kini membungkus galat seperti Go
(failed to open/check code/load code/error unmarshal
IP/Site). Tes Go TestParseIPRules/TestParseIPRuleReverse/
TestParseDomainRules diport dengan aset temp berisi kode
RU/CN/IR + CN/GEOLOCATION-!CN yang ditulis lewat
geodat.pb (resources/ Go diisi CI), plus matriks galat
dan round-trip pb. Tes lokal rule_parser 5 lulus +
filter geodata 53 lulus, check lib+bins bersih, fmt
berkas berubah bersih, compile tes lokal -j 1. Interop
Go resmi (driver testing/interop/rule_parser dibangun
read-only dari baseline) lulus lokal dan VPS: 30 baris
matriks IP/domain (bentuk parse + rantai galat) identik.
Suite penuh VPS -j 1 1.553/0/77 (naik 5+1 ignored).
Inventaris struktur 1.056 -> 1.058/1.097 (96,4%), 39
kurang, generated 83/83 tuntas, 77 skema identik. Lihat
roadmap increment 194 untuk sisa jujur (teks galat OS
pada failed to open berbeda dari Go).

Increment 195 menutup 2 go_source terakhir: proxy/drop
dan transport salamander/gecko. proxy/drop.rs memport
DropUDP Go (drain data UDP masuk ke discard sampai tidak
aktif 30+rand(60) detik, timer aktivitas per chunk,
cancel parent menginterupsi) dan bentuk sink-nya untuk
model outbound Rust: DropPacketConn/DropStream menelan
kirim/tulis dan baru closed/EOF sesudah timer.
Penolakan UDP/443 XUDP (xudpProxyUDP443 reject/kosong)
dan flow Vision kini mengembalikan drop conn/stream
seperti Go, bukan galat seketika, di jalur connect
maupun connect_packet. salamander/gecko.rs memport
codec frame fragmentasi (header 5 byte, chunk 2..8,
padding acak, teks galat truncated/invalid persis Go);
conn.rs ditulis ulang mengikuti conn.go Go: salamander
polos adalah header conn in-place (Size 8, headroom
manager), gecko membungkus packet conn nyata
(fragmentasi long-header QUIC dengan padding ke rentang
packetSize, passthrough short-header, reassembly
TTL 8 detik maks 4096/8 per sumber, GC, evict tertua,
frame rusak dibuang diam-diam). Kunci salamander
diperbaiki ke BLAKE2b-256 tanpa kunci dari psk||salt
persis Go (sebelumnya keyed, tidak interop), teks
ErrPSKTooShort persis Go, config.pb kini prost
Config+GeckoConfig, dan BuiltMask infra/conf memegang
tipe transport langsung. Tes lokal salamander 11 lulus
+1 ignored, drop/udp443 6 lulus, filter finalmask 140
lulus, check lib+bins bersih, fmt berkas berubah
bersih, compile tes lokal -j 1. Interop Go resmi
(driver testing/interop/finalmask/gecko.go dibangun
read-only dari baseline) lulus di VPS dua arah untuk
gecko (long-header terfragmentasi 1200 byte +
short-header) dan salamander polos. Suite penuh VPS
-j 1 1.566/0/78 (naik 13+1 ignored). Inventaris
struktur 1.058 -> 1.060/1.097 (96,6%), 37 kurang,
go_source 651/651 tuntas, 77 skema identik. Lihat
roadmap increment 195 untuk sisa jujur (wiring manager
finalmask dari streamSettings masih gap lintas
kelompok, jadi gecko/salamander belum dikonsumsi
end-to-end dari konfigurasi).

Increment 196 menutup wiring manager finalmask dari
streamSettings, gap lintas kelompok terbesar. Manager
di finalmask.rs mengikuti finalmask.go Go (urutan
dibalik, dial/listen TCP+UDP, headerManagerConn
4096/headroom/drop, incorrect index udphop), dan
dikonsumsi dari JSON streamSettings oleh outbound
freedom/vless/trojan/shadowsocks/vmess/socks/http
serta inbound StreamInboundHandler (TCP di bawah
TLS/upgrade, UDP lewat listen_packet + socket balas
DatagramSocket), dan dari prost tcpmasks/udpmasks di
builder proxyman command. Sudoku/XICMP/XMC tetap
Unsupported. Dua bug diperbaiki: FragmentConn
deadlock payload besar (chunk ber-delay tidak terkuras
saat relay menunggu echo) dan headerManagerConn
menambah 16 byte sampah per header non-aes. Tes
manager baru 5; lokal filter finalmask 144 lulus + 1
EPERM UDP sandbox, check lib+bins dan fmt bersih.
Interop JSON nyata di VPS lawan Go 26.11.9 lulus 8/8
dua arah (TCP proxy-protocol+header-custom, TCP
fragment, UDP salamander+mkcp-legacy, UDP
header-custom+salamander). Suite penuh VPS -j 1
1.571/0/78. Inventaris struktur tetap 1.060/1.097
(96,6%), go_source 651/651, 77 skema identik. Lihat
roadmap increment 196 untuk sisa jujur (finalmask di
transport QUIC/grpc, realm/xdns-server paling dalam,
filter menilai IP socket).

Increment 197 menutup runtime app/metrics. Top-level
JSON `metrics` kini dikonsumsi (sebelumnya diam-diam
diabaikan): MetricsHandler nyata mengikuti metrics.go
Go (Start listen TCP dan/atau outbound tag, Close
melepas keduanya, HTTP /debug/vars berisi expvar
cmdline/memstats + stats bersarang
type/tag/direction + observatory atau null, endpoint
/debug/pprof/ dengan status/content-type Go).
Formatter Prometheus karangan lama dihapus. Koreksi
pemetaan awal: tag default "Metrics" untuk JSON
listen-only memang perilaku Go infra/conf, jadi jalur
JSON mendaftarkan outbound itu; listen-only tanpa
outbound hanya untuk Config proto langsung seperti tes
Go. Tes metrics_test.rs memport 3 skenario Go
(restart satu proses, multi-instance, listen-only
tanpa outbound) + bentuk vars/pprof; lokal filter
metrics 12 lulus, check lib+bins dan fmt bersih.
Interop JSON nyata lokal dan VPS lawan Go 26.11.9
lulus 4/4 (listen dan tag di kedua biner). Suite
penuh VPS -j 1 1.575/0/78. Inventaris struktur
1.060 -> 1.061/1.097 (96,7%), 36 kurang (go_source
651/651, go_test 242/254, generated 83/83, schema
77/77, other 8/32), 77 skema identik. Lihat roadmap
increment 197 untuk sisa jujur (profil pprof Go tidak
punya padanan persis Rust).

Increment 198 menutup hysteria congestion (3 berkas
go_test: bbr_sender_test, brutal_test, hysteria_test)
dan menerapkan congestion reno/bbr/brutal + quicParams
ke quinn (sebelumnya cubic, hanya header CC-RX yang
dibawa sejak increment 192). Sender BBR Go diport penuh
(bandwidth sampler, windowed filter, ring buffer,
packet-number queue, pacer, profil
standard/conservative/aggressive) dan Brutal Go
(ack-rate window 5 detik, floor 0,8, kompensasi loss);
seleksi client/server persis switch dialer.go/hub.go
sesudah auth HTTP/3 (reno = sender default cubic
seperti Go, brutal di-cap CC-RX lawan, force-brutal
mengabaikan CC-RX). quinn tidak punya API ganti
controller, jadi tiap koneksi membawa handle dinamis
yang di-swap sesudah auth (server per-koneksi lewat
accept_with). Pacing rate eksak Brutal/BBR ditegakkan
lewat patch vendor quinn-proto 0.11.19 (pacer
menghormati pacing_rate controller; cubic/NewReno
tidak berubah). quicParams kini dikonsumsi runtime:
window awal stream/conn, idle timeout, keep-alive
client, max incoming streams server, disable path MTU
discovery, GSO. Tes lokal filter hysteria 25 lulus/1
ignored (datagram, lulus di VPS dengan --ignored),
check lib+bins dan fmt bersih. Interop JSON nyata di
VPS lawan Go 26.11.9 lulus 10/10 dua arah
(bbr-standard, bbr-aggressive, reno loopback-cepat;
brutal 512 KiB echo 4,31/4,34 dtk dan force-brutal
256 KiB 2,16/2,17 dtk pada cap 1 mbps = sekitar
121.000 B/s terukur). Suite penuh VPS -j 1
1.584/0/79. Inventaris struktur 1.061 ->
1.064/1.097 (97,0%), 33 kurang (go_source 651/651,
go_test 245/254, generated 83/83, schema 77/77,
other 8/32), 77 skema identik. Matrix contoh
konfigurasi baru di examples/config-matrix/ (38
pasangan client+server, 76 berkas JSON, semua lulus
xray test). Lihat roadmap increment 198 untuk sisa
jujur (ChromeParrot/stateless-reset/max-window cap
tanpa padanan quinn, sampler BBR adaptasi batch ack).

Increment 199 menutup app/observatory observer_test +
masque connectip cert_test (2 berkas go_test).
observer_test.rs memport 2 skenario Go
clearRemovedOutbounds (prune status basi dengan field
utuh, kosong saat tidak ada outbound tersisa);
runtime prune sudah ter-wire di loop background sejak
increment 165. cert_test.rs memport helper Go
generateCA/generateLeafCert + init: CA RSA-2048
serial 2019 subjek kosong IsCA KU digital-signature+
cert-sign EKU client+server 24 jam, leaf serial 1
SAN DNS localhost+127.0.0.1 KU digital-signature EKU
client+server 24 jam, cert_pool/tls_conf (ALPN h3)
dibangun sekali; ring tidak bisa generate RSA jadi
dev-dependency rsa + rand010 (sudah ada di lock
tree). Tes client/proxy connectip kini memakai
helper itu (sebelumnya self-signed ECDSA per tes),
ServerName localhost seperti dialHTTP3 Go, driver
interop h3client memverifikasi leaf terhadap CA.
Lokal filter observatory+cert 25 lulus/2 ignored,
tes Go baseline observer 2 lulus. VPS terarah 5
lulus (termasuk loopback H3 capsule/datagram),
loopback proxy 1 lulus, interop Go h3client
(ignored) 1 lulus. Suite penuh VPS -j 1
1.588/0/79. Inventaris struktur 1.064 ->
1.066/1.097 (97,2%), 31 kurang (go_source 651/651,
go_test 247/254, generated 83/83, schema 77/77,
other 8/32), 77 skema identik.

Matrix contoh konfigurasi diperluas lengkap atas
permintaan pengguna (2026-12-17): examples/
config-matrix/ kini 146 pasangan client+server
(292 JSON + README + generate.py + 2 berkas Lua),
dari 38 pasangan representatif increment 198.
Cakupan: protokol x transport x security 56
(vless/vmess/trojan/shadowsocks x tcp/ws/
httpupgrade/xhttp/grpc/kcp x none/tls/reality yang
valid), carrier socks/http/ssh/slowdns/httpcustom
18, protokol lain 16 (dokodemo/mixed/freedom/
blackhole/dns/udpgw/hysteria 6 congestion+clients-
masquerade/masque/tun), finalmask 23 (tcp fragment/
header-custom/proxy-protocol v1+v2/filter/kombinasi,
udp salamander/gecko/noise/header-custom/filter/
udphop/xdns/realm/mkcp-legacy 6 header+aes128gcm/
kombinasi), fitur top-level 17 (dns hosts/script
Lua, routing rules/balancer 4 strategi/script Lua,
observatory, burstObservatory, metrics listen/tag,
geodata, api/stats/policy, sniffing, env/log,
reverse portal/bridge VLESS), varian settings 16
(vision, multiplex/XUDP, mux, alterId, method SS 4,
xmux, sockopt dialerProxy, trustedXForwardedFor,
grpc multiMode, ws headers/heartbeat, TLS
fingerprint/alpn, fallbacks trojan/vless).
28 kombinasi invalid/tidak didukung dicatat di
README dengan alasan (reality di ws/httpupgrade/
kcp, kcp+tls, sudoku/xicmp/xmc, wireguard/ss2022/
xdrive, loopback outbound belum ter-wire, SS
method none, finalmask di QUIC/grpc, legacy
reverse, httpcustom non-SSH, slowdns+layer lain).
Validasi 292/292 lulus xray test -c lokal dan VPS;
sync rsync manifest hash 296 berkas cocok.

## Increment 200 — main/run_test + CLI run/convert (2026-12-17)

- `main/run_test.rs` mem-port 12 skenario Go
  `TestRunConfigCommands` (re-exec test binary pola Go).
- Gap nyata di belakangnya diperbaiki: dispatch CLI
  persis Go untuk run (flag -c/-config/-confdir/-format/
  -test/-dump, default command, -version/-h), help
  root/run/convert/pb/json/version, unknown command/flag
  exit 2, config load exit 23, convert json/pb
  (Fatalf exit 1), loader JSON komentar/strict, YAML,
  TOML, merge Override, dump merged config, stdin:,
  confdir, default config, ekstensi tak didukung untuk
  run, protobuf tunggal, global transport + legacy
  reverse error persis Go. Subcommand karangan
  `xray test` dihapus; matrix memakai `xray run -test -c`.
- Verifikasi: tes terarah lokal+VPS 12 lulus; probe
  biner Rust lawan biner Go resmi 12 skenario + 31
  probe CLI identik kecuali baris versi/build/runtime
  (Rust jujur, bukan Go) dan teks galat JSON untuk
  kasus di luar pemetaan umum. Suite VPS penuh
  1.592/0/79. Struktur 1.067/1.097 (97,3%),
  go_test 248/254, skema 77 identik. Sync 26 berkas
  hash cocok; working tree lokal 1.029 / VPS 1.030
  (selisih terjelaskan streamSettings.into vs
  vless.json/.bak).
- Belum lengkap jujur: protobuf config dengan handler
  inbound/outbound masih Unsupported; convert pb
  debug/-o belum memuat settings handler penuh;
  convert json registry tipe terbatas; dump fidelitas
  field arbitrer terbatas serde Config; wg/mldsa65/
  mlkem768/vlessenc belum ter-dispatch di entry.

## Increment 201 — kelengkapan API gRPC (2026-12-17)

- Audit + tabel sebelum/sesudah di roadmap. Ditambah:
  AlterOutbound, GetSysStats, LoggerService,
  ReflectionService v1/v1alpha (descriptor protoc dari
  .proto in-repo), routed Commander outbound, listen
  unix/@abstract, unknown service/method persis
  grpc-go, grpc-timeout deadline, gzip, sniffing
  exclusions di builder proxyman.
- Interop VPS dua arah PASS (Go client -> Rust server
  semua service+reflection, routed dokodemo; Rust
  `xray api` -> Go server). Matrix 147 pasangan /
  294 JSON, validasi VPS 294/294.
- Sisa: builder transport ws/grpc/xhttp/kcp + reality,
  sockopt outbound di luar dialerProxy, GetSysStats
  GC nol, RestartLogger no-op.

## Increment 202 — infra/conf ssh/udpgw + host key generate (2026-12-17)

- `infra/conf/ssh.rs` + `infra/conf/udpgw.rs` baru.
- host_key/host_key_passphrase dihapus dari
  InboundSettings + protobuf (reserved); host key
  generate pola rust_proxy create_ssh_config
  (previous reuse per tag, Ed25519/ECDSA P-256/RSA
  SHA256, log+lanjut per kegagalan). Konfig lama
  ber-hostKey ditolak unknown field.
- Suite VPS penuh sesudah 201+202: 1.593/0/79.
  Struktur tetap 1.067/1.097 (97,3%), go_test 248/254.
  Working tree lokal 1.035 / VPS 1.036 (selisih
  terjelaskan). Matrix 147 pasangan/294 JSON.

## Increment 203 — finalmask QUIC/gRPC + carrier grpc/kcp/xhttp-H3 (2026-12-17)

- Finalmask kini dikonsumsi semua transport dari
  streamSettings (JSON + prost builder): hysteria
  (udp di bawah QUIC), masque (udp H3 / tcp H2),
  xhttp (udp H3 / tcp H1-H2), grpc (tcp di bawah
  TLS), kcp (udp di bawah KCP, TLS di atas KCP).
  Adapter quinn AsyncUdpSocket di atas
  BoxMaskPacketConn (finalmask::quinn_socket).
- Carrier yang sebelumnya stub kini nyata: gRPC
  transport HTTP/2 Hunk/TunMulti (service name
  custom path, UA mapping, lazy headers seperti
  grpc-go), KCP stream client/server demux
  (conv global ala Go, mss dari mtu), XHTTP
  HTTP/3 client+server (pool QUIC, semua mode).
  Builder API: transport grpc/kcp/xhttp prost
  (splithttp host/path/mode/headers) + finalmask;
  ws/reality prost tetap Unsupported.
- Interop JSON nyata VPS lawan Go 26.11.9
  (`testing/interop/finalmask/quic_grpc_config.py`)
  18/18 PASS dua arah: grpc none/tls+fragment,
  kcp+mkcp-legacy srtp, hysteria+salamander/gecko,
  masque h3+salamander, masque h2+header-custom,
  xhttp h3+salamander, xhttp h2+header-custom.
  header-custom di bawah grpc stall juga
  Go-client -> Go-server upstream (terverifikasi),
  jadi contoh matrix grpc memakai fragment.
- Matrix 159 pasangan / 318 JSON (+4 kcp+tls yang
  ternyata valid di Go, +8 finalmask QUIC/grpc);
  validasi VPS 318/318, lokal 317/318 (geoip.dat
  tidak ada di sandbox). Suite VPS penuh
  1.605/0/86. Struktur tetap 1.067/1.097 (97,3%).
  Working tree lokal 1.045 / VPS 1.046 (selisih
  terjelaskan).
- Sisa jujur: grpc satu conn per stream (Go
  globalDialerMap multiplex), keepalive/health
  ping grpc belum dikirim, trusted XFF jalur
  server_requests publik belum diteruskan; kcp
  congestion/cwndMultiplier belum menggerakkan
  window; xhttp quicParams belum diplumbing,
  remote addr H3 inbound masih 0.0.0.0:0;
  quinn_socket try_send sukses saat enqueue
  (error wire dibuang), antrian send unbounded,
  ECN tidak diteruskan.

## Increment 204 — builder API ws/httpupgrade/reality + splithttp penuh + hysteria/masque prost (2026-12-18)

- Builder AddInbound/AddOutbound: transport
  websocket (host/path/header/heartbeat/ed) dan
  httpupgrade, security REALITY (RAW/XHTTP/gRPC,
  batas sama Go), splithttp semua field prost
  (range/xmux/downloadSettings/h2Params/dll),
  hysteria+masque hub inbound/outbound +
  quic_params prost. mkcp diterima sebagai nama
  protokol Go.
- REALITY client kini nyata (sebelumnya handshake
  rustls standar, auth tidak pernah disegel):
  vendor rustls 0.23.46 (checksum Cargo.lock,
  [patch.crates-io], XRAY-PATCH.md/.diff) dengan
  hook session_id ClientHello + flag server
  reality_force_ed25519. Dial menawarkan
  X25519MLKEM768 + X25519 recording kx (server Go
  menolak hello tanpa share hybrid dulu), versi
  auth (26,11,9). Server: syarat share hybrid
  sama Go, cert temp Ed25519 dengan signature
  HMAC-SHA512(AuthKey, pub). Jalur JSON reality
  vless/trojan/ss/socks memakai client yang sama;
  maxTimeDiff kini milidetik sesuai Go.
- Interop VPS + lokal lawan Go 26.11.9
  (`testing/interop/handler_api/ws_reality.py`,
  client gRPC Go resmi AddInbound/AddOutbound
  trojan ws/reality ke server Rust): 4/4 PASS
  dua arah, echo 17.000 byte per arah.
- Suite VPS penuh 1.610/0/86. Tes terarah lokal
  builder_/reality/tls_client 23 passed.
  Struktur tetap 1.067/1.097 (97,3%),
  go_source 651/651, go_test 248/254,
  --verify-schemas 77 identik. Working tree
  lokal 1.046 / VPS 1.047 (selisih terjelaskan:
  streamSettings.into lokal vs vless.json/.bak
  VPS). Matrix tetap 159 pasangan/318 JSON.
- Sisa jujur: fingerprint REALITY hanya urutan
  cipher (hello rustls, bukan uTLS Chrome;
  supported_groups hanya hybrid+x25519);
  mldsa65/limitFallback/masterKeyLog REALITY
  prost ditolak Unsupported; acceptProxyProtocol
  ws/httpupgrade inbound ditolak; httpupgrade
  early data ditolak; vless/vmess prost builder
  tetap belum ada; downloadSettings reality
  tetap Unsupported di runtime splithttp.

## Increment 205 — builder API prost vless + vmess (2026-12-18)

- Tipe prost asli menggantikan struct serde palsu:
  `proxy/vless/{inbound,outbound}/config.pb.rs`,
  `proxy/vmess/{inbound,outbound}/config.pb.rs`,
  `proxy/vmess/account.pb.rs`, `MultiplexProto` di
  `proxy/vless/account.rs` (sesuai .proto Go:
  vless inbound users/fallbacks/decryption/xorMode/
  seconds/padding; outbound vnext+multiplex; vmess
  inbound user+default level; outbound receiver+
  multiplex; account vmess id/securitySettings/
  testsEnabled — alterId tidak ada di proto Go).
- Builder (`app/proxyman/command/builder.rs`):
  AddInbound/AddOutbound vless + vmess. VLESS:
  users+fallback, flow Vision, multiplex/XUDP
  (validasi concurrency negatif + xudpProxyUDP443),
  reverse (tag+sniffing), testpre, transport
  ws/httpupgrade/grpc/kcp/xhttp via setter client
  jalur JSON, dialerProxy + carrier slowdns +
  finalmask. VMess: user level/email + default
  level, security UNKNOWN/AUTO/AES128_GCM ->
  AES-128-GCM, CHACHA20_POLY1305 -> ChaCha
  (client kini punya `with_security`, inbound
  `with_users` menyimpan level/email sesi).
- Jujur: encryption/decryption VLESS selain
  "none"/kosong ditolak Unsupported (runtime
  encryption belum ter-wire, sama jalur JSON);
  multiplex VMess nonzero ditolak Unsupported.
- Interop lokal lawan Go 26.11.9
  (`testing/interop/handler_api/vless_vmess.py`,
  client gRPC Go resmi AddInbound/AddOutbound):
  vless-ws, vless-reality (Vision), vmess-ws,
  vmess-tcp (ChaCha) 4/4 PASS dua arah, echo
  17.000 byte per arah. Unit test builder
  vless/vmess 1 passed lokal.
- Suite VPS penuh 1.611/0/86; interop yang sama
  PASS di VPS. Struktur tetap 1.067/1.097
  (97,3%). Working tree lokal 1.055 / VPS 1.056
  (selisih terjelaskan sama). Matrix tetap 159
  pasangan/318 JSON.

## Increment 206 — VLESS encryption runtime + CLI slowdns gen-key (2026-12-18)

- VLESS encryption `mlkem768x25519plus` nyata per
  Go (`proxy/vless/encryption/{client,server,
  common,xor}.rs` ditulis ulang; stub XOR lama
  dibuang): relay NFS X25519/ML-KEM-768 berantai,
  PFS ML-KEM-768+X25519, ticket 0-RTT (expiry ->
  noise + "new handshake needed", replay ditolak),
  xorMode native/xorpub/random (termasuk bug Go
  header terbelah di XorConn), padding
  lens/gaps + fragmentasi, AEAD AES-256-GCM/
  ChaCha20-Poly1305 dipilih deteksi hardware
  client / flip server, framing record
  [23 3 3] + rekey nonce-wrap.
- BLAKE3 in-tree baru `common/crypto/blake3.rs`
  (hash + derive-key konteks byte arbitrer;
  crate blake3 hanya menerima konteks &str,
  Go memakai IV/pubkey sebagai konteks).
  Vektor uji dari Go lukechampine.com/blake3.
- Wiring JSON (`infra/conf/vless.rs` parse
  decryption/encryption + teks error Go,
  fallbacks+decryption ditolak; outbound user
  tanpa `encryption` kini error seperti Go —
  12 konfigurasi tes in-repo diperbaiki) dan
  builder API prost (menutup Unsupported
  inc205; field prost = kunci dot-joined).
  Encryption diterapkan sesudah dial/pool-take
  (multiplex carrier + testpre ikut terenkripsi
  seperti Go `process`), reverse opener juga.
- CLI: `xray vlessenc` + `xray mlkem768` kini
  ter-dispatch (sebelumnya unknown command);
  `gen_mlkem768` nyata (seed 64B -> client key
  1184B), hash32 curve25519/mlkem768 kini
  BLAKE3 Sum256 seperti Go.
- CLI baru arahan pengguna: `xray slowdns
  gen-key [-privkey-file path] [-pubkey-file
  path]` mengikuti rust_proxy
  `slowdns::generate_keypair` (label
  privkey/pubkey, hex lowercase 64 char,
  Noise_NK_25519; file eksklusif tidak
  menimpa, privkey mode 0400, cleanup parsial).
  Key hasil generate terverifikasi di config
  slowdns nyata (`run -test` server
  privateKey/privateKeyFile + client publicKey
  OK). Ekstensi: tidak ada padanan upstream Go.
- Interop lawan Go 26.11.9
  (`testing/interop/vless-encryption/
  vless_encryption.py`, config JSON nyata,
  echo 17.000 byte): x25519-native-0rtt (2
  koneksi), mlkem768-xorpub-1rtt+padding,
  x25519-random-0rtt-ws (2 koneksi), relay
  x25519+mlkem768-native-1rtt — 8/8 PASS dua
  arah lokal + VPS. Unit encryption 8 passed,
  slowdns gen-key 2 passed lokal.
- Matrix +3 pasangan vless-encryption
  (x25519/mlkem768/random) = 162 pasangan/324
  JSON, validasi VPS 324/324; 6 file baru juga
  lulus `run -test` binary Go lokal.
- Suite VPS penuh 1.617/0/86. Struktur tetap
  1.067/1.097 (97,3%). Working tree lokal
  1.061 / VPS 1.062 (selisih terjelaskan sama).
- Jujur: `validateOutboundTransportSecurity`
  Go (VLESS tanpa TLS/encryption ke alamat
  publik ditolak) belum diimplementasikan;
  fallback-replay decryption tidak ter-wire
  (handler meneruskan None, sama Go Process);
  CLI dispatch `wg`/`mldsa65` masih belum ada.

## Increment 207 — CLI wg/mldsa65 dispatch + ML-DSA-65 nyata (2026-12-18)

- `xray wg` dan `xray mldsa65` kini ter-dispatch
  di entry (sebelumnya unknown command padahal
  ada di help), termasuk `xray help wg/mldsa65`
  dan perilaku flag Go (`-h`/flag tak dikenal/
  `-i` tanpa argumen: usage ke stderr, exit 2;
  parsing berhenti di argumen non-flag pertama).
- ML-DSA-65 nyata menggantikan derivasi SHA256
  palsu: seed 32 byte diekspansi FIPS 204 lewat
  crate RustCrypto `ml-dsa` 0.1.3
  (default-features=false), `Verify` adalah
  public key 1.952 byte. Seed `-i` yang tidak
  ter-decode RawURLEncoding menjadi tepat 32
  byte ditolak `Invalid length of ML-DSA-65
  seed.` persis Go, tidak diganti acak.
- `wg -i` sama: StdEncoding, input tak valid/
  panjang salah ditolak `Invalid length of
  X25519 private key.` persis Go (sebelumnya
  diam-diam acak).
- Keputusan pengguna 2026-12-18: vless/trojan
  tanpa TLS/encryption TIDAK ditolak —
  `validateOutboundTransportSecurity` Go sengaja
  tidak diimplementasikan, perilaku menerima
  dipertahankan. Ini deviasi sadar dari Go atas
  arahan pengguna, bukan gap; matrix tidak
  diubah (tetap 162 pasangan/324 JSON).
- Probe lawan binary Go 26.11.9 lokal 10/10
  identik stdout+stderr+exit code (wg/mldsa65
  dari key/seed tetap, input invalid, -h, flag
  tak dikenal, -i tanpa argumen, help).
  Unit baru 2 (vektor Go wg + mldsa65 seed
  0..32) lulus lokal.
- Suite VPS penuh 1.619/0/86. Struktur tetap
  1.067/1.097 (97,3%, go_source 651/651,
  go_test 248/254, generated 83/83, schema
  77/77 terverifikasi di VPS, other 8/32).
  Working tree lokal 1.061 / VPS 1.062
  (selisih terjelaskan sama).
- Jujur: REALITY mldsa65Verify di runtime
  belum dikonsumsi (prost mldsa65* tetap
  ditolak Unsupported sejak inc204); CLI ini
  baru generate key pair seperti Go.

## Increment 208 — REALITY mldsa65Verify runtime (2026-12-18)

- Server REALITY menandatangani ML-DSA-65 persis
  Go: temp cert Ed25519 tanpa SAN, extension
  pertama OID 0.0 berisi signature 3.309 byte
  atas `HMAC-SHA512(AuthKey, pub || ClientHello
  || ServerHello)`, context kosong, deterministik
  (crate `ml-dsa` 0.1.3). Signature disalin ke
  cert sesudah kedua hello diketahui lewat hook
  baru `ServerConfig::reality_cert_hook` di
  vendor rustls 0.23.46 (default off, kompresi
  cert dilewati saat hook aktif; didokumentasikan
  di `vendor/rustls/XRAY-PATCH.md` + `.diff`
  8 file terhadap arsip crates.io).
- Client REALITY sekarang memverifikasi cert
  sebelum stream diserahkan: signature cert
  harus `HMAC-SHA512(AuthKey, pub)` dan, bila
  `mldsa65Verify` terisi, extension pertama harus
  signature ML-DSA-65 valid atas digest yang
  sama. Raw ClientHello/ServerHello ditangkap
  dari record plaintext pertama tiap arah;
  AuthKey disimpan per ClientHello random.
  Gagal verifikasi: `REALITY: processed invalid
  connection`. Spider crawl Go saat cert tidak
  terverifikasi tidak direplikasi.
- JSON `mldsa65Seed`/`mldsa65Verify` divalidasi
  persis Go (RawURLEncoding tepat 32/1.952 byte,
  seed sama dengan privateKey ditolak, pesan
  error sama). `limitFallbackUpload/Download`
  membungkus mirror fallback dengan token bucket
  Go (afterBytes bebas, burst minimal
  bytesPerSec, utang token, tunggu sebelum chunk
  diteruskan seperti RatelimitedConn).
  `masterKeyLog` menulis NSS key log (kosong/
  "none" = mati, file append mode 0600) di
  client dan server.
- Builder API prost: penolakan Unsupported
  inc204 untuk `mldsa65_seed`/`mldsa65_verify`/
  `limit_fallback_*`/`master_key_log` dicabut;
  inbound+outbound meneruskan semuanya dengan
  validasi panjang dan seed==privateKey.
- Interop JSON baru
  `testing/interop/reality-mldsa65/`: Rust
  client -> Go server dan Go client -> Rust
  server echo 17.000 byte, verify salah ditolak
  dua arah, masterKeyLog dua sisi berisi label
  traffic secret, limitFallback mirror echo
  15.000 byte ter-throttle 4,00 detik pada
  5.000 B/s. Dest TLS probe diberi SAN padding:
  cert dest harus lebih besar dari temp cert
  ML-DSA-65 karena Go meniru panjang record
  dest. Builder probe ws_reality ditambah mode
  `reality-mldsa65` (AddInbound/AddOutbound
  prost + trafik dua arah). Semua lulus lokal
  dan VPS.
- Matrix naik 163 pasangan/326 JSON (pasangan
  baru `vless-reality-mldsa65`), tervalidasi
  326/326 `xray run -test -c` di VPS (3 config
  SSH butuh >10 detik karena generate host key).
- Suite VPS penuh 1.621/0/86 (2 tes baru).
  Struktur tetap 1.067/1.097 (97,3%, go_source
  651/651, go_test 248/254, generated 83/83,
  schema 77/77 terverifikasi di VPS, other
  8/32). Working tree lokal 1.062 / VPS 1.063
  (selisih terjelaskan sama). 20 file ter-sync
  hash identik, tanpa commit/push.
- Jujur: verifikasi client terjadi sesudah
  handshake selesai tetapi sebelum data aplikasi
  diserahkan (Go memverifikasi di tengah
  handshake); jalur QUIC yang mengambil
  `rustls_config()` langsung tidak melewati
  capture/verify ini; dest unix/@abstract
  REALITY belum ditangani; kegagalan membuka
  masterKeyLog di-log lalu logging dimatikan
  (Go tetap mengembalikan writer yang gagal).

## Increment 209 — Format logger 1:1 (2026-12-18)

Arahan pengguna di tengah increment 208:
"Format logger nya belum 1:1 ya". Audit dengan
probe config sama di binary Go 26.11.9 dan Rust
(`testing/interop/logger/logger_probe.py`, socks
+ freedom, loglevel debug, dnsLog, trafik echo
IP/domain, target refused, greeting non-socks,
access/error file + maskAddress half), baris
ternormalisasi timestamp/port/session/path.

Sebelum: Rust hanya mencetak banner + Reading
config (timestamp UTC); config `log` tidak
di-wire sama sekali (tracing subscriber tidak
pernah dipasang di jalur run, handler
common/log kosong), tidak ada access log,
started, listening, route, atau deprecation
warning.

Sesudah, format baris sama dengan Go:
`2006/01/02 15:04:05.000000 [Info] package/path:
message` dan access `... from tcp:ip:port
accepted tcp:host:port [in >> out]`, timestamp
waktu lokal (TZ zoneinfo/TZif, POSIX TZ, atau
/etc/localtime) bukan UTC.

- `common/log` writer (stdout/stderr/file)
  menambah prefix timestamp Go; file log mode
  0600. DNS log elapsed memakai format
  `time.Duration.String()` Go. Access/general/
  severity string sudah sama dan sekarang
  benar-benar terpakai.
- `common/errors` log_* merekam GeneralMessage
  `[Severity] package: message > inner` dengan
  package caller dipetakan dari path sumber
  (mis. `app/dispatcher`, `proxy/socks`,
  `core`), drop di atas severity terdaftar
  seperti Go. Prefix `[session-id]` Go dari ctx
  belum ada (tidak ada ctx di API Rust ini).
- `app/log` Instance nyata: routing access/DNS
  (dnsLog) ke access logger, general <= level
  ke error logger, maskAddress (half/quarter/
  full/custom, IPv4 `127.0.*.*`, `[Masked
  IPv4]`, IPv6 `2001:db8::/32`, `Masked IPv6`)
  persis Go, Logger started/closing debug.
  Semantik config persis Go: tanpa section log
  access none/error console/warning; section
  ada default keduanya console; `none` dan
  path file; loglevel debug/info/warning/
  error/none. Log pre-instance (Reading config,
  deprecation) tetap tercetak lewat handler
  default stdout seperti Go, walau loglevel
  error/none.
- Baris runtime yang sekarang muncul sama
  seperti Go pada probe: Logger started,
  creating stream worker, listening tcp, Xray
  started (versi Rust 26.3.27), socks health
  check/TCP Connect request/Not Socks, default
  route / taking detour / platform detour,
  access accepted dengan detour `>>`/`->`/`==>`,
  dialing TCP to + dialing to, deprecation
  Trojan/WebSocket/gRPC/HTTPUpgrade, Logger
  closing.
- Tes log terarah lokal 26/26 (2 baru: format
  duration Go, mask address; format timestamp
  file log diperiksa di tes file logger).
  Probe logger lulus bentuknya lokal+VPS.
  Suite VPS penuh 1.623/0/86. Struktur tetap
  1.067/1.097 (97,3%). Working tree lokal
  1.064 / VPS 1.065 (selisih terjelaskan sama).
  21 file ter-sync, tanpa commit/push.
- Jujur, sisa beda pada probe yang sama:
  prefix `[session-id]` belum ada; baris
  `proxy/freedom: connection opened to ...,
  local endpoint ...` dan `proxy: CopyRawConn
  splice` belum diterbitkan; kegagalan outbound
  refused belum mencetak baris retry
  `app/proxyman/outbound: failed to process...`
  (perilaku retry-nya sendiri beda); baris
  `proxy/http: request to Method [GET]...`
  belum ada; urutan access vs dialing bisa
  beda timing; 643 call site Log* Go belum
  semuanya punya padanan baris di Rust (174
  tracing call site lama tetap no-op di jalur
  run). Formatnya 1:1, cakupan call site belum.

## Increment 210 — Protobuf config handler + app (2026-12-18)

- `core/config.rs` protobuf_loader tidak lagi
  menolak inbound/outbound: handler prost masuk
  `Config.proto_inbounds/proto_outbounds` dan
  dibangun lewat proxyman builder yang sama
  dengan HandlerService API (Group listen
  endpoint, DNS outbound special-case dengan
  DnsClient + policy idle timeout, error
  dibungkus tag seperti Go). App protobuf
  dikonsumsi nilainya, bukan whitelist:
  log (wire decode manual), router/dns/policy/
  metrics/geodata prost langsung, stats
  presence, observatory/burst diterjemahkan
  (termasuk ejaan Go `xray.core.app.observatory.*`
  dan `xray.app.dns.fakedns.FakeDnsPoolMulti`),
  commander -> api services, version, fakedns;
  tipe app tak dikenal = error Unsupported.
  Prost derive ditambah ke policy/burst/
  commander/version/fakedns config.
- Builder: sockopt.domainStrategy +
  sender.targetStrategy sekarang dikonsumsi
  freedom (migrasi Go), bukan ditolak;
  outbound lain tetap Unsupported jujur.
- `convert pb` menulis settings asli:
  app entries urutan Go Build dengan bytes
  nyata (log/commander/metrics/stats/router/
  dns/policy/observatory/burst/version/
  geodata/fakedns/dispatcher/proxyman),
  receiver (listen/port/sniffing/stream) +
  sender, proxy settings socks/http/dokodemo/
  trojan/shadowsocks/vless/vmess/hysteria/
  masque/tun inbound dan freedom/blackhole
  (freedom+firewall block, stream dibuang)/
  socks/http/shadowsocks/trojan/vless/vmess/
  hysteria/masque/dns/loopback outbound,
  stream tcp/ws/httpupgrade/grpc/kcp/xhttp/
  hysteria/masque + tls/reality + sockopt.
  Yang belum bisa dikonversi error jujur,
  tidak diam-diam dibuang: finalmask,
  httpcustom, slowdns, ssh, reverse section,
  outbound mux, freedom fragment/noise,
  tcp header, kcp header/seed, xhttp
  downloadSettings, ws rawRequest.
  `-debug` menampilkan isi TypedMessage
  nyata lewat registry convert json.
- Verifikasi: tes convert terarah lokal 9/9
  (2 baru: roundtrip JSON->pb->loader->build
  handler+app, unsupported error jujur).
  Probe interop baru
  `testing/interop/protobuf-config/`:
  vless-ws/vmess-tcp/shadowsocks-tcp/
  trojan-ws, Go convert -> Rust run dan
  Rust convert -> Go run, echo SOCKS nyata
  8/8 lokal dan 8/8 VPS. Config contoh
  Go convert 820B dijalankan Rust OK;
  Rust convert 818B dijalankan Rust dan
  Go OK. Inventaris struktur tetap
  1.067/1.097 (97,3%), `--check
  --verify-schemas` 77 skema identik.
- Suite VPS penuh 1.624/1/86; satu gagal
  `test_linux_find_process_by_socket`
  (inode 0) lulus saat diulang sendiri di
  VPS (1/1) — flake paralel, bukan regresi
  increment ini; angka jujur apa adanya,
  bukan diklaim 1.625/0/86.
- Jujur, sisa: convert pb belum mencakup
  daftar unsupported di atas; sniffing
  domainsExcluded dikonversi sebagai custom
  domain rule polos (prefix geosite/regexp
  belum); sendThrough/viaCidr belum ada di
  struct JSON outbound; debug JSON belum
  semua tipe terdaftar di registry (yang
  belum tampil `{}`).

## Increment 211 — Sisa convert pb (2026-12-18)

- `convert pb` tidak lagi menolak sisa permukaan
  matrix: finalmask tcp/udp semua layer (filter,
  proxy-protocol, fragment array utuh,
  header-custom tcp/udp/standalone, noise,
  salamander/gecko, mkcp-legacy
  original/aes128gcm/header, realm, xdns,
  udphop; sudoku/xicmp/xmc tetap Unsupported)
  + quicParams, kcp header/seed (proto Go tidak
  punya field-nya dan Build Go membuang keduanya;
  ejaan modern finalmask mkcp-legacy), tcp
  header/acceptProxyProtocol, ws/httpupgrade
  acceptProxyProtocol + httpupgrade rawRequest
  (fork proto), xhttp downloadSettings rekursif
  + extra merge, sockopt trustedXForwardedFor
  (mapping tproxy tertukar diperbaiki), ssh
  inbound/outbound, slowdns stream, httpcustom
  (ekstensi prost baru), mixed + udpgw inbound
  (ekstensi prost baru, validasi loopback
  udpgw sama JSON), freedom fragment/noises
  (builder + JSON runtime kini mengonsumsi
  noises), mux legacy diabaikan dengan warning
  persis Go, reverse top-level error
  removed-feature sama build JSON.
- Perbaikan jalur pb yang ditemukan matrix:
  HTTP outbound kini dial lewat transport
  upgrade (JSON sebelumnya diam-diam mengabaikan
  ws), TUN inbound pb/API tanpa port list
  (TunInboundHandler + start hook dispatcher),
  VLESS encryption convert menulis keys +
  xorMode/seconds/padding terpisah persis Go
  Build (sebelumnya string JSON verbatim).
- Verifikasi: convert seluruh matrix
  326/326 dan `run -test -format=protobuf`
  326/326 di VPS (lokal 324/326, 2 file
  lingkungan env-log/geodata). Probe interop
  protobuf-config diperluas: finalmask-fragment,
  kcp-header-seed, freedom-fragment-noise
  Go-convert->Rust-run + Rust-convert->Go-run,
  ssh + slowdns Rust-convert->Rust-run echo
  nyata — 16/16 VPS (lokal 13/15, kcp UDP
  sandbox EPERM, slowdns dilewati lokal).
  Tes convert 19, builder 24+1 ignored.
- Suite VPS penuh 1.638/0/86. Struktur tetap
  1.067/1.097 (97,3%), `--verify-schemas`
  77 skema identik, inventaris diregenerasi
  di VPS hash sama dua sisi.
- Jujur, sisa: ws rawRequest tidak ada field
  proto Go/fork (error spesifik, tidak
  dikarang); tcp http header dan
  acceptProxyProtocol inbound ter-encode tapi
  runtime menolak spesifik; downloadSettings
  non-xhttp/non-TLS/finalmask-sockopt-quicParams
  builder menolak spesifik; slowdns pb menolak
  multiple resolvers/resolverName/port override;
  httpcustom/mixed/udpgw ekstensi xray-rs
  (Go murni tidak mengenalnya); TUN device
  nyata + autoSystemDnsToGateway via pb/API
  belum terverifikasi; sniffing
  domainsExcluded prefix geosite/regexp dan
  sendThrough/viaCidr masih sisa inc210.

## Increment 212 — Logger session-id + call-site (2026-12-18)

- Session-id: `common/ctx` task-local
  (`scope_session_id`, `spawn_with_session_id`,
  `scope_session_id_if_absent`), `session.NewID`
  acak nonzero persis Go (bukan counter),
  `errors.doLog` prefix `[id]` bila id>0.
  ID dibuat di worker inbound TCP/UDP
  (per-source, idle 120s)/unix/SlowDNS,
  flow MASQUE + TUN (ID baru per flow persis
  Go), Hysteria bila belum ada. Access/DNS
  log tanpa prefix, persis Go.
- Call-site: `log_*` non-test 35 -> 403
  (metode rg sama, di luar definisi
  common/errors), `tracing::` non-vendor
  65 -> 27. Go total 632 `errors.Log*`
  non-test; sisa terutama situs tanpa
  padanan struktur Rust (deadline
  SetReadDeadline, tun windows/darwin/
  freebsd, xdrive/xicmp/wireguard
  eksklusi, ReshapeMultiBuffer/readv).
  Area: dns/router, transport
  (realm/splithttp/tls/ws/grpc/kcp/udp/
  masque/xdns/slowdns), proxy
  (socks/trojan/vless/vmess/shadowsocks/
  dokodemo/hysteria/masque/tun/ssh),
  dispatcher (Hit route rule via
  ruleTag, non-existing tag, sniffed
  domain), freedom (connection opened,
  retry 5x + failed to open connection,
  FRAGMENT/NOISE), http request line +
  access To request.URL, infra/conf
  warning (mux legacy, REALITY non-443/
  target, merge updated/appended/prepend),
  geodata cache/reload.
- Probe logger diperluas (http CONNECT/
  plain + routing ruleTag + sniffing):
  lokal dan VPS, skenario utama 39/39 dan
  file access/error 30/30 identik
  ternormalisasi lawan Go; http-router
  selisih hanya 2 baris Go soal respons
  echo malformed (failed to read response
  + broken pipe) yang tidak direplikasi
  jalur plain-HTTP Rust.
- Suite VPS penuh 1.639/0/86. Struktur
  tetap 1.067/1.097 (97,3%),
  `--verify-schemas` 77 identik,
  inventaris diregenerasi di VPS hash
  sama dua sisi.
- Jujur, sisa: call-site belum 632/632
  (403 call Rust, sebagian situs Go
  bercabang jadi >1 call); tracing
  non-vendor 27 tersisa; local endpoint
  kosong di log freedom UDP-stream/
  finalmask; NOISE format Debug Rust
  bukan struct Go; targetStrategy
  outbound handler belum ada log-nya;
  versi started tetap 26.3.27 vs Go
  26.11.9.

## Increment 213 — go_test terakhir + .github/other + tracing (2026-12-18)

- 6 go_test terakhir jadi counterpart Rust
  nyata: benchmark Lua DNS/router sebagai
  correctness loop (hook + query/route
  native vs Lua vs pool produksi, fixture
  scalar/ip/domain/domain_32_last), common/log
  lua_test (TestLuaLog 15 pesan persis,
  severity filter sebelum formatting,
  benchmark shapes; sekalian lua.rs parity:
  prefix caller chunk, __tostring, filter
  severity), scenarios masque_test (instance
  server+client H2/H3, wrong password,
  client-to-client; write/read konkuren
  seperti testTCPConn Go), system_dialer
  windows (driver keputusan bind fallback
  dual->udp4/udp6 + marker BindError +
  wiring Windows dual-stack), hub_openbsd
  (parser cmsg OpenBSD nyata menggantikan
  stub, hub memilihnya di target openbsd).
- 24 file other dibuat diadaptasi Rust,
  bukan salin Go: workflows test (fmt/
  clippy/check/test cargo), release 8 target
  Rust + friendly-filenames triple->nama,
  docker multi-stage Rust + Dockerfile.usa
  cross, dependabot cargo/actions/docker
  (9 crate vendored exact-pin di-ignore),
  scheduled-assets geodat/wintun ke cache,
  issue/PR template xray-rs, windows
  no-window, CODE_OF_CONDUCT/CONTRIBUTING/
  SECURITY, coverall (llvm-cov) + coverall2
  (tarpaulin), dialer.html sesuai protokol
  dialer.rs, xor_amd64.s port GAS System V
  (tidak di-link: unsafe_code=forbid),
  fixture .dat identik baseline dan kini
  dibaca tes MultiBuffer. release-win7
  jujur dinonaktifkan: target Win7 tier-3
  tanpa std prebuilt, job manual gagal
  dengan penjelasan, tanpa artefak pura-pura.
- Sapuan tracing: `tracing::` non-vendor
  27 -> 0, use tracing 12 -> 0; 65 situs
  dikonversi ke logger Xray (52 log_*,
  13 do_log_package proxy/tun), trace ->
  log_debug. Sisa kata tracing hanya
  subscriber setup + init di tes; 61 situs
  crate `log` di proxy/tun/ipstack sengaja
  ditinggal (diagnostik per-paket library).
- Verifikasi: tes baru lokal 17 passed +
  4 ignored (H3/UDP), check all-targets
  bersih; VPS 4 ignored MASQUE lulus
  (H3, H3 wrong-password, client-to-client
  H3+H2, UDP H2). Suite VPS penuh
  1.656/0/90. Inventaris diregenerasi di
  VPS: struktur 1.097/1.097 (100% jalur
  wajib; go_source 651/651, go_test
  254/254, generated 83/83, schema 77/77
  --verify-schemas identik, other 32/32),
  --require-all-paths lulus, hash sama
  dua sisi. Ini persen keberadaan file,
  bukan parity perilaku.
- Jujur, belum terverifikasi: workflow/
  Docker/cross-target belum dijalankan di
  GitHub Actions/docker build nyata;
  Windows dual-stack socket dan OpenBSD
  ancillary kernel belum dijalankan di
  OS-nya (keputusan/parser teruji di
  Linux); browser_dialer bridge masih
  stub sehingga dialer.html belum
  end-to-end; coverall hanya bash -n.

## Increment 214 — Plain-HTTP response 1:1 + logger (2026-12-18)

- Plain-HTTP inbound ditulis ulang per Go
  `proxy/http/server.go` ProcessWithFirstbyte
  + handlePlainHTTP: loop keep-alive
  (errWaitAnother + Proxy-Connection:
  keep-alive) me-route ulang request
  berikutnya, request/response konkuren
  (task.Run, error pertama menang),
  SOCKS first-byte non-SOCKS masuk loop
  HTTP penuh. Modul pesan di
  proxy/http/server.rs::plain meniru
  net/http ReadRequest/ReadResponse/
  Request.Write/Response.Write/readTransfer:
  header canonical+terurut, hop-by-hop +
  Connection-named dibuang (termasuk quirk
  Connection: close yang dihapus
  readTransfer sehingga field bernama
  selamat), baris sintetis Connection/
  Content-Length/Transfer-Encoding/Trailer
  pada posisi Go, framing CL/chunked
  (dechunk-rechunk, trailer terdeklarasi
  maupun tidak diteruskan seperti Go)/
  close-delimited/HEAD/204/304/1xx,
  1xx pertama diteruskan mentah (cap 1024),
  error parse persis Go (malformed status/
  version/header, bad Content-Length,
  unsupported transfer encoding, too big
  1xx), 503/400 sintetis byte-persis,
  503 tetap errWaitAnother, body terpotong
  -> failed to write response >
  readfrom tcp ... unexpected EOF, tulis
  gagal -> write tcp local->remote: write:
  broken pipe/connection reset by peer,
  warning failed to read response from
  <host>. CONNECT merakit ulang conn mentah
  agar splice CopyRawConn tetap jalan.
- Logger: 3 log debug proxy/tun tanpa
  padanan Go (sorted/default outbound
  interface, found interface by name)
  dihapus; probe logger normalisasi port
  termasker. Selisih 2 baris http-router
  inc212 tertutup.
- Verifikasi: tes http lokal 16/16
  (7 baru); probe plain-HTTP
  response_headers.py 15 skenario
  byte-identik lawan Go lokal+VPS
  (client + request origin) dan 27 baris
  log identik ternormalisasi; probe logger
  utama 38/38 dan http-router 34/34 baris
  identik ternormalisasi (multiset) lokal,
  VPS warning+connection-ends sama;
  outbound_connect.py dua arah lulus
  (HTTP/1 + TLS/ALPN h2 CONNECT).
  Suite VPS penuh 1.663/0/90.
  Inventaris diregenerasi di VPS:
  struktur 1.097/1.097 (100% jalur wajib,
  schema 77/77 identik), hash sama dua
  sisi. Persen struktur bukan parity
  perilaku.
- Jujur, belum terverifikasi: batas chunk
  hasil rechunk untuk body besar/streaming
  mengikuti packetization (seperti Go,
  tidak stabil byte-per-byte); handle_connection
  langsung (tanpa dispatcher) satu request
  dengan respons mentah; errno broken pipe
  vs connection reset pada tulis 503 ke
  client yang sudah tutup bersifat race
  (Go pun berganti-ganti); call-site log
  sisa tanpa padanan struktur, fingerprint
  uTLS, REALITY spider masih terbuka.

## Increment 215 — GlobalID blake3 + single-XUDP (2026-12-18)

- GlobalID XUDP persis Go: blake3 keyed
  8 byte atas `udp:<ip>:<port>` (mode
  KEYED_HASH ditambah ke BLAKE3 in-tree,
  vektor lawan lukechampine/blake3 via
  overlay baseline), menggantikan
  SHA-256(baseKey||ip:port). State env
  pindah ke common/xudp per Go:
  `xray.xudp.show` log GlobalID persis,
  `xray.xudp.basekey` invalid ditolak
  dengan pesan Go (bukan fallback acak),
  reload terdaftar di platform reload,
  core membungkus error reload persis Go.
- Single-XUDP vless tanpa multiplex:
  UDP flow Vision atau port != 53/443
  memakai command Mux session 0 +
  PacketWriter/Reader (di dalam Vision
  bila flow Vision), di connect() stream
  maupun connect_packet(); plain UDP
  53/443 non-Vision tetap command UDP
  length-prefixed dan kini juga punya
  packet conn. PacketWriter/Reader
  disamakan Go (skip kosong/>7526,
  Keep per-packet dest, End dibuang,
  New = EOF di reader).
- Verifikasi: tes terarah lokal 20
  lulus (xudp/blake3/single decision);
  probe interop baru
  testing/interop/xudp/single_xudp.py
  di VPS PASS dua arah untuk single,
  mux xudpConcurrency, dan Vision+TLS,
  GlobalID client Rust = Go persis pada
  basekey+source sama, basekey invalid
  ditolak kedua binary. Suite VPS penuh
  1.667/0/90. Inventaris diregenerasi
  di VPS: struktur 1.097/1.097 (100%
  jalur wajib, schema 77/77 identik),
  hash sama dua sisi. Persen struktur
  bukan parity perilaku.
- Jujur, belum terverifikasi: header
  Mux single-XUDP dikirim seketika
  (Go men-buffer sampai payload pertama
  /500ms, sama seperti carrier mux
  yang ada); plain UDP packet conn
  53/443 belum interop khusus lawan Go;
  call-site log sisa, fingerprint uTLS,
  REALITY spider, TUN netns masih
  terbuka.

## Increment 216 — REALITY spider + dest unix/@abstract (2026-12-19)

- Spider crawl client persis Go: hanya
  bila sertifikat temp REALITY tidak
  terverifikasi TAPI lolos x509 roots
  sistem + serverName (sertifikat asli /
  MITM); log `received real certificate`,
  crawl HTTP/2 di koneksi TLS yang sama
  (tanpa peduli ALPN), lalu tidur
  SpiderY[8..9] ms dan error `REALITY:
  processed invalid connection`.
  Sertifikat tak terpercaya: handshake
  gagal `x509: certificate signed by
  unknown authority`, tanpa crawl.
  spiderX di-parse per Go Build (p/c/t/i/r
  -> SpiderY, query sisa terurut,
  default `/`, wajib diawali `/`);
  crawl = 1 GET pertama + concurrency
  goroutine x times GET, interval antar
  request, header navigasi browser,
  cookie padding yang terakumulasi,
  Referer berantai, path href tanpa `.`
  masuk set global per serverName yang
  persisten antar koneksi, pilihan path
  RandBetween persis Go.
- Dest server persis Go Build: `target`
  mengalahkan `dest`, dest angka ->
  localhost:port, awalan `/`/`@` ->
  unix, `@@nama` abstract Linux dengan
  padding NUL 108 byte, `type` eksplisit
  melewati inferensi, xver>2 ditolak.
  Mirror fallback dial tcp/unix
  filesystem/abstract nyata; xver 1/2
  menulis header PROXY protocol persis
  Go (TCP4/TCP6/UNKNOWN; v2 AF_UNIX
  0x31 len 216) dengan alamat remote/
  local asli dari listener TCP.
  Convert pb reality kini per Go Build:
  server menulis dest/type/xver
  ter-resolve, client menulis
  spider_x/spider_y hasil parse.
- Verifikasi: tes terarah lokal
  reality 14/0 (4 baru: parse spiderX,
  href, resolusi dest, header PROXY);
  probe baru
  testing/interop/reality-spider/
  reality_spider.py ALL PASS lokal+VPS
  untuk kedua binary: spider 5 request
  (1+2x2, cookie padding=00000, path
  /start|/alpha|/beta, log real
  certificate), untrusted tanpa crawl +
  error x509, dest unix/abstract/@@/
  target/numerik mirror TLS hello nyata,
  xver1 header PROXY TCP4 asli.
  Suite VPS penuh 1.671/0/90.
  Inventaris diregenerasi di VPS:
  struktur 1.097/1.097 (100% jalur
  wajib, schema 77/77 identik),
  --require-all-paths lulus, hash sama
  dua sisi. Persen struktur bukan
  parity perilaku.
- Jujur, belum terverifikasi/gap:
  show log spider localAddr kosong
  (alamat tak tersedia di layer itu)
  dan print show lain belum ditiru;
  padding cap 1.000.000 + body cap
  64MiB (Go tak terbatas); set path
  urutan insertion (Go iterasi map);
  verifikasi client sesudah handshake
  (Go di tengah handshake), jalur QUIC
  rustls_config() melewati
  capture/verify/spider; fingerprint
  hello masih rustls (bukan uTLS
  Chrome/GREASE/ECH, header Chrome 144
  vs Go 152); probing dest saat
  startup server Go belum ditiru;
  masterKeyLog gagal buka degradasi
  tanpa log (Go gagal writer).

## Increment 217 — fingerprint uTLS Chrome TLS/REALITY (2026-12-19)

- ClientHello Chrome persis Go
  HelloChrome_Auto (Chrome 155) untuk
  fingerprint `""`, `chrome`,
  `hellochrome_auto`, `hellochrome_155`
  di TLS + REALITY, via patch vendor
  rustls `utls_chrome_hello` (default
  off, QUIC tak terpengaruh): GREASE
  cipher + 15 cipher Chrome (termasuk
  legacy yang tak bisa dinegosiasi
  rustls — server memilihnya = handshake
  gagal, trade-off sama seperti uTLS),
  ekstensi GREASE mengapit daftar
  ter-shuffle (PSK tetap terakhir),
  groups GREASE+X25519MLKEM768/X25519/
  secp256r1/secp384r1, key shares
  GREASE+MLKEM 1216+X25519 (GREASE share
  dibuang di retry hello per uTLS),
  sigalgs GREASE+ML-DSA-44/65/87+daftar
  Chrome, versions GREASE+0304+0303,
  SNI/status_request/ec_point_formats/
  SCT/EMS, compress_certificate brotli
  (decompressor brotli 3.5 dari lockfile),
  session_ticket kosong, psk modes, ALPN
  default h2+http/1.1 (ws/httpupgrade
  http/1.1 kecuali eksplisit
  [h2,http/1.1] per Go), ALPS 44cd,
  trust anchors ca34, renegotiation_info,
  ECH GREASE manual (payload 144-240
  langkah 32, terbawa ke retry).
  Enam nilai GREASE berbeda sekali per
  koneksi. Resumption dimatikan untuk
  fingerprint non-unsafe (copyConfig Go
  membuang session cache uTLS). REALITY
  chrome kini menawarkan TLS 1.3+1.2.
  SCT di Certificate entry diterima dan
  diabaikan.
- Versi browser dinamis persis Go
  common/utils: seed FNV-1 dari cpuid,
  RNG math/rand legacy Go tertanam,
  urutan draw curl/firefox/safari/
  chrome; Chrome 152/Firefox 155/
  Safari 27.1/curl 8.22.0 di sandbox
  dan VPS (Go sama). Edge UA tanpa spasi
  sebelum Edg/ per bug Go. Header
  default ws/httpupgrade kini
  TryDefaultHeadersWith "ws" (sebelumnya
  tanpa UA sama sekali).
- Verifikasi: probe baru
  testing/interop/tls-fingerprint/
  client_hello.py 112 cek ALL PASS
  lokal+VPS: struktur hello ternormalisasi
  + JA3 terurut (md5
  bd4930bd9b000ee684830e44bab76fdf) sama
  dengan Go untuk TLS chrome/kosong,
  REALITY chrome, ws TLS chrome; HRR
  P-256 kedua binary (retry share hanya
  P-256, negosiasi TLS1.3); header ws
  UA+Sec-CH-UA sama; trafik TLS+REALITY
  17.000 byte dua arah lawan Go.
  TLS1.2-only server ternegosiasi.
  Tes terarah lokal 71/0/4. Suite VPS
  penuh 1.671/0/90. Struktur tetap
  1.097/1.097 (100% jalur wajib, bukan
  parity perilaku).
- Jujur, belum terverifikasi/gap:
  fingerprint lain (firefox/safari/ios/
  android/edge/360/qq/random/Chrome
  lama) masih aproksimasi urutan cipher;
  ECH asli (config list) belum ter-wire,
  baru GREASE; server memilih cipher
  legacy Chrome = gagal; ALPS/trust
  anchors di ServerHello diabaikan;
  verifikasi REALITY sesudah handshake +
  jalur QUIC, probing dest startup,
  call-site log sisa, TUN netns tetap
  gap.

## Increment 218 — fingerprint uTLS non-Chrome (2026-12-19)

- Semua nama fingerprint yang Go kenal
  kini profil uTLS persis, bukan
  aproksimasi urutan cipher: preset
  firefox/safari/ios/android/edge/360/
  qq, modern (firefox148, chrome131/
  133/155, safari26_3), semua varian
  versi (firefox55-120, chrome58-120
  termasuk 106_shuffle dan PQ 115/120,
  ios11_1-14, android11_okhttp,
  edge85/106, safari16_0, 360_7_5/11_0,
  qq11_1), hellogolang, unsafe (native
  Go), random (satu modern per proses),
  randomized/randomizednoalpn (spec
  sekali per proses, TLS1.3 dipaksa per
  init Go) dan hellorandomized*.
  Tabel profil diekstrak dari uTLS versi
  baseline persis; modul baru
  transport/internet/tls/fingerprint.rs.
  Patch vendor rustls digeneralisasi:
  utls_chrome_hello bool menjadi
  utls_hello Option<UtlsHelloProfile>
  (cipher/ekstensi raw urut profil,
  GREASE placeholder, shuffle dengan
  bracket GREASE+padding tetap, ALPN
  tetap profil, ECH GREASE kandidat
  payload/AEAD, padding BoringSSL
  256-512, session id selalu 32 byte),
  multi key-share end-to-end (HRR legal
  untuk semua share+komponen hybrid,
  retry hanya share diminta, ServerHello
  pilih share cocok). Decompressor cert
  zlib+brotli+zstd sesuai profil.
  Rewrite ALPN websocket Go: ws/
  httpupgrade dan tcp ALPN persis
  [http/1.1] menulis ulang ALPN profil
  (append bila profil tanpa ALPN, mis.
  android); ALPN manual lain tidak
  sampai wire. Validasi fingerprint
  persis Go (unknown/invalid
  "fingerprint") di JSON TLS+REALITY
  dan builder prost. Error dial-time:
  spec PSK beta Chrome (100_psk,
  112_psk_shuf, 114_padding_psk_shuf,
  115_pq_psk) gagal empty-psk sebelum
  kirim seperti Go; REALITY fingerprint
  TLS1.2-saja gagal teks Go persis
  (Client Version), unsafe/hellogolang/
  unknown "REALITY: failed to get
  fingerprint". Grup PQ lama 0x6399
  share bentuk MLKEM768 (server benar-
  benar memilihnya dengan semantik Kyber
  draft tidak interop; server memilih
  share lain jalan).
- Verifikasi: probe baru
  testing/interop/tls-fingerprint/
  all_fingerprints.py 854 cek ALL PASS
  lokal, 852 VPS (selisih cek JA3 yang
  dilewati saat padding ECH acak):
  struktur ternormalisasi + JA3 semua
  fingerprint deterministik sama Go,
  rewrite ALPN ws/tcp, hello REALITY
  non-Chrome, empty-PSK dan REALITY
  TLS1.2 tanpa hello, random=modern,
  randomized struktural, trafik TLS
  (firefox/safari/edge/android/ios/qq/
  hellogolang/unsafe/randomized) dan
  REALITY dua arah 17.000 byte. Probe
  Chrome 217 tetap 112 ALL PASS lokal.
  Tes terarah fingerprint lokal 5/0/0.
  Suite VPS penuh: run pertama
  1.670/1/90 (masque H3: komponen
  hybrid QUIC hilang, diperbaiki),
  run berikutnya 1.670/1/90 (gagal tak
  teridentifikasi dari tail), rerun
  1.671/0/90. Struktur tetap
  1.097/1.097 (100% jalur wajib, bukan
  parity perilaku).
- Jujur, belum terverifikasi/gap:
  trafik tls-360 gagal di sisi Rust
  (profil hanya cipher CBC/RC4/3DES,
  rustls tak bisa negosiasi; Go-Go
  jalan); server REALITY Go menolak
  hello firefox/safari/edge bahkan dari
  client Go (client Rust gagal sama,
  parity; server Rust menerima
  firefox/safari karena share MLKEM
  ada, lebih permisif); ECH asli belum
  ter-wire; hellorandomized* digenerate
  per TlsClient bukan per koneksi;
  verifikasi REALITY tengah handshake +
  QUIC, probing dest startup, call-site
  log sisa, TUN netns tetap gap.

## Increment 219 — inbound SSH 3 network (2026-12-19)

Keputusan desain pengguna: inbound SSH
punya 3 network — `tcp`/`raw` polos
langsung russh tanpa prelude,
`httpcustom` port khusus berisi layer
prelude full ala rust_proxy, `slowdns`
tetap. User/clients terpisah per
inbound/transport seperti protokol
lain (tidak ada pool bersama), host
key per tag seperti sebelumnya.

- Implementasi: `proxy/ssh/prelude.rs`
  port dari baseline rust_proxy
  (core/prelude + core/handshake):
  klasifikasi SSH direct, HTTP CONNECT,
  TLS SNI, legacy HTTP Upgrade,
  WebSocket RFC 6455, HTTP
  proxy/rawRequest, SOCKS5, PROXY
  protocol v1/v2, other; batas prelude
  16 KiB, handshake timeout 30 detik,
  server-first grace 1 detik, maks 4
  prelude rawRequest; respons persis
  baseline (400 invalid, 200 Connection
  Established CONNECT, 200 OK
  Content-Length 0 rawRequest lalu baca
  prelude berikutnya, custom/default
  101 upgrade/other, 101 +
  Sec-WebSocket-Accept lalu SSH lewat
  adapter framed RFC 6455); identitas
  peer PROXY dipertahankan, prefix
  tertahan di-replay byte-for-byte
  kecuali header WebSocket terkonsumsi.
  Prelude hanya aktif network
  httpcustom; tcp/raw/slowdns tak
  berubah.
- Config: `network: "httpcustom"`
  diterima inbound SSH di JSON
  infra/conf, builder API/protobuf,
  dan convert pb roundtrip.
  httpcustomSettings opsional di
  inbound; field baru
  `httpcustomSettings.response`
  (opsional, maks 16 KiB, tanpa NUL)
  memetakan respons custom rust_proxy
  untuk upgrade/other, inbound saja.
  rawRequest ditolak di inbound,
  response ditolak di outbound
  (cermin aturan TCP header
  rust_proxy). httpcustom+tls: prelude
  di dalam TLS, karena worker inbound
  mengakhiri TLS sebelum handler
  (konsisten ssh-tcp-tls).
- Matrix: ssh-httpcustom server.json
  network jadi httpcustom (client
  tetap), regenerasi generate.py,
  tetap 163 pasangan/326 JSON.
- Verifikasi: probe baru
  testing/interop/ssh/
  httpcustom_prelude.py 23 cek ALL
  PASS lokal dan VPS (tcp banner +
  OpenSSH direct tanpa HTTP, httpcustom
  SSH direct OpenSSH, CONNECT,
  rawRequest tunggal + beruntun 4 +
  ke-5 400, legacy upgrade 101, custom
  response, WebSocket 101 accept persis
  + framed banner + ping/pong, SOCKS5
  tanpa respons HTTP, PROXY v1/v2,
  invalid websocket 400 persis, client
  httpcustom xray-rs readResponse
  socks + echo 17.000 byte). Dua run
  VPS awal flaky di cek websocket
  (frame banner koalesensi), probe
  diperbaiki, rerun ALL PASS. Tes
  terarah lokal prelude 7/0, httpcustom
  12/0. Matrix ssh-httpcustom
  run -test + convert pb +
  run -test protobuf OK lokal+VPS
  (server pb 430 byte, client 673).
  Suite VPS penuh 1.675/0/90.
  Struktur tetap 1.097/1.097 (100%
  jalur wajib, bukan parity perilaku).
- Jujur, belum terverifikasi/gap:
  klasifikasi SOCKS5/TLS-SNI/other
  me-replay prefix ke russh yang lalu
  gagal handshake SSH (sama perilaku
  relay rust_proxy; banner dulu, tanpa
  respons HTTP); identitas peer PROXY
  terverifikasi unit + banner, bukan
  asersi source sesi e2e; sesi SSH
  penuh lewat frame WebSocket belum
  dibuktikan client SSH asli (framed
  banner + ping/pong saja; e2e client
  xray-rs memakai template legacy
  upgrade); binary rust_proxy tidak
  dijalankan sebagai pembanding
  langsung, byte respons dibandingkan
  ke kode baseline.

## Increment 220 — ECH asli TLS (2026-12-19)

- Koreksi scope dari audit baseline:
  Go tidak punya field echForceQuery.
  Field JSON persis Go: echServerKeys,
  echConfigList, echSockopt di
  tlsSettings (proto 18/19/21). Query
  DNS dipicu format URL di dalam
  echConfigList sendiri:
  [domain+]https://|h2c://|udp://,
  selain itu base64 ECHConfigList.
  REALITY mengabaikan ECH di Go
  (realitySettings tanpa field ECH;
  probe Go: SNI inner + ECH GREASE),
  Rust sama.
- Client: echConfigList di-resolve per
  dial persis ApplyECH Go (error hanya
  log, config dummy {1,1,4,5,1,4}
  membuat dial gagal tanpa hello).
  Base64 error log persis
  "Failed to unmarshal ECHConfigList:
  illegal base64 data at input byte N".
  DNS: query HTTPS (65) via UDP
  (buffer 512, timeout 5 detik) atau
  DoH https/h2c (EDNS0 4096 + padding
  100-300, X-Padding, header fetch,
  fingerprint Chrome untuk https),
  cache per server+domain+sockopt
  dengan TTL, stale-while-revalidate
  >4 jam sinkron, log cache-hit/get
  config persis Go. echSockopt mark
  diterapkan ke dial DNS.
- Vendor rustls: EchMode::Enable
  upstream digabung profil uTLS
  (hello luar persis profil inc
  217-218, SNI luar public_name, ALPN
  luar profil, inner ALPN config);
  profil tanpa slot ECH (safari/edge/
  ios/android/qq/360/randomized,
  TLS1.2-only) gagal sebelum kirim
  dengan teks uTLS persis. Inner hello
  persis encodeInnerClientHello
  ReorderOuterExts Go: cipher TLS1.3
  saja, urutan typed, marker
  outer_extensions 0xfd00 urutan luar,
  padding max_name_length literal.
  unsafe/hellogolang + ECH: hello
  native Go (3 cipher, tanpa
  ec_points/reneg/EMS, sigalgs tanpa
  PKCS1, versi 0304 saja).
- Server: echServerKeys (format Go
  [len priv][priv][len config]
  [config]) diterminasi vendor rustls
  ServerConfig::ech_keys: dekripsi
  HPKE, rekonstruksi inner persis
  decodeInnerClientHello Go,
  konfirmasi accept di random
  ServerHello/HRR, opener dipertahankan
  lintas HRR, gagal -> hello luar +
  retry configs di EncryptedExtensions.
  Parse gagal: log "Failed to
  unmarshal ECHKeySetList: goech:
  invalid length", serve tanpa keys.
- HPKE RFC 9180 di crate utama
  (transport/internet/tls/ech.rs):
  X25519/P-256/P-384/P-521 x
  HKDF-SHA256/384/512 x AES-128/256-GCM/
  ChaCha20Poly1305, 36 suite, tanpa
  aws-lc-rs. p384/p521 jadi dependensi
  langsung (versi sama lock lama).
- JSON + builder API prost + convert
  pb konsisten (ech_server_keys/
  ech_config_list/ech_socket_settings);
  penolakan ECH di api_security
  dicabut. Matrix tambah pasangan
  vless-tls-ech: 164 pasangan/328 JSON.
- Verifikasi: probe baru
  testing/interop/tls-ech/ech.py.
  Lokal 111 cek ALL PASS + HRR
  terpisah (UDP DNS skip, sandbox
  EPERM); VPS 116 cek ALL PASS
  termasuk UDP. Hello ternormalisasi
  + JA3 persis Go untuk chrome/kosong/
  firefox/unsafe/hellogolang (SNI luar
  public.example, config_id 0x42,
  payload 144), ws ALPN luar
  h2,http/1.1, profil tanpa slot +
  config invalid/tanpa config valid =
  tanpa hello dua binary, trafik
  17.000 byte rs->go/go->rs/rs->rs/
  go->go chrome/firefox/unsafe + ws
  dua arah + HRR rs->go, penolakan
  kunci salah/tanpa kunci gagal dua
  arah (retry configs), DNS UDP + DoH
  h2c dua arah + cache satu query,
  REALITY ECH diabaikan. Tes terarah
  ech_test 7/0 lokal (36 suite HPKE
  roundtrip + sequence). Matrix VPS
  run-test 328/328, convert pb +
  run-test protobuf 328/328; pasangan
  ECH juga valid di binary Go +
  pb-run Go. Suite VPS penuh -j 1
  1.676/0/90. Struktur tetap
  1.097/1.097 (100% jalur wajib, bukan
  parity perilaku).
- Jujur, gap tersisa: ECH QUIC
  (hysteria/masque/xhttp H3) belum
  di-wire; resumption+PSK dengan ECH
  dimatikan (Go stdlib unsafe
  mendukung, jalur profil uTLS Go
  menolak); echSockopt selain mark
  belum diterapkan ke dial DNS; cache
  DoH lebih sederhana dari http.Client
  Go (tanpa idle timeout/MITM context
  h2c); detail error unpack DNS/parse
  UDP aproksimasi miekg; aturan pick
  config rustls beda tipis dari
  pickECHConfig Go; HRR sisi server
  Rust belum dibuktikan lawan client
  Go (curvePreferences belum di-wire
  JSON Rust); HPKE P-256/384/521
  interop Go belum dibuktikan (unit
  36 suite saja, wire X25519).

## Increment 221 — Verifikasi REALITY tengah-handshake + CertificateVerify asli (2026-12-19)

- Koreksi scope audit: jalur QUIC
  bukan gap (Go decideHTTPVersion
  memaksa REALITY xhttp HTTP/2,
  listener REALITY hanya TCP, conf
  membatasi RAW/XHTTP/gRPC; Rust
  sama). Tidak dikerjakan.
- Verifier REALITY per-dial
  (RealityVerifier) berjalan di
  tengah handshake saat rustls
  memproses Certificate, persis
  VerifyPeerCertificate Go: HMAC
  cert temp + ML-DSA-65 bila
  mldsa65Verify, fallthrough x509
  cert asli (hostname dicek sebelum
  chain, teks HostnameError Go
  persis termasuk "valid for N
  names"), abort sebelum Finished
  dengan alert bad_certificate dan
  error "x509: ..." persis Go.
  Cert asli valid: handshake selesai
  lalu spider pasca-handshake
  seperti inc 216.
- CertificateVerify asli:
  NoCertificateVerification dan
  RealityVerifier memverifikasi
  signature TLS1.3/TLS1.2 sungguhan
  (rustls crypto), persis Go
  InsecureSkipVerify. Cert temp
  salinan yang disajikan key berbeda
  sekarang ditolak (sebelumnya
  diterima Verified).
- Capture hello final HRR:
  HelloCapture parser record,
  ClientHello/ServerHello final
  sesudah HelloRetryRequest dipakai
  verifikasi ML-DSA-65, persis
  HandshakeState Go. Record liar
  sesudah final tidak menukar
  capture.
- Show lengkap persis Go dengan
  localAddr asli: SessionId[:16],
  AuthKey[:16] + AEAD: *gcm.GCM,
  MLKEM, ML-DSA, uConn.Verified,
  plus baris spider DialTLSContext/
  UserAgent/Referer/len(body)/
  len(paths) ke stdout. LocalAddr
  via LocalAddrStream wrapper di
  dial TCP (common/net + pingora
  bridge); stream terbungkus
  dialerProxy/finalmask tetap kosong.
- allowInsecure=true JSON sempat
  error removed-feature persis Go
  26.11.9, lalu koreksi pengguna
  2026-12-19: "allowInsecure di
  terima". Diterima lagi sebagai
  deviasi sadar dari Go (sama
  seperti vless/trojan tanpa TLS),
  bukan gap dan tidak diangkat
  lagi sebagai kekurangan.
  Semantik runtime tetap
  InsecureSkipVerify Go: chain/
  hostname dilewati, Certificate-
  Verify tetap diverifikasi asli.
  Kombinasi dengan pinnedPeerCert-
  Sha256/verifyPeerCertByName tetap
  ditolak; skema protobuf tidak
  punya field allowInsecure, jadi
  convert pb/API untuk config yang
  memakainya tetap error eksplisit
  (tidak diam-diam dibuang).
- Tanpa patch vendor rustls.
  Matrix tidak berubah (164
  pasangan/328 JSON).
- Probe testing/interop/
  reality-verify/reality_verify.py
  36 cek ALL PASS lokal + VPS:
  valid+mldsa dua arah echo 17000,
  5 baris show x2, publicKey salah
  (error x509 220 names identik),
  mldsa65Verify salah, cert salinan
  key berbeda ditolak dua binary
  (alert illegal_parameter),
  cert asli + spider, xhttp/gRPC
  REALITY dua arah, pinned leaf
  CertificateVerify rusak ditolak
  (alert decrypt_error), allowInsecure
  removed-feature dua binary (sebelum
  koreksi pengguna di atas; probe
  sesudah koreksi: Rust menerima +
  echo self-signed, Go menolak).
  Probe lama reality-mldsa65 dan
  reality-spider PASS lokal.
- Tes terarah lokal 10/0 (capture
  HRR/non-HRR, reality HRR+mldsa,
  copied cert, allowInsecure bad
  signature, reality client, mldsa
  roundtrip, tls pin/builder).
  Suite VPS penuh -j 1:
  1.681/0/90 (naik 5 tes baru).
  Koreksi allowInsecure: probe
  reality-verify 37 cek ALL PASS
  lokal+VPS (Rust menerima + echo
  self-signed, Go menolak), tes
  allow_insecure 3/3, suite VPS
  1.683/0/90.
  Struktur tetap 1.097/1.097 (100%
  jalur wajib, bukan parity
  perilaku). Working tree 1.094
  lokal/1.095 VPS.
- Sisa: show localAddr kosong untuk
  stream terbungkus dialerProxy/
  finalmask; teks error
  CertificateVerify buruk bentuk
  rustls (alert sama Go); spider
  crawl Rust 2 request vs Go 10 pada
  probe ini (spiderX p=5 c=1 t=1,
  belum diaudit); ECH QUIC,
  curvePreferences/HRR server lawan
  Go, TUN netns.

Increment 222 (2026-12-19): crate FFI
Android client-only `ffi/android`
(cdylib libxray_rs.so, JNI langsung
Rust crate jni 0.22, tanpa C++),
dirancang dari xray-rs sendiri bukan
meniru ABI libmt_box.so (keputusan
pengguna). API: version, start
(configJson, assetDir, tunFd), stop,
isRunning, testConfig, queryStats
(uplink/downlink per tag; tag kosong
= total outbound), setProtectCallback,
setLogCallback, setLogLevel. TUN fd
diserahkan ke core (env xray.tun.fd +
opener dup fd), bukan push/poll.
Protect socket: hook dialer sistem +
carrier UDP/finalmask/SlowDNS/QUIC
(hysteria/masque/xhttp-H3/DoQ/xdns)
ke VpnService.protect(fd); gagal
protect = dial gagal. Asset dir via
xray.location.asset. Log sink baru di
common/log (logcat + callback, routing
config tetap). FFI menyalakan stats +
policy system stats bila config belum
menentukan; loglevel override bila
setLogLevel dipanggil.
Feature `client-only` (tujuan
eksplisit pengguna supaya .so
mengecil): whitelist inbound persis
tun, tproxy (dokodemo-door +
sockopt.tproxy; dokodemo non-tproxy
tetap dipertahankan karena handler
yang sama dan membatasinya tidak
mengecilkan .so), socks, http.
Dibuang dari .so: inbound server
vless/vmess/trojan/shadowsocks/ssh/
mixed/udpgw/hysteria/masque (JSON +
builder API protobuf), security
inbound tls/reality (REALITY server +
ECH server keys), API gRPC server
(commander + command service
stats/router/observatory/log),
metrics server, CLI main. Config
server/api/metrics ditolak error
jelas client-only. Tetap: semua
outbound client + transport client
(REALITY/ECH/fingerprint/SSH
httpcustom/slowdns client), DNS,
routing, balancer/observatory,
stats, geodata, finalmask client.
Profil ukuran FFI: opt-level s, LTO
fat, codegen-units 1, strip symbols,
panic unwind (panic tidak menyeberang
FFI; abort ditolak karena crash
proses). Trade-off: opt s sedikit
lebih lambat dari opt 3.
Verifikasi: tes host FFI 3/3
(lifecycle start/stop/restart,
config server+api ditolak client-only,
vless+reality & ssh httpcustom &
socks diterima). Build Android VPS
aarch64-linux-android API 24 NDK
26.3.11579264 rustup 1.100.0:
client-only libxray_rs.so
19.681.152 byte vs full
(--no-default-features) 21.317.000
byte, hemat 1.635.848 byte (7,7%).
ELF64 AArch64 DYN, LOAD align
0x4000 (16K), 9 simbol JNI XrayRs
ter-export. ABI lain belum dibangun
(std Android terpasang hanya
aarch64). Suite linux VPS penuh
-j 1: 1.683/0/90 (run pertama OOM
SIGKILL saat compile, rerun
CARGO_INCREMENTAL=1 debuginfo=0
hijau). Struktur tetap 1.097/1.097.

Increment 223 (2026-12-19): mtapp
penyesuaian di platform/android/
(352 file, copy dari mt-box tanpa
result/, signing/keystore, artefak
build, folder cpp dihapus).
XrayRs.kt binding JNI baru;
XrayCore.kt permukaan Kotlin
dipertahankan, internal diganti ke
libxray_rs.so (create simpan
config/protector/tunFd/assetDir,
start/stop/trafficTotals via FFI,
capability mask hanya yang asli:
geodata, socket protection, TUN fd,
hysteria2/trojan/vmess outbound,
traffic totals). Dimatikan jujur
(capability tidak diiklankan +
UnsupportedOperationException bila
dipanggil): connection
snapshot/count/management, outbound
health/selection + selector override,
outbound accounting snapshot,
profile codec + native profile
import, routing policy
replace/snapshot, startup
probe/preflight (dilewati agar VPN
tetap start), certificate
inspection, HTTP fetch, transport
probe, outbound probe/cancel, TUN
packet push/poll + TUN stats +
diagnostics/admission/MTU/runtime
profile, DNS bootstrap mode,
hysteria stream limits/rebind,
WireGuard rebind/outbound,
Shadowsocks2022 outbound, file
logging, runtime log filter,
runtime worker threads/deferred
runtime (diabaikan). Signing release
memakai key mtapp existing via env
MTVPN_RELEASE_KEYSTORE/
MTVPN_RELEASE_PASSWORD_FILE menunjuk
di luar repo (keputusan pengguna
2026-12-19 supaya bisa update di
atas install mtvpn; keystore tidak
masuk repo/workspace). versionCode
5->6, versionName 0.1.4->0.1.5.
APK debug 17.591.584 byte, release
signed 10.793.769 byte, applicationId
com.makhluktunnel.mtvpn, .so
arm64-v8a 19.681.152 byte di dalam
APK. Fingerprint sertifikat SHA-256
93535d33603d90f2c3815359c3da9291
fba72c5f0c1ee33d6925c2c5a1bb97c3,
sama persis APK mtapp existing
mtvpn-arm64-v8a-0.1.4.apk di VPS.
Tidak ada emulator/device di VPS:
APK hanya terbukti build, belum
terbukti jalan di device. Catatan:
nama file baseline lokal terpotong
untuk file berpath panjang;
diperbaiki dari daftar nama tree
VPS read-only.

Increment 224 (2026-12-19):
persiapan publish GitHub, tanpa
commit/push. Nama proyek GitHub
Xray-core di github.com/
MakhlukTunnel/Xray-core, fork dari
abc15018045126/xray-rs (atribusi
dipertahankan). Versi 26.11.9
konsisten: Cargo.toml 3.5.1->
26.11.9, core VERSION 26/11/9,
app/version, main/version,
proxy PROXY_VERSION + tes.
Metadata Cargo: description baru,
repository/homepage URL tujuan,
keywords/categories diperbarui,
authors asal + MakhlukTunnel.
README.md Inggris diperbarui +
README.id.md Indonesia baru
(badges CI/release/license/Rust,
tabel fitur, status parity jujur,
quick start, kredit fork/upstream,
disclaimer bukan official XTLS).
Release notes draf EN+ID di
docs/release-notes/v26.11.9(.id).md
merangkum increment 163-223.
.github: URL discussions template
ke repo tujuan; workflow 213 tetap.
.gitignore: /ffi/ dan /platform/
(FFI Android + mtapp tidak masuk
repo publik, tetap hidup lokal+VPS),
streamSettings.into, vless.json/.bak,
*.apk/*.aab/keystore, __pycache__.
Scan secret calon commit: tidak ada
credential/token/key pribadi asli;
temuan hanya key contoh matrix
(328 JSON), cert tes, placeholder
hostKey di md/SSH.md, password tes.
Catatan: md/tracked.patch 3,4MB
patch lama ikut calon commit,
disarankan dikeluarkan sebelum
publish (belum dihapus). Calon
commit pertama: 2.983 file
(631 vendor), ~27MB di luar vendor.
Placeholder tersisa: tidak ada
untuk username/URL; yang belum
diketahui hanya keputusan publish
itu sendiri (commit/push/tag/
release oleh pengguna).

Increment 225 (2026-12-19): retry dial
parity. Audit: spider REALITY sudah
parity per dial (p=5 c=1 t=1 = 2
request); Rust total 2 vs Go 10
karena trojan client Rust tidak retry.
6 situs dipasang persis Go:
trojan client (5,100), shadowsocks
client TCP+UDP packet (5,100),
vless outbound (5,200; di level
take_or_dial termasuk dialerProxy,
ws early-data, reverse; testpre
refill tidak retry persis Go),
vmess outbound (5,200), KCP output
writer Timed(5,100) di send_packet.
Error akhir "failed to find an
available destination" + rantai
common/retry all retry attempts
failed. Fallback vless inbound:
dial berjalan di outbound terdispatch
(freedom retry 5x100 sama); session
ditandai xray.vless_fallback_dest
supaya freedom melaporkan teks Go
"failed to dial to <dest>".
Probe baru testing/interop/retry-dial:
44 cek ALL PASS lokal+VPS kedua
binary (spider 10 request dua-duanya,
counting closer tepat 5 percobaan
trojan/ss/vless/vmess, elapsed
~1,0/2,0 dtk, trojan sukses di
percobaan lanjutan server telat
450ms, fallback ~1,0 dtk + teks
error). Unit KCP
send_packet_retries_timed_five lulus.
Suite VPS -j 3: run pertama
1.683/1/90 (tes ws early-data
timeout 2 dtk < backoff retry 2 dtk;
timeout tes dinaikkan 5 dtk, asersi
tetap), rerun 1.684/0/90. Struktur
tetap 1.097/1.097. Gap jujur:
fallback yang ter-route ke outbound
non-freedom tidak direct-dial seperti
Go (arsitektur dispatcher), xver
fallback tetap belum; probing dest
startup REALITY belum diaudit.

Increment 226 (2026-12-20): probing
dest startup REALITY. Implementasi
DetectPostHandshakeRecordsLens persis
Go: registry global sekali per proses
per dest+SNI+kelas ALPN, probe lens
(CCS+Finished lalu rekam record app
data berikutnya) + probe CCS bertahap
2/15/16, fingerprint/ALPN per kelas,
root sistem, xver, deadline 10 dtk,
gagal lens kosong. Fake post-handshake
record dikirim sesudah handshake client
sepanjang lens dest via padding TLS1.3
vendor rustls; show len(postHandshake
Record) persis Go. Accept kini dial
dest dulu persis Go (dest mati menolak
client teraut; pengetatan). Probe
testing/interop/reality-probe 20 cek
ALL PASS lokal+VPS kedua binary,
suite VPS -j 3 1.685/0/90, struktur
1.097/1.097. Gap:
validasi flight dest + mimikri record
flight belum, dest bukan TLS Rust
lebih permisif, MaxUseless efektif 32.

Increment 227 (2026-12-20): mtapp
se-konteks xray-rs. Audit: profile
tersimpan sudah config JSON xray
lengkap, setting app sudah diterapkan
ke config (DNS/routing/sniffing/
observatory/socks-http lokal), tapi
import share link masih memanggil
importer native mt-box yang dimatikan
di 223 (link import rusak), shadowsocks
tidak ada sama sekali, ech= ditolak,
parameter tak dikenal dibuang diam.
Perbaikan: ShareLinkImporter Kotlin
(vless/vmess/trojan/ss/hysteria2/
socks/http/masque/ssh -> config JSON
xray-rs lengkap tun+proxy+direct+DNS),
Protocol.SHADOWSOCKS + editor/clipboard
ss://, ech= -> echConfigList, parameter
tak dikenal dilaporkan namanya, ss2022
+ plugin ditolak jujur, capability
profile import diiklankan lagi, tes
stale layout mt-box diperbaiki.
Verifikasi: unit test Kotlin VPS 725
tes 0 gagal 78 skipped (termasuk 5
ShareLinkImporterTest baru), contoh
config 9 protokol lolos xray run -test
linux, APK release 10.801.589 byte
versionCode 7/0.1.6, .so arm64
19.681.152 byte, cert sama key 223.
Belum terbukti di device/emulator.

Increment 228 (2026-12-20): ECH QUIC.
Audit Go: ECH diterapkan di
GetTLSConfig, jadi semua transport
ber-tlsSettings membawanya: hysteria
QUIC, masque H3+H2, xhttp H3, client
echConfigList + server echServerKeys;
fingerprint uTLS tidak dipakai di
QUIC (hello native). Rust sebelumnya:
ech_mode hanya dipasang per-connect
TCP, jalur QUIC mengambil rustls_config
polos (ECH client diam-diam hilang),
dan inbound hysteria/masque conf.rs
membangun TlsServer tanpa set_ech_keys
(ECH server hilang; builder API sudah
benar). Perbaikan: TlsClient
dial_client_config per-dial (resolve
echConfigList + EchMode::Enable +
resumption mati, teks error Go) dipakai
hysteria dial, masque dial H3+H2,
xhttp H3 connect; set_ech_keys di
inbound hysteria/masque conf.rs.
Tanpa patch vendor baru (state machine
ECH rustls dipakai bersama TCP/QUIC,
profil uTLS memang mati di QUIC).
Matrix +3 pasangan (hysteria-ech,
masque-ech, vless-xhttp-ech) = 167
pasangan/334 JSON, run-test 334/334
dan convert pb + protobuf run-test
334/334 di VPS. Probe baru
testing/interop/tls-ech-quic 34 cek
ALL PASS di VPS kedua binary: trafik
17.000 byte rs->go/go->rs/rs->rs/go->go
hysteria, xhttp-h3, masque-h3, masque-h2;
kunci salah + tanpa kunci ditolak dua
arah tiap transport; echConfigList
invalid gagal dial dua binary. Tes
terarah lokal ech 23/0/2 ignored
(compile pertama OOM, rerun
CARGO_INCREMENTAL=1 debuginfo=0 -j 3).
Suite VPS -j 3 1.685/0/90, struktur
tetap 1.097/1.097. Gap jujur: log
debug ECHAccepted hysteria Go tidak
ditiru (quinn tidak mengekspos status
ECH), resumption/PSK+ECH tetap mati,
realm/xdns DoH ECH belum di-wire,
HRR server Rust belum lawan client Go.

Increment 229 (2026-12-20): validasi +
mimikri flight REALITY. ClientHello
client terautentikasi kini di-mirror ke
dest (termasuk header PROXY xver, dest
unix/@abstract/numerik/target), flight
dest dibaca dan divalidasi 7 slot persis
Go xtls/reality Server(): ServerHello
TLS1.3 cipher TLS1.3 share X25519 32B
atau X25519MLKEM768 (HRR/P-256 gagal),
CCS persis 6 byte, record app-data
EE/Certificate/CertificateVerify/
Finished/NewSessionTicket, cap buffer
17 KiB, NST hanya bila sudah ter-buffer.
Flight invalid sebelum ServerHello valid
(dest plain/sampah/TLS1.2/share salah)
jatuh ke forwarding dua arah persis
fallback (byte ter-buffer tidak hilang,
limiter fallback); invalid sesudah
ServerHello valid (CCS salah panjang,
tipe record salah) menutup koneksi tanpa
forwarding; EOF dest tanpa byte menutup.
Mimikri: record EE/Cert/CertVerify/
Finished server di-padding persis
panjang record dest (handshakeLen),
EE dest >512 byte menggabung flight satu
record (handshakeBuf), NST dest menjadi
record app-data kosong sepanjang NST
(fake NST), record dest lebih pendek
dari alami gagal handshake
(payload[0]/padding negatif persis Go,
tidak ada byte terkirim). Hook vendor
rustls reality_flight_record_lens +
supresi ack server_name di EE REALITY
(Go tidak mengirimnya; ack 4 byte
membuat EE alami lebih panjang dari EE
dest umum). Efek pengetatan disetujui
pengguna: config dest bukan TLS yang
sebelumnya jalan di Rust kini
ditolak/fallback persis Go. Probe baru
testing/interop/reality-flight 38 cek
ALL PASS lokal + VPS kedua binary
(real/scripted EE100-Cert600-CV120-
Fin80-NST300/coalesce EE2000/short-EE/
plain/garbage/TLS1.2/P-256/bad-CCS/
unix, panjang record wire persis,
echo sesudah handshake valid); probe
reality-probe 226 diperbarui (plain
kini ditolak dua binary) 20 cek ALL
PASS lokal + VPS. Tes terarah lokal
reality 20/0/0 (compile pertama OOM,
rerun CARGO_INCREMENTAL=1 debuginfo=0
-j 3). Suite VPS -j 3 1.686/0/90,
struktur tetap 1.097/1.097. Gap jujur:
byte client sesudah ClientHello tidak
di-mirror ke dest (Go MirrorConn
memirror selama handshake; flight dest
terbentuk dari ClientHello saja),
baris show per-slot bisa beda jumlah
pada flight terfragmentasi, HRR server
Rust dengan lens dest belum diprobe,
firefox/safari tetap lebih permisif
dari Go (share MLKEM).

Increment 230 (2026-12-20): TUN netns
end-to-end. Audit: config tun JSON =
Go persis (name/desc/guid/mtu/gateway/
dns/userLevel/autoSystemRoutingTable/
autoOutboundsInterface/
autoSystemDnsToGateway/
autoSystemWfpBlockLeak; tidak ada
autoRoute/strictRoute/endpoint di Go,
field mati itu dihapus dari struct
Rust); tcp_lightweight.rs tetap tidak
ter-wire (state machine teruji,
data path live = ipstack, ekuivalen
stack.go Go). Bukti netns VPS
(testing/interop/tun-netns, netns +
veth sementara, cleanup terverifikasi,
namespace utama tidak disentuh):
sebelum fix 10/14 — Go lolos setup
sama, Rust TCP/UDP/vless timeout
karena autoOutboundsInterface tidak
pernah di-wire: dial freedom masuk
lagi ke TUN (loop, local endpoint =
alamat gateway TUN). Fix: (1)
InterfaceUpdater Go di
proxy/tun/net.rs — controller dialer
terdaftar sekali, bind_device
(SO_BINDTODEVICE) interface fisik
untuk target non-loopback,
findOutboundInterface persis Go
(auto = default route metric terendah
bukan TUN via /proc/net/route +
ipv6_route, nama tetap ditolak bila =
TUN/tidak ada); runner memasangnya
saat autoOutboundsInterface terisi.
(2) freedom UDP kini menerapkan
dialer controller (Go dial UDP via
DialSystem; sebelumnya socket UDP
polos, loop yang sama). (3) route
Linux persis Go setSystemRoutes:
setiap entri autoSystemRoutingTable
di-mask, metric 1, error + rollback;
cleanup menghapus entri yang sama
(sebelumnya route_all saja
`ip route add default` error diabaikan
dan cleanup no-op). Sesudah fix probe
15/15: freedom TCP 17.000 + 200.000
byte, UDP 1.200 byte, vless TCP 100 +
17.000 byte (server freedom perlu
firewall allow — default Go/Rust
blackhole dest private dari inbound
vless, parity), Go freedom TCP+UDP,
device hilang sesudah exit, netns +
veth bersih. Tes terarah lokal tun
78 lolos, 2 gagal UDP sandbox EPERM,
1 test baru default_route_interface
lolos rerun (compile pertama OOM,
rerun debuginfo=0 -j 3). Suite VPS
-j 3 1.687/0/90, struktur tetap
1.097/1.097. Gap jujur:
tcp_lightweight belum data path
(ipstack yang jalan; perilaku
timer/RTT Go tidak diklaim),
autoOutboundsInterface non-Linux
belum bind (controller hanya
BindToDevice Linux; windows/android
jalur iface lama), gateway kosong
Rust menambah alamat default
172.18.0.1/30 sedangkan Go tidak
menambah alamat, updater tidak
refresh saat route berubah (Go
monitor route/link), DNS takeover
tidak diprobe di netns ini.

Increment 231 (2026-12-20): PSK/
resumption + ECH persis Go. Audit
binary Go: resumption TCP hanya
fingerprint unsafe +
enableSessionResumption=true
(copyConfig uTLS membuang session
cache, jadi hellogolang/chrome
tidak pernah resume; hipotesis awal
hellogolang native salah). Default
false: tanpa session_ticket/
psk_modes/PSK. Server Go hanya
mengirim 1 NST + menerima PSK bila
inbound enableSessionResumption;
tanpa early_data. ECH unsafe
cres1: PSK di inner hello (outer
tanpa PSK/session_ticket, psk_modes
di outer, ECH ext +128 byte),
resume jalan. TLS1.2 unsafe ticket
resume jalan. Bug Go: hellogolang
+ECH gagal bad record MAC go->go
dan go->rs; Rust jalan, tidak
dimimikri. Sebelum fix Rust:
field JSON enableSessionResumption
hilang/diabaikan, unsafe tidak
pernah resume, server selalu
mengirim ticket + menerima PSK.
Fix: field JSON + convert pb,
cache global 128 (Go LRU 128),
unsafe shaping session_ticket +
psk_modes, QUIC resumption ikut
setting (fingerprint apa pun),
server gating ticket/PSK (default
mati), builder API menerima field.
Pengetatan: server Rust default
tidak lagi mengirim/menerima
ticket (config tetap jalan full
handshake), persis Go. Vendor
rustls: binder PSK di raw hello
dipatch, psk_modes masuk inner
ECH untuk profil native. Probe
testing/interop/tls-psk-ech
48 cek ALL PASS lokal + VPS
(17.000 byte, dua arah, tanpa
early_data). Tes baru
session_resumption_only_unsafe_
native lolos lokal (compile
pertama OOM, rerun debuginfo=0
-j 3). Suite VPS -j 3 1.688/0/90,
struktur 1.097/1.097. Gap jujur:
QUIC resumption ter-wire tapi
tidak diprobe wire (handshake
kedua se-proses sulit dipaksa,
UDP sandbox EPERM), lifetime
ticket Rust 12 jam vs Go 7 hari,
inner hello1 unsafe tanpa
psk_modes/session_ticket inner
persis Go (outer + PSK hello2
terbukti), cache key rustls
server-name vs Go fallback alamat,
builder API resumption tanpa
interop trafik khusus.

Increment 232 (2026-12-20): HRR
server Rust lawan client Go +
curvePreferences persis Go. Audit
baseline + binary Go: field hanya
di tlsSettings (realitySettings
tidak ada), StringList array atau
string koma, ParseCurveName 7 nama
case-insensitive (curvep256/384/
521, x25519, x25519mlkem768,
secp256r1mlkem768,
secp384r1mlkem1024), nama tak
dikenal di-log "unsupported curve
name" lalu dibuang (bukan error;
semua bogus = default), urutan
config diabaikan (urutan internal
Go: MLKEM768, secp256MLKEM,
secp384MLKEM1024, P384, P521,
X25519, P256). Server Go: PQ
menang walau perlu HRR, lalu grup
yang sudah di-share client, lalu
urutan preferensi. Client TCP:
copyConfig uTLS membuang
CurvePreferences, jadi hanya
fingerprint unsafe yang dibentuk
(chrome/hellogolang mengabaikan,
warning tetap keluar); QUIC native
ikut setting. Sebelum fix Rust:
field JSON hilang/diabaikan,
builder API menolak, server ring
default memilih X25519 untuk
Chrome (Go: MLKEM), client tidak
bisa menyelesaikan HRR P521/
secp-MLKEM. Fix: JSON + convert
pb + builder API + realm/xdns
tlsConfig convert, grup kx EC
P256/P384/P521 + SecP256r1MLKEM768
+ SecP384r1MLKEM1024 + server
encapsulation X25519MLKEM768,
client provider semua grup Go,
unsafe shaping groups/key shares
persis Go, QUIC provider ikut
setting, server default urutan Go
+ set_curve_preferences inbound
generic/hysteria/masque. Vendor
rustls: ServerConfig
go_curve_selection (default off,
REALITY tetap off) + set_kx_groups
client/server; XRAY-PATCH.md +
diff regenerasi dari arsip
crates.io 0.23.46 hash terverifikasi
(23 file, 187.166 byte).
Pengetatan persis Go: server Rust
default kini memilih MLKEM untuk
chrome/unsafe dan bisa mengirim
HRR (sebelumnya X25519 tanpa HRR);
curvePreferences tanpa grup mutual
kini gagal handshake seperti Go;
config tetap valid, yang berubah
grup handshake. Bug Go dicatat,
tidak dimimikri: client uTLS
Chrome Go tidak bisa menyelesaikan
ECH+HRR (go->go dan go->rs gagal,
hello retry mempertahankan share
outer lama), Rust Chrome selesai
lawan kedua server; unsafe ECH+HRR
jalan di kedua binary. Gap lama
ketahuan + diperbaiki: probing
dest REALITY macet 10 detik bila
record Certificate dest >4 KiB
(read_tls rustls mengonsumsi maks
4 KiB, sisa record dibuang kode
probe manual) sehingga client
pertama timeout; kini record
diberi per potongan, dest
self-signed 220 SAN gagal cepat
persis Go. Tes REALITY HRR +
mldsa65Verify final hello diperluas
dest flight scripted: record app
server persis lens dest
[100,5000,120,80]. Probe baru
testing/interop/tls-hrr 76 cek
ALL PASS lokal + VPS (18 skenario
TLS/ECH x 4 kombinasi go/rs +
REALITY chrome mldsa65Verify x4,
17.000 byte; 2 cek adalah bug Go
di atas). Tes terarah lokal
curve_preferences + reality_hrr
2/0 (compile pertama OOM, rerun
debuginfo=0 tetap -j 3). Matrix
naik 168 pasangan/336 JSON
(vless-tls-curve-preferences),
VPS run-test 336/336 + convert pb
+ pb run-test 336/336, pasangan
baru valid di binary Go + Rust.
Suite VPS -j 3 1.689/0/90,
struktur 1.097/1.097. Gap jujur:
QUIC curvePreferences ter-wire
provider tapi tidak diprobe wire,
builder API curvePreferences tanpa
interop trafik AddInbound/
AddOutbound khusus, realm/xdns
runtime tetap mengabaikan sebagian
besar tlsConfig (convert kini
mempertahankan field), firefox/
safari REALITY permisif tetap.

Increment 233 (2026-12-20):
firefox/safari REALITY server persis
Go, dan audit mengubah premisnya.
Server Go tidak menolak hello
firefox/safari: auth xtls/reality
menuntut share X25519MLKEM768 sebelum
X25519 opsional (duplikat/share X25519
duluan = gagal auth lalu forwarding ke
dest), dan hello firefox/safari kedua
binary membawa MLKEM+X25519. Kegagalan
218 bergantung flight dest: dest
example.com di VPS kini chrome/firefox
/safari/random/hellofirefox_148/hellos
afari_26_3 OK di keempat kombinasi
go/rs, edge/ios/qq/hellofirefox_120/he
llosafari_16_0 gagal di keempatnya
(tanpa share MLKEM, fallback
forwarding). Beda nyata yang ketemu:
flight natural Rust lebih panjang dari
Go, jadi dest dengan record pendek
yang diterima Go ditolak Rust (padding
negatif 229). Ambang scripted dest: EE
33-36 Go OK Rust gagal (natural Go 32,
Rust 37), Certificate 250/300 Go OK
Rust gagal (natural Go 213, Rust
301-400). Sebab: config REALITY Go
NextProtos nil sehingga EE hanya ack
server_name (record 32), sedangkan
Rust memilih ALPN h2 dan suppress ack
sejak 229 (EE 37); cert temp Go 178
byte (serial 0, issuer/subject kosong,
validity GeneralizedTime tahun 1,
tanpa SAN/ekstensi; varian
mldsa65Verify 3.509 byte, signature di
offset 126), sedangkan rcgen Rust ~350
byte. Fix: server REALITY Rust tanpa
ALPN, ack SNI vendor dikembalikan ke
upstream, cert temp dibangun persis
bentuk Go (go_reality_temp_cert). Ini
melonggarkan ke parity, bukan
pengetatan: tidak ada client
firefox/safari yang kini ditolak; dest
flight EE 32-36 / Certificate 213-~350
yang diterima Go kini diterima Rust
juga. Probe baru
testing/interop/reality-fingerprint 52
cek ALL PASS lokal + VPS (18
fingerprint x 4 kombinasi dest
scripted generous, 17.000 byte yang
diterima; boundary EE 32/31 dan
Certificate 213/212
chrome/firefox/safari identik kedua
server; hellogolang/unsafe config
ditolak kedua binary). Ekspektasi
all_fingerprints firefox/safari
diperbaiki jadi diterima. Tes terarah
reality lokal 21/0 (compile pertama
OOM, rerun debuginfo=0 tetap -j 3),
probe reality-flight 38 + reality-
verify 37 + tls-ech ALL PASS lokal.
Catatan jujur: saat regenerasi diff
vendor, hs.rs sempat ter-restore dari
arsip crates.io dan section ECH server
(220) hilang; direkonstruksi dari
aturan Go processECHClientHello/decode
InnerClientHello, terverifikasi probe
tls-ech lokal, diff vendor regenerasi
arsip 0.23.46 hash terverifikasi (23
file, 178.594 byte) dan terbukti
merekonstruksi vendor. Suite VPS -j 3
1.690/0/90, struktur 1.097/1.097. Gap
jujur: randomized REALITY client Rust
share X25519 saja sedangkan Go kadang
MLKEM (generator randomized beda),
byte client sesudah ClientHello tidak
di-mirror ke dest, tls-360
CBC/RC4/3DES tetap tidak bisa
dinegosiasi rustls.

Increment 234 (2026-12-20):
randomized REALITY share + probe wire
QUIC resumption/curvePreferences.
Audit generator randomized uTLS
persis: preset randomized/
randomizednoalpn spec tetap per
proses, TLS 1.3 dipaksa, share
X25519MLKEM768 pertama dengan peluang
0,5 (koin independen dari grup MLKEM
0,71); hellorandomized* spec segar
per koneksi (koin TLS 1.3 0,4).
Randomized tidak pernah memuat slot
ECH di Go maupun Rust (koreksi gap
220): randomized+ECH gagal sebelum
hello di kedua binary. Generator Rust
disamakan distribusinya: pool cipher
modern/obsolete persis, removeRandom
Ciphers selalu jalan, sigalg base +
append berbobot + shuffle, dua koin
grup independen, share MLKEM koin 0,5
independen (sebelumnya efektif
0,355), padding selalu di spec TLS
1.3, supported_versions koin
TLSVersMin, body ALPS persis.
hellorandomized* kini digenerate per
dial (sebelumnya per TlsClient),
termasuk connect_error REALITY per
dial. Probe tls-randomized 30 cek
ALL PASS lokal+VPS (satu spec per
proses preset, spec segar per dial
hello*, distribusi 40 proses: share
MLKEM Go 21-25/40 Rust 25-26/40,
grup Go 28-30/40 Rust 27-28/40,
randomized+ECH tanpa hello).
QUIC: audit + probe wire MITM UDP
dekripsi Initial membuktikan Go
hysteria/xhttp QUIC default
ChromeParrot: curvePreferences
client diabaikan, tidak ada session
cache (dial kedua tanpa PSK walau
enableSessionResumption dua sisi),
tanpa early_data/0-RTT. Rust
sebelumnya menerapkan curve+cache di
QUIC; kini digating parrot
(hysteria ikut disableChromeParrot,
xhttp selalu parrot karena quicParams
belum ter-plumbing, masque native
tetap menerapkan). CurvePreferences
server QUIC berlaku: HRR + selected
P-384 di semua kombinasi; client Go
parrot tidak bisa menyelesaikan HRR
(bug Go, tidak dimimikri), client
Rust selesai. Probe quic-resumption
62 cek ALL PASS VPS. Regresi
all_fingerprints 853 PASS VPS (lokal
6 gagal reality-firefox/safari
termasuk go-go: dest eksternal tak
terjangkau sandbox). Tes unit baru
randomized_spec_distribution 1/0
lokal (compile pertama OOM, rerun
debuginfo=0 tetap -j 3). Suite VPS
-j 3 1.691/0/90. Struktur
1.097/1.097. Gap jujur: bentuk hello
ChromeParrot QUIC sendiri belum
dimimikri (hello Rust native),
quicParams xhttp belum ter-plumbing,
byte client sesudah ClientHello tidak
di-mirror ke dest, tls-360
CBC/RC4/3DES tetap tidak bisa
dinegosiasi rustls.

Increment 235 (2026-12-20):
hello ChromeParrot QUIC persis Go.
Audit apernet quic-go
chromeQUICClientHelloSpec +
marshalChrome + packet chaos:
cipher 1301/1302/1303 tanpa GREASE,
12 ekstensi di-shuffle (SNI, groups
MLKEM/X25519/P256/P384, sigalgs 9,
ALPN caller, compress brotli,
versions TLS1.3 saja, psk_modes DHE,
shares MLKEM+X25519, transport
params, ALPS 0x44cd, ECH GREASE
Boring 144/176/208/240, trust_anchors
0xca34); TP dipin (idle 30s, window
6.291.456/15.728.640, bidi 100, uni
103, max_udp 1472, datagram 65536,
version_information GREASE,
google_connection_options ORIG,
GREASE TP id 8-byte; ack_delay/
grease_quic_bit/min_ack_delay
dihilangkan); SCID 0, DCID awal 8,
PN Initial pertama 1, paket 1250,
tanpa coalescing, chaos CRYPTO
(shred+PING+padding shuffle, ACK
pertama), split head+tail seimbang.
Implementasi: profil QUIC di vendor
rustls (flag quic, ekstensi TP, ECH
inner compress TP), chrome_quic_profile
di fingerprint.rs (fingerprint config
diabaikan saat parrot, persis Go),
TransportConfig::chrome_parrot di
vendor quinn-proto, pinning hysteria
(ikut disableChromeParrot) + xhttp
(selalu parrot, quicParams belum
ter-plumbing; idle xhttp 300s->30s
persis Go), endpoint CID nol.
Masque native tidak berubah.
Pengetatan persis Go: quicParams
caller (window/idle/streams) ditimpa
pinning parrot. Probe MITM UDP
quic-chrome-parrot 245 cek ALL PASS
VPS (hello ternormalisasi identik
Go==Rust, trafik 17.000 byte
hysteria/xhttp 4 kombinasi,
fingerprint firefox tetap parrot,
disableChromeParrot native, masque
native, ECH asli di bawah parrot 4
kombinasi). Tes lokal hysteria
26/0/1 (compile pertama OOM, rerun
debuginfo=0 tetap -j 3). Suite VPS
-j 3 1.691/0/90. Struktur
1.097/1.097. Gap jujur: reserve
padding chaos tetap 160 byte (Go
dinamis), distribusi shred/PING
aproksimasi, quicParams xhttp belum
ter-plumbing, byte client sesudah
ClientHello tidak di-mirror ke dest,
tls-360 CBC/RC4/3DES tetap tidak
bisa dinegosiasi rustls.

Increment 236 (2026-12-20):
plumbing quicParams xhttp persis Go.
Audit splithttp dialer.go/hub.go +
probe MITM UDP: disableChromeParrot
berlaku di xhttp client (hello native,
TP default quic-go stream 2.097.152/
conn 3.145.728, idle 300s dari
ConnIdleTimeout, bidi 0 dari
MaxIncomingStreams -1, uni 100, tanpa
max_datagram_frame_size); window/idle/
maxIncomingStreams custom masuk TP,
keepalive quicParams > xmux
HKeepAlivePeriod > 10s (xmux negatif
= mati); congestion reno/bbr/
force-brutal dua sisi, "brutal" panic
di Go dialer maupun QListener.Accept;
parrot on menimpa window/idle/streams
pinning persis Go; hub server tanpa
ChromeParrot/keepalive, window/idle/
maxIncomingStreams/GSO/MTU discovery/
disableStatelessReset berlaku,
BrutalDown tidak dipakai xhttp.
Implementasi: quic_params di
DefaultDialerClient + ClientRuntime +
downloadSettings leg + carrier
ClientTransport (trojan/ss/vmess/
socks/http) + vless DialParams, dari
JSON conf maupun builder API prost;
server StreamInboundHandler
with_xhttp_h3(quic_params) ->
server_transport_config (sebelumnya
transport default quinn polos);
xhttp_choice di congestion utils
("brutal" error, bukan panic);
vendor quinn-proto
disable_stateless_reset (token TP
dihilangkan + reset tidak dikirim),
XRAY-PATCH.diff regen archive
0.11.19 hash cocok, rekonstruksi
terbukti. Pengetatan persis Go:
disableChromeParrot xhttp yang dulu
diabaikan kini native; quicParams
xhttp yang dulu diabaikan kini
berlaku (parrot tetap menimpa);
congestion brutal xhttp kini gagal
dial (Go panic). Probe baru
xhttp-quic-params 104 cek ALL PASS
VPS (native/custom/parrot-custom/
congestion/server/download leg, 4
kombinasi go/rs, trafik 17.000 byte);
regresi quic-chrome-parrot 244 PASS
ALL PASS. Tes lokal 2/0 (compile
pertama OOM, rerun debuginfo=0 tetap
-j 3). Matrix 169 pasangan/338 JSON
(pair vless-xhttp-quic-params baru):
run-test 338/338 (4 ssh server
timeout 10s gen host key RSA, rerun
60s OK), convert pb + pb run-test
338/338 VPS, pair baru valid binary
Go juga. Suite VPS -j 3 1.693/0/90.
Struktur 1.097/1.097. Gap jujur: TP
server tidak teramati MITM
(EncryptedExtensions), nilai server
unit-test + trafik; max window tanpa
ekuivalen quinn; byte client sesudah
ClientHello tidak di-mirror ke dest;
tls-360 CBC/RC4/3DES tetap tidak
bisa dinegosiasi rustls.

Increment 237 (2026-12-20): plumbing
quicParams masque. Audit ulang lawan
baseline Go: DialSettings/
ListenSettings masque tidak punya
quic_params; 4 situs wiring (conf
client+server, builder API
client+server) membuang
finalmask.quicParams diam-diam.
TransportConfig hardcode idle 30s,
keepalive xmux saja, tanpa congestion
factory (Cubic quinn) padahal Go
default BBR standard bahkan tanpa
quicParams. Koreksi audit awal:
window default masque quic-go
2.097.152/3.145.728 (sama splithttp),
bukan 8/20 MiB (itu fill hysteria
saja). Implementasi: field
quic_params + 4 wiring, masque_choice
baru ("" /bbr/brutal -> BBR profile,
brutal polos bukan Brutal;
force-brutal -> Brutal(BrutalUp);
reno -> default sender; unknown ->
error "unknown congestion control"),
transport dari effective_params
(window/idle 0->30s/keepalive
quicParams > xmux > 10s, xmux negatif
mati, server keepalive murni
quicParams, client bidi 0, server
maxIncomingStreams, MTU discovery,
GSO, disableStatelessReset, initial
MTU 1350, TP datagram 16383 +
max_udp_payload_size 1452 persis Go).
Unknown congestion: JSON ditolak di
config build persis Go infra/conf
(valid reno/bbr/brutal/force-brutal);
timing transport persis Go untuk
builder API (client dial dulu lalu
tutup H3_NO_ERROR + error, server
tolak sebelum bind). Temuan probe:
buffer datagram 16 KiB bikin
CONNECT-IP rs-rs macet di bawah
pacing BBR (timeout), buffer 1 MiB
jalan; vendor quinn-proto patch
max_datagram_frame_size override
(TP 16383, buffer tetap 1 MiB),
XRAY-PATCH.diff regen archive
0.11.19 hash cocok rekonstruksi
terbukti (10 file, 80.453 byte).
Pengetatan disetujui pengguna:
congestion tak dikenal ditolak,
default Cubic -> BBR standard. Probe
baru masque-quic-params 93 cek ALL
PASS VPS (TP client default/custom
go==rs, disableChromeParrot tanpa
efek, congestion 5 nilai x client+
server, unknown client/server,
trafik CONNECT-IP 17.000 byte 4
kombinasi; run awal 82 PASS/11 FAIL
datagram TP + rs-rs BBR macet +
asumsi timing unknown, diperbaiki).
Tes lokal masque_ 18/0/9 (compile
pertama OOM SIGKILL, rerun
CARGO_INCREMENTAL=1 debuginfo=0 tetap
-j 3). Matrix 170 pasangan/340 JSON
(pair masque-quic-params baru):
run-test 340/340 + convert pb + pb
run-test 340/340 VPS, pair baru valid
binary Go client+server. Suite VPS
-j 3 1.695/0/90. Struktur
1.097/1.097 inventaris regen VPS
--check --require-all-paths lolos
hash lokal=VPS. Working tree
1.096 = 1.096, baseline Go bersih.
Gap jujur: TP server tidak teramati
MITM (EncryptedExtensions), nilai
server unit-test + trafik; max
window tanpa ekuivalen quinn;
ack_delay_exponent/active_cid_limit
native quinn beda quic-go (di luar
scope quicParams); byte client
sesudah ClientHello tidak di-mirror;
tls-360 tetap.

Increment 238 (2026-12-20): lengkapi
matrix + example client/server lengkap
(permintaan pengguna). Matrix
170 -> 277 pasangan/554 JSON, 31
kombinasi invalid tercatat alasannya:
semua 66 nama fingerprint TLS Go
(chrome/firefox/safari/edge/android/
ios/360/qq versi + random/randomized/
hellogolang/unsafe), resumption,
allowInsecure (deviasi), verifyPeerCert
ByName, ECH DNS-query, REALITY
spider/dest-unix, xhttp mode
packet-up/stream-one/stream-up +
downloadSettings + congestion
bbr/force-brutal, masque h2-only/
reno/force-brutal/warp, hysteria
disableChromeParrot, kcp settings,
tcp header http/acceptProxyProtocol,
httpupgrade headers, ws early-data,
vmess security/multiplex, shadowsocks
ivCheck, vless testpre, trojan
multiplex, proxySettings chain,
sendThrough, freedom fragment/noises,
socks/http/mixed inbound auth, port
range allocate, ssh httpcustom
response/key-auth, dns DoH/DoQ/DoT,
balancer fallback leastLoad, log
maskAddress, sniffing
domainsExcluded. Example baru
examples/client.json + server.json +
README: permukaan config selengkap
yang bisa hidup satu file (log/env/
api/dns/routing+balancer/policy/stats/
metrics/observatory/burst/geodata,
inbound socks/http/dokodemo/tun,
outbound vless reality+xhttp-ech/
vmess/trojan/ss/hysteria/masque/socks/
http/dns/freedom/blackhole; server
10 inbound), lolos run-test xray-rs
dan Go 26.11.9 dua-duanya; ekstensi
xray-rs tidak masuk file utama,
ditunjuk ke matrix di README.
Validasi VPS: matrix run-test
554/554, convert pb + pb run-test
550/554 (4 sisa jujur: allowInsecure
convert ditolak karena protobuf Go
tidak punya field-nya, deviasi
pengguna; tcp header http client+
server dan acceptProxyProtocol server
pb runtime Unsupported eksplisit,
JSON runtime juga belum menerapkan
kamuflase http/acceptProxyProtocol
raw TCP). Binary Go atas matrix:
505/554 lolos, 49 gagal terklasifikasi
(ekstensi ssh/slowdns/httpcustom/
udpgw, vless/trojan tanpa TLS deviasi
pengguna, allowInsecure deviasi,
proxySettings dihapus Go). Bug nyata
ditemukan+diperbaiki dari matrix:
decode PEM warp masque rusak (header
ditemukan di offset 0), convert pb
socks accounts bentuk list Go
ditolak (conf hanya map; kini
list+map+users alias), convert vmess
security none/zero mengarang enum
5/6 (kini AUTO persis Go conf).
Tes lokal socks 49/7/4 (7 gagal UDP
EPERM sandbox). Suite VPS -j 3
1.695/0/90. Struktur 1.097/1.097.
Gap jujur: tcp header http +
acceptProxyProtocol runtime belum
diterapkan (JSON diterima, pb ditolak
eksplisit); sockopt outbound selain
dialerProxy dan inbound
sockopt.tproxy JSON Unsupported
tercatat invalid di matrix.

Increment 239 (2026-12-21): runtime
tcp header http + acceptProxyProtocol
(scope audit read-only disetujui
pengguna). Header http: JSON
TcpConfig.build kini membangun config
request/response utuh persis Go
Authenticator.Build (default Host
baidu/bing, UA/Sec-CH-UA dinamis,
response chunked/cache-control,
path/headers custom mengganti default,
header terurut, null value error),
rawSettings override tcpSettings;
authenticator persis Go: client reader
iff request, writer iff response,
server selalu baca+validasi URI
(query dibuang, list kosong mismatch),
header maks 8192, response +Date
IMF-fixdate bila tak dikonfigurasi,
error response 404 mismatch/400
too-long/other saat close sebelum
response tertulis. Wiring: inbound
StreamInboundHandler sesudah
finalmask+TLS/REALITY (di dalam TLS),
outbound carrier (trojan/ss/socks/
http/vmess), vless DialParams,
freedom; builder API protobuf decode
header http (prost derive config.pb
tag Go), convert pb yang sudah encode
kini runtime-nya jalan. SSH outbound
header http ditolak eksplisit
(ekstensi). acceptProxyProtocol:
dipisah dari receiveOriginalDestAddress
(sockopt JSON+protobuf+builder,
sebelumnya tercampur), OR transport
tcp/ws/httpupgrade + sockopt
(grpc/xhttp sockopt saja persis Go),
listener REQUIRE PROXY v1/v2 paling
luar di bawah finalmask/TLS, source
header jadi remote address, dest
header jadi local, log warning
"accepting PROXY protocol", tanpa/
invalid header ditolak; unix listener
juga REQUIRE (source tak terwakili
signature handler unix). Pengetatan
disetujui: acceptProxyProtocol true
kini menolak client tanpa header PROXY
persis Go; client tcp header http
benar-benar mengirim kamuflase.
Probe baru testing/interop/
tcp-header-proxy 48 cek ALL PASS
lokal+VPS lawan Go: header 4 kombinasi
echo 17.000, header+TLS 2 arah, wire
client request line/headers, server
404+Date/400, PROXY v1/v2 source
routing blackhole/freedom terbukti
2 binary, tanpa header ditolak,
ws/httpupgrade/grpc(sockopt) accept,
accept+TLS. Satu flake lokal
rs->go gagal sekali lalu lolos rerun
+ VPS. Tes lokal headers 22/0,
transport_method/sockopt/builder/
convert 49/1/1 (1 = tes lama
mengharap header ditolak, diperbarui).
Matrix VPS run-test 554/554, convert
pb + pb run-test 553/554 (sisa
allowInsecure deviasi pengguna).
Suite VPS -j 3 1.695/0/90. Struktur
1.097/1.097. Gap jujur: builder API
AddInbound/AddOutbound trafik header/
accept tidak diprobe terpisah
(protobuf config load terbukti matrix);
ssh outbound header http Unsupported;
unix accept source tidak diteruskan
ke handler.

Increment 240 (2026-12-21): mirror
byte client ke dest REALITY persis Go
MirrorConn. Audit xtls/reality tls.go
+ conn.go readFromUntil: mirroring
hanya selama akuisisi ClientHello
(chunk dibaca langsung ditulis ke
dest, read-ahead needs+512 byte
sehingga byte pipelined sesudah record
ClientHello — CCS, early appdata —
ikut ter-mirror dan tertahan untuk
handshake), berhenti sesudah auth
sukses (hs.c.conn = raw; Finished/
appdata berikutnya tidak di-mirror),
auth gagal fallback copy meneruskan
sisanya (mirror awal tanpa limit,
copy berikutnya kena
limitFallback). ClientHello
terfragmentasi antar record diterima
Go. Rust sebelumnya: baca record
pertama utuh, mirror hanya sesudah
auth, pipelined/partial/fragmented
beda (probe membuktikan: dest Go
terima hello+CCS, Rust hello saja).
Implementasi: akuisisi ClientHello
mirror-per-chunk dengan read-ahead
+512, fragmentasi handshake record,
excess pipelined di-replay ke rustls,
fallback tanpa mirror ganda, flight
229 tidak berubah. Pengetatan: tidak
ada config yang tadinya diterima jadi
ditolak; dest kini menerima byte
pipelined/partial persis Go dan
ClientHello terfragmentasi yang
sebelumnya jatuh fallback kini
terauntentikasi. Probe baru
testing/interop/reality-mirror 26 cek
ALL PASS lokal+VPS kedua binary
(pipelined CCS echo 17.000, partial
100 byte, fragmented, auth-fail
garbage, pipelined appdata, dest
garbage awal). Regresi lokal+VPS:
reality-flight 38, reality-verify 37,
reality-spider ALL PASS, reality-probe
20. Tes lokal reality 21/0 (compile
pertama OOM SIGKILL, rerun
CARGO_INCREMENTAL=1 debuginfo=0 tetap
-j 3). Suite VPS -j 3 1.695/0/90.
Struktur 1.097/1.097. Gap jujur:
read-ahead Go memakai buffer pooled
yang kapasitasnya bisa lebih besar
dari needs+512 sehingga jumlah byte
pipelined ter-mirror Go bisa lebih
banyak pada koneksi reuse buffer;
dest flight dibaca sesudah akuisisi
(Go konkuren, race dest-data-awal
berujung fallback sama); tls-360
CBC/RC4/3DES tetap tak bisa rustls.

Increment 241 (2026-12-21): VLESS
fallback tuntas persis Go. Audit
terkonfirmasi tiga lapis rusak:
seleksi name/alpn/path tidak dipakai
(matcher string kosong, SNI/ALPN/path
cuma di-log; fallback spesifik matrix
vless-fallbacks path:/ws dan
examples/server.json alpn:h2 jatuh ke
dest default, bernama tanpa default
gagal total), xver diparse tapi header
PROXY tidak pernah ditulis, fallback
ikut routing dispatcher bukan
direct-dial. Temuan tambahan: field
type fallback hilang di semua situs
(JSON VlessFallback, inbound Fallback,
builder API, convert pb type kosong,
api config_build menolak type) dan
dest numerik JSON mematahkan parse
inbound; default ALPN server JSON
kosong (Go GetTLSConfig h2,http/1.1
semua hub, grpc h2 saja) sehingga
alpn h2 tidak pernah ternegosiasi di
tcp. Implementasi: tabel
name->alpn->path + ekspansi bucket
default persis Go New, seleksi exact
name / substring terpanjang / alpn /
path dari first-read 8192 (firstLen<18
fallback directly), error default
name/alpn/path teks Go, relay bersama
Trojan fallback_parts (direct dial
retry ExponentialBackoff(5,100),
header PROXY xver 1/2, idle timer,
bypass routing), normalisasi conf
persis Go Build (dest angka/string,
inferensi serve/unix/@@/localhost/
tcp, validasi path/xver), type
ter-wire JSON+builder+convert+api,
marker freedom xray.vless_fallback_dest
dihapus. Pengetatan disetujui:
fallback berhenti ikut routing,
backend xver menerima header PROXY,
dest spesifik dipakai, bernama tanpa
default jadi jalan, ALPN h2 kini
ternegosiasi di tcp TLS. Probe baru
testing/interop/vless-fallback 26 cek
ALL PASS lokal+VPS kedua binary
(default/path/alpn/exact/substring/
inherit, byte xver1/2, routing
blackhole membuktikan direct-dial,
echo 17.000, invalid user, dest unix,
dest numerik, named-only match/no
default). Tes lokal: unit seleksi
baru 1/0 (compile pertama OOM
SIGKILL, rerun debuginfo=0 tetap
-j 3), filter vless 111/0. Matrix VPS
run-test 554/554, convert+pb-run
553/554 (sisa allowInsecure deviasi).
Suite VPS -j 3 1.696/0/90. Struktur
1.097/1.097. Koreksi catatan sisa:
fallback-replay decryption VLESS
bukan gap (Go Process sendiri tidak
me-wire parameter fallback-nya,
handler meneruskan None sama);
call-site logger kini ~508 log_*
(bukan 403 catatan lama 212).

Increment 242 (2026-12-21): sniffing
domainsExcluded/ipsExcluded +
sendThrough/viaCidr persis Go.
Audit: domainsExcluded diparse
geodata.ParseDomainRules substr
default (bare=keyword), prefix
domain:/full:/keyword:/regexp:/
geosite:/ext:; ipsExcluded
ParseIPRules (plain IP=/32|/128,
geoip:/ext:); matcher registry
BuildSniffingRequest; shouldOverride
MatchAny(lower(domain)) lalu
ExcludeForIP; destOverride
dinormalisasi (https/ssl->tls,
fakedns+others->fakedns, unknown
error). Rust lama: bare=exact,
prefix lain tak dikenal, builder
salah type (3=Full bukan Regex)
dan membuang geosite, convert type
0 semua + ips tanpa / dibuang,
reverse sniffing membuang excluded.
Kini SniffingRequest memegang
DynamicDomain/IpMatcher registry,
parse_sniffing Result persis
SniffingConfig.Build, builder +
convert + reverse VLESS memakai
rule asli. Bug ditemukan probe:
sniffed_domain bocor ke routing
meski excluded (Go domain hanya ke
RouteTarget/Target bila
shouldOverride) — diperbaiki.
sendThrough: field outbound JSON
sendThrough (viaCidr hanya proto
SenderConfig); parse persis
ParseSendThough (origin/srcip/IP,
/prefix -> ViaCidr random uniform
seluruh subnet, domain lain error
unable to send through);
SetOutboundGateway hanya bila
tanpa dialerProxy; bind source di
DialSystem TCP+UDP/QUIC (freedom,
carrier socks/http/trojan/ss/vmess,
hysteria/masque/xhttp-H3/kcp/
slowdns/finalmask UDP, tcp dialer
raw bila gateway karena pingora
pool tak bisa bind). Pengetatan
disetujui pengguna: sendThrough IP
non-lokal yang tadinya jalan karena
diabaikan kini gagal dial persis
Go; domain sendThrough ditolak.
Builder API sender via/via_cidr
ter-wire (dulu unsupported),
convert pb menulis via/via_cidr.
Probe baru
testing/interop/sniffing-sendthrough
40 cek ALL PASS lokal (UDP skip
sandbox EPERM) + 44 ALL PASS VPS
kedua binary (tiap prefix +
geosite.dat crafted + ipsExcluded
via routing routeOnly, source
127.0.0.2 terbukti di backend,
viaCidr /30, origin, srcip, socks
outbound, UDP freedom, non-lokal
gagal, domain ditolak, echo
17.000). Tes lokal
test_should_override_logic 1/0
(compile pertama OOM SIGKILL,
rerun debuginfo=0 tetap -j 3).
Matrix 277->280 pasangan/560 JSON
(sniffing ipsExcluded+routeOnly,
freedom sendThrough cidr/origin,
domainsExcluded semua prefix):
VPS run-test 560/560, convert+pb
559/560 (sisa allowInsecure
deviasi). Suite VPS -j 3 1.696/0/90.
Struktur 1.097/1.097. Gap jujur:
builder API sendThrough/sniffing
traffic tak diprobe terpisah
(convert pb matrix terbukti); DNS
nameserver dial tak mewarisi
gateway; koneksi pooled
xhttp/hysteria/masque bind hanya
dial pertama; CIDR domain-half
error bukan panic Go; loopback
sniffing belum diaudit.

Increment 243 (2026-12-21): inbound
dns-router SlowDNS, EKSTENSI xray-rs
atas permintaan pengguna (bukan
parity Go; Go tidak punya protokol
ini). Referensi read-only VPS
/root/proyek/dns-router (README+src
mio) dan setup-slowdns-router.sh
(dnsdist) sebagai spesifikasi
perilaku, tidak diedit. Desain:
protokol inbound baru "dns-router"
UDP murni (supports_stream=false,
supports_datagram=true, listener
proxyman existing; maxPacket
512..8192 karena buffer datagram
Go 8192), settings
routes[{domain,address,port}]
backend SlowDNS lokal (IP literal;
tag inbound tidak dipakai karena
backend adalah listener UDP
SlowDNS proses yang sama/beda,
alamat eksplisit paling bersih dan
sama dengan referensi), timeoutMs
5000, maxInflight 8192/socket,
upstreamSockets 1, maxPacket 4096,
statsSeconds 30; validasi batas
persis referensi (routes 1..128,
dup domain, backend bukan
unspecified/multicast/port 0/
listener sendiri, timeout
100..60000, inflight 1..65536,
sockets 1..16 routes*sockets<=128,
packet 512..8192). Runtime tokio:
socket upstream connected per
route x sockets (hanya backend
konfigurasi bisa membalas), tabel
ID terbatas + karantina sampai
deadline asal, ID diacak, suffix
terpanjang batas label
case-insensitive, unknown REFUSED
(question dipertahankan), payload
apa adanya tanpa dekripsi
Noise/KCP, hanya DNS ID ditulis
ulang + dipulihkan, fingerprint
question (hash kunci acak proses)
+ QR memvalidasi reply, reply tak
cocok/kedua dibuang, overload
drop + counter, statistik agregat
log tiap statsSeconds
(queries/forwarded/replies/refused/
malformed/overload/expired/
bad_reply/io_drop), sweeper expire
100ms. Deviasi dari referensi:
cek RD reply==request dibuang
karena server SlowDNS (fork Go +
xray-rs) menjawab RD=0 sedangkan
klien query RD=1; cek referensi
membuang semua reply SlowDNS
(terbukti bad_reply=semua di probe
pertama). JSON + convert pb
ekstensi (xray.proxy.dns_router.
ServerConfig) + builder API
AddInbound sejalur udpgw; client-
only menolak (server inbound).
Satu proses listen 53 langsung
tanpa dnsdist/iptables: butuh root
atau CAP_NET_BIND_SERVICE
(AmbientCapabilities systemd) atau
redirect firewall ke port tinggi.
Matrix +1 pasangan
dns-router-slowdns (281/562):
server satu proses dns-router +
ssh/socks SlowDNS backend.
Probe testing/interop/dns-router:
SKIP lokal sandbox UDP EPERM, VPS
7 cek ALL PASS (REFUSED ID restore
+ question, uppercase unknown,
malformed drop, ssh SlowDNS echo
17.000 lewat satu port router
dengan route probe.example->
socks membuktikan suffix
terpanjang, socks SlowDNS echo
17.000). Tes dns_router 3/0 VPS.
Matrix VPS run-test 562/562 convert+pb 561/562 (sisa allowInsecure deviasi). Suite VPS
-j 3 1.699/0/90. Struktur
1.097/1.097. Gap jujur: TCP DNS
fallback, DoH/DoT frontend, hot
reload, health check belum ada
(sama referensi); batch recvmmsg
referensi tidak ditiru (tokio
per-paket, alokasi Vec per query
dari listener existing); builder
API traffic tak diprobe terpisah.

## Increment 244 — loopback outbound tuntas (2026-12-21)

- Audit: config socks -> outbound loopback
  inboundTag+sniffing ditolak Unsupported
  exit 23; handler proxy/loopback ada nol
  konstruksi, tag() salah memakai
  inbound_tag, sesi fresh membuang
  source/local/user/skipDNSResolve,
  settings JSON cuma inboundTag tanpa
  rename/sniffing, config.pb.rs serde
  polos di luar module tree, convert pb
  membuang sniffing, builder API tidak
  mengenal xray.proxy.loopback.Config,
  matrix mencatat loopback INVALID.
- Implementasi persis Go
  proxy/loopback/loopback.go: JSON
  inboundTag+sniffing (parse_sniffing
  increment 242, sniffing nonaktif tetap
  divalidasi lalu hanya yang enabled
  dipakai persis Go conf+init), runtime
  dispatch ulang dengan inboundTag
  diganti + sniffing_request handler,
  destination/source/local/user/
  skipDNSResolve dipertahankan,
  sniffed/route/forced dibersihkan,
  log opening connection + failed to
  process loopback connection; TCP via
  duplex ke dispatcher (sniffing membaca
  initial bytes), UDP via connect_packet
  dispatcher. config.pb.rs prost nyata
  (inbound_tag 1, sniffing 2), builder
  API AddOutbound + convert pb sniffing
  utuh. Tanpa pengetatan.
- Probe testing/interop/loopback-outbound:
  6/6 lokal + 6/6 VPS kedua binary
  (run-test, socks->loopback sniffing
  routeOnly Host example.com echo 17.000
  membuktikan re-dispatch+inboundTag
  baru+domain sniff memilih outbound,
  Host lain ke blackhole tanpa echo).
  Tes lokal test_loopback_config 2/0
  (filter loopback luas 12/1/5: 1 gagal
  masque UDP sandbox EPERM; compile
  pertama OOM SIGKILL, ulang
  CARGO_INCREMENTAL=1 debuginfo=0 -j 3).
  Matrix 282 pasangan/564 JSON 30
  invalid: run-test VPS 564/564,
  convert pb + pb run-test 563/564
  (sisa allowInsecure deviasi pengguna).
  Suite VPS -j 3 1.700/0/90. Struktur
  1.097/1.097 (keberadaan file, bukan
  parity perilaku), inventaris regen VPS
  --check --require-all-paths
  --verify-schemas lulus hash sama.
  Working tree 1.103 lokal = 1.103 VPS,
  baseline Go bersih 0. 13 berkas kode/
  probe/matrix + 2 docs sync hash.
- Gap jujur: builder API AddOutbound
  loopback traffic tak diprobe terpisah
  (jalur pb config load terbukti matrix);
  UDP loopback ter-wire tapi probe hanya
  TCP; dialerProxy+loopback tetap
  Unsupported belum diaudit lawan Go;
  streamSettings loopback diabaikan
  handler sama Go tapi tak diprobe.

## Increment 245 — build Windows CI + warning bersih (2026-12-21)

- CI windows-latest gagal: commander gRPC unix/abstract
  listen tanpa cfg (E0433), unused import/variable cfg,
  field test linux-only, dead code non-linux.
- Fix: bind_unix_api cfg(unix), abstract hanya
  linux/android, platform lain error Unsupported
  eksplisit (TCP tetap); import config_other cfg
  not(windows); dest find_process windows dipakai
  let _; expected_mark linux-only; iface tun
  non-linux dipakai; default_route_interface(_v6)
  + TempFile ssh test cfg linux.
- Warning manifest: homepage redundant repository
  dihapus di Cargo.toml root + vendor/kcp-tokio +
  vendor/smux; profile non-root vendor dihapus
  (kcp release lto=true, smux bench debug=2 —
  tidak pernah berlaku di workspace, netral;
  root profile release tetap).
- Verifikasi VPS: cargo check --locked --all-targets
  --target x86_64-pc-windows-gnu -j 3 RUSTFLAGS
  -D warnings EXIT 0 tanpa warning (msvc check
  terhalang ring butuh lib.exe/MSVC di Linux;
  macos check terhalang ring butuh Apple clang).
  Suite Linux VPS cargo test --lib -j 3
  -D warnings: 1.700/0/90 EXIT 0.
- Risiko sisa: test runtime windows/macos dan
  build msvc/darwin baru terbukti saat Actions jalan.

## Increment 246 — merge dependabot + fix CI hijau (2026-12-21)

- Dependabot merge main 4fe0609: rcgen 0.14.12,
  ipnet 2.12.3, chacha20poly1305 0.11.0,
  mlua 0.12.3, base64 0.23.1. API break
  diperbaiki: rcgen CertifiedKey.key_pair ->
  signing_key (20 file) + signed_by Issuer
  from_params; chacha aead 0.6 trait alias
  terpisah dari aes_gcm aead lama, Key/Nonce
  TryFrom + &nonce; mlua ChunkMode ->
  prelude::LuaChunkMode.
- CI run #14 merah: fmt 11 file, clippy 228
  error. cargo fmt --all bersih; clippy --fix
  menerapkan mayoritas, sisa 17 lint
  non-autofix di-allow spesifik di
  Cargo.toml [lints.clippy] dengan alasan
  struktur cermin Go (deny lain tetap).
- Verifikasi VPS: fmt --check OK, clippy
  --locked --all-targets -j 3 EXIT 0,
  check windows-gnu all-targets -D warnings
  EXIT 0, cargo test --locked penuh -j 3
  -D warnings 1.700/0/90 EXIT 0 (run pertama
  OOM SIGKILL compile, retry incremental
  debuginfo=0 -j 3 hijau).
- Runtime test windows/macos + build
  msvc/darwin menunggu Actions run push ini.

## Increment 247 — diagnosis CI ubuntu/windows (2026-12-21)

- Run #24 af6d73c: format/lint hijau, ubuntu
  1699/1/90, windows 1666/9/83, macos runner
  tidak terakuisisi (kapasitas GitHub).
- Fresh-clone af6d73c di VPS: cargo test
  --locked -j 3 1.700/0/90 — bukan file
  tak ter-track, murni beda environment.
- Ubuntu: managed_sockopt SO_MARK butuh
  CAP_NET_ADMIN (root VPS punya, runner
  tidak). Tes probe privilege dulu, mark
  hanya diasert bila bisa; echo+keepalive
  tetap jalan.
- Windows: SO_EXCLUSIVEADDRUSE listener
  (reuse_address mengizinkan hijack port),
  banner file:/C:/ drive path, fallback dest
  /tmp/... unix tanpa Path::is_absolute,
  .gitattributes *.dat binary (CRLF fixture),
  dns controller local_addr unbound error +
  v4-mapped tetap IPv6, slowdns port-release
  retry 5s, websocket timeout 15->60s.
- CI: kegagalan tes jadi annotation publik
  + artifact test-output.log.
- Commit 7fcf740, c4667d1, b60af2c, bb5b731
  ter-push; hijau penuh menunggu Actions.

## Increment 248 — fix compile CI windows/macos (2026-12-21)

- Artifact run 50808651641: ubuntu hijau;
  windows gagal set_exclusive_address_use
  tidak ada di vendor socket2 0.5.10 +
  unused mapped; macos dead-code
  BackendError::Unsupported.
- Vendor socket2: API baru
  set_exclusive_address_use (windows,
  SO_EXCLUSIVEADDRUSE=~SO_REUSEADDR),
  XRAY-PATCH.diff regenerasi dari archive
  terpin, rekonstruksi terverifikasi
  13 file. mapped dipakai di windows;
  Unsupported+arm gate cfg(not(macos)).
- Dependabot: grouping semua update
  satu PR per ekosistem, limit 1
  (pilihan pengguna efisien).
- Verifikasi VPS -j 3: windows-gnu check
  all-targets -D warnings exit 0, clippy
  exit 0, fmt bersih, suite penuh
  1.700/0/90 (run pertama OOM SIGKILL
  compile, retry incremental debuginfo=0).

## Increment 249 — fix runtime CI windows/macos (2026-12-21)

- Run 50815039283: lint+ubuntu hijau;
  windows 6 gagal, macos 7 gagal.
- Windows: reserve_tcp_port melepas
  reservasi (exclusive inbound vs
  reservation AddrInUse), socks UDP
  send connected + payload 9000,
  slowdns recv toleran ConnectionReset
  (WSAECONNRESET ICMP), websocket 400
  lingering close drain anti-RST.
- Macos: payload datagram tes cap 8000
  (maxdgram 9216), lua path compare
  canonicalize (/var vs /private/var),
  policy buffer test arch-aware
  (aarch64 4096 persis Go).
- Verifikasi VPS -j 3: windows-gnu
  check -D warnings exit 0, suite penuh
  1.700/0/90 (run pertama OOM SIGKILL
  compile, retry incremental debuginfo=0).

## Increment 250 — baseline kompatibilitas release (2026-12-22)

- Release v26.11.9 publish; 12 asset naik
  (linux 4 + windows 2), macos 2 cancelled
  antri runner, asset macos belum ada.
- Docker workflow gagal: libz-ng-sys butuh
  cmake, builder rust:1-slim tidak punya.
  cmake ditambah Dockerfile + Dockerfile.usa
  (+ libc6-dev-*-cross di usa).
- Linux amd64/arm64/armv7/riscv64: cargo-zigbuild
  glibc 2.28 (setara Debian 10 resep pengguna;
  zigbuild dipilih seragam termasuk riscv64,
  tanpa apt archive EOL/QEMU/container node).
- Windows crt-static; macos deployment target
  11.0 arm64 / 10.13 x86_64.
- Verifikasi lokal zigbuild amd64 release:
  readelf GLIBC maksimum 2.28, binary jalan
  `xray version` 26.11.9.
- Binary release ter-upload belum baseline:
  perlu re-run release workflow dari commit
  ini (tag digeser atas izin) agar berlaku.
