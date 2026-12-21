# Arah kompatibilitas xray-rs

Lihat [goal dan strategi kerja](GOAL.md) untuk melanjutkan di server baru.
Kelompokkan implementasi dan pengujian menurut alur runtime. Gunakan ulang
hasil build selama satu kelompok dan bersihkan artefak setelah verifikasi.

**Baseline pembandingan wajib:** lihat [Baseline referensi kompatibilitas](REFERENCE_BASELINES.md).
`/root/Xray-core` adalah baseline Xray utama; `/root/proyek/rust_proxy` adalah
baseline SSH server/inbound, UDPGW, dan SlowDNS; `/root/proyek/Xray-core` adalah
baseline SlowDNS Xray, WebSocket, HTTPUpgrade, dan `rawRequest`; serta
`/root/proyek/xray-rust` adalah baseline seluruh client Xray dan SSH client.
Versi baseline utama yang dikonfirmasi pengguna adalah Xray-core resmi 26.11.9;
fork tambahan `/root/proyek/Xray-core` berbasis 25.10.15. Identitas commit dan
batas verifikasi checkout dicatat di [REFERENCE_BASELINES.md](REFERENCE_BASELINES.md).

Dokumen ini menetapkan arah pengembangan xray-rs terhadap /root/Xray-core. Targetnya adalah **parity 1:1 struktur paket/file, flow logic, perilaku, wire protocol, dan skenario test** dengan baseline untuk semua fitur di luar pengecualian eksplisit. Jumlah file atau nama modul saja tidak membuktikan parity. Fitur dianggap terimplementasi setelah konfigurasi dirakit ke runtime, koneksi berjalan dengan protokol yang ditentukan, dan interop diuji dengan peer independen.

## Lingkup target

Pertahankan protokol dan layanan Xray-core yang relevan untuk client/server, dengan pengecualian eksplisit:

- Protokol outbound/inbound WireGuard.
- Protokol outbound/inbound Shadowsocks 2022. Shadowsocks biasa tetap termasuk
  target parity Xray-core.
- Transport XDrive.
- Mask Sudoku, XICMP, dan XMC.

Jangan menyamakan nama modul, parser yang menerima konfigurasi, atau tes mock dengan dukungan runtime. Jika fitur di luar lingkup masih ada di pohon kode, tandai sebagai non-target dan jangan mengiklankannya sebagai dukungan.

## Bentuk executable dan workspace Cargo

`xray-rs` menghasilkan satu executable universal, `xray`, yang menjalankan
inbound dan outbound berdasarkan konfigurasi seperti `/root/Xray-core`.
`cargo build --release --bin xray` membangun binary yang sama untuk deployment
client, server, atau gabungan keduanya. Validasi konfigurasi tetap mengikuti
builder/runtime; tidak ada syarat tambahan berdasarkan nama executable.

Cargo workspace dipakai untuk manajemen package/build termasuk dependency
vendored yang mewarisi workspace. Source core tidak dipecah menjadi crate role
client/server karena wrapper sebelumnya hanya menghasilkan dua binary dengan
ukuran identik dan tidak menghapus kode atau dependency. `xray-rust`/`mt-box`
adalah core client-side, jadi pemecahan crate-nya bukan dasar yang sepadan untuk
port Xray universal 1:1. Feature-gating protokol terpilih dapat dipertimbangkan
sebagai profil build eksplisit kelak, dengan parity penuh tetap pada build
default.

## Fitur tambahan

API fitur tambahan wajib mengikuti model Xray: JSON -> protobuf/TypedMessage ->
HandlerService/StreamConfig -> manager dan handler runtime. Bentuk API rust_proxy
tidak diadopsi sebagai kontrak; referensinya dipakai untuk perilaku SSH/UDPGW/
SlowDNS. Batas antara fitur asli Go dan tambahan snapshot lokal dicatat pada
[REFERENCE_BASELINES.md](REFERENCE_BASELINES.md#kontrak-api-untuk-fitur-tambahan).
UDPGW cukup modul opsional dari konfigurasi startup, tanpa RPC pengelolaan
atau kewajiban Add/Remove listener UDPGW melalui HandlerService. Opsi gateway
pada outbound SSH dan API paket internal tetap berlaku; wire/interop UDPGW
tetap harus diverifikasi.

### Arsitektur modular client dan server

xray-rs ditujukan sebagai core modular untuk **client dan server**, bukan
client saja. Decoder inbound, encoder outbound, carrier, dan layanan tambahan
harus terpisah agar komponen yang sama dapat dirakit untuk kedua peran.
SSH inbound/outbound dan acceptor SlowDNS sudah memiliki implementasi awal;
parity serta interop lengkap tetap termasuk target. Checkout lain hanya menjadi
referensi baca-saja, tanpa dependency path atau perubahan di checkout tersebut.

### SSH client dan server

SSH bukan protokol bawaan Xray-core; perlakukan sebagai ekstensi xray-rs dengan implementasi MT-Box dan server rust_proxy sebagai referensi perilaku. Client dan server SSH menjalankan handshake/authentication SSH dan forwarding `direct-tcpip`; inbound merutekan channel melalui dispatcher. Raw/TCP dan TLS tersedia, HTTP Custom hanya untuk outbound SSH. WebSocket SSH belum tersedia; SlowDNS tersedia sebagai carrier bersama outbound dan ingress konfigurasi (increment 28–31). Interop SSH-over-SlowDNS xray-rs client -> rust_proxy lulus untuk dua sesi independen, masing-masing dengan dua channel bersamaan (increment 69), dan pasangan MT-Box client -> rust_proxy lulus untuk empat koneksi SOCKS TCP bersamaan (increment 70). MT-Box client -> xray-rs inbound belum diuji. Koneksi TCP biasa yang membawa byte tujuan bukan SSH.

SSH inbound mengautentikasi client, menghasilkan konteks tujuan dari request
channel, lalu menggunakan routing/outbound xray-rs. Jangan memaksa semua
channel ke TCP dial langsung yang melewati routing. Tes berikutnya harus
membuktikan interop OpenSSH client, TLS inbound, channel concurrency, dan
penolakan yang benar saat outbound dial gagal. Layanan SSH server dan carrier
harus dapat digunakan tanpa mengaktifkan client SSH.

### UDPGW sebagai modul opsional SSH

SSH direct-tcpip menyediakan stream TCP. Untuk membawa datagram UDP melalui
SSH, tambahkan pasangan modul client/server UDPGW yang menjaga batas paket,
identitas flow dan alamat tujuan. Modul ini diperlukan untuk UDP umum seperti
DNS UDP, game, dan QUIC; SSH TCP tetap berfungsi tanpa UDPGW. DNS-over-TCP boleh
menjadi pilihan terpisah, bukan pengganti seluruh UDP.

Sediakan UDPGW internal xray-rs agar server tidak wajib memakai daemon
eksternal. Pertahankan interop dengan endpoint UDPGW rust_proxy yang dibuka
melalui channel SSH dan client MT-Box. Framing referensi memakai panjang frame
dan connection ID little-endian, port tujuan big-endian, flag keepalive/rebind/
DNS/IPv6, serta alamat IPv4/IPv6. Uji codec dengan fixture independen lalu
jalankan datagram end-to-end, flow serentak, batas antrean dan teardown.
Routing, kebijakan akses dan statistik harus diterapkan pada tujuan setiap
datagram/flow; channel ke gateway tidak boleh melewati kebijakan UDP tujuan.
SlowDNS dan HTTP Custom tetap carrier SSH: ketika UDP dibawa di atasnya,
framing UDPGW masih diperlukan. Increment 4 menyediakan UDPGW client/server
dan DNS-over-TCP melalui API paket core. Increment 5 menghubungkan TUN UDP,
sedangkan Increment 6 menghubungkan SOCKS5 UDP ASSOCIATE. Interop langsung
dengan binary referensi masih terbuka.
Lihat [SSH](SSH.md).

### SlowDNS sebagai transport bersama

SlowDNS adalah **carrier stream bersama**, bukan protokol outbound terpisah. Satu implementasi transport membuka tunnel DNS/KCP/Noise/multiplexing dan memberikan stream ke outbound terpilih. Target kombinasinya:

| Protokol yang dibawa | SlowDNS |
| --- | --- |
| SSH | Wajib |
| SOCKS5 | Wajib |
| HTTP | Wajib |
| VMess | Wajib |
| VLESS | Wajib |
| Trojan | Wajib |

Jangan mengunci sisi server ke backend SSH. Setiap stream SlowDNS harus diserahkan ke inbound adapter yang dikonfigurasi dan diproses oleh handler protokol biasa, sehingga autentikasi target ditentukan inbound yang menerima stream. Jangan mengandalkan sniffing byte awal untuk membedakan VMess, VLESS, Trojan, SOCKS5, atau HTTP; framing terenkripsi dan protokol yang mirip dapat membuat tebakan ambigu. Tetapkan pemetaan stream/tunnel ke listener/backend secara eksplisit, lalu routing memilih outbound setelah protokol inbound selesai membaca request. Interop wajib mencakup klien mt-box di /root/proyek/xray-rust dan server /root/proyek/rust_proxy. Pertahankan format DNS, KCP, Noise, dan multiplexing yang mereka gunakan, atau dokumentasikan dan uji perubahan wire yang disengaja.

### HTTP Custom khusus SSH

Dukung httpcustom sebagai carrier **hanya untuk SSH**. Kirim payload request sesuai konfigurasi, konsumsi respons awal sesuai kontrak, lalu teruskan stream SSH tanpa framing WebSocket. Tolak httpcustom pada protokol selain SSH dengan diagnosis jelas. HTTP Custom berbeda dari HTTP CONNECT, WebSocket, dan HTTPUpgrade.

## Urutan kerja dan gerbang penerimaan

1. **Petakan implementasi nyata.** Untuk setiap protokol dan transport, catat jalur dari parser sampai listener/dialer, handshake, autentikasi, relay, dan lifecycle.
2. **Tutup jalur protokol utama.** Implementasikan SSH sebagai outbound runtime. Validasi pilihan carrier; HTTP Custom hanya boleh aktif pada SSH.
3. **Tentukan demultiplexing, lalu generalisasi SlowDNS.** Tetapkan dulu binding tunnel/stream ke inbound/backend (bagian “Batas pemilihan protokol”). Implementasikan ingress DNS/KCP/Noise/multiplexing di xray-rs dengan rust_proxy sebagai referensi baca-saja, lalu sambungkan stream hasil accept ke inbound adapter. Semua perubahan pengembangan dilakukan di xray-rs.
4. **Hubungkan carrier pada semua outbound target.** VMess, VLESS, Trojan, SOCKS5, HTTP, dan SSH menggunakan stream SlowDNS yang sama melalui abstraksi carrier. Jangan duplikasi stack per protokol.
5. **Capai baseline Xray-core yang tersisa.** Setelah fitur tambahan berfungsi, audit perbedaan lain di luar pengecualian. Prioritaskan scaffold/stub yang ditemukan: REALITY ClientHello, QUIC/Hysteria, gRPC, API/control plane, dan VLESS Encryption. Ikuti perilaku aktual upstream, bukan klaim README.
6. **Jaga pengecualian eksplisit.** Jangan iklankan WireGuard, Shadowsocks 2022, XDrive, Sudoku, XICMP, atau XMC. Konfigurasi untuk fitur yang dinonaktifkan harus gagal dengan pesan jelas, bukan diam-diam aktif.

Satu tahap selesai hanya jika:

- Parser menerima bentuk konfigurasi yang dijalankan dan menolak kombinasi terlarang.
- Runtime membangun carrier, menjalankan handshake/protokol sebenarnya, dan merelay data dua arah.
- Tes unit/state-machine dilengkapi tes interop end-to-end terhadap implementasi referensi.
- Tes SlowDNS menjalankan keenam kombinasi protokol di atas, termasuk autentikasi target dan koneksi serentak.
- Uji negatif memastikan HTTP Custom ditolak pada non-SSH serta fitur pengecualian tidak aktif diam-diam.
- Matriks fitur menyatakan batas yang sudah dibuktikan tes.

## Batas pemilihan protokol pada ingress SlowDNS

Stream smux membawa byte stream, bukan label protokol Xray. Noise mengautentikasi
peer carrier, tetapi tidak memilih inbound VMess/VLESS/Trojan/SOCKS/HTTP. Untuk
xray-rs dipilih kontrak pertama: **satu konfigurasi SlowDNS mengikat semua
stream-nya ke satu inbound adapter yang ditetapkan oleh konfigurasi**. Inbound
adapter itu tetap menjalankan decoder, autentikasi dan routing protokol normal;
SlowDNS tidak menebak protokol dari byte stream. Deployment yang memerlukan
protokol/backend inbound berbeda memakai listener/config SlowDNS terpisah.
Pilihan ini tidak menambah framing pada wire MT-Box/rust_proxy dan memenuhi
pemisahan carrier dari protokol. Runtime konfigurasi/listener tersedia pada
increment 31; bukti interop dan gap masing-masing protokol tetap terpisah.

Kontrak yang dipertimbangkan:

1. Satu konfigurasi tunnel mengikat semua stream ke satu inbound/backend, atau
2. Setiap stream membawa identitas backend yang terautentikasi sebelum payload
   protokol, atau
3. Server memiliki demultiplexer yang dibuktikan dapat membedakan seluruh
   protokol sasaran dan tidak ambigu pada data terenkripsi.

Pilihan 2 akan menambah framing di atas wire SlowDNS yang sekarang dan
memerlukan versi/protokol-negosiasi serta tes kompatibilitas. Pilihan 3 tidak
boleh diterima hanya berdasarkan nama modul atau beberapa byte signature.
Implementasi kontrak terpilih tetap harus menguji beberapa stream serentak pada
inbound yang sama, autentikasi target, relay dua arah dan teardown. Hindari
melewatkan stream langsung ke outbound router: routing Xray terjadi setelah
inbound protocol decoder menghasilkan tujuan dan konteks.

## Matriks status awal

| Area | Bukti pada checkout saat ini | Arah yang ditetapkan |
| --- | --- | --- |
| SSH | Outbound raw/TLS/HTTP Custom; inbound raw listener dengan password/public-key dan routed `direct-tcpip`; outbound HTTP Custom xray-rs -> TCP front `rust_proxy` lulus empat channel TCP serentak (increment 72). UDPGW/DNS-over-TCP memakai API paket core. | Uji OpenSSH client -> inbound, TLS inbound, deferred channel accept, interop UDPGW, WS/SlowDNS dan parity SSH lainnya; lihat [SSH](SSH.md). |
| SOCKS5 UDP | UDP ASSOCIATE mengautentikasi akun, mengikat relay ke endpoint client, dan mengirim tiap tujuan melalui packet dispatcher. | Lengkapi jalur mixed/sniffing dan validasi interop langsung terhadap Xray-core. |
| UDPGW server | Listener loopback raw dari konfigurasi menjalankan routing per tujuan, freedom packet connector, batas carrier/flow, idle timeout dan shutdown. DNS-flag memakai resolver sistem dengan outbound terpilih dari tujuan asli, lalu respons mempertahankan tujuan client (increment 107). | Lengkapi statistik/kebijakan dan interop langsung MT-Box/rust_proxy; bukan pengganti SSH inbound. |
| SlowDNS client | Carrier DNS/KCP/Noise/smux memiliki client UDP resolver dan terhubung sebagai stream bersama pada SSH, SOCKS5, HTTP, VMess, VLESS, Trojan dan Shadowsocks TCP. Interop xray-rs SSH -> `rust_proxy` lulus dua sesi SSH independen dengan dua channel per sesi (increment 69); MT-Box -> `rust_proxy` lulus empat SOCKS TCP serentak (increment 70); MT-Box -> xray-rs SSH/SlowDNS inbound lulus empat SOCKS TCP serentak (increment 71); Go Xray <-> xray-rs Shadowsocks TCP lulus dua arah (increment 76); xray-rs SOCKS5/HTTP/VMess/VLESS/Trojan -> inbound SlowDNS Go pada fork tambahan lulus tiga relai TCP serentak per protokol (increment 142). | Fallback QTYPE `auto`, runtime DoT/DoH, UDP/UOT dan semua opsi outbound lintas protokol masih memerlukan pengujian. SlowDNS tidak ada di baseline Go utama, jadi peer untuk carrier matrix memakai fork tambahan. |
| SlowDNS server | Listener UDP/KCP/Noise/smux terhubung ke konfigurasi enam inbound dan dispatcher. Interop carrier client Go seluruh QTYPE lulus; Go proxy matrix SOCKS5/HTTP/VMess/VLESS/Trojan lulus (increment 32); MT-Box -> xray-rs SSH/SlowDNS inbound lulus empat SOCKS TCP serentak (increment 71); client Rust SSH -> `rust_proxy` lulus (increment 69); ordinary Shadowsocks TCP Go Xray <-> xray-rs lulus dua arah (increment 76). | Limit/race penuh dan DoT/DoH masih terbuka; Shadowsocks UDP/UOT tidak didukung carrier stream ini. |
| HTTP Custom | Parser, payload renderer dan konsumsi respons terhubung ke outbound SSH; tes raw/TLS dan penolakan protokol lain lulus. Interop outbound ke TCP front `rust_proxy` lulus empat channel SSH TCP (increment 72). | Server HTTP Custom xray-rs dan dialerProxy belum tersedia; TLS, UDPGW serta variasi respons server referensi masih terbuka. |
| SOCKS5/HTTP/VMess/VLESS/Trojan | Handler menerima abstraksi carrier bersama, termasuk SlowDNS. Go client -> Rust ingress kelima protokol dan Rust client -> Go inbound SlowDNS kelima protokol lulus dengan relay multiplex (increments 32, 142); SOCKS5/HTTP account auth nested dan flat lulus (increment 143). | UDP dan opsi lanjutan tiap protokol belum dibuktikan dalam matriks SlowDNS. |
| XHTTP/SplitHTTP | Matriks Go/Rust mencakup VMess, VLESS, Trojan dan Shadowsocks biasa pada `packet-up`, `stream-up`, `stream-one`, plain, TLS-H1, TLS-H2 dan kedua arah (72 instance). Shadowsocks memakai TCP stream. | Tidak mencakup semua opsi XHTTP, H3/REALITY, seluruh pool/lifecycle, atau UDP Shadowsocks. |
| HTTP proxy inbound | 100-Continue sampai response final diuji melalui listener (increment 75); CONNECT dengan body pipelined diuji pada listener dan adapter replay buffer (increment 78); Basic auth kosong/salah → 407, autentikasi CONNECT valid, session user/level, header auth tidak diteruskan, `allowTransparent`, absolute-form routing dan rewrite origin-form diuji (increment 79). | Keep-alive beberapa request + re-route, malformed-response→503 byte-persis, parser response/1xx Go, framing CL/chunked/trailer/HEAD/204/304 selesai increment 214 (15 skenario probe byte-identik lawan Go lokal+VPS). |
| WireGuard/Shadowsocks 2022 | Modul referensi masih ada; `Config::build` menolak protokol yang dikecualikan. | Non-target; pertahankan penolakan dan jangan iklankan dukungan runtime. |
| Shadowsocks biasa | Codec AEAD, JSON/protobuf builder, TCP listener/outbound, packet connector, UDP listener/flow dan ordered user registry tersedia. Local UDP echo serta peer Go UDP client -> Rust inbound lulus; TCP/UDP codec dan TCP peer Go juga lulus. | Satu ray per source dan metadata tujuan diuji Go/Rust (increment 34). Lengkapi lifecycle/policy/statistics, firewall Freedom, anti-probing drain, Unix listener dan seluruh skenario upstream. |
| XDrive/Sudoku/XICMP/XMC | `Config::build` menolak XDrive dan ketiga mask pada finalmask TCP/UDP yang dimodelkan. | Non-target; perluas validasi jika schema stream baru ditambahkan. |

## Increment 1: batas lingkup dan baseline kompilasi Linux

Perubahan pertama memvalidasi pengecualian sebelum membangun handler atau
melewati inbound tanpa port. Error menyertakan lokasi inbound/outbound.
Pemilihan transport membaca `method` dengan prioritas atas `network`, mengikuti
`/root/Xray-core/infra/conf/transport_internet.go`; alias ini juga digunakan
jalur inbound dan VLESS outbound, sehingga `method: "xdrive"` tidak diabaikan.

Baseline kompilasi Linux mengaktifkan fitur `socket2/all` yang diperlukan API
socket yang sudah dipakai proyek. Import non-Linux dan dua tes pencarian proses
khusus Windows diberi pembatas target yang sesuai; lint proyek tetap aktif.

Verifikasi pada 2026-12-09: `cargo check --all-targets --locked` lulus dan
`cargo test --lib infra::conf:: -- --nocapture` lulus (41 tes). Tes mencakup penolakan fitur
pada inbound/outbound, variasi kapitalisasi dan alias SS2022, TCP/UDP finalmask,
prioritas method/network, serta konfigurasi SOCKS dan freedom dengan fragment
yang tetap dapat dibangun. Hasil ini memverifikasi konfigurasi dan kompilasi,
belum interop jaringan atau parity protokol. XHTTP downloadSettings belum
dimodelkan; validasi harus diperluas bersama implementasi schema tersebut.

## Increment 2: SSH outbound raw/TLS

Outbound SSH menjalankan handshake dan autentikasi sesungguhnya, berbagi sesi
untuk banyak channel TCP, memeriksa host key, dan membatalkan carrier ketika
handshake timeout atau instance ditutup. Verifikasi pada 2026-12-09:
10 tes SSH termasuk OpenSSH lokal dan reconnect, 42 tes konfigurasi, dan pemeriksaan seluruh
target lulus. Lihat [kontrak dan contoh SSH](SSH.md). Carrier WS, HTTP Custom,
SlowDNS, SSH inbound dan UDPGW masih merupakan pekerjaan terbuka.

## Increment 3: HTTP Custom khusus SSH

Carrier `transport/internet/httpcustom/` menulis payload dan delimiternya,
mengonsumsi hingga empat respons HTTP dengan body yang dinyatakan, lalu
menyerahkan stream ke SSH. TLS membungkus socket sebelum payload. Tidak ada
framing WebSocket atau request Upgrade tambahan. Konfigurasi inbound maupun
outbound non-SSH yang memilih HTTP Custom ditolak sebelum perakitan handler.

Verifikasi pada 2026-12-09: 7 tes carrier, 12 tes SSH termasuk OpenSSH raw dan
dua tes integrasi HTTP Custom, 44 tes konfigurasi, serta
`cargo check --all-targets --locked` lulus. Integrasi HTTP Custom menjalankan
empat kombinasi raw/TLS dan readResponse aktif/nonaktif dengan delapan channel
SSH, transfer 300 KB dan autentikasi negatif. Endpoint HTTP tes meneruskan TCP
ke server SSH lokal; ini belum bukti interop HTTP Custom ke rust_proxy produksi.
Kontrak konfigurasi ada di [SSH](SSH.md).

## Increment 4: API paket, UDPGW client/server dan DNS SSH

`common/net/packet.rs` memisahkan operasi datagram dari byte stream, menjaga
batas paket termasuk payload kosong. Freedom menyediakan socket UDP connected;
dispatcher memilih outbound sesuai tujuan UDP dan menghitung byte payload.
UDPGW server mengimplementasikan lifecycle multi-flow `serve_connection`, yang
diteruskan melalui wrapper inbound dan listener Pingora/Android. Shutdown
instance membatalkan inbound gateway dan outbound SSH aktif.

SSH client membuka satu channel UDPGW bersama untuk banyak flow, memakai
port fallback dan sesi yang sama dengan TCP. Client/server memiliki batas
antrean serta pembatalan; cleanup MT-Box `REBIND|DNS` kosong melepaskan flow
tanpa menunggu idle timeout. DNS-over-TCP menggunakan framing pesan terpisah,
dan DNS internal dapat memilih packet connector SSH. Adapter DNS menutup
koneksi jika operasi frame dibatalkan agar byte parsial tidak dipakai kembali.

Verifikasi 2026-12-09: **12 tes UDPGW, 14 tes SSH termasuk OpenSSH, 44 tes
konfigurasi dan `cargo check --all-targets --locked` lulus**. Tes menjalankan
echo IPv4/IPv6, paket kosong/60 KB, routing blokir, counter, satu channel SSH
untuk banyak flow, TCP serentak, raw/HTTP Custom, backpressure, cleanup/rebind,
limit carrier/flow, idle timeout, serta listener hasil konfigurasi dan shutdown.
DNS internal diuji dengan respons DNS terfragmentasi lewat SSH TCP tanpa gateway.
Enam tes regresi inbound lifecycle, WS/TLS, XHTTP/TLS, Vision/TLS,
HTTPUpgrade/TLS dan probe REALITY lulus setelah perubahan lifecycle multi-flow.

Batas pada akhir increment 4: SOCKS5 UDP ASSOCIATE dan TUN belum memakai API paket baru; UDPGW belum
terbukti end-to-end dari aplikasi client. Belum ada interop terhadap binary
MT-Box/rust_proxy; fixture dan cleanup dibandingkan dengan sumber referensi.
Server meneruskan paket DNS ke alamat tujuan melalui router, belum memakai
resolver override rust_proxy. Statistik user, kebijakan lengkap dan konektor
paket untuk outbound lain masih pekerjaan terbuka. Langkah berikutnya adalah
menghubungkan ingress datagram ke API ini sebelum mengklaim UDP SSH aplikasi,
kemudian melanjutkan server SSH dan carrier SlowDNS bersama.

## Increment 5: TUN UDP melalui API paket

`IpStackUdpStream::into_packet_conn` menjaga datagram utuh termasuk payload
kosong. `TunRunner` memakai packet connector dispatcher untuk SSH/freedom,
sementara outbound yang belum mendukungnya tetap memakai adapter stream lama.
Relay dua arah menutup kedua endpoint saat error, idle atau pembatalan.
Task flow dilacak dengan JoinSet sehingga shutdown runner membatalkan relay
yang masih aktif. Pemulihan FakeDNS mempertahankan network UDP; sebelumnya
pembentukan Destination baru mereset network ke TCP.

Verifikasi 2026-12-09: **20 tes TUN, 14 tes SSH termasuk OpenSSH, 12 tes UDPGW,
6 tes dispatcher dan 3 tes relay paket lulus**, serta pemeriksaan seluruh target.
Tes perangkat simulasi melewati parser IP, sesi ipstack, dispatcher, socket
UDP nyata dan serializer balasan IPv4/IPv6. Tes SSH melanjutkan entry point
flow TUN ke UDPGW lewat raw/HTTP Custom dengan paket kosong/60 KB, trafik TCP
serentak dan cleanup sesudah shutdown. Tes tambahan memeriksa batas MTU,
idle satu arah, pembatalan read, dan FakeDNS yang tidak mengubah UDP ke TCP.

Batas: belum uji driver/perangkat TUN dan route OS. Paket balasan di atas MTU
menutup flow dengan error; fragmentasi/ICMP Packet Too Big belum tersedia.
Antrean ipstack masih unbounded dan payload sniffing UDP belum dihubungkan
pada jalur paket baru. API paket menerapkan timeout policy dan counter outbound,
tetapi belum statistik/kebijakan user lengkap. SOCKS5 UDP ASSOCIATE kemudian
ditambahkan dalam Increment 6.

## Increment 6: SOCKS5 UDP ASSOCIATE

Inbound SOCKS5 kini menjalankan UDP ASSOCIATE sebagai lifecycle terpisah dari
stream TCP. Saat `udp: true`, server membalas alamat relay yang dapat dicapai,
memeriksa endpoint sumber UDP, mempelajari port sumber jika klien meminta port
0, lalu membuka packet connection melalui dispatcher untuk setiap tujuan.
Autentikasi no-auth/password, `accounts` object/array, `userLevel`, route
blackhole, backpressure antrean, batas flow dan penutupan saat control TCP
berakhir juga diuji. Alamat relay default mengikuti keluarga IP koneksi control.

Perintah dan tipe alamat yang tidak didukung mengembalikan status SOCKS5 yang
sesuai. `handle_connection` yang hanya mengembalikan satu stream tetap tidak
dapat melayani UDP ASSOCIATE; runtime listener yang mendukung lifecycle
`serve_connection` adalah jalur yang dipakai. Inbound mixed yang hanya memilih
decoder melalui `handle_connection`, serta sniffing SOCKS UDP, masih terbuka.

Verifikasi pada 2026-12-09: 5 tes SOCKS lulus, termasuk relay UDP echo dengan
payload kosong/besar, autentikasi akun, pemblokiran endpoint berbeda, cleanup
saat control TCP ditutup, codec IPv4/IPv6/domain, dan balasan error SOCKS5.
Pemeriksaan `cargo check --all-targets --locked` lulus.

Batas berikutnya: periksa integrasi listener mixed/sniffing dan jalankan uji
interop UDP ASSOCIATE dengan `/root/Xray-core`; statistik paket per-user dan
perilaku UDP edge-case tetap perlu dicocokkan.

## Bukti SlowDNS yang sudah ada pada referensi

| Bukti | Yang dibuktikan | Yang belum dibuktikan |
| --- | --- | --- |
| MT-Box `crates/xray-config/tests/slowdns_tests.rs::every_protocol_that_dials_a_stream_can_ride_slowdns` | Parser menerima SlowDNS pada enam protokol target. | Tidak membuka tunnel atau menghubungi server. |
| MT-Box `crates/xray-core-rs/src/outbound.rs::slowdns_preparation_retains_all_non_ssh_stream_handlers_without_start` | Runtime menyiapkan carrier untuk VLESS, VMess, Trojan, SOCKS, dan HTTP tanpa memulai jaringan. | Belum menjalankan SSH dalam tes ini dan bukan uji interop end-to-end. |
| Contoh `examples/matrix/{ssh,socks,http,vmess,vless,trojan}/slowdns-auto.json` di MT-Box | Ada profil parser-checked untuk setiap outbound target. | Contoh konfigurasi sendiri tidak membuktikan koneksi sukses. |
| `rust_proxy/src/slowdns/server/session.rs` | Server menerima smux stream dan membuat koneksi TCP ke `ssh_addr`. | Belum ada pemilihan backend inbound untuk lima protokol Xray lain. |

Dengan bukti ini, status awal SlowDNS adalah **parser dan client preparation
tersedia di MT-Box; server dispatch multi-protokol dan enam kombinasi interop
belum terbukti**. Jangan mengganti status ini menjadi “didukung penuh” sampai
tes end-to-end melewati DNS, KCP, Noise, smux, inbound autentikasi target, dan
relay dua arah.

## Alur SlowDNS yang dituju

```text
client outbound (SSH/SOCKS5/HTTP/VMess/VLESS/Trojan)
        |
        |  stream carrier abstraction
        v
DNS query encoding -> KCP -> Noise NK -> multiplexer
        |
        v
server ingress -> authenticated stream dispatcher -> target inbound/protocol
```

Satu tunnel SlowDNS dapat memiliki banyak stream. Pemilihan target, kredensial,
sniffing, routing, dan statistik berlaku per stream. Backend SSH boleh menjadi
salah satu target, tetapi tidak boleh menjadi asumsi global pada server.

## Bentuk konfigurasi konseptual

Nama field final harus mengikuti parser dan kontrak yang diuji. Bentuk berikut
hanya menetapkan relasi, bukan schema baru:

```json
{
  "outbounds": [{
    "protocol": "vless",
    "settings": { "vnext": [{ "address": "slowdns-target", "port": 443, "users": [{ "id": "..." }] }] },
    "streamSettings": {
      "network": "slowdns",
      "slowdnsSettings": { "domain": "t.example", "publicKey": "...", "resolver": ["udp://1.1.1.1:53"] }
    }
  }]
}
```

Untuk SSH, carrier yang sama dipilih dengan `network: "slowdns"`; untuk HTTP
Custom, `network: "httpcustom"` hanya valid pada outbound `ssh`. Keenam contoh
interop harus memakai endpoint dan kredensial uji yang sama di sisi server agar
perbedaan carrier tidak tertukar dengan perbedaan autentikasi protokol.

## Temuan awal xray-rs untuk diverifikasi

Petunjuk audit dari pembacaan kode awal, bukan daftar final:

- proxy/hysteria/client.rs membuka TCP dan menulis frame request; transport/internet/hysteria/dialer.rs belum membuka QUIC. Ini belum menunjukkan Hysteria 2 interoperabel.
- proxy/wireguard/client.rs mengirim byte stream langsung lewat UDP; tesnya menggunakan UDP echo biasa. Ini bukan bukti protokol WireGuard.
- app/dns/nameserver_quic.rs memakai lookup_host, bukan query DNS-over-QUIC ke endpoint.
- transport/internet/grpc/dial.rs membuka TCP biasa; keberadaan modul gRPC belum membuktikan framing HTTP/2/gRPC aktif.
- transport/internet/browser_dialer/dialer.rs mengembalikan error bridge belum terhubung.
- app/commander/outbound.rs memberikan duplex stream lokal, sementara perintah CLI API hanya mencetak respons OK; trait/protobuf belum membuktikan API server berjalan.
- transport/internet/reality/reality.rs memiliki pembentuk auth ClientHello, tetapi jalur VLESS outbound yang ditinjau melakukan handshake TLS rustls standar. Buktikan handshake REALITY penuh melalui interop.
- Modul VLESS encryption yang ditemukan berisi XOR client/server, dan konfigurasi VLESS inbound membatasi decryption ke none; bandingkan dengan skema enkripsi VLESS Xray-core.
- HTTP client XHTTP menyusun request HTTP/1.1 dan mengabaikan body pada open_stream; cocokkan upload/download dan versi HTTP dengan Xray-core.
- infra/conf/conf.rs hanya memodelkan sebagian konfigurasi root dan tidak merakit seluruh service Xray-core. Audit parser, builder, dan runtime bersama-sama.

Temuan ini tidak menggantikan pemeriksaan versi berjalan. xray-rs berada di
commit `2962787b774b62cbf37299d79080c77f21290048` saat dokumen ini disusun.
Checkout Xray-core tersedia di `/root/Xray-core` pada commit `4d0bfb4d`.
Checkout `/root/proyek/xray-rust` dan `/root/proyek/rust_proxy` saat ini tidak
memiliki commit Git; catat hash konten/versi rilis yang diuji atau buat snapshot
referensi sebelum mengklaim parity dengan keduanya. Catat acuan yang sama pada
setiap laporan parity dan fixture interop karena checkout bisa berubah.

## Referensi

### Acuan perilaku untuk fitur tambahan

- Client MT-Box di [xray-rust](../../xray-rust/README.md) adalah acuan klien yang sedang digunakan. Kontraknya mencatat SSH sebagai ekstensi dan SlowDNS sebagai carrier yang dapat dipakai outbound.
- Rincian SSH MT-Box: [feature matrix](../../xray-rust/docs/contracts/feature-matrix.md), [SSH outbound config](../../xray-rust/crates/xray-config/src/surface.rs), [SSH implementation](../../xray-rust/crates/xray-core-rs/src/outbound/ssh.rs), dan [panduan SSH](../../xray-rust/docs/guides/transports/ssh.md).
- Rincian SlowDNS MT-Box: [parser](../../xray-rust/crates/xray-config/src/parser/slowdns.rs), [config contract](../../xray-rust/crates/xray-config/src/surface.rs), [client transport](../../xray-rust/crates/xray-transport/src/slowdns/transport.rs), [session](../../xray-rust/crates/xray-transport/src/slowdns/session.rs), dan [outbound integration](../../xray-rust/crates/xray-core-rs/src/outbound/slowdns.rs). Contoh konfigurasi per outbound ada di `../../xray-rust/examples/matrix/{ssh,socks,http,vmess,vless,trojan}/slowdns-auto.json`.
- Server SSH/SlowDNS yang sedang digunakan ada di [rust_proxy](../../rust_proxy/README.md), terutama `../../rust_proxy/src/ssh/` dan `../../rust_proxy/src/slowdns/`. Bukti bahwa ingress SlowDNS saat ini terikat ke SSH ada di [server session](../../rust_proxy/src/slowdns/server/session.rs): stream diteruskan ke `ssh_addr`. Pemisahan ke dispatcher adalah pekerjaan yang direncanakan, bukan dukungan yang sudah tersedia.

### Acuan baseline Xray-core

- Checkout Xray-core yang dipakai sebagai baseline: `/root/Xray-core`; catat commit yang diuji pada laporan parity.
- Sumber utama untuk protocol/config behavior: `infra/conf/`, `proxy/{vless,vmess,trojan,socks,http,freedom,dns}/`, `transport/internet/`, dan `app/{router,dns,policy,observatory,stats,proxyman}/`.
- SSH dirujuk dari MT-Box dan rust_proxy. SlowDNS juga dibandingkan dengan `/root/proyek/Xray-core`; lihat pembagian referensi pada `REFERENCE_BASELINES.md`.
- Pengecualian pembanding berada di `proxy/{shadowsocks_2022,wireguard}/`, `transport/internet/xdrive/`, dan direktori mask yang disebut di lingkup di atas. Path tersebut berguna untuk memastikan perilaku non-target tidak ikut diiklankan.

### Lokasi utama di xray-rs

- Config dan perakitan runtime: infra/conf/conf.rs, core/xray.rs, main/main.rs.
- Protokol inbound/outbound: proxy/.
- Transport dan TLS: transport/internet/.
- DNS dan layanan kontrol: app/dns/, app/commander/, app/*/command/.
- Matriks dan klaim yang ada: [README](../README.md), [SYSTEM_STATUS](SYSTEM_STATUS.md), [CONVERTED_VERIFIED](CONVERTED_VERIFIED.md).

md/SYSTEM_STATUS.md dan hitungan file adalah catatan proyek, bukan bukti parity. Perbarui klaim status berdasarkan tes interop dan koneksi runtime yang benar-benar melewati implementasi.

## Increment 7: SSH inbound dan patch dependency lokal

`proxy/ssh/inbound.rs` menambahkan server SSH berbasis russh dengan host key
yang disediakan konfigurasi, autentikasi password/public key, batas channel,
authentication timeout dan idle timeout. Handler menerima `direct-tcpip`,
membentuk tujuan TCP, lalu meneruskan stream melalui dispatcher agar routing
dan outbound konfigurasi tetap berlaku. Config builder menerima inbound SSH;
carrier selain raw/TCP saat ini ditolak kecuali TLS wrapper generik yang sudah
ada. HTTP Custom inbound tetap ditolak.

Tes runtime menjalankan client SSH xray-rs ke SSH inbound xray-rs lalu merelay
payload ke TCP echo melalui `freedom` yang dipilih router. Tes konfigurasi
mencakup host key valid, client valid, kredensial hilang, host key rusak dan
network yang belum didukung. Ini belum membuktikan interop OpenSSH sebagai
client, inbound TLS, banyak channel, atau UDPGW di sisi SSH server.

Dependency patch aktif disimpan di `vendor/` dan dipilih lewat
`[patch.crates-io]`: russh 0.61.1 untuk perilaku SSH server. KCP/SMUX berada
di `vendor/` sebagai sumber staged SlowDNS, tetapi belum masuk dependency graph
sebelum transport SlowDNS dipakai runtime. `snow` dan `data-encoding` juga
belum menjadi dependency runtime SlowDNS.
Rationale dan batas patch dicatat di [vendor/README](../vendor/README.md).

## Increment 8: kontrak protobuf Handler API

`app/proxyman/command/command.proto` dan `common/protocol/user.proto` mengikuti
baseline Xray-core `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Message Rust
menggunakan `prost::Message`: request add membawa handler config, request alter
membawa `TypedMessage`, dan operasi user membawa account protobuf bertipe.
Message list inbound/outbound dan query user/count sudah tersedia, beserta
seluruh sepuluh metode pada trait HandlerService. Modul `.pb.rs` command/user
sekarang masuk module tree sehingga diperiksa compiler.

Tes membandingkan encode/decode seluruh 22 message command dengan fixture
independen dari `protoc` dan schema baseline. Kasus meliputi nested settings dan
account, repeated handlers, int64 negatif, count lebih besar dari uint32,
message tidak dikirim versus present-empty, input terpotong dan unknown field.
Fixture dan prosedur regenerasinya ada di
`app/proxyman/command/testdata/`.

Validasi increment ini: `cargo check --locked --all-targets` lulus; test
`app::proxyman::command` 3 lulus, `core::xray_test` 6 lulus, dan `proxy::ssh`
18 lulus/1 ignored (tes outbound dengan sshd lokal). Tes OpenSSH client ke SSH
inbound berjalan dan lulus. Ini bukan hasil pengujian seluruh test suite.

Ini memverifikasi kontrak binary Handler API. Trait belum menjadi server gRPC,
dan perubahan handler/user melalui API belum terhubung ke runtime. Langkah API
berikutnya adalah server HTTP/2 gRPC yang memanggil manager aktual dan diuji
dengan client independen; SlowDNS masih membutuhkan implementasi carrier dan
interop lintas enam protokol dalam lingkup di atas.

## Increment 9: registry outbound bersama untuk runtime dan API

Audit jalur API menemukan `DefaultOutboundManager` belum dipakai `Instance`:
dispatcher memakai map statis, sehingga mutasi manager tidak memengaruhi trafik.
`Instance.outbound_manager` sekarang menyimpan handler hasil config builder dan
dispatcher mencari handler TCP/UDP pada registry itu. Jika registry dipasang,
lookup yang gagal tidak kembali ke map statis; outbound yang dihapus tidak
dapat dipakai lagi oleh koneksi baru. Lookup sinkron dispatcher dan shutdown
instance juga memakai registry yang sama.

Manager menolak tag duplikat, memilih handler pertama sebagai default, memulai
handler yang ditambah saat manager berjalan, mengosongkan default saat handler
default dihapus, dan mempertahankan koneksi lama saat outbound dihapus. Perilaku
ini mengikuti `app/proxyman/outbound/outbound.go` pada baseline. Registry tidak
lagi membungkus semua handler dalam pool baru; config builder tetap memasang
pool/balancer jika outbound memang memiliki beberapa upstream. Mutasi lifecycle
diserialkan dan lock registry tidak ditahan ketika memanggil handler async.

Tes baru meliputi lookup/mutasi TCP dan UDP melalui instance, penolakan duplikat
serentak, kegagalan start, close seluruh handler meski sebagian gagal, dan
koneksi TCP nyata yang tetap meneruskan data setelah outbound dihapus.

Validasi: `cargo check --locked --all-targets` lulus. Test terarah dispatcher
12 lulus, proxyman 19 lulus, core xray 8 lulus dan SSH 18 lulus/1 ignored.
Wrapper multi-upstream Pingora kini meneruskan lifecycle start/close ke seluruh
upstream, dengan close tetap mencoba upstream lain setelah menemukan error.

Ini prasyarat integrasi gRPC, belum server gRPC. Registry inbound dinamis,
builder dari protobuf handler settings, dan server HandlerService masih perlu
disambungkan ke instance.

## Increment 10: registry inbound dan kepemilikan listener runtime

`Instance.inbound_manager` kini merupakan `Arc<DefaultInboundManager>` yang
memuat handler hasil config builder. Listener dibungkus `ListeningInbound`:
socket di-bind sekali sebelum start berhasil, task accept disimpan, dan close
menunggu pembatalan task agar port sudah dilepas saat remove berhasil. Pada
desktop, socket yang diterima tetap memakai stream Pingora dengan buffer awal
berkapasitas nol; Android memakai stream Tokio. Transport/TLS/SSH dan dispatch
tetap ditangani handler yang sama. API manager menyediakan `add_listener` dan
port aktual untuk listener port 0.

Manager menolak duplikat, memulai penambahan saat runtime aktif, membatalkan
registrasi dan memanggil close ketika start gagal, serta menghapus handler
meskipun close mengembalikan error sesuai baseline inbound Xray-core.
Shutdown instance membatalkan listener terdaftar. Start instance sekarang
melaporkan error bind, membersihkan startup parsial dan mengosongkan flag
running; pemanggilan start kedua saat instance aktif ditolak.

Tes mencakup bind siap saat sukses, rollback bind gagal untuk tag biasa/kosong,
penggunaan ulang port setelah remove, duplicate add serentak, pembersihan saat
drop/shutdown, error close dan startup instance. Tes HTTP inbound dari config
menjalankan CONNECT melalui dispatcher/freedom ke TCP echo lalu menghapus
listener melalui service Handler yang memakai manager instance.

Validasi Linux: `cargo check --locked --all-targets` lulus; proxyman 28 lulus,
core xray 8 lulus, UDPGW 12 lulus dan SSH 18 lulus/1 ignored. Satu tes SSH
outbound ke sshd lokal tetap ignored; tes OpenSSH client ke inbound berjalan.

Server HTTP/2 gRPC dan builder protobuf runtime belum tersedia. Ini belum
membuktikan interop API dengan client Xray-core. Registry inbound/outbound
runtime sekarang dapat dipasang pada service tanpa membuat registry terpisah.

## Increment 11: Handler API HTTP/2 gRPC dan interop Go

`app/commander/grpc.rs` menyediakan server unary HTTP/2 gRPC dengan metode
ListInbounds, ListOutbounds, RemoveInbound dan RemoveOutbound yang memanggil
manager instance. Framing protobuf, trailer grpc-status/grpc-message, alias
service v2ray, envelope yang terpecah antar frame, batas 4 MiB dan flow control
respons diterapkan. Instance menyimpan token shutdown sehingga server berhenti
bersama instance, termasuk saat caller masih memegang guard API.

Konfigurasi JSON `api: {tag, listen, services: ["HandlerService"]}` kini memulai
server pada IP:port saat instance start; port 0 dapat ditemukan lewat
`handler_api_addr`. Config merger mempertahankan pengaturan API. Kegagalan bind
API masuk rollback startup instance. API dengan routed outbound listener dan
service selain HandlerService masih ditolak secara eksplisit.

Client generated Go dari checkout Xray-core baseline `4d0bfb4d` berhasil list dan
remove inbound/outbound lewat koneksi HTTP/2 nyata, memanggil alias v2ray dan
memeriksa status error. Tes memverifikasi penghapusan inbound benar-benar
menutup port. Kode client dan cara menjalankan ada di
`testing/interop/handler_api/`. Tes transport Rust mencakup response lebih besar
dari window awal HTTP/2, format rusak, pesan terpotong/berlebih, kompresi yang
belum didukung, batas ukuran, shutdown serta konfigurasi/startup API.

Add/Alter inbound/outbound dan query user masih mengembalikan UNIMPLEMENTED.
Builder protobuf runtime, penyimpanan settings lengkap untuk seluruh handler,
deadline RPC, reflection dan service API lain tetap harus diimplementasikan;
keberhasilan empat metode di atas belum membuktikan parity seluruh API.

Validasi increment ini: `cargo check --locked --all-targets` lulus; Commander
10 test lulus, client Go opt-in 1 lulus, config API 1 lulus, proxyman 28 lulus
dan core xray 8 lulus. Tes client Go tetap ignored dalam run default karena
memerlukan toolchain Go dan checkout baseline; tes tersebut dijalankan secara
eksplisit dan lulus pada mesin ini.

## Increment 12: builder Add Handler API (parsial)

AddInbound/AddOutbound kini memanggil builder protobuf dan manager instance.
Receiver/Sender/Stream settings serta konfigurasi HTTP, SOCKS dan freedom
menggunakan message hasil generator dari schema baseline. SSH memakai message
extension sendiri. Multi-port listener memulai proxy satu kali dan mengikat
semua worker; remove menunggu task listener berhenti. Unsupported settings
menghasilkan error eksplisit.

Tes Commander saat ini 12 lulus/1 ignored, termasuk Add HTTP inbound dan
freedom outbound, list, remove serta error config. Tes port telah diperbaiki
agar melepas reservasi sebelum Add. Klien Go list/remove kini mengharapkan
Unknown untuk AddInbound tanpa config. Interop Add yang merelay trafik nyata,
builder untuk semua protokol/transport, layout generator `core/wire`, metadata
lengkap dan lifecycle seluruh protokol masih pekerjaan terbuka. Increment ini
belum membuktikan parity Add API penuh.

## Increment 13: codec AEAD Shadowsocks biasa

Koreksi scope dari pengguna memasukkan Shadowsocks biasa ke target; hanya
Shadowsocks 2022 yang dikecualikan. `config.rs`, `config.pb.rs`, `protocol.rs`,
`client.rs`, `server.rs`, `config_test.rs`, dan `protocol_test.rs` dibandingkan
dengan file Go berpadanan di `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Codec sekarang memakai password MD5/EVP, HKDF-SHA1, salt, nonce little-endian,
dan AEAD length/payload chunk seperti baseline. Empat cipher AEAD didukung,
termasuk XChaCha20-Poly1305. Stream menyimpan state parsial di objek, tanpa task
relay lepas, agar pembatalan/read Pending mempertahankan batas frame dan drop
melepaskan carrier. Framing alamat menerima low nibble ATYP seperti upstream.
Client/server TCP langsung memakai codec tersebut; packet connector outbound
memakai framing UDP terenkripsi dan melaporkan kegagalan autentikasi respons.

Fixture deterministik di `proxy/shadowsocks/testdata/` dihasilkan oleh codec
Go upstream. Skenario dasar dipetakan ke TestTCPRequest,
TestUDPEncodingDecoding, TestUDPDecodingWithPayloadTooShort, TestUDPReaderWriter,
dan TestAEADCipherUDP. Tes tambahan mencakup frame rusak/terpotong, datagram
kosong, ketiga tipe alamat, stream terfragmentasi, transfer besar dan half-close.
Peer Go menguji jaringan TCP dalam kedua arah dan UDP outbound; cara menjalankan
tercantum pada README testdata.

Root JSON builder masih menolak Shadowsocks biasa. Penyelesaian schema config
JSON, UDP inbound listener/routing, user registry/mutation, anti-probing drain,
policy dan seluruh skenario upstream tetap diperlukan. Codec dan test ini
adalah kemajuan implementasi, belum dukungan penuh atau parity 1:1 Shadowsocks.
Klaim hitungan file/"100% selesai" di SYSTEM_STATUS telah ditarik; empat baseline
wajib dan scope struktur/flow/test kini tercatat di dokumen referensi.

Validasi increment 13: `cargo check --locked --all-targets` lulus; delapan tes
Shadowsocks termasuk opt-in peer Go lulus (7 unit/fixture + 1 test yang
menjalankan 12 kombinasi peer untuk empat cipher). Lima test codec Go upstream
yang disebut di atas juga dijalankan dan lulus. Commander 12 lulus/1 ignored
pada run default; batas test Add API tetap seperti dicatat pada increment 12.


## Increment 14: JSON/protobuf runtime dan registry Shadowsocks

Builder `infra/conf/shadowsocks.rs` kini menghasilkan protobuf upstream untuk
empat cipher AEAD dan dipakai oleh root JSON builder. Pengecualian hanya untuk
method Shadowsocks 2022. Presence `clients`/`users`, prioritas address flat atas
servers, network enum, validasi password/port/cipher dan null scalar dibandingkan
dengan Go. Builder Add Handler API menerima ServerConfig/ClientConfig Shadowsocks
dan mempertahankan settings untuk list. TCP inbound multi-port tetap memakai
worker/lifecycle instance; UDP inbound belum tersedia dan ditolak eksplisit.

Validator memilih akun secara berurutan dari probe AEAD, mempertahankan duplikat,
menjalankan swap-remove pada penghapusan email, dan meniru pencocokan Unicode Go.
Session menerima email dan level akun yang benar. Perubahan registry memengaruhi
handshake baru; stream yang sudah diterima mempertahankan akun dan cipher semula.
Mutasi ini baru tersedia di registry server, belum melalui Alter/User RPC.

Bukti: 35 fixture JSON builder dibandingkan dengan protobuf/error Go; 25 aksi
Validator dibandingkan dengan snapshot Go, keduanya pada baseline `4d0bfb4d`.
Peer independen empat cipher memakai client hasil root config dan server multi-user,
serta menguji TCP kedua arah dan UDP outbound. Tes service Add protobuf merelay TCP
nyata melalui Shadowsocks inbound, dispatcher dan freedom, lalu remove menutup port.
Tes tersebut belum membuktikan Add dengan client gRPC Go resmi.

Validasi: 50 tes `infra::conf::` lulus, 27 tes filter `shadowsocks` termasuk peer
Go opt-in lulus, dan tes mutasi akun/stream tambahan lulus. Filter tersebut juga
memuat tes historis fitur yang dikecualikan; hasilnya bukan dukungan runtime fitur
tersebut. `cargo check --locked --all-targets` lulus sebelum increment dispatcher
berikutnya. Gap tetap mencakup UDP inbound, anti-probing drain, policy, transport,
seluruh skenario upstream serta struktur file dan flow core keseluruhan.


## Increment 15: pemilihan default outbound dari manager runtime

`app/dispatcher/default.rs` kini mengikuti urutan `routedDispatch` pada baseline
`app/dispatcher/default.go`: forced tag non-kosong, rule router, kemudian default
handler manager saat ini. Tag eksplisit yang hilang tetap terminal dan tidak
jatuh ke default. Forced tag dikonsumsi sebelum handler dipanggil. TCP dan packet
UDP memakai pemilihan yang sama; default tanpa tag dapat dipakai tanpa lookup
GetHandler(""). Root config tidak lagi menyimpan tag outbound awal sebagai
fallback router, sehingga remove/Add API dapat mengganti default secara nyata.

Tes mencakup matriks forced/rule/default untuk TCP dan UDP, tag hilang, forced
tag kosong, default tanpa tag, relay TCP/UDP nyata lewat default hasil Add API,
remove tanpa promosi handler berikutnya, stream aktif yang tetap hidup serta
Add pengganti. Regresi instance dengan default awal dari JSON membedakan rule
match yang tag-nya hilang dari rule miss yang memakai pengganti. Pemilihan
router/balancer, seluruh lifecycle manager dan struktur file masih memerlukan
audit lanjutan; increment ini bukan parity dispatcher penuh.


Validasi increment 15: dispatcher 13, core xray 9, proxyman 30, config 50 dan
filter Shadowsocks 28 tes lulus (termasuk peer Go opt-in). Kelompok tersebut
saling tumpang tindih dan tidak dijumlahkan sebagai jumlah tes unik. DNS masih
memiliki snapshot router/outbound terpisah; default DNS snapshot dipertahankan
agar perubahan dispatcher ini tidak mengalihkan query DNS ke koneksi langsung.
Menghubungkan DNS ke manager runtime yang sama tetap gap parity.

Pemeriksaan lanjutan setelah penyesuaian snapshot DNS: core 9, DNS 24,
config 50, dan service command 3 tes lulus. `cargo check --locked --all-targets`
dan `git diff --check` lulus. Inventaris historis CONVERTED_VERIFIED kini juga
menarik klaim semua file selesai; daftar tersebut belum menjadi audit parity.


## Increment 16: DNS remote melalui dispatcher instance

Baseline flow: `app/dns/nameserver_tcp.go`, `nameserver_udp.go`,
`nameserver_doh.go`, `dnscommon.go`, `app/router/router.go` dan
`common/net/cnc/connection.go` pada commit `4d0bfb4d`.

DNS TCP dan DoH remote kini memperoleh connection adapter dari link dispatcher;
UDP remote memperoleh packet connector dispatcher. Routing memakai manager
outbound instance yang sama, termasuk Add/Remove/default tanpa snapshot terpisah.
Tag seperti direct/freedom/block tidak lagi dianggap sebagai nama protokol atau
alasan melewati handler. Rule eksplisit dengan tag hilang dan dispatcher yang
belum dipasang/sudah hilang menghasilkan error, bukan dial langsung. Mode +local
mempertahankan dial sistem dan tidak menambah statistik outbound remote.

Link adapter mempertahankan half-close dan membatalkan relay saat connection
dilepas. Context DNS TCP mengisi protocol dns, DoH mengisi https; keduanya
mengaktifkan SkipDNSResolve, yang kini dihormati kedua interface router.
Koneksi HTTP/2 DNS dibatalkan saat shutdown instance agar relay tidak menahan
instance. DNS client juga terdaftar sebagai feature instance. Bootstrap dialer
hanya memakai nameserver local/hosts/cache agar DNS remote tidak meresolusi
hostname outbound-nya sendiri lewat jalur yang sama.

Tes runtime dan peer Go independen ada di `app/dns/dns_test.rs` dan
`testing/interop/dns/`. Peer menggunakan miekg/dns serta net/http, dengan jawaban
A/AAAA/ECS dari staticHandler test upstream; peer bukan client DNS Xray-core.
Matriks 36 lookup memeriksa TCP/UDP/DoH HTTP2, remote/+local, ECS dan opsi family,
TTL, metadata, statistik serta pelepasan dispatcher. Tes lain memeriksa default
runtime yang berubah, tag hilang, fragmentasi TCP dan lifecycle adapter.

Ini belum parity DNS penuh. TLS DoH masih memakai mode insecure lama dan belum
meniru verifikasi sertifikat serta fingerprint uTLS Go; fixture self-signed tidak
membuktikan autentikasi TLS. Request ID/multiplexing UDP, retry truncation,
deadline/context caller, seluruh cache/policy/schema dan seluruh test upstream
masih terbuka. Nama domain untuk endpoint TCP/UDP juga belum tersedia. Adapter
byte-stream UDP lama dihapus; protokol yang belum memiliki packet connector
menghasilkan Unsupported sampai implementasi paketnya tersedia.


Tanpa tag eksplisit, DNS client kini membentuk `xray.system.<UUID>` seperti
`app/dns/config.go`; tag per-server non-kosong menimpa tag root, sedangkan tag
kosong memakai default. `is_own_link` mengenali tag efektif tersebut. Fixture
manual UDPGW/TUN/SOCKS disesuaikan untuk memasang default dispatcher secara
langsung setelah fallback router dipindah ke manager; tes tidak mengandalkan
fallback terselubung dalam router.

Validasi awal increment: DNS 28 termasuk peer Go opt-in, router 33, dispatcher
14, core 9, config 50 dan adapter common/net 3 tes lulus. Regresi lanjutan SSH
18 lulus/1 ignored, UDPGW 12, SOCKS 5, dan TUN UDP 3 lulus. Satu kegagalan fixture
UDPGW ditemukan lalu diperbaiki (default dispatcher belum dipasang); tidak
mengubah timeout untuk meluluskan tes. Tiga tes upstream Go `TestUDPServer`,
`TestUDPServerSubnet`, `TestUDPServerIPv6` dijalankan dan lulus. Pemeriksaan
`cargo check --locked --all-targets` dan `git diff --check` lulus sebelum
penyesuaian tag DNS terakhir; hasil akhir dicatat setelah regresi tag selesai.


Regresi akhir setelah perubahan tag: peer Go DNS beserta 28 tes DNS yang sudah
ada lulus, tes override/default tag tambahan lulus, config 50 dan core 9 lulus.
`cargo check --locked --all-targets` dan `git diff --check` kembali lulus.
Checkout baseline `/root/Xray-core` tetap bersih. Goal keseluruhan belum selesai.


## Increment 17: dnscommon, multiplexing UDP dan deadline query

Sumber: `/root/Xray-core/app/dns/dnscommon.go`, `dnscommon_test.go`,
`nameserver_udp.go`, `nameserver_tcp.go`, `nameserver_doh.go` serta
`transport/internet/udp/dispatcher.go` pada commit `4d0bfb4d`. Parser Rust kini
berada di file padanan `dnscommon.rs`; implementasi TCP/UDP/local/fake DNS yang
terduplikasi di `nameserver.rs` diganti export ke file implementasinya masing-masing.

Parser mempertahankan hasil parsial saat answer berikutnya rusak seperti Go,
menolak question yang rusak, membaca compression pointer dengan batas yang sama,
memakai TTL minimum semua answer termasuk CNAME dan unknown type, serta TTL nol
menjadi satu detik. AAAA IPv4-mapped tidak dimasukkan. Header RCode/TC dan request
ID dipertahankan; error RCode dan empty response memiliki varian tersendiri di
boundary parser. Agregasi error root DNS belum seluruhnya mengikuti upstream.

Query memakai ID berurutan per nameserver. Pembentuk wire memvalidasi label/nama,
dan field EDNS/ECS/padding dibandingkan byte-per-byte dengan Go, termasuk payload
1350, extended RCode dan DO bit baseline. Helper Vec lama dipertahankan sebagai
adapter; runtime TCP/UDP/DoH memakai builder yang mengembalikan error.

UDP sekarang memakai satu accepted ray untuk query serentak, registry request
ID, pengabaian response malformed/ID asing, dan retry TC satu kali dengan EDNS
serta ID baru bila request awal tidak memiliki additional section. Request
kedaluwarsa delapan detik dibersihkan periodik tiap menit, termasuk setelah ray
berhenti. Ray idle ditutup satu menit setelah input terakhir, lalu query berikut
memeriksa manager runtime. Remove outbound tidak memutus accepted ray; tes
increment 16 disesuaikan dengan perilaku baseline ini. Shutdown membangunkan
query tertunda dan melepaskan socket. A/AAAA berjalan bersamaan dengan satu
deadline nameserver pada TCP/UDP/DoH, bukan timeout baru tiap tahap read.

Bukti diferensial: 95 kasus parser dan 144 konfigurasi query/EDNS dari fungsi Go
private yang sebenarnya. Generator memakai `go test -overlay` dari file xray-rs,
tanpa menulis checkout baseline. Tes Go tambahan memakai ClassicNameServer asli
untuk ID asing, TC, retry dan ECS. Perintah reproduksi ada di README
`testing/interop/dns/` dan script `generate.py --check`.

Tes Rust mencakup 32 query yang menerima reply berurutan terbalik pada satu
socket, malformed/unknown ID, TC dengan/tanpa ECS, retry sekali, deadline, shutdown,
cleanup request, dan perubahan manager sesudah idle ray. Tes waktu memakai Tokio
test-util sebagai dev dependency. Peer TCP/UDP/HTTP2 Go pada increment 16 tetap
lulus. Validasi: DNS 37 termasuk peer opt-in, SSH 18/1 ignored, UDPGW 12, proxy
DNS 2, UOT/DoH 4, config 50, core 9 lulus; `cargo check --locked --all-targets`,
`git diff --check` dan generator `--check` lulus. Lima tes Go (tiga upstream serta
dua overlay) lulus dan fixture regenerasi identik. Checkout baseline tetap bersih.

Gap DNS masih mencakup cache/serve-stale/singleflight, context/deadline caller,
merge error/family seperti `nameserver_cached.go`, TLS/uTLS DoH, URL endpoint
domain, schema config lengkap serta seluruh skenario upstream. Increment ini
belum membuktikan parity DNS, struktur repository atau keseluruhan core 1:1.


## Increment 18: cache DNS per nameserver, merge record, dan singleflight

Sumber: `/root/Xray-core/app/dns/nameserver_cached.go`, `cache_controller.go`,
`dnscommon.go`, `features/dns/client.go`, dan `common/signal/pubsub/pubsub.go`
pada commit `4d0bfb4d`. Empat baseline dan pengecualian tetap mengikuti
[REFERENCE_BASELINES.md](REFERENCE_BASELINES.md).

Cache global yang menyimpan hasil filter akhir diganti cache milik nameserver.
Record A dan AAAA disimpan sendiri, termasuk jawaban negatif/RCode; TCP, UDP,
dan DoH mempertahankan record mentah sebelum konversi ke alamat/error. TTL
mengikuti usia record dan merge upstream, termasuk cap 300 untuk query dual,
error keluarga hilang, min TTL, serta collapse dua error yang sama. Prefix error
paket dan pembacaan RCode dibandingkan langsung dengan Go.

`disableCache`, `serveStale`, dan `serveExpiredTTL` root/per-server diteruskan
ke cache runtime. Serve-stale mengembalikan TTL satu, memulai refresh delapan
detik, dan memakai batas stale strict seperti Go. Singleflight memakai FQDN
case-sensitive dan flag keluarga, termasuk saat cache dinonaktifkan. Subscriber
terdaftar sebelum query dikirim; respons mempublikasikan record keluarga sendiri
dan counterpart cached yang masih valid. Query gabungan dapat selesai tanpa
menunggu respons counterpart baru yang lambat. Shutdown membangunkan waiter.

Pubsub umum kini mendukung payload bertipe dan buffer terpisah per subscriber.
Kapasitas default 16 dan drop pesan masuk ketika penuh mengikuti baseline,
termasuk close yang menghentikan publikasi baru dan cleanup tiap 30 detik.
Cache membersihkan record per keluarga tiap 300 detik; serve-stale tanpa batas
menahan record dan tidak memulai periodic cleanup. Task tidak mempertahankan
controller yang sudah dilepas. API cache lama masih menjadi adapter untuk
consumer di luar nameserver, bukan jalur DNS runtime kedua.

Fixture `testing/interop/dns/testdata/xray_merge.json` berisi 512 hasil fungsi
Go `merge` asli; tes Rust memeriksa urutan IP, TTL signed, string error penuh,
dan RCode. Overlay Go juga mengeksekusi flow cache positif/negatif, stale pull,
publikasi counterpart, dan cleanup keluarga. Tes runtime mencakup 32 waiter,
cache disabled, pembatalan satu waiter, shutdown, TTL menurun, batas stale,
cache nameserver terpisah, dan nama case-sensitive. Tes UDP loopback melalui
JSON/Instance memeriksa override disableCache dan urutan preferred/fallback
setelah expectIPs menyaring jawaban.

Validasi: DNS 47 termasuk peer Go opt-in, pubsub 3, SSH 18/1 ignored,
UDPGW 12, proxy DNS 2, UOT/DoH 4, config 50, core 19 dan dispatcher 14 lulus.
`cargo check --locked --all-targets`, `git diff --check`, generator `--check`
dan tes pubsub Go upstream lulus; checkout baseline tetap bersih.
Gap masih mencakup propagasi
context/deadline caller, respons UDP terlambat setelah waiter timeout, migrasi
map/high-watermark cache, seluruh race cancellation, agregasi error root DNS,
TLS/uTLS DoH, endpoint domain dan schema config lengkap. Ini belum membuktikan
parity DNS atau struktur/flow/test seluruh repository 1:1.


## Increment 19: audit file baseline dan schema protobuf kanonik

`testing/parity/structure.py` menginventaris seluruh file tracked baseline Go,
commit `4d0bfb4d`, dengan hash SHA-256 dan padanan path yang sama di Rust.
Hanya enam direktori fitur pengecualian yang dikeluarkan (98 file); file campuran
seperti konfigurasi Shadowsocks tetap wajib. Semua platform/build tag masuk
hitungan. Ekstensi `.go` menjadi `.rs`, dan manifest Go dipetakan eksplisit ke
Cargo; alias nama lain tidak disimpulkan otomatis. Hasil per file ada pada
[PARITY_STRUCTURE.json](PARITY_STRUCTURE.json), ringkasan pada
[PARITY_STRUCTURE.md](PARITY_STRUCTURE.md).

Audit awal menemukan 135 file sumber, 109 file test, 10 file generated, 72 schema
protobuf dan 27 file lain belum memiliki padanan path. Keberadaan file bukan
bukti implementasi, modul yang dimuat compiler, atau kesetaraan skenario test.
Tool tidak membuat stub untuk mengisi kekosongan. `--check` memeriksa kesegaran
artefak saja; `--require-all-paths` sengaja gagal selama masih ada padanan wajib
yang hilang. Gate ini tidak membuktikan flow/wire/runtime meskipun kelak lulus.

72 schema `.proto` yang hilang kini disalin dari baseline pada path kanonik;
dua schema lama disamakan kembali termasuk komentar dan language options.
77 schema dalam lingkup beserta seluruh imports kini identik SHA-256 dan
menghasilkan descriptor set identik lewat `protoc`. Source license baseline
dipertahankan di `LICENSE-XRAY-CORE`; rincian reproduksi ada pada
`testing/parity/README.md`. Perubahan schema tidak mengaktifkan runtime baru.
Rust `.pb.rs` handwritten tetap harus dicocokkan ke field/tag/service kanonik;
contoh gap nyata adalah `app/dns/config.pb.rs` yang masih berupa vector nameserver
minimal. Penambahan schema tidak menutup gap itu.

Validasi: generator inventory, `--check --verify-schemas`, dan pemeriksaan
`git diff --check` lulus. Gate kelengkapan path masih gagal sesuai keadaan nyata:
281 padanan wajib belum ada (135 source, 109 test, 10 generated, 27 lainnya).
Seluruh skenario 1:1, kesamaan struktur penuh dan parity keseluruhan belum tercapai.


## Increment 20: lookup DNS serial, kebijakan IP dan penyebab error

Sumber: `/root/Xray-core/app/dns/dns.go` (`LookupIP`, `sortClients`,
`serialQuery`, `mergeQueryErrors`), `nameserver.go` (`Client.QueryIP` dan
`ResolveIpOptionOverride`), `dnscommon.go`, `config.go`, `infra/conf/dns.go`
dan `features/dns/client.go`, commit `4d0bfb4d`.

Lookup serial tidak lagi membuang semua error nameserver menjadi NotFound.
Error missing-record diabaikan saat mencari penyebab lain; empty response
homogen menjadi sentinel empty, RCode homogen dibungkus dengan penyebab tetap
utuh, dan error berbeda menjadi multi-error. Wrapper Rust mempertahankan
identitas saat di-clone, mengikuti salinan interface error Go. `RCodeFromError`
menelusuri penyebab wrapper, tetapi tidak menelusuri multi-error sebagaimana
baseline. Error empty domain, keluarga query kosong dan static host yang tidak
cocok kini memakai hasil/error DNS yang benar.

Pemilihan server memakai urutan rule domain (domain pencarian dibuat lowercase),
kemudian fallback, `skipFallback`, `disableFallbackIfMatch` dan `finalQuery`.
Bila tidak ada kandidat, server pertama tetap dicoba seperti `sortClients` Go.
Local resolver mendapat prioritas domain lokal/dotless; rule root `home.arpa`
juga dicocokkan. Strategi root dan server beririsan, sehingga server tidak dapat
mengaktifkan keluarga yang dibatasi root. Builder menolak strategi root/server
yang berlawanan; alias IPv4/IPv6 tambahan dari parser Go juga diterima.

JSON `unexpectedIPs`, `actPrior`, `actUnprior` dan `finalQuery` kini terhubung ke
runtime. Urutan kebijakan: expected hard filter, unexpected hard filter,
expected soft preference, unexpected soft preference. Preferensi yang tidak
menyisakan alamat mempertahankan hasil sebelumnya. Cache-only helper memakai
kebijakan/strategi per-server dan override cache, bukan hasil cache global tanpa
filter. Ini belum menggantikan seluruh geodata matcher dengan implementasi Go.

Bukti: fixture fungsi Go asli `xray_resolution.json` berisi 585 agregasi error,
768 seleksi server, 2.800 kombinasi filter/family dan 21 konversi TTL signed.
Fixture diperiksa ulang melalui overlay tanpa menulis baseline. Go `DNS.New`
juga memverifikasi penolakan strategi root/server yang saling bertentangan.
Tes IP memakai precise address matching; GeoIP/heuristic bucket ordering belum
dibuktikan. TTL ekstrem mengikuti perilaku Go/amd64 yang diuji, termasuk
MinInt32 ketika konversi float berada di luar rentang; verifikasi lintas
arsitektur belum dilakukan.

Tes UDP loopback melalui JSON/Instance membuktikan urutan filter/preferensi,
RCode NXDOMAIN dari jalur error, penghentian finalQuery,
fallback sukses, dan penolakan strategi bertentangan. DNS 55 termasuk peer Go
TCP/UDP/HTTP2 lulus. Unit lookup juga membuktikan RCode tetap tersedia setelah
fallback missing-record. Regresi errors 5, features 7, config 50, core 19,
dispatcher 14, router 33, proxy DNS 2, SSH 18/1 ignored, UDPGW 12 dan UOT/DoH 4
lulus. `cargo check --locked --all-targets`, generator Go `--check`,
`git diff --check` dan kesegaran inventory lulus. Checkout baseline tetap bersih.

Gap DNS masih mencakup `UseSystem`, parallel query, script Lua, full geodata dan
host replacement, policy ID, context/deadline caller, respons terlambat, migrasi
cache, URL endpoint domain, TLS/uTLS DoH, protobuf config runtime lengkap dan
perilaku response/framing proxy DNS. Seluruh struktur, flow dan test baseline
masih belum 1:1; inventaris padanan path tetap menunjukkan 281 file belum ada.


## Increment 21: proxy DNS response, konektor UDP dan pipeline TCP

Sumber: `/root/Xray-core/proxy/dns/dns.go`, `dns_test.go`,
`common/protocol/dns/io.go`, `common/signal/timer.go` dan `common/task/periodic.go`
pada commit `4d0bfb4d`.

Outbound DNS kini memakai interface DNS client yang sama untuk A dan AAAA,
termasuk AAAA tanpa cache. Flag keluarga dan FakeEnable mengikuti handleIPQuery
Go. TTL resolver dipertahankan, termasuk nol; NXDOMAIN/RCode diteruskan lewat
penyebab error. Empty response menghasilkan jawaban sukses kosong; error lain
tanpa RCode dan tanpa alamat tidak lagi dipalsukan menjadi SERVFAIL. Default
non-IP query menghasilkan respons Return tanpa answer. Rule khusus belum dirakit.

Parser hanya membaca question pertama seperti parseQuery Go, sehingga kerusakan
section berikutnya tidak membatalkan question yang sudah valid. Respons menormalkan
flags dan class IN, mempertahankan nama/question pertama, memakai compression
pointer dan konversi IPv4-mapped seperti builder Go. Seluruh bit RCode di-OR
ke header mengikuti perilaku builder baseline yang diuji, termasuk nilai di atas
15; ini tidak dinormalisasi diam-diam. Respons di atas 8 KiB menutup sesi.

Konektor UDP sekarang memakai PacketConn dan mempertahankan batas datagram.
API stream UDP lama meminta caller memakai konektor paket. TCP memakai helper
padanan common/protocol/dns/io.go: maksimal 8 KiB, frame kosong tidak mengakhiri
reader, writer mengabaikan pesan kosong, serta EOF sebelum dan sesudah sebagian
body dibedakan. Query TCP berlangsung serentak dan respons ditulis satu per satu.
Reader tidak dibatalkan saat lookup lain selesai, sehingga prefix/body parsial
query berikutnya tidak hilang. Task dan konektor dibatalkan saat close/shutdown.

Own-link verifier tersedia lewat DNS client interface. Trafik upstream resolver
yang kembali ke outbound DNS dikenali lewat inbound tag dan diteruskan tanpa
parsing/hijack ulang. TCP melakukan dial saat frame non-kosong pertama diteruskan;
UDP memakai upstream socket dengan cancellation dan pemeriksaan idle. Ini
menghindari siklus resolver->ray->DNS handler->resolver pada ray UDP. Timer default
mengambil connectionIdle policy default (300 detik), dengan pemeriksaan aktivitas
periodik seperti ActivityTimer, bukan deadline baru pada setiap byte masuk.

Bukti diferensial: 54 kasus parser, 290 hasil handleIPQuery, 60 rejectNonIPQuery,
22 rangkaian frame dan satu sampel writer dari fungsi Go asli. Generator overlay
juga menjalankan dua tes tunnel UDP/TCP upstream. Tes runtime meliputi 32 query
pipeline, frame parsial/empty/oversize, silent drop, TTL nol, AAAA cold cache,
RCode, close/shutdown, own-link dan pelepasan root resolver. Peer Go independen
memakai miekg/dns untuk sepuluh query TCP/UDP melalui dispatcher Rust, dengan
remote DNS dan default outbound DNS sehingga jalur own-link ikut dieksekusi.
Adapter frontend dalam tes bukan bukti listener UDP production.

Proxy DNS 16 tes termasuk peer Go opt-in lulus. Regresi DNS 55 termasuk peer
Go, features 7, common protocol 15, errors 5, SSH 18/1 ignored, UDPGW 12,
UOT/DoH 4, dispatcher 14, config 50 dan core 19 lulus. `cargo check --locked
--all-targets`, generator Go `--check`, `git diff --check` dan kesegaran inventory
lulus. Dua tes tunnel Go upstream beserta overlay lulus; checkout baseline tetap
bersih. Perintah reproduksi dan sumber ada di
`testing/interop/dns-proxy/README.md`.

Gap berikutnya: settings outbound DNS masih diabaikan builder; rules dan aksi
Direct/Drop, rewrite/network conversion, legacy nonIPQuery/blockTypes,
userLevel/policy timeout konfigurasi, schema Rust protobuf, lazy UDP dial,
backpressure queue serta seluruh error/context/cancellation process belum
setara. Increment ini tidak membuktikan parity penuh proxy DNS, seluruh DNS,
struktur repository atau seluruh flow/test 1:1.

## Increment 22: settings, rules dan rewrite outbound DNS

Sumber: `/root/Xray-core/infra/conf/dns_proxy.go`, `infra/conf/common.go`,
`infra/conf/policy.go`, `proxy/dns/dns.go`, `proxy/dns/config.proto`,
`common/geodata/domain_matcher.go`, `strmatcher/matchergroup_ac_automation.go`
dan test terkait pada commit `4d0bfb4d`.

JSON builder sekarang memakai settings DNS, termasuk rules berurutan, action
case-insensitive, qType angka/range, domain/custom prefix, rCode, rewrite fields,
prioritas alias address/port/network, dan penolakan campuran legacy/new.
nonIPQuery/blockTypes membentuk rules sama seperti buildLegacyDNSPolicy Go.
Config outbound DNS/RuleAction/DNSRuleConfig dan shared Endpoint dihasilkan oleh
prost-build dari schema baseline; generator kecil dapat dijalankan dengan
`testing/parity/protobuf/Cargo.toml -- --check`.

Handler memilih rule pertama yang cocok dengan qType dan domain. Domain query
lowercase dan dihapus satu trailing dot. Default A/AAAA adalah Hijack dan jenis
lain Return NOERROR. Drop tidak menjawab, Return memakai rCode, Hijack hanya
lookup IP untuk A/AAAA dan memakai reject untuk non-IP. Direct meneruskan wire
asli, termasuk class, flags dan bytes tambahan, tanpa membangun ulang query.
Port AC MatchAny substring mempertahankan kelas byte LDH yang dipakai baseline
Linux; pencarian string biasa terbukti memberi hasil berbeda untuk byte non-LDH.
Ini baru jalur substring MatchAny, bukan seluruh matcher group API upstream.

Satu upstream per accepted flow dibuat saat Direct/own-link pertama menulis.
Response reader menunggu dial, dan close/error dikirim setelah respons yang sudah
antre agar frame terakhir tidak hilang. Source TCP/UDP independen dari network
tujuan; rewrite dapat mengubah keduanya. TCP destination memakai framing DNS
baseline. Own-link melewati rules, tetap memakai rewrite, dan forwarding TCP/UDP
menghindari retain siklik resolver. Cancellation/shutdown dan idle periodik tetap
aktif. Ini masih memakai freedom connector sebagai dialer langsung; seluruh
konteks/stat/dialer upstream belum dipetakan.

Root config sekarang membangun policy manager, mendaftarkannya sebagai feature,
dan memasangnya ke dispatcher. DNS userLevel memilih connIdle dari manager itu.
Policy JSON memakai nama camelCase upstream, mendukung null level, zero override,
stat flags dan bufferSize KiB dengan wrapping int32 seperti Go. App/policy .pb.rs
masih handwritten; jalur ini tidak membuktikan seluruh policy schema/runtime.

Bukti diferensial baru: 84 konfigurasi dari Build Go (wire protobuf sukses
byte-identik; penolakan diverifikasi tanpa mengklaim error text identik), serta
46 konfigurasi Handler.Init dengan 3.375 hasil applyRules. Generator overlay juga
menjalankan TestDnsProxyConfig*, TestDNSRules, kedua tunnel dasar dan
TestUDP2TCPDNSTunnel asli. Error path sementara dinormalisasi dalam fixture.
Nilai numeric qType UINT32_MAX tidak dijalankan karena inclusive loop uint32
baseline wrap pada endpoint itu. Fixture tidak mengklaim cakupan semua input.

Tes runtime baru menjalankan empat pasangan TCP/UDP source/destination,
rewrite alamat/port, malformed/drop/return/hijack, non-IP hijack, satu koneksi
untuk dua Direct query dan respons terbalik, serta wire opaque. Tes root JSON
membuktikan settings aktif dan userLevel 7 memilih connIdle 2 detik. Rincian
perintah dan hasil verifikasi ada di testing/interop/dns-proxy/README.md.

Verifikasi increment ini: proxy DNS 19 (termasuk peer Go), infra/conf 52,
app DNS 55 (termasuk peer Go TCP/UDP/HTTP2), core 19, dispatcher 14, router 33,
app policy 2, features 7, common protocol 15, errors 5, SSH 18/1 ignored dan
UDPGW 12 lulus. `cargo check --all-targets --locked`, dua generator DNS
`--check`, generator protobuf `--check`, descriptor comparison 77 schema dan
`git diff --check` lulus. Baseline checkout tetap bersih. Audit struktur kini
menemukan 280 path wajib belum ada (134 sumber, 109 test, 10 generated, 27 lain);
penambahan AC MatchAny tidak membuktikan seluruh common/geodata sudah selesai.

Gap tetap: unbounded response queue/backpressure, Unix network destination,
error wrapping dan caller context/deadline secara penuh, full geodata registry,
streaming loader dan matcher antarplatform, serta perbedaan regex engine Rust
vs Go RE2. GeoSite sekarang memuat seluruh file protobuf dan memeriksa kode saat
Build/Init; belum mengikuti streaming loader atau seluruh perilaku malformed
asset Go. Inventory path tetap bukan bukti implementasi/test/flow 1:1.

Catatan arah TUN setelah pertanyaan user: tun-rs direkomendasikan sebagai backend
device potensial karena dukungan async dan offload; stack TCP/IP tetap harus
mengikuti stack.go/tcp_lightweight.go baseline untuk target 1:1. smoltcp berada di
lapisan stack, bukan pengganti device backend. Belum ada migrasi dependency TUN;
keputusan penerapan dan benchmark/platform verification merupakan pekerjaan
terpisah dari increment DNS ini.

## Increment 23: pipe admission, lifecycle dan backpressure respons DNS

Sumber: `/root/Xray-core/transport/pipe/{impl,pipe,reader,writer,pipe_test}.go`,
`common/signal/notifier.go`, `common/protocol/dns/io.go` dan `proxy/dns/dns.go`
pada commit `4d0bfb4d`.

Pipe kini memeriksa queued bytes sebelum penambahan dengan kondisi `> limit`
seperti Go: limit nol menerima satu write dan equality menerima satu write lagi.
DiscardOverflow berlaku setelah ambang sudah dilewati, bukan berdasarkan ukuran
write berikutnya. Read mengambil seluruh MultiBuffer dan membangunkan writer.
Close mempertahankan data, interrupt membuang data, dan interrupt setelah close
yang sudah kosong tetap menghasilkan EOF. Notifikasi berpermit dan close token
persisten menggantikan wakeup sesaat yang bisa hilang pada race check/wait.

ReturnAnError menjadi slot berkapasitas satu: injector kedua menunggu, Recover
membebaskan slot, data antrean dibaca lebih dulu, dan TimeoutReader tidak mengambil
error dari slot itu, sesuai select loop Go. Reader/writer yang diblokir bangun
ketika pipe ditutup atau di-interrupt. Rust async cancellation tetap perlu audit
lebih luas dibanding lifecycle goroutine Go.

Antrean respons DNS tanpa batas diganti shared pipe ini. TCP prefix dan body
dimasukkan atomik; UDP menyimpan batas datagram dan cache per-buffer setelah
batch dibaca. Return menunggu kapasitas, sementara Hijack task dapat menunggu
serentak seperti goroutine baseline. Close/shutdown menginterupsi antrean dan
melepas producer yang tertahan. Limit mengikuti buffer policy pada konteks link
masuk, bukan userLevel outbound DNS; userLevel tetap mengatur connIdle.

Generator overlay menjalankan test pipe asli dan 1.760 script (5.320 operasi)
dari metode Go sebenarnya. Rust membandingkan admission, data, pending bytes,
state, EOF/closed, limit -1/0/1/4, kedua discard mode, empty/equality/overshoot,
close/interrupt berulang. Poll nonblocking fixture dibebaskan dari cooperative
budget Tokio agar scheduler yield tidak disangka backpressure. Test Go/Rust
juga memeriksa bounded error slot, data-before-error dan timeout/recover.
Liveness Rust mencakup delapan producer dengan 1.024 write, 64 blocked writer,
32 reader dan pembatalan reader. Test DNS membuktikan Return limit nol, batch
UDP dan shutdown melepas 32 Hijack writer. Perintah ada di
`testing/interop/pipe/README.md`.

Verifikasi akhir: pipe 11, proxy DNS 22 dan app DNS 55 (keduanya termasuk peer
Go), core 19, dispatcher 14, infra/conf 52, router 33, UDP transport 8,
singbridge 8, features 7 dan common protocol 15 lulus. SSH 18 dan commander 12
lulus dengan masing-masing satu tes opt-in tetap ignored; UDPGW 12 lulus.
Total 286 tes terpilih lulus, dua opt-in dilewati. `cargo check --all-targets
--locked`, generator pipe/DNS/config `--check`, perbandingan descriptor 77 schema,
inventory freshness dan `git diff --check` lulus. Checkout baseline tetap bersih.
Ini bukan hasil menjalankan seluruh 877 tes library sekaligus.

Gap tersisa: adapter TCP masih menambahkan tahap duplex Tokio 8 KiB; propagasi
buffer policy dari seluruh inbound serta default buffer per arsitektur/env belum
1:1. Error text, pemakaian interface pipe pada semua transport, semua interleaving,
context/deadline caller dan process cancellation belum terbukti setara. Queue
berbatas byte bukan batas total memori: producer/goroutine yang tertahan masih
memegang buffer sendiri. Keberadaan file dan test ini bukan klaim parity penuh.

## Increment 24: CNC pipe adapter dan TCP DNS tanpa duplex tambahan

Sumber: `/root/Xray-core/common/net/cnc/connection.go`, `common/buf/reader.go`,
`common/buf/multi_buffer.go`, `transport/pipe` dan `proxy/dns/dns.go`, commit
`4d0bfb4d`.

PipeStream di common/net/cnc/connection.rs membaca langsung dari shared pipe ke
cache MultiBuffer seperti BufferedReader Go. Write menambahkan seluruh input
sebagai buffer 8 KiB secara atomik melalui admission pipe; tidak ada staging
byte-stream tambahan. Pending write hanya menyimpan future untuk kapasitas,
bukan payload caller, sehingga pembatalan write tidak mengirim payload lama
pada write berikutnya. Flush tidak mengirim input yang belum diterima.

Explicit close menginterupsi reader dan menutup writer. Cache reader yang sudah
diambil tetap dapat dibaca setelah close, mengikuti BufferedReader CNC baseline.
Tokio shutdown menutup writer saja; ini extension API Rust dan bukan klaim Go
CloseWrite. Drop menjadwalkan cleanup saat runtime Tokio masih tersedia; di luar
runtime cleanup masih gap. Pipe memakai Arc<Mutex> untuk admission guard yang
dimiliki future, tetap dengan pemeriksaan state/limit sama seperti increment 23.

Konektor OutboundHandler TCP DNS sekarang memakai dua pipe request/response,
CNC adapter dan loop request langsung. Normal completion menutup output dengan
EOF setelah drain; error framing menginterupsi output (BrokenPipe), sesuai
app/proxyman/outbound/handler.go. Respons Return/Hijack/Direct masuk ke
pipe output tanpa duplex 8 KiB ataupun forwarder batch tambahan. Test limit nol
mengirim dua Return dan satu A dalam satu write, membuktikan A belum di-lookup
sebelum respons pertama dibaca. Public process(stream) masih memakai adapter
stream terpisah; dispatcher dispatch_link belum diubah oleh increment ini.

Overlay Go read-only menghasilkan 36 script CNC real (payload sampai 16.385
byte, sequence read parsial dan close). Rust membandingkan bytes, ukuran antrean,
EOF/closed dan cache setelah close. Test Rust tambahan memeriksa pembatalan
read/write, flush, write atomik 32.769 byte, segmentation, half-close dan Drop.
Perintah reproduksi: `testing/interop/cnc/README.md`.

Verifikasi akhir: CNC 5, proxy DNS 23 (peer Go), pipe 11, app DNS 55 (peer Go),
core 19, dispatcher 14, config 52, SSH 18/1 ignored, UDPGW 12, singbridge 8 dan
UDP transport 8 lulus. Total 225 tes terpilih lulus, satu opt-in dilewati; bukan
seluruh 883 tes library. `cargo check --all-targets --locked`, generator CNC,
pipe dan kedua generator proxy DNS `--check`, descriptor comparison 77 schema,
inventory freshness dan `git diff --check` lulus. Baseline checkout tetap bersih.

Gap tersisa: opsi address/deadline dan interface CNC Go secara penuh, Drop tanpa
runtime Tokio, propagasi semua inbound/default buffer environment/arsitektur,
full context/error dan supervisi terminasi response upstream. Belum ada klaim
bahwa seluruh CNC atau proxy DNS sudah 1:1; audit path juga tetap terpisah dari
bukti implementasi.

## Increment 25: supervisi terminasi upstream TCP DNS

Sumber: `/root/Xray-core/proxy/dns/dns.go` (`Process`, `outboundConn`),
`common/task/task.go`, `common/signal/timer.go` dan
`app/proxyman/outbound/handler.go`, commit `4d0bfb4d`.

Loop respons upstream kini melaporkan terminasi ke supervisor proses TCP melalui
watch channel, terpisah dari data respons. EOF menghentikan request reader yang
masih menunggu, menutup output setelah data antrean habis, dan membatalkan lookup
Hijack yang tertahan. Error framing menginterupsi pipe output sebelum cleanup.
Tes sebelumnya menemukan race: injeksi error mentah ke pipe membangunkan client
sebelum supervisor menginterupsi output, menghasilkan ErrorKind::Other alih-alih
BrokenPipe. Pelaporan terpisah menutup race itu pada jalur konektor TCP.

`with_dialer` menerima konektor outbound bagi Direct/own-link; default tetap
Freedom. Ini juga memungkinkan tes menjalankan framing TCP produksi melalui
byte stream in-memory tanpa socket. Belum ada pemilihan dialer dari dispatcher
atau propagasi context/stat upstream penuh. Jalur packet dan public process
masih memakai pelaporan error melalui antrean respons masing-masing.

Dua tes Rust membuktikan respons terakhir sebelum EOF tetap terbaca, output error
framing rusak, terminasi tanpa close client, pembatalan lookup tertahan dan
pelepasan resolver. Overlay Go baru menjalankan Handler.Process/task/timer asli
dengan mock koneksi pada empat kasus: EOF, prefix parsial, body parsial dan
oversize. Input client tetap terbuka; proses harus selesai dan menutup upstream.
Go dapat memilih error context cancellation atau response error; ini belum bukti
kesamaan seluruh pemilihan error, scheduler interleaving atau lifecycle goroutine.

Verifikasi tanpa socket: proxy DNS 21, CNC 5 dan pipe 11 tes lulus; empat tes jaringan dikecualikan
secara eksplisit. Generator proxy DNS `--check --without-network` lulus, termasuk
empat kasus terminasi Go dan fixture lama (54 parser, 290 response, 60 reject,
22 frame). `cargo check --all-targets --locked`, rustfmt berkas yang diubah,
inventory freshness dan `git diff --check` lulus. Descriptor 77 schema identik;
masih ada 280 path wajib belum ada.
Socket loopback ditolak sandbox saat tes jaringan dijalankan pada revisi ini,
sehingga interop TCP/UDP penuh belum terverifikasi ulang. Baseline tetap bersih.
Lihat `testing/interop/dns-proxy/README.md` untuk reproduksi dan batas cakupan.

Gap berikutnya tetap meliputi konteks/deadline/error lengkap, supervisi lifecycle
packet tanpa menunggu recv caller, seluruh inbound buffer policy, CNC address/
deadline dan Drop tanpa runtime, serta semua fitur dan path baseline yang masih
terbuka. Increment ini tidak menutup goal parity 1:1 keseluruhan.

## Increment 26: Handler API user registry Shadowsocks biasa

Sumber: `/root/Xray-core/app/proxyman/command/command.go`,
`common/protocol/user.go`, `proxy/shadowsocks/{server,validator,config}.go`
pada commit `4d0bfb4d`. Seluruh baseline tetap baca-saja.

UserManager kini membawa User beserta typed account, bukan hanya email/level.
Handler mengekspos capability registry melalui wrapper listener, group, stored
protobuf dan sniffing, sehingga mutasi RPC menyentuh registry handshake yang sama.
AlterInbound mengenali AddUserOperation/RemoveUserOperation; GetInboundUsers dan
GetInboundUsersCount tersedia pada transport gRPC utama maupun alias v2ray.
Saat handler tidak menyediakan UserManager, operasi ditolak secara eksplisit.

Registry Shadowsocks mempertahankan urutan akun, email case folding Unicode,
duplikat, swap-remove dan canonical account conversion yang sudah dibandingkan
sebelumnya. Query email hilang menghasilkan satu User kosong pada wire, mengikuti
Go ToProtoUser(nil) dalam repeated field; bukan NotFound atau daftar kosong.
Count mengabaikan field email. ListInbounds mempertahankan creation settings;
GetInboundUsers membaca akun aktif. Menghapus akun memengaruhi handshake baru,
sedangkan stream yang sudah terautentikasi tetap memakai account semula.

Overlay baru memanggil handlerServer Go asli dan server/validator Shadowsocks,
menghasilkan 35 kasus RPC berurutan: sukses protobuf identik dan penolakan pada
input invalid. Error strings tidak diklaim identik. Client Go generated resmi
juga mengirim HTTP/2 gRPC melalui stdio ke fungsi serve Rust yang digunakan
listener production; tes tidak membutuhkan socket dan mencakup empat cipher,
Add/Get/Remove/count, canonical account, missing email, Unknown error status dan
alias service v2ray. Ini bukan bukti listener TCP atau deadline call.

Tes Rust melintasi wrapper JSON statis dan builder API dinamis (termasuk sniffing),
mutasi akun terhadap handshake nyata di byte stream, serta stream yang tetap
hidup setelah akun dihapus. Reproduksi ada di testing/interop/handler_api/README.md.

Gap tetap: user capability protokol lain (VLESS/VMess/Trojan), AlterOutbound,
full typed-message registry dan error wrapping, panic path akun terdaftar yang
salah tipe, context/deadline, semua race mutasi, serta UDP inbound dan policy
Shadowsocks. UserManager server convenience constructor non-protobuf belum
menjadi registry dinamis. Penambahan RPC ini tidak menyelesaikan seluruh API,
Shadowsocks, struktur atau goal parity 1:1.

## Increment 27: kontrak test gRPC, DNS packet, dan SlowDNS ingress

Test `grpc_rejects_invalid_wire_compression_oversize_and_unknown_methods`
sekarang mengharapkan status gRPC `UNKNOWN` untuk `AlterInbound` dengan pesan
kosong: method tersebut memang terdaftar, lalu runtime menolak operasi kosong.
Status `UNIMPLEMENTED` tetap untuk method yang tidak didukung. Test loopback DNS
UDP kini menggunakan `OutboundHandler::connect_packet`, sesuai kontrak datagram,
lalu memeriksa ID query, response flag dan alamat hasil hosts. Implementasi
produksi tidak berubah pada perbaikan test ini.

Kontrak ingress SlowDNS juga ditetapkan: satu listener/config mengikat stream
ke satu inbound protocol adapter. Dengan begitu decoder/autentikasi/routing
tetap dikerjakan handler protokol yang dipilih config tanpa sniffing atau framing
baru pada wire. Keputusan ini belum implementasi runtime.

Verifikasi penuh library: `cargo test --offline --lib --no-fail-fast` — 906
lulus, 7 diabaikan, 0 gagal. Ini bukan bukti interop tambahan atau penutupan gap
SlowDNS client/server runtime dan parity penuh.

## Increment 28: SlowDNS carrier bersama pada outbound

Carrier byte stream sekarang menjadi interface bersama di `transport/internet`.
Client DNS/KCP/Noise/smux mengimplementasikannya satu kali; SSH, SOCKS5, HTTP,
VMess, VLESS dan Trojan memakainya sebelum menjalankan handshake outbound
masing-masing. Pemilihan `network=slowdns` membutuhkan `slowdnsSettings` dan
`security=none`; kombinasi dengan TLS, REALITY, WS, HTTPUpgrade, gRPC, XHTTP,
finalmask atau HTTP Custom ditolak. Inbound SlowDNS belum tersedia; outbound
SlowDNS hanya diizinkan untuk enam protokol target.

Client saat ini hanya membuka resolver UDP. Bentuk resolver `tls://` dan
`https://` dapat diparse oleh schema, tetapi dial runtime gagal dengan
`io::ErrorKind::Unsupported`; percobaan QTYPE `auto` kini mengikuti urutan
referensi dan mencoba kandidat berikutnya setelah handshake gagal. Server ingress untuk
`xray-rs` juga belum tersedia, sehingga belum ada tes end-to-end terhadap
`rust_proxy` atau mt-box. Tes konfigurasi membuktikan keenam builder outbound
menerima dan merakit carrier bersama, bukan transfer data independen.

Verifikasi: `cargo check --all-targets --offline` dan tes konfigurasi SlowDNS
enam outbound lulus. Audit semua `Cargo.toml` proyek tidak menemukan dependency
yang menetapkan `features` tanpa `default-features = false`. Peringatan manifest
vendored `homepage` redundan dan profile subpackage tetap ada; ini tidak
mengubah konfigurasi fitur. Increment ini membuktikan jalur rakit, bukan parity
SlowDNS atau penutupan goal utama.


## Increment 29: interop UDP carrier Go dan pembatalan lifecycle

`testing/interop/slowdns/carrier_peer.go` memanggil exported `ListenSlowDNS`
langsung dari baseline tambahan `/root/proyek/Xray-core`, dengan handler echo.
DNS/KCP/Noise/smux tetap implementasi Go asli. Builder memakai `-mod=readonly`,
tanpa mengedit checkout referensi, serta mencatat hash sumber dan commit bila
metadata Git tersedia. Baseline lokal ini tidak mempunyai metadata Git;
identitas sumber dibuktikan hash, bukan commit yang dikarang.

Test opt-in client berhasil untuk seluruh 16 QTYPE, masing-masing tiga stream
smux bersamaan, 224 KiB per stream di setiap arah, dan pembandingan payload
utuh. Total 10,5 MiB per arah. Test juga memeriksa shutdown stream aktif dan
penolakan open baru. Reproduksi ada di `testing/interop/slowdns/README.md`.
Ini bukti wire carrier independen, belum handshake SSH/SOCKS5/HTTP/VMess/VLESS/
Trojan melalui carrier atau interop server rust_proxy/klien mt-box.

Polling diselaraskan dengan Go: awal 20 ms, maksimum 500 ms, multiplier 2,
reset setelah aktivitas. Keenam outbound meneruskan `close`/`shutdown` ke carrier.
Pembatalan client menghentikan handshake yang masih menunggu resolver serta
menutup smux dan task DNS sesi aktif. Watcher memakai weak reference dan token
lifetime agar sesi yang diganti tidak meninggalkan watcher menunggu selamanya.
Test lokal mengamati query DNS nyata sebelum shutdown dan membuktikan handshake
terputus dalam satu detik, bukan menunggu timeout 30 detik.

Test rust_proxy yang sebelumnya belum dapat dikompilasi diperbaiki import-nya;
stub helper lisensi dihapus. Test tersebut tetap opt-in, membutuhkan helper
produksi normal, dan belum diverifikasi. Tidak diklaim sebagai interop lulus.

Verifikasi: `cargo test --offline --lib --no-fail-fast`: 910 lulus, 9 ignored,
0 gagal; test Go carrier opt-in: lulus (19,11 detik); `cargo check --all-targets
--offline`: lulus; `git diff --check`: lulus. Audit manifest tidak menemukan
explicit `features` tanpa `default-features=false`, tetapi bukan bukti semua
fitur transitif telah minimal. Tidak ada dependensi baru pada increment ini.

Gap: ingress SlowDNS Rust, DoT/DoH, auto-QTYPE/resolver fallback di jaringan,
loss/reordering/recursive resolver, batas pending DNS query dan expiry ID,
serta interop keenam protokol terhadap baseline yang diwajibkan masih terbuka.
Goal parity 1:1 tetap belum selesai.

## Increment 30: listener SlowDNS generik dan interop client Go

`transport/internet/slowdns/server/` sekarang memiliki UDP admission, shared KCP
transport, bounded output routing, registry ClientID dan API `Listener::accept`.
Alur antrean, DNS response scheduling, MTU dari QTYPE pertama, expiry dan
retirement generation dibandingkan dengan `rust_proxy/src/slowdns/server/` dan
`transport/packet.rs`; hash sumber dicatat di
`testing/interop/slowdns/server_reference.json`. Mutex/HashMap menggantikan
DashMap sehingga tidak ada dependensi tambahan. Window server 1024 mengikuti
rust_proxy; session client tetap 4096 mengikuti client Xray tambahan.

Stream yang diterima membawa guard slot global/per-session, ClientID, dan IP
resolver untuk diagnostik. IP resolver tidak diklaim sebagai IP asli client.
Listener tidak membuka TCP ke backend SSH; caller menerima byte stream untuk
inbound adapter terpilih. Noise NK tetap wajib sebelum smux stream diterima.
Queue output memiliki byte budget lintas antrean dan batas paket per client;
queue input/response serta jumlah sesi/stream juga dibatasi. `close` membatalkan
workers, sesi dan listener KCP; Drop membatalkan lifetime listener.

Peer Go kini memiliki mode client yang memanggil `DialSlowDNS` asli. Test
`go_client_to_rust_listener_all_qtypes_and_teardown` lulus: semua 16 QTYPE,
masing-masing tiga sesi carrier independen dengan 224 KiB payload per arah
per sesi, pembandingan byte utuh, shutdown dan bind ulang port UDP. Waktu
33,46 detik. Ini melengkapi bukti arah client Rust -> listener Go dari increment
29, bukan pembuktian proxy protocol atau recursive DNS resolver.

Integrasi konfigurasi/dispatcher **belum dikerjakan**: konfigurasi inbound
`network=slowdns` tetap ditolak. API listener generik ini belum menjadikan
SSH/SOCKS5/HTTP/VMess/VLESS/Trojan ingress tersedia di executable. Skenario
shared-session inbound limits, reconnect/race, UDP limit selain 1232,
packet loss/reordering, DoT/DoH, fallback dan interop wajib terhadap mt-box dan
server rust_proxy masih harus diselesaikan. Goal 1:1 tetap belum tercapai.

Verifikasi increment 30: `cargo test --offline --lib --no-fail-fast` — 917
lulus, 10 ignored, 0 gagal. Termasuk budget output lintas antrean, FIFO/limit
per-client, lifecycle generation/expiry, wrong-key admission, dua stream
satu sesi, shutdown stream aktif dan pelepasan port. `cargo check --all-targets
--offline` lulus, `git diff --check` lulus. Regresi live client Rust -> listener
Go seluruh QTYPE juga lulus setelah penambahan server. Tidak ada dependency
baru; baseline tetap baca-saja.

## Increment 31: konfigurasi SlowDNS ingress dan dispatcher

`slowdnsSettings` kini membedakan arah: inbound memerlukan tepat satu
`privateKey`/`privateKeyFile`; outbound memerlukan `publicKey` dan resolver.
Field client pada inbound, field server pada outbound, key invalid, limit nol,
serta campuran transport/security ditolak. Inbound menerima `mtu` atau
`udpLimit` (tidak keduanya). Default limit mengikuti rust_proxy statis
64 sesi/256 stream/64 stream per sesi; default adaptif RAM Go belum disamakan.
`md/SLOWDNS.md` berisi contoh dan batas implementasi.

StreamInboundHandler menyimpan settings ingress; ListeningInbound memilih
listener UDP SlowDNS dan memanggil handler `serve_connection` normal pada
stream yang diterima. SSH/SOCKS5/HTTP/VMess/VLESS/Trojan memakai jalur tersebut.
Receiver mendapat alamat sumber unspecified, bukan IP resolver yang keliru
sebagai client. Accept loop memiliki JoinSet untuk relay, meneruskan cancel
ke listener, menghentikan relay dan menunggu pelepasan port pada async close.
Instance close sinkron memicu pembatalan; async manager close menunggu teardown.

Test lokal melalui JSON config berhasil untuk keenam protokol, dua koneksi
serentak dan payload 16.385 byte per arah. Routing wajib memilih freedom lewat
inboundTag karena default outbound adalah blackhole. Akun salah pada SSH,
VMess, VLESS dan Trojan tidak merelay payload; SOCKS/HTTP menggunakan noauth dan
bukan bukti autentikasi akun kedua protokol itu. Pengujian juga menemukan
UserConfig generic mewajibkan `id` pada akun Trojan berbasis password. ID kini
default kosong untuk schema bersama; parser UUID VMess/VLESS tetap menolak ID
kosong melalui `Uuid::from_str`.

Peer Go mempunyai mode proxy yang menjalankan core instance/JSON config asli
dan `core.Dial`, bukan encoder Rust. Test opt-in mencakup lima protokol Xray
(SSH tidak ada pada Go). VMess **gagal**: kode RequestHeader Rust masih menulis/
membaca UUID langsung dan body stream tidak menerapkan VMess AEAD upstream.
Lulusnya echo Rust-ke-Rust sebelumnya bukan kompatibilitas wire VMess. Kasus
Go tetap ada dan test matrix tetap gagal bila salah satu protokol gagal;
implementasi header/body/request-response VMess terhadap baseline utama menjadi
pekerjaan yang harus diselesaikan. Tidak mengubah test ke security palsu atau
mengabaikan VMess agar matriks terlihat lulus.

Verifikasi akhir increment 31: local six-protocol/config tests lulus;
`cargo test --offline --lib --no-fail-fast`: 919 lulus, 11 ignored, 0 gagal;
`cargo check --all-targets --offline` dan `git diff --check`: lulus. Test Go
proxy matrix **gagal** hanya VMess; SOCKS5/HTTP/VLESS/Trojan masing-masing
membuktikan 3 x 224 KiB per arah, routing inboundTag dan teardown. Log matriks
mencatat setiap protokol sebelum assertion akhir sehingga kegagalan tidak
menyembunyikan hasil protokol setelahnya. Test Go ini opsional/ignored pada
regresi library; angka 919 tidak mencakupnya. Tidak ada dependency baru.

Gap tetap: VMess request/response header AEAD, body encryption/chunking/replay
per baseline utama; interop SSH-over-SlowDNS MT-Box client -> xray-rs ingress;
SOCKS/HTTP account authentication; auto/resolver fallback dan recursive DNS;
semua limit/race, konfigurasi typed protobuf/API dinamis dan goal parity penuh.

## Increment 32: VMess AEAD header/body interop

VMess runtime no longer sends the legacy UUID-prefixed plaintext header. The
outbound builds Xray-compatible command keys, timestamped AuthID with AES/CRC32,
VMess nested-HMAC KDF, authenticated header length/payload, and the exact
request fields (option `0x0d`, AES-128-GCM security, destination and FNV-1a
checksum). The inbound validates AuthID time/checksum against configured UUIDs,
opens the AEAD header, validates the FNV checksum and parses the request. The
body adapter implements masked chunk lengths, global padding, AES-128-GCM
record counters, termination records, response-header AEAD and the reverse
response records. A bounded duplex relay keeps ordinary dispatcher streams
unchanged while preserving independent request/response counters.

Verification against the read-only primary Go baseline: the independent
SlowDNS proxy matrix now passes SOCKS5, HTTP, VMess (AES-128-GCM), VLESS and
Trojan, each with three concurrent 224 KiB payloads in both directions,
routing and teardown. The direct Rust VMess scenario and secure header/body
round-trip tests also pass. The Go peer source is built with `-mod=readonly`
and its baseline source hashes remain recorded by the interop builder.

This increment does not claim ChaCha20-Poly1305, authenticated-length
experiment mode, VMess mux, UDP datagram semantics, replay-cache persistence,
or all upstream response-command variants until independent scenarios cover
those modes. SlowDNS DoT/DoH runtime, recursive DNS deployment, MT-Box
client-to-xray-rs-ingress interop, and full 1:1 parity remain open.
SSH-over-SlowDNS against the rust_proxy baseline passes for two concurrent SSH
sessions, each with two concurrent forwarding channels and separate carrier
instances (increment 69); the MT-Box client also passes four concurrent SOCKS
TCP relays to rust_proxy (increment 70).

## Increment 33: listener UDP dan flow Shadowsocks biasa

Listener inbound generik kini dapat membuka socket TCP dan UDP pada port yang
sama ketika handler mengiklankan dukungan datagram. Paket Shadowsocks AEAD
divalidasi terhadap registry akun, tujuan dan metadata user diteruskan ke
dispatcher packet, lalu balasan dikodekan kembali dengan akun yang cocok.
Flow disimpan berdasarkan source UDP, tujuan dan email akun; akun pertama yang
lolos untuk source itu dipin sampai flow terakhir berakhir, sehingga paket dari
akun lain pada source yang sama ditolak. Paket berikutnya memakai packet
connector yang sama dan flow berakhir setelah 60 detik idle atau close. Network
`unix` tetap ditolak secara eksplisit.

Verifikasi: test instance Rust merelay payload kosong, 15 byte dan 1 KiB ke UDP
echo. Peer Go yang dibangun dari `/root/Xray-core` memakai `EncodeUDPPacket` dan
`DecodeUDPPacket`, mengirim tiga paket ke listener Rust dan memeriksa target serta
payload balasan; `independent_go_peer_sends_udp_to_configured_rust_inbound`
lulus. Ini membuktikan wire interop dan flow reuse dasar, bukan parity penuh
dengan `udp.NewDispatcher` Xray: policy/statistics per paket, anti-probing drain,
multi-destination ray semantics, backpressure dan seluruh test scenario upstream
masih terbuka pada akhir increment ini; increment 34 melanjutkan semantik ray.


## Increment 34: satu ray UDP Shadowsocks dan metadata tujuan

Sumber baca-saja: `/root/Xray-core/proxy/shadowsocks/server.go`,
`transport/internet/udp/dispatcher.go`, `app/proxyman/inbound/worker.go`,
`proxy/freedom/freedom.go` dan `transport/internet/system_dialer.go`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Worker UDP sekarang menyimpan antrean per alamat listener/source, bukan flow per
tujuan. Decode autentikasi berlangsung berurutan; akun pertama dan tujuan routing
pertama tetap melekat pada worker. Ray idle 60 detik dapat dibuka kembali tanpa
menghapus akun/tujuan pertama; worker source berakhir setelah 120 detik tanpa
aktivitas. Pembatalan menutup ray melalui guard. Receive loop tidak membuat satu
task baru per paket, dan antrean penuh membuang datagram.

`PacketConn` memiliki `send_to`/`recv_from` untuk metadata tujuan. Freedom memakai
socket UDP tanpa connect, cache resolusi domain dan pemulihan nama domain awal
pada metadata respons. Shadowsocks outbound menulis tujuan tiap paket dan
mempertahankan alamat respons; wrapper counter meneruskan metadata. Konektor
fixed-peer yang belum mendukung perubahan tujuan menolak operasi tersebut secara
eksplisit. Jalur tujuan awal tetap memakai operasi legacy. StoredInbound pada
builder Add Handler API kini meneruskan capability/datagram ke handler nyata.

Tes lokal memeriksa empat paket (termasuk kosong dan 1 KiB), dua tujuan pada satu
sumber, source socket outbound yang sama, serta rule blackhole untuk tujuan kedua
yang tidak merutekan ulang ray pertama. Tes pinning pengguna lulus. Tes AddInbound
protobuf yang sebelumnya memeriksa TCP juga merelay UDP dan memeriksa metadata
balasan. Peer Go `-mod=readonly` kini dapat menjalankan instance Xray penuh;
skenario dua tujuan/socket reuse/pemilihan route yang sama dijalankan pada server
Go dan Rust, dengan client Go codec asli dan outbound Rust.

Baseline Freedom memblokir alamat private secara default untuk Shadowsocks.
Harness Go memberi allow eksplisit untuk loopback agar mengukur semantik ray.
Rust belum mempunyai firewall/default block tersebut; konfigurasi kedua runtime
pada tes ini berbeda di opsi firewall itu. Lulus interop tidak membuktikan parity
firewall atau bahwa konfigurasi production identik sudah mempunyai perilaku sama.

Batas tersisa: antrean 32 paket belum sama dengan pipe upstream discard-overflow
16 KiB; expiry source langsung 120 detik belum mengikuti sweep periodik per menit
upstream; race/reopen/idle lifecycle lengkap belum dibandingkan dengan tes Go.
Policy/user/inbound statistics, sniffing metadata UDP, firewall lengkap, lintas
family socket, domain/error/drop semantics, Unix dan seluruh skenario upstream
masih terbuka. Konektor UDP protokol lain belum semuanya mendukung tujuan per
paket. Increment ini tidak menutup seluruh dispatcher, Shadowsocks atau goal 1:1.

Verifikasi akhir increment 34: `cargo test --offline --lib --no-fail-fast` —
923 lulus, 12 ignored, 0 gagal. Dua test opt-in peer Go (TCP empat cipher,
codec UDP dan runtime multi-destination Go/Rust) lulus secara terpisah.
`cargo check --all-targets --offline`, rustfmt dan `git diff --check` lulus.
Audit explicit-feature dependency tidak menemukan deklarasi `features` tanpa
`default-features=false`; tidak ada dependency baru. Descriptor 77 schema sama;
audit struktur masih mencatat 280 path wajib belum ada. Checkout baseline utama
bersih. Angka tes tersebut tidak membuktikan parity fitur/path yang belum selesai.


## Increment 35: admission dan lifecycle worker UDP Shadowsocks

Sumber utama: `/root/Xray-core/app/proxyman/inbound/worker.go`,
`transport/pipe/impl.go`, `common/signal/timer.go`, `common/task/periodic.go`,
`proxy/shadowsocks/server.go` dan `transport/internet/udp/dispatcher.go`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Baseline tetap baca-saja.

`UdpWorker` di proxyman memiliki registry sumber per listener, pipe
`DiscardOverflow` 16 KiB dan checker per menit. Byte yang sudah ada dalam pipe
menentukan admission, sehingga equality lolos dan satu paket boleh melampaui
batas sebelum paket berikutnya dibuang. Read batch tetap mempertahankan batas
paket. Activity diperbarui pada enqueue (termasuk drop overflow), read batch dan
balasan berhasil. Source dihapus ketika sweep melihat idle lebih dari 120 detik;
checker berhenti pada check yang dimulai dengan registry kosong, sesuai Go.
Restart membatalkan sumber lama dan menggunakan generation guard; cleanup lama
tidak menghapus pengganti pada key yang sama.

Shadowsocks memakai worker tersebut dan memproses paket batch secara berurutan.
Ray timer kini memakai flag aktivitas respons per interval 60 detik, mengikuti
`udp.handleInput`/`ActivityTimer` Go. Update respons pada detik 10 mempertahankan
ray pada check detik 60, lalu ray ditutup pada detik 120 bila tidak ada respons
lagi. Timeout ray tidak menghapus akun atau tujuan routing awal milik source;
close/restart worker menghapus keduanya. Konektor ditutup oleh Drop guard ketika
source dibatalkan. Generic `transport/internet/udp::Dispatcher` dan common
`ActivityTimer` belum disatukan dengan jalur packet ini.

Overlay Go baru di `testing/interop/udp-worker` menjalankan worker, pipe,
Periodic/ActivityTimer dan `Server.handleUDPPayload` asli. Virtual time memakai
`testing/synctest` tanpa memperpendek konstanta produksi. Fixture membuktikan
antrean 8192/16384/24576/24576 byte, batch tiga paket, batas idle 119/120/121,
sweep ketiga dan interval timer. Skenario server Go memakai paket AEAD asli:
akun kedua ditolak setelah ray timeout, sedangkan akun pertama yang sudah dihapus
dari registry tetap membuka ray dengan route awal ketika paketnya menuju tujuan
lain. Rust membandingkan hasil route/email/level dan jumlah ray dengan fixture
tersebut, serta menguji shutdown/restart dan same-key cleanup generation.

Batas: Rust memakai clock monotonic, Go menyimpan Unix seconds; boundary
subdetik belum sama. Scheduling, pembatalan dial tertahan, drain saat worker
close, semua race enqueue/sweep, statistik user/inbound, sniffing, firewall
Freedom, family socket dan seluruh test upstream masih belum selesai. Fixture
in-memory tidak menggantikan interop jaringan. Detail reproduksi dan cakupan:
`testing/interop/udp-worker/README.md`. Goal parity 1:1 tetap aktif.

Verifikasi akhir increment 35: library 927 lulus, 12 ignored, 0 gagal;
dua tes opt-in peer jaringan Go/Rust lulus. `cargo check --all-targets --offline`
lulus. Regenerasi fixture worker Go dan 1760 script pipe (5320 operasi) cocok
dengan fixture tersimpan. Inventaris aktual mencatat 280 path wajib belum ada;
keberadaan counterpart test baru tidak membuktikan parity seluruh paket.

## Increment 36: ActivityTimer bersama mengikuti interval baseline

Sumber baca-saja: `/root/Xray-core/common/signal/timer.go` dan
`common/task/periodic.go`, commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.
Timer callback tidak lagi memakai deadline geser berbasis milidetik sejak update.
Update memasang satu token; checker periodik menghabiskan token atau memanggil
callback tepat sekali jika tidak ada token. SetTimeout mengganti jadwal checker
namun mempertahankan token; timeout nol menyelesaikan langsung, dan timer yang
sudah selesai tidak dapat dihidupkan ulang. Generation guard melindungi jadwal
pengganti. Task menyimpan state sampai selesai sehingga melepas handle pemanggil
tidak membatalkan callback yang sudah dijadwalkan, mengikuti time.AfterFunc Go.

Shadowsocks menggunakan timer bersama tersebut, menghapus flag/jadwal duplikat.
Callback menutup konektor dan memberi sinyal expired; guard ray menyelesaikan
timer pada error/shutdown. Penutupan oleh timer tidak menunggu select loop source
kembali dari operasi send. Akun dan tujuan routing awal tetap milik source.

Overlay `testing/interop/activity-timer` menjalankan delapan trace pada timer Go
asli dengan virtual time. Rust membandingkan setiap callback count pada event
wait/update/SetTimeout/drop, termasuk 256 update, pergantian timeout dengan token
tertunda, timeout nol, larangan rearm setelah consumed dan drop handle.
Tes lifecycle Shadowsocks juga menahan uplink send dan memeriksa penutupan ray
oleh callback timer tanpa menunggu source loop; ini cek Rust tambahan, bukan
bukti independen seluruh race Go.

Batas: helper Rust `new` tanpa arming mempertahankan observasi elapsed-time untuk
caller lama; helper ini bukan API Go dan tidak mengendalikan callback produksi.
Callback Rust dijalankan setelah mutex dilepas, sedangkan Go menjalankannya dalam
mutex. Race scheduler/check/update serentak, shutdown runtime, common Periodic,
generic UDP dispatcher dan lifecycle DNS penuh belum dibuktikan setara. Firewall
Freedom masih terbuka: inspeksi baseline menunjukkan urutan allow/block, default
private-IP per nama inbound, DNS pre/post check, blackhole delay/reply dan filter
UDP dua arah, yang belum tersedia di runtime Rust. Tidak ada dependency baru.

Verifikasi akhir increment 36: `cargo test --offline --lib --no-fail-fast`
928 lulus, 12 ignored, 0 gagal. Dua tes opt-in peer Go/Rust Shadowsocks lulus
terpisah setelah integrasi timer. `cargo check --all-targets --offline`, rustfmt
pada file Rust increment ini dan `git diff --check` lulus. Delapan trace timer
Go diregenerasi identik. Audit 11 manifest tidak menemukan deklarasi fitur
eksplisit tanpa `default-features=false`. Descriptor 77 schema tetap identik;
inventaris masih mencatat 280 path wajib belum ada. Checkout baseline utama
bersih. Ini bukan penyelesaian goal 1:1.

## Increment 37: kontrak dan pemilihan aturan firewall Freedom

Sumber baca-saja: `/root/Xray-core/infra/conf/freedom.go`, `infra/conf/common.go`,
`proxy/freedom/freedom.go`, `common/geodata/{rule_parser,ip_matcher,consts}.go`,
commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Builder JSON firewall menghasilkan message canonical yang sama dengan Handler
API: action, network, port list, IP rules, delay/blockDelay, log level dan reply.
`firewall` eksplisit (termasuk array kosong) mengalahkan `finalRules`; null/missing
memakai alias legacy. Allow menolak delay/log/reply. Range delay mengikuti
normalisasi int32 dan cast uint64 baseline, termasuk nilai negatif. Reply custom
memakai base64 standar; HTTP memakai byte response Go, termasuk urutan header.

`common/geodata/rule_parser.rs`, `ip_matcher.rs` dan `consts.rs` kini mempunyai
implementasi nyata yang digunakan oleh builder/matcher firewall. Parser IP
mendukung CIDR, toggling awalan `!`, GeoIP dan ext/ext-ip. Matcher menggabungkan
empat kelompok union sebelum inversi; keluarga yang tidak ada tetap tidak cocok,
termasuk pada rule negatif. Asset GeoIP canonical dimuat berdasarkan file/code.
Daftar private-IP berisi 44 range dari baseline, termasuk alamat dokumentasi,
multicast dan rentang khusus yang lebih luas daripada is_private standar Rust.

Engine rule membangun network mask, rentang port, IP matcher, reply dan delay;
pencarian berhenti pada aturan eksplisit pertama termasuk Allow. Fungsi default
mempertahankan prefix nama shadowsocks, private-IP untuk protokol baseline yang
ditentukan dan block-all untuk vless-reverse. Ini belum dihubungkan ke koneksi
Freedom. JSON sekarang memvalidasi dan menolak rule nonempty secara eksplisit,
seperti builder API, agar konfigurasi tidak diam-diam melewati firewall. Array
kosong tetap dapat dibangun.

Overlay Go merekam 33 konfigurasi (valid/error), wire protobuf canonical, reply,
batas delay dan 1377 kueri per config valid. Kueri memeriksa boundary semua range
private, keluarga alamat, nama inbound, port dan network. Rust membandingkan hasil
terhadap fixture asli Go, bukan expected value buatan Rust. Sumber/reproduksi:
`testing/interop/freedom-firewall/README.md`.

Batas tetap terbuka: runtime TCP blackhole/reply/drain, filter UDP dua arah,
DNS pre/post check, metadata nama inbound, dialerProxy bypass, logging/statistik,
bulk API IPMatcher, cache/performance dan interop jaringan firewall. Loader Rust
membaca seluruh GeoIPList; baseline memakai loader streaming. Malformed asset,
JSON key casing, random delay distribution dan race belum setara/terbukti. Nama
fitur yang dikecualikan dalam classifier tidak mengaktifkan protokol tersebut.
Tidak ada dependency baru dan goal 1:1 belum selesai.

Verifikasi akhir increment 37: `cargo test --offline --lib --no-fail-fast`
930 lulus, 12 ignored, 0 gagal; `cargo check --all-targets --offline` lulus.
Dua tes firewall memeriksa 21 config valid/12 ditolak, total 28917 keputusan Go,
wire/reply/delay dan penolakan eksplisit gap runtime. Regenerasi fixture Go
`--check` cocok. Rustfmt file increment, `git diff --check` dan audit 11 manifest
lulus; tidak ada fitur eksplisit tanpa `default-features=false`. Descriptor 77
schema sama; inventaris mencatat 277 path wajib belum ada. Baseline utama bersih.
Tidak ada klaim interop firewall jaringan karena enforcement belum terhubung.

## Increment 38: penerapan aturan eksplisit Freedom pada koneksi

Sumber baca-saja tetap `/root/Xray-core/proxy/freedom/freedom.go`,
`common/net/packet.go`, `transport/internet/tcp/dialer.go` dan konfigurasi
increment 37, commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Freedom JSON dan builder Handler API kini membangun engine aturan eksplisit;
penolakan sementara increment 37 dihapus. Pemilihan tetap first-match, termasuk
Allow. Pemeriksaan awal menghentikan rule Block-all tanpa melakukan DNS/dial.
IP tujuan diperiksa langsung; domain diperiksa pada seluruh hasil system DNS
sebelum dial. TcpDialer memiliki varian pengembali peer aktual untuk pemeriksaan
pasca dial jika koneksi domain memilih alamat lain. UDP juga memeriksa alamat
hasil dial domain. Pilihan resolve strategy Freedom/sockopt lengkap, force/retry
dan DNS rebinding race tetap belum setara seluruhnya.

Block mengembalikan endpoint blackhole tanpa koneksi tujuan: TCP menulis reply,
menunggu satu detik bila reply tidak kosong, lalu drain input sampai EOF/delay.
Packet blackhole membuang uplink, menawarkan satu reply dan berakhir sesuai
deadline hold+delay atau close. Pemilihan delay mengikuti min+random(abs(max-min))
dan overflow signed nanosecond Go. Logging aturan belum terhubung.

PacketWriter menerapkan rule setelah override/resolusi domain, membuang paket
blocked tanpa membunuh ray. PacketReader memfilter sumber sebelum pemulihan domain
atau penghilangan metadata override. Resolver error per paket dibuang mengikuti
baseline. Legacy send tanpa metadata tetap menulis peer awal seperti cabang
buffer tanpa UDP metadata pada Go; relay protokol lain perlu audit metadata.

Batas: default private-IP belum dipasang pada koneksi karena SessionContext belum
membawa nama protokol inbound; classifier increment 37 tetap belum enforcement
default. dialerProxy bypass belum dihubungkan. Legacy byte-stream UDP bukan
packet connector belum memiliki filter per paket. Kontrak endpoint Rust berbeda
dengan link Reader/Writer Go; teardown/cancellation/drain task lengkap, policy,
statistik, logging, sockopt resolver dan seluruh race belum setara. Fitur yang
dikecualikan tetap di luar target. Goal 1:1 belum selesai.

Tes lokal memeriksa reply custom, hold satu detik, deadline packet, serta builder
API yang memblokir `localhost` tanpa accept di listener tujuan. Tes opt-in baru
menjalankan instance Go dan Rust dengan JSON identik melalui SOCKS TCP dan
Shadowsocks UDP: reply blok, tidak ada TCP dial, drop uplink UDP, filter source
balasan dan paket allowed setelah drop pada socket source yang sama. Harness
menerima EOF atau TCP reset setelah reply: Go dengan delay nol dan uplink tertunda
dapat menghasilkan reset; ini bukan bukti kesetaraan teardown TCP persis.

Verifikasi akhir increment 38: library 932 lulus, 13 ignored, 0 gagal;
`cargo check --all-targets --offline` lulus. Tes opt-in firewall Go/Rust dengan
config identik lulus, demikian juga dua tes peer Shadowsocks lama. Fixture Go
kontrak firewall masih cocok, rustfmt file increment dan `git diff --check`
lulus. Audit 11 manifest tidak menemukan fitur eksplisit tanpa
`default-features=false`; tidak ada dependency baru. Descriptor 77 schema sama,
inventaris masih 277 path wajib belum ada; baseline utama bersih. Hasil ini
membuktikan skenario aturan eksplisit yang diuji, bukan default firewall atau
seluruh Freedom/goal 1:1.

## Increment 39: default firewall berdasarkan nama protokol inbound

Sumber baca-saja `/root/Xray-core/common/session/session.go`, Process inbound
Shadowsocks/VMess/VLESS/Trojan/Hysteria dan `proxy/freedom/freedom.go`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

SessionContext membawa `inbound_name` terpisah dari tag pengguna. Inbound
Shadowsocks TCP/UDP, VMess, VLESS, Trojan dan Hysteria mengisi identitas setelah
handshake autentikasi; clone session pada dispatcher mempertahankannya. Jalur
fallback VLESS/Trojan tidak diberi identitas autentikasi itu (baseline menangani
fallback sebagai dial langsung). Runtime MASQUE dan reverse VLESS belum tersedia;
classifier nama tetap tidak membuktikan protokol tersebut sudah didukung.

Freedom memilih aturan eksplisit pertama, baru default private-IP bagi protokol
yang ditentukan baseline (termasuk prefix shadowsocks), atau block-all bagi
vless-reverse. Default mengikuti daftar 44 range yang sudah dibandingkan dengan
Go pada increment 37, termasuk IPv4 mapped. Pemeriksaan berlaku pada IP tujuan,
seluruh hasil system-DNS precheck, peer postcheck serta metadata tujuan/sumber
UDP. Default block memakai delay 30–90 detik, reply kosong dan severity Warning
(severity belum dilog). Explicit Allow menimpa default. Tag bernama shadowsocks
tanpa identitas protokol tidak memicu default. HTTP/SOCKS/SSH tetap tidak mempunyai
default private block tersebut sesuai klasifikasi baseline/tambahan SSH.

Tes relay loopback terdahulu kini memakai allow loopback eksplisit, seperti
konfigurasi Go; tes ray interop Shadowsocks tidak lagi memerlukan konfigurasi
firewall khusus di sisi Go. Ini mempertahankan pengukuran relay/auth/transport
sambil menjalankan default produksi yang sama. Tes default baru secara terpisah
menjalankan instance Go/Rust dengan konfigurasi identik: Shadowsocks TCP target
IP/localhost dan UDP loopback diblokir tanpa rule; explicit allow mengembalikan
relay; SOCKS bertag shadowsocks tetap dapat terhubung. Tes lokal memeriksa
klasifikasi delapan nama protokol, pinning identitas vs tag, blackhole TCP/UDP dan
allow yang menimpa block-all reverse. Fixture engine juga memeriksa keputusan
blocking helper yang dipakai runtime.

Batas: dialerProxy bypass, resolver sockopt/force/retry, byte-stream UDP filters,
metadata lengkap inbound/mux/reverse, logging/statistik, drain/teardown/race dan
seluruh upstream test masih terbuka. Keberhasilan tidak membuktikan parity penuh
Freedom atau protokol lain. Tidak ada dependency baru; goal 1:1 tetap aktif.

Verifikasi akhir increment 39: `cargo test --offline --lib --no-fail-fast`
933 lulus, 14 ignored, 0 gagal; `cargo check --all-targets --offline` lulus.
Tujuh tes opt-in `independent_go_` lulus (default firewall, firewall eksplisit,
dua peer Shadowsocks, DNS client/server dan Noise SlowDNS). Regenerasi fixture
firewall Go cocok; rustfmt file increment dan `git diff --check` lulus. Audit
11 manifest tetap tanpa fitur eksplisit yang kehilangan `default-features=false`.
Descriptor 77 schema sama, inventaris 277 path wajib belum ada, baseline utama
bersih. Regresi relay localhost disesuaikan dengan aturan allow eksplisit, bukan
pengecualian pada runtime; hasil ini belum menutup gap protokol/transport lain.

## Increment 40: Freedom sockopt.dialerProxy melalui outbound manager

Baseline baca-saja `/root/Xray-core/transport/internet/dialer.go`,
`proxy/freedom/freedom.go`, `app/proxyman/outbound/handler.go` dan
`common/session/session.go`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

JSON `streamSettings.sockopt.dialerProxy` dan SenderConfig protobuf Handler API
kini diterapkan pada Freedom. Instance mengikat handler ke manager melalui weak
reference, termasuk handler yang ditambahkan sesudah start. Setiap koneksi
mencari tag saat itu, sehingga penghapusan/penggantian handler berlaku pada
koneksi berikutnya tanpa mempertahankan manager yang sudah dilepas. Redirect
memanggil handler langsung tanpa merutekan ulang, membawa identitas inbound,
menambahkan jejak outbound, menerapkan destination override sebelum redirect,
dan membiarkan handler terakhir memproses domain. Firewall eksplisit/default
Freedom perantara dilewati, sesuai baseline; firewall handler terakhir berlaku.
Fragment TCP yang dikonfigurasi tetap membungkus stream hasil redirect.

UDP memakai wrapper sequential tanpa metadata tujuan/sumber: send_to setelah
koneksi tetap mengirim ke tujuan awal, sesuai cnc connection dan SequentialWriter
Go. Tes instance Go/Rust dengan JSON identik memeriksa Shadowsocks TCP ke IP dan
localhost, UDP loopback, allow/default block di handler terakhir, block/reply
pada entry yang diabaikan, SOCKS tanpa default private block, serta datagram
bertujuan berbeda yang tetap tiba di tujuan awal. Tes lokal memakai SenderConfig
API dan memeriksa manager hilang, tag hilang, identitas vless-reverse, allow
handler pengganti, penghapusan, weak lifetime dan siklus.

Batas: implementasi ini baru memasang dialerProxy pada Freedom. Protokol lain
dan kombinasi sockopt lain ditolak secara eksplisit oleh builder outbound;
bukan dukungan universal DialSystem. Transport dialer bersama, sockopt DNS
strategy/force/retry, policy/statistics per hop, logging, multiplex/reverse,
pipe-buffer boundaries dan drain/cancellation `context.WithoutCancel` Go belum
setara. Rust menunggu connector handler tujuan sebelum mengembalikan stream;
Go menjalankan Dispatch di goroutine sehingga waktu error/penutupan dapat berbeda.
Rust menolak siklus tag dengan error konfigurasi; baseline tidak mempunyai guard
tersebut. Parser JSON masih memiliki gap casing/validasi di luar skenario ini.
Tidak ada dependency baru. Goal 1:1 tetap aktif.

Verifikasi akhir increment 40: `cargo test --offline --lib --no-fail-fast`
935 lulus, 15 ignored, 0 gagal; `cargo check --offline --all-targets` lulus.
Delapan tes opt-in `independent_go_` lulus, termasuk dialerProxy baru,
firewall eksplisit/default, Shadowsocks, DNS dan Noise SlowDNS. Audit 11 manifest
menemukan nol dependency berfitur eksplisit tanpa `default-features=false`.
Rustfmt file increment dan `git diff --check` lulus; 77 schema canonical beserta
descriptor tetap sama, inventaris masih 277 path wajib belum ada dan baseline
utama bersih. Ini membuktikan skenario Freedom yang diuji, bukan parity seluruh
DialSystem, transport, protokol, struktur atau goal.

## Increment 41: dialerProxy di bawah handshake Shadowsocks/SOCKS/HTTP

Sumber baca-saja `/root/Xray-core/transport/internet/dialer.go`,
`proxy/shadowsocks/client.go`, `proxy/socks/client.go` dan
`proxy/http/client.go`, pada commit utama yang sama dengan increment 40.

`transport/internet/dialer_proxy.rs` menyediakan context dial bersama: weak
manager, lookup tag per koneksi, clone metadata inbound, target server transport,
penambahan jejak outbound dan guard siklus. Client Shadowsocks TCP/UDP, SOCKS TCP
dan HTTP CONNECT kini memakai helper itu sebelum handshake. Alamat tujuan
pengguna tetap dienkode oleh protokol, terpisah dari server transport yang
menjadi target handler berantai. Shadowsocks UDP meneruskan datagram terenkripsi
ke packet connector handler tujuan. Parser JSON memasang tag pada ketiga client;
builder SenderConfig Handler API memasangnya pada Shadowsocks, selain Freedom
yang sudah tersedia. Wrapper multi-server meneruskan binding manager ke semua
client anak; interop baru masih menguji satu server per outbound.

Tes instance independen memakai server proxy Go nyata untuk masing-masing
protokol, lalu menjalankan client instance Go/Rust dengan konfigurasi identik.
Server transport di konfigurasi client bernama `must-not-resolve.invalid:9`;
Freedom terakhir mengalihkannya ke server Go. Request dan response TCP sampai ke
target asli melalui ketiga protokol, membuktikan tag redirect dipakai sebelum
DNS/dial server dan handshake tetap membawa target pengguna. Shadowsocks juga
diuji UDP dua arah melalui rantai itu. Tes lokal builder Shadowsocks API memakai
handler capture untuk memeriksa target server, tag, jejak dan identitas inbound;
ini menguji perakitan context, bukan pengganti interop codec Go di tes jaringan.

Batas: dialerProxy VMess/VLESS/Trojan/SSH/Hysteria dan protokol lain masih belum
diterapkan. JSON menolak dialerProxy client dengan network/security selain raw
TCP/none; kombinasi WebSocket, HTTPUpgrade, TLS/Reality, SlowDNS, HTTP Custom dan
transport lain belum didukung. SOCKS UDP tetap belum diimplementasikan. Builder
API belum menyediakan seluruh client SOCKS/HTTP. Helper belum menggantikan
seluruh entrypoint DialSystem, dan Freedom masih mempunyai jalur redirection
tersendiri. Waktu error, retry/DNS sockopt, cancellation/drain, statistics dan
policy per hop tetap mempunyai batas yang dicatat pada increment 40. Wrapper
multi-server memerlukan interop dan lifecycle/race lebih luas. Guard siklus tetap
merupakan perbedaan dari baseline. Tidak ada dependency baru; goal 1:1 belum
selesai.

Verifikasi akhir increment 41: library penuh 936 lulus, 16 ignored, 0 gagal;
`cargo check --offline --all-targets` lulus. Sembilan tes opt-in
`independent_go_` lulus, termasuk rantai client baru dan seluruh regresi
increment 40. Rustfmt file increment dan `git diff --check` lulus. Audit 11
manifest tetap nol fitur eksplisit tanpa `default-features=false`. Descriptor
77 schema canonical tetap sama; inventaris masih 277 path wajib belum ada dan
baseline utama bersih. Hasil ini tidak membuktikan multi-server, seluruh
DialSystem maupun target 1:1 keseluruhan.

## Increment 42: dialerProxy VMess/VLESS/Trojan dan CA TLS terkonfigurasi

Baseline utama baca-saja commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`:
`proxy/vmess/outbound/outbound.go`, `proxy/vless/outbound/outbound.go`,
`proxy/trojan/client.go`, `transport/internet/tcp/dialer.go`,
`infra/conf/transport_security.go` dan `transport/internet/tls/config.go`.
Surface client tambahan pada `/root/proyek/xray-rust/crates/xray-proxy/src/`
`{vmess,vless,trojan}/outbound.rs` juga dibaca; file tersebut mengekspor codec
bersama. Kontrak redirect dan urutan transport dipilih dari baseline Go utama.

Client VMess, VLESS dan Trojan kini membawa DialerProxy serta menerima weak
manager melalui wrapper multi-server. JSON memasang tag saat membangun client.
Koneksi ke server dialihkan sebelum TLS, lalu handshake protokol tetap membawa
tujuan pengguna. VLESS memasukkan stream hasil redirect ke pipeline transport
miliknya dengan timeout gabungan 15 detik. Pool `testpre` masih dibuat tanpa
context request: kombinasi dengan dialerProxy ditolak, dan helper testpre tidak
memulai refill saat proxy sudah dipasang. Ini gap yang disengaja dan terlihat,
bukan klaim parity pool upstream. Konfigurasi transport tambahan yang belum
menerima context ditolak termasuk settings tersembunyi pada network raw.

Builder TLS client kini membaca `certificates` ber-`usage: verify` dari PEM file
atau array baris inline, menambahkan trust anchor pada root publik, dan tetap
memverifikasi nama peer serta signature melalui rustls. Ini dipasang di builder
TLS bersama (termasuk VMess/Trojan) dan VLESS. Tes root CA lokal memeriksa nama
benar, nama salah, sertifikat tidak dipercaya, PEM invalid dan bypass eksplisit
allowInsecure yang tetap berfungsi meski nama/CA tidak cocok. Reload sertifikat,
issuer, pemilihan CA dan seluruh opsi TLS Go belum setara.

Tes live client-chain diperluas menjadi sembilan pasangan protokol/security:
Shadowsocks/SOCKS/HTTP raw, VMess/VLESS/Trojan raw serta ketiganya dengan TLS.
Masing-masing menjalankan client instance Go dan Rust dengan konfigurasi identik,
server proxy Go nyata, target transport invalid yang dialihkan handler akhir,
serta request/response target TCP. Regresi UDP Shadowsocks tetap dijalankan.
TLS memakai sertifikat pengujian yang dimuat sebagai CA verify di kedua sisi;
ini membuktikan TLS tetap berjalan setelah redirect. Pengujian tidak membuktikan
kesamaan ClientHello/fingerprint, resumption, seluruh jenis sertifikat atau UDP
VMess/VLESS/Trojan berantai.

Temuan baseline: field JSON `allowInsecure` masih ada pada Go, tetapi nilai true
menghasilkan removed-feature error. Go memakai InsecureSkipVerify secara
internal untuk verifikasi pin/nama khusus; itu bukan opsi bypass lama. Rust
tetap mempertahankan opsi allow_insecure serta NoCertificateVerification atas
instruksi pengguna. JSON allowInsecure=true tetap diterima sebagai ekstensi
sengaja terhadap baseline, bukan kandidat penghapusan. Dukungan penuh
pinnedPeerCertSha256/verifyPeerCertByName masih gap terpisah dan tidak dibuktikan
oleh tes CA ini.

Batas lain: Handler API belum membangun seluruh client baru, dialerProxy
SSH/Hysteria dan protokol lain belum diterapkan, WebSocket/HTTPUpgrade/
SlowDNS/Reality/HTTP Custom berantai ditolak oleh JSON, dan shared DialSystem,
policy/statistik, retry/resolver, cancellation/drain belum 1:1. Guard siklus Rust
masih berbeda dari baseline. Tidak ada dependency baru; goal keseluruhan aktif.

Verifikasi akhir increment 42: library penuh 938 lulus, 16 ignored, 0 gagal;
`cargo check --offline --all-targets` lulus. Sembilan tes opt-in `independent_go_`
lulus, termasuk matriks client berantai yang kini mencakup 18 client instance
Go/Rust untuk sembilan pasangan protokol/security. Uji CA memverifikasi hostname,
trust, PEM invalid dan fungsi allowInsecure yang dipertahankan. Rustfmt dan
`git diff --check` lulus; audit 11 manifest tetap tanpa fitur eksplisit yang
kehilangan `default-features=false`. Descriptor 77 schema canonical sama,
inventaris masih 277 path wajib belum ada, baseline utama bersih. Seluruh
hasil ini terbatas pada skenario di atas; goal 1:1 keseluruhan belum selesai.

## Increment 43: VLESS dialerProxy di WebSocket/HTTPUpgrade dan early data

Baseline utama baca-saja commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`:
`transport/internet/websocket/dialer.go`, `httpupgrade/dialer.go`,
`proxy/vless/outbound/outbound.go` dan parser VLESS. Pembanding tambahan adalah
`/root/proyek/Xray-core/transport/internet/{websocket,httpupgrade}` serta surface
WebSocket client `/root/proyek/xray-rust/crates/xray-transport/src/stream/`.
Urutan dial-system, TLS, HTTP upgrade dan handshake protokol mengikuti Go utama;
rawRequest dari baseline tambahan tetap merupakan pekerjaan lain.

JSON kini menerima dialerProxy VLESS pada network ws/websocket/httpupgrade,
security none/TLS, dan settings transport yang bersesuaian. Stream hasil handler
berantai masuk ke pipeline TLS/upgrade VLESS yang sama dengan koneksi langsung.
VMess/Trojan dan client lain masih menolak network berantai itu. Settings
transport yang tidak bersesuaian dengan network tetap ditolak, sehingga pipeline
carrier lain tidak menggantikan stream hasil redirect secara diam-diam.

Untuk WebSocket ?ed=N, client mengembalikan DelayDialConn. Factory lazy membawa
clone session, tag, params dan Arc DialerProxy yang tetap memakai weak manager.
Lookup tag dilakukan saat transport mulai menulis; pipeline VLESS dapat
menahan header sampai flush/timer. Header VLESS/early data melewati dial handler
sebelum TLS/WebSocket, lalu data selanjutnya tetap memakai stream yang sama.
Testpre eksplisit >0 masih ditolak untuk dialerProxy. Default testpre otomatis
3 untuk WS+TLS pada jalur Rust lama kini tidak dipakai di jalur dialerProxy,
sehingga tidak membuat preconnect tanpa metadata request; Go config yang diuji
juga tidak menyalakan Testpre. Parity seluruh prepool belum diklaim.

Matriks live Go/Rust diperluas dari 9 ke 15 pasangan protokol/security/transport
(30 client instance): tambahan VLESS WS, WS ?ed=64 dan HTTPUpgrade, masing-masing
dengan/tanpa TLS. Server proxy Go nyata menerima request/response target TCP;
alamat transport client tetap invalid dan Freedom terakhir mengarahkannya ke
server. Konfigurasi client Go/Rust identik, TLS tetap memakai CA verify, dan
regresi UDP Shadowsocks tetap dijalankan. Tes lokal lazy lookup memasang handler
sesudah connect tetapi sebelum flush, lalu memeriksa tujuan server transport,
nama/tag/source inbound serta jejak outbound pada handler itu.

Batas: dukungan ini tidak memasang WS/HTTPUpgrade berantai pada VMess/Trojan,
SOCKS/HTTP/SSH atau protokol lain. RawRequest, SlowDNS/Reality/HTTP Custom
berantai, prepool, Handler API client lengkap dan DialSystem universal belum
selesai. Perbedaan timeout, parsing/header case, buffering HTTPUpgrade (Go
memvalidasi response saat read pertama), cancellation/drain dan statistik
per hop tetap terbuka. Happy-path interop tidak membuktikan semua wire byte,
header tambahan, ukuran ED, kondisi error atau seluruh flow upstream. Opsi
allowInsecure tetap dipertahankan sesuai instruksi pengguna. Tidak ada dependency
baru; goal 1:1 keseluruhan masih aktif.

Verifikasi akhir increment 43: library penuh 939 lulus, 16 ignored, 0 gagal;
`cargo check --offline --all-targets` lulus. Sembilan tes opt-in `independent_go_`
lulus termasuk matriks 30 client instance di atas. Rustfmt file increment,
`git diff --check` dan audit fitur 11 manifest lulus; tidak ada dependency baru.
Descriptor 77 schema canonical sama, inventaris masih 277 path wajib belum ada,
baseline utama bersih. Harness sekarang menampilkan stderr bila Go berhenti
sebelum ready; satu run antara mengalami EOF startup yang tidak terdiagnosis,
sedangkan run final suite lengkap lulus. Stabilitas startup paralel/lease port
belum dibuktikan. Hasil ini tidak menutup seluruh gap transport atau goal 1:1.

## Increment 44: transport bersama VMess/Trojan dan chaining WS/HTTPUpgrade

Refaktor di `transport/internet/carrier.rs` menyediakan jalur TCP, dialerProxy,
TLS, WebSocket/early data dan HTTPUpgrade yang sama untuk client VMess dan
Trojan. Parser mengambil path, Host, headers dan heartbeat dari stream settings;
`?ed=N` tetap memakai dial tertunda agar redirect mendapat session pemanggil.
Handshake VMess/Trojan dan encoding tujuan tetap berada di masing-masing client.
`allowInsecure` tidak diubah.

Transport WebSocket/HTTPUpgrade VMess/Trojan kini diterima pada kombinasi
direct/dialerProxy yang didukung, termasuk TLS. Kombinasi settings yang tidak
sesuai network, transport tanpa context dan carrier yang tidak bisa dirangkai
tetap divalidasi/ditolak. Ini belum mengimplementasikan HTTPUpgrade/WebSocket
untuk SOCKS, HTTP, SSH atau semua outbound, dan belum menyamakan lifecycle,
timeout, error timing, TLS fingerprint/pinning, seluruh header, ED sizes maupun
API protobuf dengan Go. `rawRequest` dari baseline `/root/proyek/Xray-core`
masih belum tersedia.

Interop independen dari Go utama menambahkan enam varian WS, WS `?ed=64` dan
HTTPUpgrade (none/TLS) untuk VMess serta enam varian yang sama untuk Trojan.
Matriks client-chain kini mencakup 27 kombinasi / 54 instance client Go dan
Rust. Server Go menerima TCP request dan mengembalikan response; target
transport invalid dialihkan melalui Freedom handler akhir. Sertifikat TLS
menggunakan CA verify, dan seluruh klien memakai konfigurasi identik. UDP
Shadowsocks juga masih diperiksa oleh matriks yang sama. Ini memverifikasi happy
path protokol pada konfigurasi tersebut; belum membuktikan semua byte wire,
failure, race, UDP VMess/VLESS/Trojan atau perilaku semua transport.

Verifikasi increment 44: `cargo check --offline --all-targets` lulus; library
penuh 939 lulus, 16 ignored, 0 gagal; tes opt-in client-chain Go/Rust lulus
untuk 27 kombinasi; `python3 testing/parity/structure.py --verify-schemas`
membandingkan sama seluruh 77 schema dan descriptor canonical. Rustfmt pada
file increment serta `git diff --check` lulus. Inventaris struktural tetap
menunjukkan 277 path wajib belum ada; jumlah itu bukan bukti implementasi
parity. Baseline utama tetap baca-saja. Goal 1:1 keseluruhan masih aktif.
Audit dependency mencakup 51 deklarasi fitur eksplisit di 11 manifest dan
semuanya memakai `default-features = false`. Setelah hasil dicatat,
`target/debug` serta 97 log/cache/direktori tes sementara khusus proyek di
`/tmp` dibersihkan; ruang tersedia meningkat dari 59 GB menjadi 65 GB.

## Increment 45: client HTTPUpgrade rawRequest dan delay inline

HTTPUpgrade VMess/VLESS/Trojan outbound memakai pertukaran rawRequest bersama:
mode biasa mengirim template, menghabiskan response prelude, lalu GET upgrade;
mode enhanced mengirim camouflage GET, membaca prelude, lalu PATCH dan suffix.
Response upgrade divalidasi dan byte aplikasi yang sudah terbaca dipertahankan.
Ada batas template 16 KiB, header 64 KiB, body prelude 32 KiB, chunk line 8 KiB,
serta timeout seluruh handshake 100–30000 ms (default 10000).
Parser menerima rawRequest string atau object template/responseTimeoutMs.
WebSocket rawRequest dan HTTPUpgrade rawRequest inbound ditolak eksplisit.

Sumber timing dipilih sesuai instruksi pengguna: client Rust, bukan legacy Go
`splitDelayMs`. `[split]` hanya flush/batas; `[split_delay=N]` case-insensitive
memberi delay 0–2000 ms pada batas itu saja. Marker bare/alias dan field timing
legacy ditolak, unknown marker tetap literal. Seluruh marker divalidasi sebelum
write. SHA256 baseline client payload_split.rs:
`c88ef7d845da1485366021960064d9167f4114f0ccf8e26e08f2f06893d8446f`;
contract/raw_request.rs:
`06408747bd31263850cf48613a91d93f60bb741a369090836904db47404884ef`.

Tes lokal mencakup timing virtual per batas, penolakan sebelum write,
chunked prelude, buffered application data, strict upgrade response, timeout
beserta fase dan EOF sesudah cancellation, batas body/header dan path escaping.
Peer Go mengimpor runtime asli baseline tambahan `/root/proyek/Xray-core`;
baseline tetap baca-saja. Matriks memakai konfigurasi identik tanpa delay legacy:
VMess/VLESS/Trojan × none/TLS CA verify × ordinary/enhanced × client Go/Rust.
Timing inline diverifikasi tersendiri karena Go legacy tidak menerapkannya.

Batas: belum ada rawRequest WebSocket, enhanced HTTPUpgrade server Rust,
full protobuf rawRequest, seluruh carrier/protokol, differential error/lifecycle,
TLS fingerprint atau pembuktian semua wire byte. HTTPUpgrade standar yang lama
juga belum sepenuhnya sama dalam lazy response/error timing. Ini menambah
perilaku yang diminta; tidak menutup seluruh target 1:1. allowInsecure tetap ada,
tidak ada dependency baru dan struktur executable universal tidak berubah.

Verifikasi increment 45: sembilan tes terarah lulus; library penuh 948 lulus,
17 ignored, 0 gagal; `cargo check --offline --all-targets` lulus. Tes independen
HTTPUpgrade rawRequest lulus untuk 12 konfigurasi/24 instance client Go/Rust.
Regresi `independent_go_protocol_clients_use_dialer_proxy` terhadap Go utama
juga lulus (27 kombinasi/54 instance client dan pemeriksaan UDP Shadowsocks).
77 schema/descriptor canonical tetap identik; inventaris tetap 277 path wajib
belum ada. Rustfmt dan `git diff --check` lulus. Audit seluruh 11 Cargo.toml
menemukan 57 deklarasi dependency dengan fitur eksplisit (termasuk workspace/
target tables), seluruhnya memakai default-features=false. Tidak ada dependency
baru. Git baseline utama bersih. Hasil tes hanya membuktikan cakupan di atas,
bukan keseluruhan target parity.

Sesudah bukti dicatat, target/debug dan sembilan artefak/log increment45 di
/tmp dibersihkan (sekitar 3,81 GiB data); ruang tersedia kembali 65 GB.

## Increment 46: inbound HTTPUpgrade camouflage dan enhanced PATCH

Handshake bersama di hub HTTPUpgrade kini menerima camouflage GET sebelum
upgrade, termasuk PATCH enhanced dan marker opsional `HTTP/ 200 OK\r\n\r\n`.
Jalur yang sama dipakai standalone hub dan inbound worker setelah TLS.
Alur mengikuti baseline Go tambahan: maksimum delapan request head 64 KiB,
timeout keseluruhan 10 detik, body request ditolak, camouflage GET dibalas 200,
header Connection/Upgrade dibandingkan tepat dan case-insensitive. Path
percent-encoded didekode sebelum pembandingan, query dipisahkan, Host memakai
pembandingan nama penuh (opsional port) sehingga suffix palsu tidak lolos.
Server tidak membutuhkan field rawRequest; field tersebut tetap untuk outbound.

PATCH menguras marker opsional dalam 200 ms sambil menulis 101 secara concurrent
agar buffer socket kecil tidak deadlock. Marker terpotong yang sudah dikenali
ditolak; data selain marker dan byte aplikasi coalesced tetap dipertahankan.
Deadline berhenti setelah handshake. Upgrade biasa juga membalas
Sec-WebSocket-Accept bila key tersedia, mengikuti baseline utama. Camouflage
merupakan ekstensi terhadap penolakan request awal di Go utama, sesuai sumber
rawRequest tambahan. allowInsecure dan delay inline client tidak berubah.

Tes lokal mencakup duplex satu byte, camouflage, PATCH/marker terfragmentasi,
markerless/terpotong, aplikasi coalesced, data setelah timeout peek berakhir,
penolakan body/duplicate Host/path escape salah, batas delapan request,
total timeout/EOF, exact Host/Connection, query dan RFC6455 accept key.
Matriks independen increment45 diperluas dengan server Rust selain server Go,
sehingga kedua implementasi client memakai JSON sama terhadap kedua server.

Batas: metadata forwarded/trusted source address belum diteruskan; seluruh
perilaku parser net/http (absolute-form URI, obs-fold, body framing), lifecycle,
PROXY protocol dan TCP/unix socket options belum dibuktikan sama. Server Go
utama mempunyai deadline/header limit berbeda dari ekstensi tambahan. Belum
ada WebSocket rawRequest, full protobuf rawRequest, atau parity keseluruhan.

Saat memperluas matriks ke Rust server, run awal mencapai handshake tetapi target
loopback tidak tersambung: Freedom Rust menerapkan firewall private-address dari
baseline utama, sedangkan baseline tambahan memakai perilaku lama. Konfigurasi
peer kini memberi firewall allow eksplisit pada kedua server (JSON identik),
sama seperti harness chaining. Perubahan ini khusus fixture, tanpa mengubah
kebijakan firewall produksi.

Verifikasi final increment46: library penuh 953 lulus, 17 ignored, 0 gagal;
`cargo check --offline --all-targets` lulus. Tes terarah HTTPUpgrade lulus 21,
1 ignored sebelum perbaikan fixture. Run final matriks independen Go/Rust
lulus: tiga protokol × dua security × dua raw modes × dua client × dua server
= 48 client instance, masing-masing request/response TCP target. Library penuh
final juga menjalankan ulang tes lokal setelah fixture diperbaiki. 77 schema dan
descriptor canonical tetap identik; inventaris struktural tetap 277 path wajib
belum ada. Audit 11 manifest/57 deklarasi fitur eksplisit tetap default-features
false; tidak ada dependency baru. Rustfmt serta git diff --check lulus; Git
baseline utama bersih. SHA256 hub.go tambahan tetap
`5f69e0102cd5bb5739b94d9a8785b1ba0ef5428acdf01e30f5a862b62b66066e`,
hub.go utama `bdcb4087cd0c7105a11e1f907229efba843261dbcfe0ba5a02b5a5f4560d5510`.
Goal 1:1 tetap aktif dengan gap yang dijelaskan di atas.

Sesudah hasil dicatat, target/debug, log increment46 dan dua direktori peer
gagal di /tmp dibersihkan (12 path, sekitar 3,90 GiB); tersedia kembali 65 GB.

## Increment 47: WebSocket rawRequest untuk VMess/VLESS/Trojan client

RawRequest WebSocket dipasang pada carrier bersama VMess/Trojan dan jalur
VLESS, termasuk direct, TLS dan deferred early data. Parser menerima string
atau object template/responseTimeoutMs pada wsSettings, memvalidasi marker
inline dan menolak opsi delay legacy. Field rawRequest pada inbound/protokol
atau network yang belum didukung tetap ditolak. Header milik handshake dan
X-Raw-Request legacy ditolak pada konfigurasi raw, bukan dikirim ke server.

Alur mengikuti client Rust: ordinary mengirim prelude, menguras respons body,
lalu GET RFC6455. Maksimal tiga respons prelude/tunnel tambahan boleh mendahului
response final; response final memerlukan 101, token Upgrade/Connection dan
accept key valid, tanpa mewajibkan reason phrase. Enhanced mengirim camouflage
GET lalu PATCH+suffix, menormalisasi key/version/protocol ED, menguras respons
PATCH dan langsung memulai frame. Client Rust sengaja menyembunyikan respons
PATCH dari validator RFC6455; perilaku itu dipertahankan, termasuk respons
camouflage non-101. Header/body bounds dan writer inline dibagi dengan
HTTPUpgrade; fixed timeout delapan detik untuk WebSocket sesuai client Rust,
bukan responseTimeoutMs HTTPUpgrade.

Baseline Go tambahan sudah mendukung enhanced WebSocket melalui prelude.go
(301 camouflage), hub.go (wrapPreludeListener) serta fork server.go (PATCH dan
lazy marker reader). Client fork mendukung method/opaque target melalui path;
parser JSON WebSocket belum menyediakan field template rawRequest. Setelah
koreksi pengguna, harness protokol disederhanakan untuk langsung menjalankan
inbound Go asli tanpa adapter, rewrite PATCH, atau synthetic upgrade response.
Delapan kasus frame memakai Upgrader Go asli dengan fixture prelude; 24 kasus
protokol memakai VMess/VLESS/Trojan Go langsung, target TCP terpisah, CA verify,
ordinary/enhanced dan ED. Rincian ada di README testdata WebSocket.

Run awal menemukan stdout startup Go yang bukan alamat; harness readiness kini
melewati pesan tersebut. Adapter awal juga gagal pada satu varian TLS VLESS;
adapter itu dihapus setelah sumber enhanced Go yang sebenarnya teridentifikasi.
Bukti final berasal dari koneksi langsung ke server Go asli.

Batas: belum ada rawRequest WebSocket server, API protobuf, seluruh carrier/
protokol, browser header masquerade maupun differential failure/lifecycle penuh.
Shared reader memvalidasi HTTP header/framing dan batas ukuran; perbedaan
parser net/http, permissive parser client Rust dan tungstenite tetap mungkin.
TLS fingerprint/pinning dan jalur timeout dial vs handshake belum sepenuhnya
sama. allowInsecure tetap ada dan goal 1:1 keseluruhan belum selesai.

Verifikasi increment47 sebelum perluasan Shadowsocks: 13 tes terarah lulus,
2 ignored; library penuh final 957 lulus, 18 ignored, 0 gagal; cargo check
--offline --all-targets lulus. Interop WebSocket langsung ke Go lulus delapan
kasus frame dan 24 kasus protokol, termasuk TLS CA verify/ED/ordinary/enhanced.
Regresi HTTPUpgrade rawRequest 48 instance dan chaining primer 54 instance
lulus. 77 schema/descriptor canonical identik; rustfmt/diff check lulus. Source
hash client Rust websocket.rs tetap
`2cc53fa802328567fcc05b8fea4d6fa0b978d2579f595a49f9efc5fa89d375e7`;
Go prelude.go `c72ecc41c2c5c3f9ef47afa0bf62c7d11e22cd634b82df8f1f91048bde6ca507`;
fork server.go `3e981f24b738da83e3878d7ad1d82aa2c86c82651e45a348c0b32463c9a39c9b`;
fork client.go `fc607f355b7ea580cf5787119ce3d725a489263953a727d65d2b10f74e5de55e`.

## Increment 48: transport TCP Shadowsocks biasa

Sesuai koreksi pengguna, Shadowsocks biasa harus memakai stream transport
umum seperti VMess/VLESS/Trojan. Primary Go Client.Process memakai generic
dialer.Dial sebelum encoding Shadowsocks. Rust sebelumnya memakai dialerProxy
langsung sehingga TLS/WS/HTTPUpgrade settings tidak diterapkan. Client kini
membuka carrier bersama lebih dulu, lalu memasang AEAD, alamat target dan relay.
Konfigurasi TLS, WS/ED, HTTPUpgrade serta rawRequest kini mencapai jalur itu;
attach manager/chaining tetap diteruskan. UDP native tetap memakai packet
connector tersendiri; perubahan ini tidak membuktikan UDP di semua carrier.

Matriks primer diperluas dari 27 menjadi 34 kombinasi / 68 instance client
Go/Rust: Shadowsocks TLS raw, WS, WS ED dan HTTPUpgrade (none/TLS). UDP native
Shadowsocks tetap diuji pada varian raw tanpa TLS; varian transport baru diuji
untuk TCP saja. Matriks rawRequest WebSocket menambah delapan kasus Shadowsocks
langsung ke Go; matriks HTTPUpgrade menambah 16 instance Shadowsocks dengan
server Go/Rust. Semua TLS memakai CA verify; tidak mengubah allowInsecure.

Batas: xhttp/splithttp dan carrier lain belum dipasang pada semua client;
UDP over stream transport, lifecycle/error seluruh cipher/metode serta semua
baseline flow masih membutuhkan verifikasi. XHTTP/splitHTTP adalah tindak lanjut
wajib sesuai instruksi pengguna: verifikasi mode packet-up/stream-up/stream-one,
H1/H2, TLS/ALPN, path/query/header, upload ordering, cancellation dan interop
independen dua arah, bukan hanya tes lokal atau kesamaan nama file.

Verifikasi final increment48: 13 tes terarah lulus, 2 ignored; library penuh
957 lulus, 18 ignored, 0 gagal; cargo check --offline --all-targets lulus.
Matriks primer 34 kombinasi / 68 client instance lulus termasuk tujuh varian
TCP Shadowsocks baru serta regresi UDP native pada raw. Matriks WebSocket lulus
8 kasus frame + 32 kasus protokol langsung ke Go; HTTPUpgrade rawRequest lulus
64 client instance Go/Rust dengan dua implementasi server. Jumlah kasus baru
menambah loop tes yang sudah ada sehingga jumlah unit test tidak bertambah.
77 schema/descriptor canonical tetap identik; inventaris 277 path wajib belum
ada. Rustfmt dan git diff --check lulus; Git baseline utama bersih. Tidak ada
dependency baru; 11 manifest/57 deklarasi fitur eksplisit tetap memakai
default-features=false. Cakupan ini belum membuktikan xhttp/splithttp, seluruh
UDP carrier, semua cipher/error/lifecycle atau keseluruhan parity 1:1.

Setelah hasil increment47–48 dicatat, target/debug, log kedua increment dan
peer WebSocket sementara dibersihkan (22 path, sekitar 3,91 GiB). Ruang tersedia
64 GiB menurut df; baseline dan artefak yang tidak terkait tidak dihapus.

## Increment 49: inbound WebSocket terhadap dharak36

Verifikasi diminta pengguna khusus untuk handshake server. Audit menemukan
server Rust lama hanya mengambil key/ED lalu membalas 101: Connection, Upgrade
dan versi tidak diperiksa; camouflage 301 dan lazy marker tidak ada; host/path
masih difilter. Tes baru terlebih dahulu gagal dengan 404 pada request valid
menurut Go tambahan, membuktikan perbedaan nyata sebelum perubahan.

Server sekarang memakai satu alur pada helper server_handshake, hub standalone
dan worker inbound: empat attempt (termasuk marker awal), head <8192 byte,
deadline baca empat detik untuk seluruh prelude, respons 301 keep-alive untuk
head non-WS, validasi token-list Connection/Upgrade/versi 13 dan key nonempty,
SHA1 accept key dan ED base64 standar/URL dengan normalisasi padding. Decoding
ED menerima trailing bits seperti encoding/base64 Go. Respons 101 dikirim
sebelum menunggu frame/marker; BufReader dipertahankan agar data yang telah
terbaca tidak hilang. Marker exact opsional dibuang hanya sebelum frame pertama,
termasuk saat tiba terfragmentasi atau terlambat setelah 101, tanpa timeout
peek 200 ms milik HTTPUpgrade. Error prelude/limit memberi 400 seperti net/http;
EOF/timeout awal menutup tanpa response.

Baseline pilihan adalah Go tambahan prelude.go + hub.go + fork server.go sesuai
instruksi pengguna. Pembatasan GET dan filter host/path memang dinonaktifkan
di sana; Rust menerima method PATCH/POST dan host/path berbeda juga. Ini
perbedaan disengaja dari Go primer (Gorilla standar dengan filter host/path),
bukan klaim bahwa kedua baseline identik. XFF, trusted proxy, heartbeat inbound,
semua edge case parser net/http serta frame error/close/backpressure masih gap.
Helper manual client early-data di ws.rs masih memvalidasi response lebih lemah
daripada jalur rawRequest; kesetaraan seluruh client/server belum terbukti.

Harness independen menambah mode inbound menggunakan ListenWS Go asli beserta
prelude listener dan Upgrader, serta mode client memakai Dialer dharak36 asli.
Wire fixture yang sama dikirim ke server Go/Rust tanpa rewrite method/header
atau synthetic upgrade response. Cakupan mencakup method GET/PATCH/POST,
header token case/list, ED, camouflage/marker attempt limit, invalid upgrade,
head 8191/8192 byte, frame 32 KiB coalesced, marker invalid dan deadline empat
detik yang tidak reset setelah redirect. Dialer Go juga menguji tiga method
setelah camouflage ke kedua server. Matriks protocol rawRequest diperluas dari
32 kasus Go menjadi 64 kasus Go/Rust: VMess/VLESS/Trojan/Shadowsocks biasa,
plain/TLS CA verify, ordinary/enhanced, ED off/on. Delapan kasus frame Go tetap
ada. Tidak ada perubahan pada baseline baca-saja atau allowInsecure.

Dependency WebSocket kini eksplisit default-features=false dengan hanya fitur
handshake; TCP dial/TLS tetap memakai transport bersama. Ini belum merupakan
audit semua dependency implicit-default yang tersisa di manifest.

Verifikasi final increment49: library 958 lulus, 19 ignored, 0 gagal;
12 tes WebSocket termasuk kedua interop ignored dijalankan eksplisit dan lulus.
Differential 31 skenario per server Go/Rust dan enam koneksi Dialer Go lulus;
matriks rawRequest 8 kasus frame Go + 64 kasus protokol Go/Rust lulus. Regresi
primer 34 konfigurasi / 68 client instance lulus. Pengujian Go juga mengungkap
respons 400 pada kehabisan attempt (bukan EOF langsung); implementasi dan tes
Rust diperbaiki sebelum verifikasi final. Kasus ED trailing bits menambah
skenario differential dari 30 menjadi 31. 77 schema/descriptor identik;
inventaris tetap 277 path wajib belum ada (server.rs/test baru bukan pemenuhan
path upstream tambahan). Rustfmt dan diff check lulus. Tidak mengklaim seluruh
WebSocket atau proyek 1:1 selesai.
Cargo check --offline --all-targets juga lulus. Audit manifest saat increment ini
menemukan 58 deklarasi fitur eksplisit, semuanya default-features=false; ini
tidak mencakup dependency string yang masih menggunakan default implisit.
Setelah bukti dicatat, 18 path artefak increment49 di /tmp dan target/debug
dibersihkan (5,41 GiB apparent); ruang tersedia kembali 63 GiB. Baseline dan
artefak di luar task tidak dihapus. Goal keseluruhan tetap aktif.

## Increment 50: metadata/heartbeat WebSocket dan validasi client

Baseline pilihan tetap Go tambahan untuk server WebSocket. X-Forwarded-For
mengikuti hub.go + common/protocol/http/headers.go: ambil header pertama dan
alamat pertama saja; bila IP, ganti remote dengan port nol. Domain/alamat
invalid pada posisi pertama tidak boleh dilewati untuk memakai IP berikutnya.
Ini berbeda sengaja dari trustedXForwardedFor Go primer. Heartbeat mengikuti
NewConnection Go tambahan: ping kosong tiap heartbeatPeriod detik. Validasi
client biasa/ED mengikuti client Rust dan Dialer Go: status 101, token-list
Upgrade/Connection dan accept key; subprotocol ED echo tidak diwajibkan.
Implementasi dan bukti pengujian increment ini dicatat setelah verifikasi.
Audit framing tambahan memakai listener Go asli membuktikan NextReader
meneruskan payload text maupun binary ke stream dan satu ping menghasilkan
satu pong. Tes differential increment50 mencakup kedua perilaku itu agar
bridge Rust tidak membuang text atau menggandakan respons otomatis tungstenite.

Implementasi meneruskan heartbeatPeriod dari JSON ke StreamInboundHandler dan
bridge, serta mengembalikan remote hasil XFF melalui hub dan kedua jalur worker
handle_connection/serve_connection sehingga sesi/routing menerima IP:0. Alamat
IPv4, IPv6 bracket, mapped IPv6, domain/invalid first hop dan urutan duplicate
header diuji terhadap Go; tidak memilih IP kedua ketika hop pertama non-IP.
Client normal dan ED kini berbagi validasi 101/token/accept key; echo subprotocol
boleh tidak ada atau berbeda, sama seperti Dialer Go dan client Rust. Timeout
exchange delapan detik mengikuti client Rust; batas head lokal tetap 16 KiB,
dan validasi HTTP parser menyeluruh tetap belum terbukti. RawRequest ordinary
memakai validator yang sama, sedangkan response hiding enhanced tetap utuh.

Tes frame baru gagal pada bridge lama dengan duplicate pong. Manual pong queue
dihapus karena tungstenite sudah membalas otomatis, dan text valid diteruskan
ke stream seperti binary. Ini tidak membuktikan kesamaan invalid UTF-8, close
codes/error propagation, backpressure, header ordering atau seluruh framing.

Bukti final: 16 tes WebSocket termasuk tiga interop ignored dijalankan eksplisit
dan lulus. Masing-masing server Go/Rust melewati 33 skenario handshake/frame,
10 kasus XFF dan dua ping periodik; tiga method Dialer Go ke setiap server
lulus. Ada 28 kasus validasi response client independen Go/Rust dengan ED on/off,
enam koneksi routing source pada core Go/Rust, serta tes wiring JSON heartbeat
+ source pada inbound SOCKS Rust. Matriks rawRequest tetap lulus 8 kasus frame
Go dan 64 kombinasi protokol di server Go/Rust (TLS verify/ordinary/enhanced/ED).
Library penuh lulus 961, 20 ignored, 0 gagal. Regresi primer 34 konfigurasi /
68 client instance lulus setelah pengulangan: run pertama terkena AddrInUse
saat startup inbound Rust dalam harness yang melepas reservasi port ephemeral;
ini dicatat sebagai batas stabilitas harness, bukan kegagalan handshake.
77 schema/descriptor tetap identik; inventaris 277 path wajib belum ada.
Rustfmt/diff check lulus, 58 deklarasi fitur eksplisit tetap default-features=false
(dependency implicit-default belum seluruhnya diaudit). Tidak ada dependency baru.

Source SHA-256 Go tambahan: hub.go
`f14fe53f385375fee1863333a4c778c83bff087c1f2ed4b07715ea74f684656b`,
connection.go `a94addea4331d5bbc13342bd332edf6a45513820518892a595b1ac4238d6ee84`,
common/protocol/http/headers.go
`fb482ccc4c14d94689f3dabe2280c337a5b58ba3c45f38d81894a82a84c6de4a`.
Baseline tidak diubah. Trusted proxy primer, semua edge parser/lifecycle,
protobuf/API WebSocket, XHTTP/splitHTTP dan parity proyek keseluruhan tetap
terbuka; increment49–50 tidak berarti target 1:1 selesai.
Cargo check --offline --all-targets lulus. allowInsecure dan konfigurasi delay
inline tetap dipertahankan. Increment berikutnya melanjutkan verifikasi
XHTTP/splitHTTP sesuai permintaan pengguna; goal penuh tetap aktif.
Setelah bukti dicatat, 15 path /tmp terkait increment50 dan target/debug
dibersihkan (3.94 GiB apparent). Baseline dan artefak task lain tidak dihapus.

## Increment 51: alur XHTTP/splitHTTP H1/H2 dan mode upload

Audit terhadap Go primer config/client/dialer/hub/xpadding menemukan JSON
camelCase tidak dipetakan, padding wajib tidak dikirim, body OpenStream
diabaikan, semua mode memakai packet-up, serta HTTP version tidak digunakan.
Arah perubahan mengikuti Go primer: OpenStream kembali setelah koneksi siap
(tidak menunggu response/body sehingga stream-one tidak deadlock), packet-up
berurutan dengan batas ukuran/interval, stream-up dua request, stream-one satu
request bidirectional. HTTP codec menangani chunked H1 dan flow control H2.
Metadata path/query/header/cookie dan padding mengikuti FillStreamRequest /
FillPacketRequest. H3, REALITY, XMUX reuse, browser, downloadSettings serta
seluruh lifecycle/perbedaan parser tetap memerlukan increment berikutnya.
Bukti dan batas implementasi final ditambahkan setelah interop independen.

Implementasi increment51 menambah codec HTTP melalui hyper H1/H2, ALPN TLS
aktual, body streaming dan response reader lazy. Packet-up mempertahankan
urutan sequence dan batas POST/interval; stream-up mengirim dua request dan
stream-one satu request full duplex. Host HTTP memakai host > SNI > address,
skema URL/Referer mengikuti TLS. Setelah differential mengungkap deadlock
stream-one H1, header Connection: close disamakan dengan DisableKeepAlives Go.
Tes Go-ke-Go dengan payload yang sama membuktikan baseline tetap berjalan;
baseline baca-saja tidak ditambal untuk menyelesaikan masalah ini.

Konfigurasi JSON camelCase, range integer/string (termasuk urutan terbalik,
angka negatif dan string kosong), extra override, metadata path/query/header/
cookie, payload base64url header/cookie/body dan padding repeat-x/tokenish
kini dirakit ke runtime. Range acak mengikuti interval half-open Go. Custom
session ID memakai predefined table/ASCII, batas ruang ID dan fallback UUID.
Default uplinkDataPlacement JSON menjadi auto seperti builder Go, sedangkan
getter config mentah tetap body. ClientUpgrade bersama menghubungkan XHTTP
ke VMess/Trojan/Shadowsocks biasa; VLESS memakai jalur XHTTP-nya. Inbound worker
melayani seluruh logical request pada koneksi H2, bukan hanya sesi pertama.

Baseline client Rust juga diperiksa pada crates/xray-transport/src/stream/xhttp
(request, session, padding, transport, h1). Orkestrasi mode, request composition
dan interval half-open sejalan; Rust baseline sudah mempunyai pooling serta
H3/download flow lebih lengkap. Tidak memakai dependency path ke checkout itu.

Interop primer pada revisi increment ini telah lulus 72 kasus transport dua
arah (3 mode dasar + 9 variasi metadata/padding/payload, masing-masing plain,
TLS-H1 dan TLS-H2, payload 32 KiB), serta 72 kasus core protocol dua arah
(4 protokol x 3 mode x 3 security x 2 arah). TLS memakai CA verify. Tes lokal
mencakup ketiga mode H1 dan h2c. Builder/config differential awal lulus 33 kasus;
kasus custom length half-open ditambahkan menjadi 34. Hasil final negative
inbound/config/regresi dicatat setelah pemeriksaan terakhir.

Batas yang tetap terbuka: H3/QUIC, REALITY XHTTP, downloadSettings, browser
client, XMUX reuse/batas koneksi dan pipeline H1, h2Params, serverMaxHeaderBytes,
masquerade/default fetch headers/gzip, trusted-XFF primer, statistik/alamat
lokal stream dan seluruh parser/lifecycle/cancellation/backpressure. XMUX,
downloadSettings dan h2Params masih tersimpan pada config tetapi belum dipakai
oleh jalur baru; jangan menganggap diterimanya JSON sebagai dukungan. dialerProxy
XHTTP masih ditolak builder; closure dial bersama tersedia untuk ekstensi
berikutnya, VLESS belum menggunakan closure itu. Queue upload lama masih
berbeda dari channel+heap Go (termasuk duplicate/stream mixing dan overflow).
Helper format_download/upload_request lama masih memakai X-Session-Id dan
bukan jalur runtime; tes formatting-nya bukan bukti wire XHTTP. HTTP/TLS codec
library juga tidak membuktikan identitas fingerprint/header ordering Go.
Tidak mengklaim XHTTP ataupun target 1:1 selesai.

Bukti final increment51: `cargo test --offline --lib` 962 passed, 24 ignored,
0 failed. Keempat interop XHTTP ignored dijalankan eksplisit dan lulus:
34 config builder, 75 skenario inbound per server, 72 kasus transport dan
72 kasus protokol. Differential inbound membandingkan status dan header CORS,
termasuk host/path salah, padding kosong/pendek/panjang, preflight/non-preflight,
sequence invalid, body terlalu besar, base64 header/cookie invalid, GET upload,
OPTIONS upload dan mode mismatch. Tes ini menemukan CORS/padding pada 404 serta
header OPTIONS non-preflight yang berbeda; keduanya diperbaiki dan diuji ulang.

Regresi WebSocket final dijalankan berurutan (`--include-ignored --test-threads=1`):
16 passed, 0 failed. Termasuk 33 handshake/frame per server, metadata/heartbeat,
28 validasi respons, enam routing-XFF, delapan frame Go dan 64 kasus rawRequest
protokol pada Go/Rust. Run paralel sebelumnya 15 passed/1 timeout pada target
accept (Go server, VMess plain enhanced tanpa ED); tes rawRequest sendiri lulus
saat diulang, lalu seluruh suite berurutan lulus. Penyebab timeout paralel belum
dibuktikan; jangan menyebut run pertama lulus. Tidak ada perubahan produksi WS
untuk menutupi hasil itu. Regresi primer dialerProxy 34 konfigurasi/68 client
instance lulus. `cargo check --offline --all-targets`, rustfmt file increment,
`git diff --check` dan 77 schema/descriptor canonical lulus. Inventaris tetap
277 path wajib belum ada; nama file baru tidak membuktikan parity tambahan.

Dependency baru hyper (client/server/http1/http2), hyper-util (tokio),
http-body-util dan url (std) semuanya default-features=false. Audit seluruh
manifest lokal/vendor menemukan 61 deklarasi fitur eksplisit dan semuanya
mematikan default; dependency string dengan default implisit masih merupakan
audit terpisah yang belum selesai. allowInsecure/delay inline tetap dipertahankan.

Go primer tetap clean pada commit 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.
SHA-256 baseline XHTTP: config.go
`a840d60915336c789b1720ede020334189d335b70a732ce9dc5deb9b93c7faa2`,
client.go `b528c116a72e77cb51e4fb1978a07d0e92d6b0587e0bafb3011d4891a63499dc`,
dialer.go `06f70a8d17fee0ddde708d2fd957bd3a2ebb02d325660e9a45208b387849af5a`,
hub.go `aed38c96e021957f1f285b5b785802bfc16e746e94536d2ab6dfc0ed6fe754ad`,
xpadding.go `ea049551efb5f42bdbbf413f0dd6108ee0df03e02bdcdffc4937fb945ce0f430`.
Goal keseluruhan tetap aktif. Increment berikutnya perlu menyelesaikan pooling/
XMUX dan lifecycle/queue, lalu downloadSettings/H3/REALITY sesuai baseline;
passing subset ini bukan penyelesaian objective penuh.

Setelah semua proses tes/check selesai dan bukti di atas dicatat, 32 path
artefak /tmp increment51 (termasuk rawRequest gagal) dan target/debug dibersihkan
(4.26 GiB apparent); ruang bebas 63.68 GiB. Artefak baseline/task lain
tidak dihapus.

## Increment 52: antrean upload dan reuse XHTTP

Audit read-only Go primer upload_queue.go/mux.go dan tes upstream menunjukkan
antrean Rust lama membatasi heap pada Push, membaca beberapa packet per Read,
dan memisahkan stream-up dari antrean packet. Go memakai channel bounded yang
memblokir producer, heap reassembly pada reader, satu packet per Read, serta
pointer reader stream-up yang menolak push berikutnya. Arah increment ini
menyatukan kedua mode pada antrean yang sama dan membandingkan trace Go nyata.
XMUX Go membuat slot sampai maxConnections terpenuhi, memilih slot acak yang
belum penuh, dan memisahkan running flow, reuse count serta request budget;
model Rust lama belum mengikuti alur tersebut dan belum terhubung ke client.
Bukti serta batas akhir ditambahkan sesudah implementasi dan pengujian.

Antrean kini memakai channel bounded dan heap milik reader, satu packet per
Read, termasuk partial/zero/duplicate packet. Close membangunkan reader dan
producer yang terblokir. Stream-up dipasang sebagai reader tunggal pada antrean
itu; upload stream kedua ditolak 409 dan packet berikutnya 500, sama seperti
Go pada mode auto. Adapter stream membedakan Read(0,nil) dari EOF agar packet
kosong/duplikat tidak mengakhiri stream diam-diam. Model unbuffered juga diuji
pada API queue, meskipun default runtime scMaxBufferedPosts tetap 30.

XMUX sekarang memiliki slot client nyata: Running flow terpisah dari cMaxReuseTimes,
LeftRequests dan expiry. Pemilihan memenuhi maxConnections dahulu, lalu acak di
slot yang lolos maxConcurrency. Existing lookup tidak membuat slot; retirement
menandai NotUsed dan menunggu flow selesai sebelum Close. Seperti Go, Close
explicit client H1/H2 tidak memutus request aktif. Default JSON XMUX (termasuk
semua range nol) menjadi 3 slot, 600–900 request dan 1800–3000 detik. Carrier
VMess/Trojan/Shadowsocks serta VLESS menyimpan manager untuk dial berikutnya;
packet-up berpindah client saat request budget/expiry habis. H2 menyimpan sender
bersama untuk beberapa logical flow; request berikutnya menunggu ready dan
cancel per request tidak menutup driver H2 bersama. Body reader memegang lease
lifetime driver agar dialer sementara boleh dilepas setelah stream terbentuk.

H1 fixed packet sekarang dapat memakai ulang sender setelah response drained;
stream-up/one/down tetap Connection: close sesuai Go. Ini BELUM pipeline raw
H1 Go: Rust masih menunggu response tiap packet dan tidak menyamakan WroteRequest,
retry pooled socket, timing/batching, atau jumlah koneksi H1. Pengujian awal
menemukan 9 koneksi Go vs 7 Rust untuk enam flow plain packet-up satu slot;
run lain menghasilkan jumlah Go berbeda. Tes physical menghitung koneksi nyata
pada proxy TCP di luar TLS; H1 hanya membuktikan reuse terjadi, bukan hitungan
identik atau kesetaraan pipeline. Untuk H2, seluruh variasi memakai hitungan
identik terhadap Go (termasuk satu/default/concurrency/reuse/request budget).
Kesetaraan H2 settings/frame fingerprint, idle timeout/keepalive dan capacity
peer rendah masih terbuka. Manager sementara per outbound/config juga belum
sama dengan globalDialerMap Go untuk konfigurasi identik lintas handler.

Lease running kini dilepas tepat sekali saat stream ditutup atau future dial
dibatalkan sebelum selesai. Tes cancellation memeriksa tidak ada running flow
yang tertinggal, di samping tes retirement yang menunggu flow aktif selesai.

Bukti final produksi increment52: `cargo test --offline --lib` 964 passed,
28 ignored, 0 failed. Suite XHTTP dijalankan dengan seluruh ignored aktif dan
berurutan: 20 passed, 0 failed. Peer Go independen membandingkan 11 trace queue
(blocking, close, duplikat, zero/partial read, urutan, overflow dan capacity nol),
observasi pemilihan/retirement XMUX, 37 config builder, 75 skenario inbound
per server, 72 kasus transport dan 72 kasus protokol dua arah. Admission mode
auto membuktikan stream kedua 409 dan packet setelah stream 500 pada Go/Rust.
Ada 30 skenario reuse fisik (plain/H2 × tiga mode × lima konfigurasi), masing-
masing menjalankan enam flow dan memeriksa lima flow tetap hidup setelah satu
ditutup. Ini bukan pembuktian semua race/lifecycle ataupun wire fingerprint.
Tes expiry lokal memakai clock terkontrol; observasi Go expiry hanya memeriksa
deadline dipasang, bukan menyamakan seluruh timing scheduler kedua runtime.

`cargo check --offline --all-targets` lulus. Regresi dialerProxy primer lulus
terpisah. Audit manifest lokal/vendor tetap menemukan 61 deklarasi features
eksplisit, seluruhnya default-features=false; dependency dengan default implisit
belum selesai diaudit. Tidak ada dependency baru pada increment ini.

Regresi WS pertama dan pengulangan berurutan sama-sama 15 passed/1 failed:
target.accept timeout pada Go Trojan plain, mula-mula ordinary+ED lalu enhanced
+ED. Sebelumnya timeout pernah terjadi pada Go VMess juga. Log file Go kosong,
sehingga harness kini menambahkan handler diagnostik stderr pada peer dan
mengambil stderr child sebelum panic. RawRequest mandiri sesudah perubahan
diagnostik lulus delapan frame dan 64 kombinasi protokol, tanpa mengubah kode
produksi WS atau memperpanjang timeout tiga detik. Penyebab timeout intermiten
BELUM terbukti; kelulusan pengulangan tidak dianggap sebagai perbaikannya.
Suite WS berurutan dengan diagnostik baru kemudian lulus 16/16 (29.93 detik),
termasuk 33 handshake per server, sepuluh metadata per server, heartbeat,
28 validasi respons, enam routing-XFF, delapan frame dan 64 kombinasi protokol.
Tidak ada timeout/retry yang ditambahkan agar suite ini lulus.

Go primer tetap read-only/clean pada commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. SHA-256 sumber tambahan yang diaudit:
upload_queue.go `261c7d1c523b53f94c7948dd42f8ed68300e425dcebdc196979c63d8372916b3`,
upload_queue_test.go `fc18adf8f83145f5e3bbf1eaff6066a3936b5b97456c96af2922e8cc6c71d379`,
mux.go `cf708eade61b8ab021faa7f64e0dfa82bd49142e7ccc028d456aed71366b8067`,
mux_test.go `e97ca623437ffe32a7145c3fc7646fa690d9a6a4fd6aeb565debc1bda85e18ad`.
Goal keseluruhan tetap aktif; 277 padanan path masih hilang dan semua gap
increment51 yang belum digantikan bukti increment52 tetap terbuka.

Inventaris diperbarui; 77 schema/descriptor canonical identik, rustfmt file
increment dan `git diff --check` lulus. Setelah semua handle tes/check selesai
dan bukti dicatat, 30 path milik increment52 di /tmp dan target/debug dihapus
(4.23 GiB apparent), menyisakan ruang bebas 64.13 GiB. Baseline/task lain
tidak dibersihkan.

## Increment 53: jalur upload raw HTTP/1 XHTTP

Audit ulang client.go/h1_conn.go primer menemukan bahwa
UnreadedResponsesCount tidak pernah dinaikkan oleh PostPacket. Karena slot baru
bernilai nol, cabang pembacaan respons pooled tidak dijalankan pada jalur normal.
Jadi uraian increment52 tentang membaca respons pada acquire berikutnya terlalu
luas: kode cabang itu ada, tetapi alur normal Go menulis request serialized dan
mengembalikan socket ke sync.Pool tanpa membaca respons. Rust sebelumnya memakai
sender hyper dan menunggu status/body; perbedaan alur itu diperbaiki di sini.

H1 packet sekarang memakai pool raw terpisah dari stream-down/up/one. Satu
request di-serialize sebelum mencoba socket agar retry memakai byte yang sama.
Write socket lama yang gagal mencoba slot berikutnya/socket baru; kegagalan
write socket baru dan kegagalan dial dikembalikan tanpa menandai client closed,
sesuai PostPacket Go. Respons H1 dibiarkan unread pada jalur normal, termasuk
status non-200; ini perilaku baseline aktual, bukan kontrak ideal baru.
Pilihan versi upload TLS mengikuti ALPN config (http/1.1 tunggal, h2/default,
h3), sehingga TLS-H1 juga memakai jalur raw dan H2 tetap memakai transport H2.
Serializer fixed packet menyamakan origin form, Host/User-Agent, framing
Content-Length/chunked, canonical/sorted header dan edge whitespace.

Overlay tes Go hanya menambahkan fixture melalui -overlay tanpa mengubah
checkout baseline. Fixture memanggil DefaultDialerClient.PostPacket asli dengan
20 script write/error serta TCP nyata yang menahan semua respons sampai dua
upload diterima pada satu socket. Rust membandingkan byte request lengkap,
hasil tiap panggilan, jumlah dial/read/write dan closed flag. UA fixture eksplisit
menghindari klaim default browser/masquerade headers sudah setara.
Script juga mempertahankan perilaku satu Write yang mengabaikan short-write
tanpa error, seperti Go. Rust melakukan flush untuk mengeluarkan buffer TLS
Tokio; seluruh implikasi error/cancellation pada flush belum dibandingkan.

Batas yang tetap terbuka: pool Vec Rust belum meniru distribusi per-P,
eviction/GC sync.Pool Go. Pada matriks enam flow plain packet-up, run pertama
sesudah perubahan menghasilkan Go/Rust [9,7], [11,9], [13,9], [13,9], [14,12]
untuk satu/default/concurrency/reuse/request-budget; jangan menyebut jumlah
koneksi H1 sudah identik. Pengujian deterministik menonaktifkan GC dan memakai
satu P agar alur retry/request byte dapat dibandingkan. WroteRequest H2 yang
membebaskan packet berikutnya sebelum respons, upload pipe batching/flow/error,
retained pooled socket teardown, semua trace parser, header case collisions,
default browser/masquerade/gzip, global manager identity, downloadSettings,
H3/REALITY dan keepalive/settings H2 belum selesai.

Baseline primer tetap commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.
SHA-256 client.go `b528c116a72e77cb51e4fb1978a07d0e92d6b0587e0bafb3011d4891a63499dc`,
h1_conn.go `ab3c443f56dfd4226ebf817b77758160539f6d32b0af860a2c218031a40d611f`,
dialer.go `06f70a8d17fee0ddde708d2fd957bd3a2ebb02d325660e9a45208b387849af5a`.
Bukti final setelah trace short-write: `cargo test --offline --lib` 966 passed,
29 ignored, 0 failed (12.13 detik). Suite XHTTP dengan seluruh ignored aktif
berurutan: 23 passed, 0 failed (34.34 detik), termasuk 20 trace H1 yang identik
byte-per-byte terhadap Go, dua tes Rust retry/TCP-before-response, 11 trace queue,
observasi XMUX, 37 config, 75 skenario inbound per server, 72 transport dan
72 core protocol dua arah. Matriks tetap 30 reuse fisik dengan enam flow dan
cancel satu flow; H2 cocok pada seluruh variasi yang diuji. H1 packet-up final
Go/Rust [10,7], [12,9], [12,9], [12,9], [14,12] tetap berbeda.

Run diferensial pertama gagal pada kasus header karena fixture Rust belum
menetapkan mode packet-up; fixture diperbaiki tanpa melonggarkan pembandingan.
Build check awal gagal pada accessor TLS config yang tidak tersedia; accessor
diperbaiki sesuai API dependency lokal. `cargo check --offline --all-targets`
final lulus, begitu pula rustfmt file increment, `git diff --check`, inventory
freshness dan 77 schema/descriptor canonical. Baseline primer tetap clean.
Tidak ada dependency produksi baru; 61 deklarasi features eksplisit lokal/vendor
tetap default-features=false. Audit default implisit masih terbuka.
Goal keseluruhan aktif; hasil ini tidak menyelesaikan parity penuh XHTTP/core.

Sesudah semua proses tes/check selesai dan bukti dicatat, 14 path milik tugas
di /tmp serta target/debug dibersihkan (3.96 GiB apparent), ruang bebas 64.11 GiB.
Artefak baseline/task lain tidak disentuh.

## Increment 54: pipeline packet H2 dan pipe upload

Audit Go primer dialer.go/client.go menunjukkan bahwa loop upload memisahkan
WroteRequest dari penyelesaian PostPacket: request selanjutnya boleh berjalan
setelah write selesai, sedangkan response/error diperiksa goroutine terpisah.
Pipe memakai limit max(0,maxUpload-buf.Size), admission per buffer 8192 byte,
ReadMultiBuffer mengambil batch lalu membaginya sesuai maxUpload. Error upload
meng-interrupt reader dan menghentikan split batch, sehingga writer terblokir
dibangunkan. Jalur Rust sebelumnya memakai duplex 64 KiB dan menunggu seluruh
PostPacket; ini membatasi H2 menjadi satu upload sampai response selesai.

Client H2 kini memakai h2 sender bersama dengan body producer, flow-control
send/receive, response reader lazy serta token per request. Observer write
membaca frame yang benar-benar diterima AsyncWrite, memisahkan preface/header/
payload, dan memberi sinyal packet setelah END_STREAM di-flush ke transport;
body yang baru diproduksi atau masuk antrean h2 belum membebaskan packet
berikutnya. Sender/body flow tetap hidup saat response headers datang lebih
awal. Pool H1 raw tetap terpisah. Ini belum menyamakan SETTINGS/frame/HPACK
fingerprint, header default, idle/keepalive atau semua error lifecycle Go.

Loop packet menggunakan pipe bersama yang sudah dibandingkan dengan Go,
UploadWriter dengan admission 8192 byte, batching dan split maxUpload. Tugas
PostPacket berjalan sendiri; default client menunggu write trace, bukan response.
Error meng-interrupt pipe dan menghentikan split batch terkait. Permintaan yang
sudah berjalan tetap mempunyai owner sendiri. Waktu interval hanya diterapkan
bila batas From positif, mengikuti Go. Cancellation/close serta seluruh race
antara response, read EOF, abort body dan request belum dianggap parity penuh.

Verifikasi yang disiapkan: peer H2 menahan response seluruh upload sampai
24576 byte/24 packet diterima, client Go primer Dial dibanding client Rust dengan
CA verify; tes flow-control menahan credit pada payload 2 MiB dan memeriksa
trace belum selesai, kemudian membedakan write selesai dari response 200/503;
tes error membangunkan writer yang terblokir di pipe. Hasil akhir ditambahkan
sesudah semua tes dan interop regresi dijalankan.

Audit SplitSize menemukan bahwa Go tidak mengisi packet dengan sebagian buffer
berikutnya setelah buffer pertama muat. Dua buffer 8192 dengan maxUpload 10000
menghasilkan [8192,8192], bukan [10000,6384]. Split Rust diperbaiki untuk
mempertahankan batas itu dan dibandingkan dengan 48 kasus fungsi Go asli,
termasuk buffer kosong, oversized buffer dan beberapa buffer yang tidak muat
bersama. Penggabungan seluruh output Rust juga harus mempertahankan payload.

Observer write menunggu END_HEADERS pada CONTINUATION bila END_STREAM berada
pada HEADERS yang terfragmentasi; header/data parsial belum menandai write
selesai. Lease trace dilepas ketika response reader/future dibatalkan agar
notifikasi tidak tertinggal pada registry. Body response H2 dikuras sebelum
status non-200 dikembalikan. Kapasitas peer rendah/reconnect ke koneksi baru,
Go sync.Pool per-P/GC, default browser/gzip, downloadSettings, H3/REALITY,
header/HPACK/SETTINGS fingerprint dan seluruh race/reset/cancellation tetap
gap yang harus diselesaikan. Ini bukan penyelesaian seluruh XHTTP atau core.

Hasil akhir increment54: `cargo test --offline --lib` lulus 971, gagal 0,
ignored 30 (11,63 detik); suite XHTTP dengan `--include-ignored
--test-threads=1 --nocapture` lulus 29, gagal 0 (35,11 detik).
`cargo check --offline --all-targets` dan format lulus. Interop mencakup
72 transport, 72 protocol/core, 75 kasus inbound per server, 30 reuse,
11 trace queue, 20 trace H1, 48 split serta pipeline 24 packet sebelum response.
H2 reuse pada skenario yang diuji tetap sama; hitungan H1 packet-up Go/Rust
masih berbeda: one 9/7, default 14/9, concurrency 14/9, reuse 13/9,
requests 13/12. Hasil tersebut tidak membuktikan parity pool H1.

Baseline primer tetap commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`,
checkout read-only bersih. SHA256 `common/buf/multi_buffer.go`:
`060127bcf472bb18c15f901c31e354b32ff7c88a97543470a0f25ce170c2a5d4`;
`transport/internet/splithttp/dialer.go`:
`06f70a8d17fee0ddde708d2fd957bd3a2ebb02d325660e9a45208b387849af5a`;
`client.go`: `b528c116a72e77cb51e4fb1978a07d0e92d6b0587e0bafb3011d4891a63499dc`.
Tidak ada dependensi baru; audit 61 deklarasi feature eksplisit tetap memakai
default-features=false (dependensi implicit-default masih gap terpisah).
Inventaris struktur diregenerasi: 277 path wajib masih hilang; 77 schema
canonical dan descriptor set identik. Tes WS interop tidak dijalankan ulang
pada increment ini; ketidakstabilan WS historis belum dinyatakan selesai.
Setelah bukti disimpan, 13 path milik increment54 di `/tmp` dan `target/debug`
dibersihkan (3,98 GiB apparent; ruang bebas 63,70 GiB).

## Increment 55: pemilihan koneksi H2 saat kapasitas peer penuh

Audit `createHTTPClient` primer menunjukkan transport H2 tidak mengaktifkan
StrictMaxConcurrentStreams. Dependensi Go yang dipin adalah x/net v0.63.0;
checkout memakai Go 1.27 sehingga `transport_wrap.go` menyerahkan pool ke
net/http Go, bukan transport legacy. Implementasi Go menilai stream aktif,
reservation dan pending reset, lalu membuka koneksi baru jika semua kandidat
penuh. Fungsi skenario SDK `testTransportPoolConnHTTP2NoStrictMaxConcurrentRequests`
menggambarkan pemilihan koneksi tertua yang mempunyai slot; fungsi ini dibaca
sebagai referensi, tidak diklaim dijalankan sebagai Test Go pada increment ini.

Rust sebelumnya hanya menyimpan satu koneksi H2; sender yang di-clone bisa
mengantre stream berikutnya di koneksi penuh. Pool sekarang mempertahankan
beberapa koneksi, memilih kandidat tertua yang belum mati dan masih punya
kapasitas, lalu membuka koneksi tambahan bila tidak ada kandidat. Stream
request dialokasikan ketika lock pool masih dipegang, sebelum tugas body dan
response dijadwalkan, sehingga permintaan bersamaan tidak meninggalkan
reservation yang belum terhitung. Error alokasi stream menandai client closed.
Koneksi penuh tetap dipertahankan untuk stream yang sedang berjalan.

h2 memakai default-features=false dan hanya fitur `unstable` untuk observasi
jumlah active streams; tidak ada dependency baru. Limit sebelum SETTINGS
pertama ditetapkan 100 sesuai Go. Ini bukan penyamaan seluruh SETTINGS atau
fingerprint H2. Audit 62 deklarasi features eksplisit lokal/vendor lulus;
dependensi dengan default implisit masih perlu diaudit terpisah.

Peer H2 mandiri membatasi stream serentak ke 1/2/3, menggemakan request body
sebelum EOF, dan mempertahankan enam stream. Setelah satu ditutup, lima stream
lain harus bisa menulis dan menerima payload kedua. Client Go asli (xh.Dial)
dan Rust memakai TLS dengan CA verify, satu slot XMUX dan peer yang sama;
peer menghitung TCP serta request per koneksi. Tes h2c Rust memeriksa skenario
batas yang sama. Hasil awal tes peer gagal karena RST_STREAM CANCEL saat close
malah dianggap panic; peer diperbaiki untuk menerima penutupan itu. Audit fixture
dan perbaikan berikut menjelaskan kegagalan perbandingan kapasitas awal.
Hasil final dicatat setelah regresi selesai.

Reset/PING acknowledgement, peer tanpa batas pada SETTINGS awal (Go default
1000, h2 tanpa limit setelah SETTINGS), peer yang mengubah SETTINGS saat ada reservation,
GOAWAY/retry di antara seleksi dan alokasi, idle eviction, dial coalescing Go,
header/browser/gzip, downloadSettings dan H3/REALITY belum dinyatakan parity.
Perubahan ini tidak menutup gap pool H1 maupun ketidakstabilan WS historis.

Diagnosis fixture: serialisasi SplitHttpConfig menghasilkan `extra:null`.
Go menyimpan field ini sebagai json.RawMessage non-nil, kemudian Build
mengganti konfigurasi dengan zero-value extra sambil mempertahankan host/path/
mode. Akibatnya XMUX satu koneksi hilang dan default tiga slot membuat
perbandingan kapasitas awal memakai pool yang berbeda. Log HTTP/2 Go
menunjukkan koneksi tambahan memang membawa request, bukan koneksi kosong.
Perbandingan awal tersebut bukan bukti perbedaan pool H2 produksi.
Serializer Rust sekarang menghilangkan extra yang absen, dan parser membedakan
extra absen dari null; normalisasi null memakai konfigurasi default seperti Go.
Tes builder independen ditambah tujuh kasus (44 total), termasuk null, object,
array dan boolean; tes lokal memeriksa roundtrip serta override host/path/mode.

Regresi pertama dengan fixture benar lulus 32 tes XHTTP (49,91 detik), 973 tes
library/31 ignored (13,77 detik), dan check all-targets. Log menampilkan panic
di task peer pipeline lama saat client menutup TCP setelah upload lengkap.
Peer sekarang menerima IO close hanya setelah semua packet sudah diterima,
dan kedua pengujian pipeline menunggu JoinHandle peer serta memeriksa 24 packet,
sehingga panic peer utama ikut menggagalkan tes, bukan tersembunyi di task lepas.
Regresi final dijalankan setelah perbaikan harness tersebut.

Hasil XHTTP final lulus 32/32 (41,86 detik), tanpa panic di log. Go/Rust pada
limit 1/2/3 masing-masing memakai 6/3/2 TCP, dengan distribusi request
[1,1,1,1,1,1], [2,2,2], [3,3]. Semua enam stream menerima echo awal;
lima sisanya menerima echo setelah satu ditutup. Suite juga mengulangi
72 transport, 72 core protocol, 75 penolakan/preflight per server, 30 reuse,
44 builder, 20 trace H1, 11 queue, 48 SplitSize dan pipeline 24 packet.
H1 packet-up tetap berbeda pada one/default/concurrency/reuse/requests:
Go/Rust 9/7, 11/9, 14/9, 13/9, 13/12. Tidak ada klaim parity pool H1.

Baseline primer tetap commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`
dan clean/read-only. Sumber dialer/client memakai hash increment54.
SHA256 infra/conf/transport_method.go:
`0311922d5e964579711344c233bf91f734c9391eaef1bd5ed1db2e9909fbae37`;
x/net v0.63.0/http2/transport_wrap.go:
`d874bd94ccadc68566d67a99cf5d548f8704c6bf24c50f3f935fbca32cbabca6`.
Toolchain peer `go1.27.4 linux/amd64`, SDK net/http/internal/http2/transport.go:
`a9159a4e9d269dcd9f2523b6dc115c33a18274fbf0c6031b80f473daa61471cf`;
client_conn_pool.go:
`79937eb312fb6cf57d507c1913f183cc6c5d135f86f6cdd2f05ebebce8b3417c`.
Inventaris diregenerasi setelah perubahan: 277 path wajib tetap hilang,
77 schema canonical/descriptor identik. Rustfmt dan diff check lulus.
Regresi library final lulus 973, gagal 0, ignored 31 (11,61 detik);
check offline all-targets lulus (9,71 detik). WS interop ignored tidak dijalankan
ulang; seluruh goal tetap aktif, bukan selesai karena subset ini lulus.
Cleanup increment55: 21 path milik tugas di /tmp dan target/debug dihapus (4.16 GiB apparent), ruang bebas 55.81 GiB. Baseline dan artefak task lain tidak dibersihkan.

## Increment 56: endpoint download XHTTP dan lifecycle dua arah

Acuan utama tetap `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`, clean dan baca-saja.
`dialer.go` membuat URL/client/XMUX download terpisah dari upload dengan session
ID yang sama. Alamat socket, TLS, host (fallback SNI lalu address), path/query,
headers dan metadata memakai StreamConfig masing-masing. GET mengurangi budget
pool download; POST memakai pool utama. Dua running lease harus dilepas tepat
sekali pada close/error/cancellation. Builder Go menolak downloadSettings pada
mode utama stream-one dan membangun nested StreamConfig saat konfigurasi.
Client MT-box `stream/xhttp/transport.rs` juga memisahkan DownloadContext dan
lease kedua leg; Go primer menjadi acuan perilaku utama.

`download.rs` kini menyediakan Endpoint dan ClientRuntime dengan manager upload
serta download terpisah. Carrier VMess/Trojan/Shadowsocks biasa dan jalur VLESS
memakai runtime ini; API dialer biasa/custom-client/manager juga meresolusikan
downloadSettings. GET memakai endpoint download dan POST endpoint utama.
StreamSettingsConfig menerima address/port; TLS endpoint memakai builder yang
sama dengan outbound, termasuk trust roots, SNI/ALPN dan ekstensi allowInsecure
yang dipertahankan atas instruksi pengguna. Normalisasi memeriksa larangan
stream-one serta nested XHTTP; null downloadSettings tetap berarti absen.

Matriks independen menemukan kehilangan akhir payload saat server target
menutup TCP: respons HTTP Rust berakhir sebelum relay kedua arah selesai.
Overlay diagnostik read-only yang hanya menambah logging pada BufferedReader Go
memperlihatkan data+EOF dari ReadMultiBuffer; adapter Read membuang data saat
mengembalikan error. Baseline produksi tidak dipatch. Kontrol Go→Go membantu
membedakan penutupan server Rust dari masalah payload fixture. Perbaikan final:

- Server H1 memakai satu write yang belum di-flush. Write/flush berikut menunggu
  acknowledgement dari poll_flush socket sebenarnya, sesuai urutan Write+Flush
  Go; kegagalan socket membangunkan writer yang tertahan.
- Shutdown logical connection inbound hanya menguras writer dan mempertahankan
  response/upload sampai full close. Adapter VMess menunggu kedua pump selesai
  normal dengan try_join, sesuai task.Run Go, dan membatalkan pada error.
- AeadStream Shadowsocks membangunkan reader ketika writer membuffer frame serta
  writer saat reader menguras buffer atau gagal. Ini memperbaiki deadlock saat
  reader sudah menunggu response sebelum write terakhir tanpa flush eksplisit.

Tes baru memakai core Go/Rust asli dengan dua reverse proxy HTTP generik di
depan satu listener backend agar kedua leg tetap menuju session server yang
sama. Proxy memeriksa method/role, host/path/query, header, metadata dan versi
HTTP lalu memetakan path/session/sequence ke backend canonical. Proxy bukan
pengganti implementasi protokol Xray. Setiap leg TLS mempunyai CA tersendiri;
verifikasi CA aktif dan host TLS menguji fallback SNI. Matriks meliputi empat
protokol (VMess/VLESS/Trojan/Shadowsocks biasa), packet-up dan stream-up,
sembilan pasangan plain/TLS-H1/TLS-H2 serta dua arah Go/Rust: **144 kasus**.
Setiap flow mengirim 8192 lalu 32768 byte; target menutup setelah echo terakhir.
Assert memeriksa payload, session bersama, tepat satu GET download, POST upload,
sequence packet kontigu dan versi HTTP masing-masing leg.

Lima tes lokal download memeriksa budget/retirement pool terpisah, dua lease
pada shutdown+drop/error, custom upload client, shutdown server yang tetap
menerima upload tanpa response EOF, serta kegagalan socket yang membangunkan
writer flush. Regresi AeadStream memakai duplex 13 byte, read-before-write dan
empat cipher biasa (aes-128-gcm, aes-256-gcm, chacha20-poly1305,
xchacha20-poly1305). Builder diferensial bertambah menjadi **59 kasus**, termasuk
null/object downloadSettings, larangan stream-one, prioritas method/network,
nested mode, unknown security/network dan port invalid/null.

Verifikasi yang sudah selesai:

- `cargo test --offline --lib`: **979 passed, 0 failed, 32 ignored** (11,65 detik).
- `cargo test --offline --lib transport::internet::splithttp -- --include-ignored --nocapture`:
  **38 passed, 0 failed** (19,21 detik), termasuk matriks download 144 kasus,
  72 transport, 72 core protocol, 75 kasus inbound per server, 30 reuse fisik,
  59 builder, 20 trace H1, 11 queue, 48 SplitSize dan pipeline 24 packet H2.
  Tes kapasitas peer H2 limit 1/2/3 tetap memakai 6/3/2 koneksi pada Go/Rust.
- `cargo test --offline --lib proxy::shadowsocks::protocol_test -- --include-ignored --nocapture`:
  **10 passed, 0 failed**, termasuk interop TCP/UDP dengan Go (4,83 detik).
- Kontrol independen dengan fixture yang sama:
  `XRAY_XHTTP_GO_CONTROL=1 cargo test --offline --lib independent_go_xhttp_download_settings_all_protocols_and_transports -- --ignored --nocapture`:
  **144 kasus Go→Go lulus** (13,52 detik). Kedua core memakai Go asli, tanpa
  runtime transport/protokol Rust. Readiness SOCKS menunggu listener saja,
  maksimal dua detik; kegagalan flow/payload tidak di-retry atau ditoleransi.
- `cargo check --offline --all-targets`: **lulus** (49,70 detik termasuk antrean
  build lock). Warning profile/homepage vendor tetap ada, bukan error build.
- `python3 testing/parity/structure.py` dan
  `python3 testing/parity/structure.py --check --verify-schemas`: inventory segar,
  **77 schema canonical/descriptor identik**, **277 path wajib masih hilang**
  (131 source, 109 test, 10 generated, 27 other).
- Rustfmt dan git diff --check lulus. Audit 62 dependency yang secara eksplisit
  mendeklarasikan features memastikan semuanya default-features=false; ini
  belum membuktikan semua dependency dengan default implisit sudah diminimalkan.
  Tidak ada dependency baru untuk increment ini.

H1 packet-up masih berbeda pada one/default/concurrency/reuse/requests:
Go/Rust 9/7, 12/9, 11/9, 13/9, 14/12 pada run ini. Tidak ada klaim parity
pool H1. Proxy generik dapat mencatat EOF/reset saat core ditutup setelah assert
payload berhasil; semua trailer/error/race teardown belum terbukti setara.
WebSocket interop ignored tidak diulang di increment ini, sehingga timeout
rawRequest intermiten dari increment sebelumnya tetap gap.

Batas lainnya: jembatan JSON belum menggantikan seluruh builder protobuf
canonical atau validasi nested TLS/sockopt. Download non-XHTTP, REALITY/finalmask,
H3, socket options/dialerProxy dan pewarisan sockopt.penetrate belum tersedia;
runtime menolak konfigurasi yang belum didukung secara eksplisit. Manager per
runtime/outbound belum mengikuti kunci global (destination, MemoryStreamConfig
pointer) Go. Pool H1/per-P/GC, SETTINGS dinamis, reset/PING/GOAWAY/retry/idle,
header browser/gzip/masquerade, trusted-XFF dan seluruh lifecycle/cancellation
belum parity. Seluruh goal tetap belum selesai.

SHA256 baseline yang diperiksa ulang:

| Sumber primer | SHA256 |
| --- | --- |
| transport/internet/splithttp/dialer.go | `06f70a8d17fee0ddde708d2fd957bd3a2ebb02d325660e9a45208b387849af5a` |
| transport/internet/splithttp/client.go | `b528c116a72e77cb51e4fb1978a07d0e92d6b0587e0bafb3011d4891a63499dc` |
| transport/internet/splithttp/hub.go | `aed38c96e021957f1f285b5b785802bfc16e746e94536d2ab6dfc0ed6fe754ad` |
| common/task/task.go | `fe387a8e47158aefc6135505861245401c7c49d7df60759f25f61761453fcb0e` |
| proxy/shadowsocks/server.go | `3539533fab38231ea01acd3ea0f489c94d72060409f47943b2bec8ac8aa7e639` |
| infra/conf/transport_method.go | `0311922d5e964579711344c233bf91f734c9391eaef1bd5ed1db2e9909fbae37` |
| infra/conf/transport_internet.go | `d07fb2fe1f3935f86396564afb26d79e0cfe865adc5dd52bd694f5cff8518d9c` |

Cleanup increment56: 54 path milik tugas di /tmp dan target/debug dihapus (4.72 GiB apparent); ruang bebas 47.61 → 52.34 GiB. Hasil dan hash telah dicatat di atas; baseline serta artefak task lain tidak dibersihkan.

## Increment 57: padding respons stream-up dan penutupan session

Audit `hub.go` primer menemukan respons stream-up hanya menjalankan periodic
padding jika Referer nonempty atau obfuscated padding diterima, dan
ScStreamUpServerSecs.To positif. Interval disampling sekali saat Periodic
dibentuk. Nilai nol menormalkan 20–80 detik; nilai negatif menonaktifkan
periodic padding. Respons stream-up memakai Cache-Control no-store dan
X-Accel-Buffering no, tanpa Content-Type SSE yang khusus downlink.
Rust sebelumnya menjalankan padding tanpa syarat, menormalkan negatif ke
default, sampling interval tiap tick dan memberi header SSE pada upload.

Fixture baru `testdata/stream_up.go` menjalankan listener primer asli dan
observer net/http H1 atau x/net/http2 h2c, lalu observer yang sama menuju
listener Rust. Payload upload di-echo lewat GET, body POST diamati selama
periode yang ditentukan, lalu GET ditutup selagi upload writer tetap terbuka;
POST harus berakhir EOF normal. Tujuh variasi per versi: legacy Referer,
legacy query tanpa Referer, obfs query/header/cookie, interval -1 dan nol.
Kontrol standalone Go telah lulus 14 variasi. ListenXH memakai nonzero port
karena port nol merupakan cabang Unix di baseline; baseline tetap baca-saja.
Regresi awal Rust gagal pada legacy query tanpa Referer: 128 byte padding
muncul meskipun Go tidak mengirimnya. Perbaikan menambahkan syarat marker,
mempertahankan interval negatif saat normalisasi, sampling interval sekali,
menghapus SSE pada respons upload dan mengganti task/duplex padding dengan body
stream yang berhenti langsung ketika session ditutup. Tidak ada worker timer
terlepas setelah body dibuang. Tes Go/Rust 14 skenario per server lulus
(7,39 detik); tes waktu virtual memeriksa interval yang sama untuk sembilan
tick dan close yang mendahului tick berikut. Header SSE diperiksa absen;
seluruh header/content sniffing dan waktu flush head belum diklaim identik.

Regresi XHTTP pertama lulus 39 tes tetapi matriks downloadSettings gagal saat
start core: AddrInUse. Fixture lama melepas kedua port sebelum reverse proxy
membuka endpoint ephemeral. Kedua port kini tetap direservasi sampai core yang
bersangkutan akan dimulai; from_config Rust dirakit sebelum reservasinya
lepas. Listener core fixture dipisahkan ke 127.57.0.1. Flow jaringan tidak
di-retry. Namun run paralel tetap gagal AddrInUse, termasuk fixture protokol
lama lain pada start Rust. Snapshot /proc/net/tcp saat gagal memperlihatkan
socket LISTEN pada port yang baru dilepas reservasinya; penyebab kepemilikan
socket/race belum terbukti. Jangan mengklaim perbaikan reservasi menutup masalah
ini. Trace strace dihentikan oleh ptrace(PTRACE_LISTEN) IO error dan tidak
menjadi bukti hasil regresi. Matriks downloadSettings standalone lulus 144
kasus (10,51 detik). Regresi lengkap berikut dijalankan --test-threads=1 untuk
memisahkan verifikasi wire dari konkurensi handoff port; paralel tetap gap.

## Increment 58: patch h2 lokal dan pembandingan wire Go

Atas instruksi pengguna, dependency yang memerlukan perubahan perilaku dapat
di-vendor dan dipatch secara lokal. h2 tetap versi 0.4.20 yang sebelumnya ada
di lockfile; root dependency dipin dan [patch.crates-io] mengarah vendor/h2.
Source patch diambil dari baseline client MT-box baca-saja, bukan dependency
path ke checkout baseline. Archive crates.io h2-0.4.20 SHA256:
`7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.
Patch MT-box SHA256 saat dibaca:
`8b0d5caf23e24c1bd4d8a64d49aeaef89c639e64617040e71816dff033133083`.
Semua source cocok dengan archive+patch. Manifest baseline juga punya dua
perubahan default-features=false di luar diff; keduanya diperiksa terpisah,
lalu disertakan dalam diff lokal lengkap beserta indexmap/dev-tokio. .gitignore
vendor juga tidak lagi menyembunyikan Cargo.lock agar arsip asli ikut tersedia
pada checkout bersih; isi lockfile/license tetap identik.

`testing/parity/vendor_h2.py` memeriksa checksum archive cache, menerapkan
XRAY-PATCH.diff dengan zero fuzz dan membandingkan seluruh 69 file (kecuali
dua metadata patch). LICENSE dan Cargo.lock crate dipertahankan. Catatan sumber
serta API ada di vendor/h2/XRAY-PATCH.md. Dependency root hanya memakai
unstable untuk active-stream observation, tetap default-features=false.
Semua penambahan builder library bersifat opt-in; consumer lain seperti Hyper
mempertahankan default sampai memanggil API baru. API tambahan remote SETTINGS
atau MASQUE bukan klaim dukungan MASQUE lengkap; h3 belum menjadi dependency
runtime proyek ini dan H3 tetap gap.

XHTTP mengaktifkan urutan pseudo-header Go (:authority, :method, :path, :scheme)
dan pilihan indexing/Huffman HPACK Go. Opening SETTINGS memakai ENABLE_PUSH=0,
INITIAL_WINDOW_SIZE=4 MiB, MAX_FRAME_SIZE=1 MiB, MAX_HEADER_LIST_SIZE=10 MiB;
WINDOW_UPDATE koneksi awal 1 GiB di atas default 65535. Ambang update stream
4096 byte atau saat menggandakan window tersedia mengikuti inflow.add primer,
bukan threshold adaptif MT-box. Ini belum menyamakan policy update koneksi,
PING/GOAWAY/retry/idle atau h2Params penuh.

Unit library vendor dijalankan dari copy terisolasi di /tmp, target di bawah
target/debug milik xray-rs: 70 passed, 1 ignored, 382 filtered (11,35 detik).
382 fixture HPACK upstream memerlukan berkas yang tidak disertakan archive;
fixture tersebut di-skip secara eksplisit, bukan dinyatakan lulus. Satu tes
ignored upstream test_evicted_overflow tetap diabaikan. Pengujian --offline
awal tidak dapat meresolusikan dev dependency quickcheck dari index cache;
`cargo test --locked --manifest-path ... --no-default-features --lib -- --skip hpack::test::fixture`
lalu mengunduh dev dependency dan lulus dengan lockfile asli. Runtime build
root tetap offline.

Test baru memakai client x/net/http2 Go nyata dan peer wire Rust sederhana,
lalu jalur Client XHTTP Rust yang sama ke peer wire lain. Peer mencatat payload
SETTINGS, opening WINDOW_UPDATE dan lima blok HPACK pada koneksi yang sama,
termasuk path berulang, Authorization dan header besar berulang untuk menguji
dynamic-table/eviction. ACK SETTINGS dikenali terpisah. Pembandingan lulus
(0,57 detik): SETTINGS, kredit koneksi dan kelima blok HPACK identik byte demi
byte. Header yang dipilih fixture sengaja deterministik; ini belum membuktikan
urutan seluruh header Go dari map atau pseudo/header/error seluruh transport.

Library root lulus 980 passed, 34 ignored, 0 failed (16,27 detik) setelah
patch h2 dan perubahan produksi increment57/58. Check offline all-targets
lulus (1 menit 32 detik, termasuk build ulang). Audit 67 dependency dengan
features eksplisit memastikan default-features=false; dependency dengan default
implisit tetap memerlukan audit terpisah. Cargo tree -i h2 menunjuk vendor/h2
untuk xray-rs, Hyper, Hickory-net dan Pingora-core. Provenance 69 file lulus,
rustfmt dan diff check lulus; inventory/schema diperiksa ulang di akhir.
Dua run paralel suite XHTTP lulus 40 tes dan gagal start matriks download karena
AddrInUse; run diagnostik lain juga gagal fixture protokol lama. Tidak ada klaim
suite paralel seluruhnya lulus. Regresi serial (`--test-threads=1`) lulus 40 tes tetapi matriks download gagal
saat Shadowsocks/stream-up upload TLS-H2/download plain ke server Go: EOF sebelum
payload pertama (0/8192). Ini kegagalan payload, bukan hanya startup, dan belum
diketahui penyebabnya. Dua run matriks standalone sesudah patch h2 lulus 144 kasus
masing-masing (10,51 dan 11,22 detik; yang kedua memakai debug peer/Rust).
Tidak ada functional retry, skip varian atau pelemahan assert payload.
Kegagalan intermiten bind maupun EOF tersebut tetap terbuka; passing standalone
bukan bukti perbaikannya. Seluruh perubahan produksi dipertahankan reviewable
beserta hasil gagal/lulus, tanpa klaim regresi XHTTP bersih.

Perintah reproduksi root pada increment ini memakai CARGO_PROFILE_DEV_DEBUG=0
untuk mengurangi artefak debug; optimisasi/fitur produksi tidak diubah:

- `cargo test --offline --lib`
- `cargo test --offline --lib transport::internet::splithttp -- --include-ignored --nocapture`
- `cargo test --offline --lib transport::internet::splithttp -- --include-ignored --nocapture --test-threads=1`
- `cargo test --offline --lib independent_go_xhttp_download_settings_all_protocols_and_transports -- --ignored --nocapture`
- `cargo check --offline --all-targets`

Inventory diregenerasi sesudah perubahan dan verifikasi descriptor/schema
memastikan 77 canonical identik; 277 counterpart wajib tetap hilang. Check
rustfmt, diff dan provenance h2 lulus. Satu warning unused import proto xdns
ada pada kedua baseline/target. Tidak ada perubahan pada checkout Go primer.

Sumber x/net/http2 primer v0.63.0 yang diperiksa:
transport.go SHA256 `65813b29f50cca84bfe9b1df9394662f40417f80653c53f8a97397e9aaff6e35`;
flow.go `fedf89792079bcd134e4c41da64f5ac99a0881a681cf5b642c9e086d4e655250`;
internal/httpcommon/request.go
`90095651af5ec9560583099b5783bed12c17f23ffee19c3adfee83785d992fa0`.

Sumber increment57: config.go primer SHA256
`a840d60915336c789b1720ede020334189d335b70a732ce9dc5deb9b93c7faa2`,
hub.go `aed38c96e021957f1f285b5b785802bfc16e746e94536d2ab6dfc0ed6fe754ad`,
common/task/periodic.go
`9758670ebfbd1ba504b6cf2b44a36a8ccb15dc753a1340981fdf110dec466b11`.

Patch h2 lokal final SHA256
`bcad4188a03be0f3d29c99b6aae8640c8416ab2531cf6cbed7bcdd1d47954b0f`.

Check all-targets terakhir sesudah seluruh perubahan fixture lulus (16,75 detik).

Cleanup increment57/58: 51 path milik pengujian di /tmp dan target/debug dihapus sesudah hasil dicatat (4.20 GiB apparent); ruang bebas 59.63 → 63.84 GiB. Baseline, cache dependency dan artefak tugas lain tidak dibersihkan.

## Increment 59: marker readiness peer downloadSettings

Penelusuran kegagalan increment58 memisahkan startup fixture dari transfer
payload. `Peer::start` pada download_test.rs sebelumnya menganggap baris stdout
pertama sebagai readiness. Peer Go primer dapat mengeluarkan warning deprecated
Shadowsocks dari config construction sebelum core.StartInstance selesai.
Menjalankan executable fixture terhadap config Shadowsocks memperlihatkan
warning tersebut dahulu, kemudian marker `ready`. Helper interop_test.rs sudah
mengenali marker secara eksplisit; helper download belum melakukannya.

Trace syscall run sebelum fix (GODEBUG=asyncpreemptoff=1, strace bind/listen/execve)
menunjukkan kasus Shadowsocks/stream-up plain -> TLS-H2 ke server Go gagal EOF
0/8192: reverse proxy melaporkan backend 127.57.0.1:40859 connection refused,
sementara proses peer baru bind lalu memasuki listen saat test telah berjalan.
Ini bukti race startup pada fixture; bukan bukti cacat framing h2. Primary Go
ListenXH memanggil ListenSystem sebelum mengembalikan listener dan marker ready
dicetak setelah core.StartInstance. Peer fixture SHA256 saat diperiksa:
`159698072e14f64fd6675e54d76298d61fe3d80cd622fc5817150f236b5c47fd`.
Warning berasal dari common/errors/feature_errors.go primer SHA256
`d459909b9d31ea9ed880d384a2d2ad3fc9a7be5f8b56b14b10a4c86f99464b97`.

Helper kini membaca sampai marker ready khusus mode instance, mempertahankan
JSON satu baris untuk bridge. Tidak ada retry payload, perubahan timeout aliran,
skip varian atau pelonggaran pemeriksaan byte. Warning awal tetap dicetak sebagai
diagnostik. Kode produksi transport/vendor tidak diubah oleh increment ini.

Hipotesis std::TcpListener tidak memakai SO_REUSEADDR diperiksa dan ditolak:
uji restart setelah server active close lulus sebelum perubahan; strace
menunjukkan setsockopt SO_REUSEADDR=1 pada kedua bind. Tidak ada perubahan opsi
socket yang dipertahankan; test eksplorasi dan instrumentasi context error juga
dihapus. Penelusuran context error sementara memastikan kegagalan AddrInUse
terjadi saat TCP bind, bukan UDP. Run paralel setelah readiness fix tetap gagal
start Rust VLESS/packet-up plain -> TLS-H2, Go server=true (backend=37611,
socks=45495). Tidak ada klaim race bind diperbaiki atau semua EOF yang mungkin
terjadi telah dieliminasi. Hipotesis pewarisan descriptor selama fork belum
terbukti. Run paralel sebelum fix: 39/41 dan 40/41; sesudah fix: 40/41.

Provenance vendor h2 tetap lulus 69 file exact, archive checksum dan zero fuzz.
Check offline all-targets lulus (1 menit 24 detik); rustfmt dan diff check lulus.
Inventory/schema diverifikasi: 77 canonical beserta descriptor identik,
277 counterpart wajib masih hilang (131 source, 109 test, 10 generated, 27 other).
Baseline primer tetap bersih. Parity penuh, H3, h2Params dan kegagalan bind tetap
pekerjaan terbuka.

Verifikasi sesudah fix: suite serial melalui executable test di bawah strace
(`-f -tt -e trace=bind,listen,getsockname`, GODEBUG=asyncpreemptoff=1) lulus
41 passed/0 failed/0 ignored (120,87 detik), termasuk 144 kasus downloadSettings.
Kontrol `XRAY_XHTTP_GO_CONTROL=1` untuk matriks yang sama lulus 144 kasus,
1 test passed (15,12 detik). Semua peer tetap memakai baseline primer read-only;
strace dan GODEBUG dipakai untuk pengamatan scheduling, bukan patch baseline.

Run serial biasa tanpa strace/GODEBUG juga lulus: CARGO_PROFILE_DEV_DEBUG=0
`cargo test --offline --lib transport::internet::splithttp -- --include-ignored --nocapture --test-threads=1`
memberi 41 passed/0 failed/0 ignored (62,82 detik). Ini mencakup tes independen
h2 opening wire, H1 pipeline/retry, stream-up padding, queue, mux, seluruh
carrier/protokol serta downloadSettings. Tidak membuktikan suite paralel bersih.

Cleanup setelah seluruh handle terminal: 18 path milik increment59 di /tmp
beserta target/debug dihapus, 2,79 GiB apparent; ruang bebas 61,05 -> 63,83 GiB.
Baseline, cache dependency dan artefak tugas lain dipertahankan.

## Increment 60: isolasi descriptor fixture matriks core paralel

Kegagalan bind bukan alasan untuk menyimpulkan runtime XHTTP tidak dapat
melayani banyak flow. Run paralel tanpa tracing sebelum perubahan kembali
menghasilkan 40 passed/1 failed (17,73 detik): Rust server Shadowsocks packet-up
plain -> TLS-H2 gagal TCP bind backend=42551. Dua run dengan tracing biasa
justru lulus 41/41 (71,39 dan 45,62 detik); perbedaan scheduling sendiri bukan
bukti perbaikan.

Reproducer terpisah menahan child Command pada pre_exec melalui socketpair:
parent menutup reservasi listener CLOEXEC, bind ulang masih AddrInUse, lalu
bind berhasil setelah child mengeksekusi /bin/true. Fork menduplikasi descriptor;
CLOEXEC menutupnya saat exec berhasil, bukan saat parent menutup descriptor.
Tidak ada perubahan runtime/unsafe Rust yang diadopsi dari eksperimen ini.

Untuk menguji mekanisme pada suite asli dipakai strace execve delay_enter=10ms,
bukan retry aplikasi atau perubahan error bind. Trace sebelum fix menangkap:

- Thread matriks download 2439860 memilih socks 127.57.0.1:34615.
- Child 2440511 dari tes protocol matrix menjalankan pencarian PATH untuk go
  build; percobaan execve 21:27:26.822241 sampai 21:27:27.136902 belum berhasil.
- Parent menutup fd reservasi 27 pada 21:27:26.868165.
- Parent bind fd baru ke 127.57.0.1:34615 pada 21:27:26.871876 gagal EADDRINUSE.
- Child baru berhasil exec /usr/local/go/bin/go pada 21:27:27.147385.

Ini mencocokkan interval pewarisan descriptor dengan konflik yang sebelumnya
hanya diduga. Percobaan menambahkan SO_REUSEPORT untuk meloloskan fixture tidak
dipakai: reservasi bukan server kedua yang dimaksud menerima traffic.

Di baseline Go primer, DefaultListener.Listen memasang getControlFunc yang
memanggil setReusePort. Pada Linux fungsi tersebut mengaktifkan SO_REUSEPORT;
listener TCP Go juga memakai SO_REUSEADDR. Dua listener dengan SO_REUSEPORT
keduanya dapat berbagi alamat/port dengan pembagian koneksi oleh kernel.
ListeningInbound Rust saat ini memakai std::TcpListener (SO_REUSEADDR terlihat
pada trace increment59), belum mengikuti kebijakan SO_REUSEPORT primer.
Perbedaan runtime socket ini tetap gap parity tersendiri; bukan diperbaiki
secara diam-diam untuk menyembunyikan kegagalan test. sockopt_linux.go primer
SHA256 `3f0d3dc3bcf286203595b2bc6014701ea093e570f8bd040b514fb3ef482b9022`.

Helper cfg(test) isolated_core_matrix mengeksekusi ulang executable test yang
sama dengan --exact satu nama, --ignored, --nocapture; marker env child hanya
menghindari rekursi. Dua matriks core (downloadSettings dan protocols both
directions) memakai proses sendiri agar fork test lain tidak mewarisi
reservasinya. Parent tetap menjalankan suite paralel, dua child juga berjalan
bersamaan. Exit child harus sukses; timeout parent 360 detik menutupi timeout
matrix asli 300/240 detik. Tidak ada retry bind, retry payload, serialisasi suite,
skip varian, perubahan target/protokol atau pelonggaran byte assertions.
Seluruh child Go yang dijalankan matrix sudah selesai exec sebelum handoff
reservasi Rust; pembuatan process test lain terjadi di tabel descriptor lain.

Run paralel sesudah isolasi: 41 passed/0 failed/0 ignored (37,55 detik).
Child protocol matrix lulus (13,03 detik); child downloadSettings lulus seluruh
144 kasus (31,19 detik). Scope hasil tetap XHTTP, bukan parity keseluruhan.

Validasi stress sesudah fix memakai command trace yang sama dengan sebelum fix
(termasuk inject execve:delay_enter=10ms): 41 passed/0 failed/0 ignored,
101,34 detik, tanpa EADDRINUSE pada trace. Child protocol matrix: 72 kasus,
28,36 detik; child download matrix: 144 kasus, 101,27 detik. Sebelum fix stress
tersebut memberi 39 passed/2 failed, 41,90 detik, dengan bind gagal pada kedua
matriks (download port34615, protocol port38177). Ini menguji kondisi penyebab,
bukan hanya mengulang run sampai mendapat hasil lulus.

Rustfmt/diff check, provenance h2 (69 file) dan check inventory/schema (77
canonical serta descriptor identik; 277 counterpart masih hilang) lulus.
Baseline primer tetap clean pada commit 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.
Check `CARGO_PROFILE_DEV_DEBUG=0 cargo check --offline --all-targets` lulus
(2 menit 20 detik). Tidak ada penambahan dependency/fitur/vendor pada increment60.

Cleanup increment60: 19 path milik pengujian di /tmp dan target/debug, 2.72 GiB apparent; ruang bebas 53.73 -> 56.44 GiB. Baseline/cache/artefak tugas lain dipertahankan.

## Increment 61: kebijakan reuse port listener sistem

Sumber perilaku adalah DefaultListener.Listen/ListenPacket dan getControlFunc
primer, yang memanggil setReusePort setelah socket options. Linux/Darwin
mengaktifkan SO_REUSEPORT; FreeBSD mencoba SO_REUSEPORT_LB lalu SO_REUSEPORT;
Windows/OpenBSD/OS lain tidak mengubahnya. Error setReusePort diabaikan oleh
pemanggil Go. SystemListener kini membuat socket melalui socket2, mengatur opsi
sebelum bind, menjadikannya nonblocking lalu menyerahkannya ke Tokio. Opsi reuse
port juga nonfatal seperti pemanggil Go. FreeBSD memakai fallback LB lalu reuse
port; Linux/Android dan Apple memakai reuse port; platform lain tetap no-op.

ListeningInbound runtime (TCP dan UDP), alias listen_tcp/listen_system/
listen_system_packet, GrpcListener, SplitHttpHub, UDP Hub dan KcpListener memakai
helper sistem tersebut. Ini berbeda dari isolasi descriptor fixture increment60:
reservasi port fixture tetap eksklusif dan dua matriks tetap diisolasi per proses.
Tidak ada retry bind/payload, serialisasi suite, dependency baru, perubahan fitur
atau unsafe Rust baru. socket2 yang sudah ada tetap default-features=false dengan
fitur all yang menyediakan API opsi socket platform tersebut.

Observer Go baru transport/internet/testdata/reuse_port.go memakai DefaultListener
primer tanpa patch baseline: dua listener TCP dan dua UDP membuka alamat/port
yang sama, kemudian listener Rust bergabung. Untuk IPv4 dan IPv6, masing-masing
32 round trip TCP dan UDP saat berbagi port serta 32 sesudah semua listener Go
ditutup memeriksa payload 2048 byte identik; fase kedua wajib berasal dari Rust.
Pemilik socket eksklusif tetap menyebabkan bind Rust gagal. Distribusi/fairness
kernel tidak dipaksakan menjadi assertion. Tes runtime manager memeriksa dua
inbound TCP/UDP berbagi port, 16 round trip sebelum dan sesudah sibling dihapus,
lalu shutdown melepas port untuk pemilik eksklusif, pada kedua keluarga IP.
Tes rollback bind yang sebelumnya memakai sibling managed kini memakai pemilik
eksklusif, supaya kegagalan yang diuji tetap nyata di bawah kebijakan baru.

Baseline primer tetap clean pada commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. SHA256 sumber read-only:

- system_listener.go: b822d00bb6c6538e96c969db05b1e970f40bf7f0908299dbde1b4b6f9b201e4e
- sockopt_linux.go: 3f0d3dc3bcf286203595b2bc6014701ea093e570f8bd040b514fb3ef482b9022
- sockopt_darwin.go: 41e74ce823943c0962a035010d94f96bea84b35eebf15e532dea5784bdb81727
- sockopt_freebsd.go: 6bf0a5c92ee2e1bce9765da9596f0bb1d398aa670ce37961d1483a6d08180395

Verifikasi independen awal `CARGO_PROFILE_DEV_DEBUG=0 cargo test --offline --lib
independent_go_system_listener_reuse_port_ipv4_and_ipv6 -- --ignored --nocapture`
lulus 1 tes (1,40 detik). Regresi awal library lulus 981 passed/0 failed/35 ignored
(11,64 detik); suite XHTTP paralel --include-ignored lulus 41/41 (34,10 detik),
termasuk 144 downloadSettings, 72 transport dan 72 protocol cases. Sesudah audit
menemukan hub XHTTP/UDP/KCP masih bind langsung, ketiganya juga dihubungkan ke
helper; hasil verifikasi source final dicatat di bawah.

Batas: bukti runtime ini Linux saja; cabang Darwin/FreeBSD belum dieksekusi.
UDP sockopt penuh masih diabaikan oleh SystemListener; backlog TCP masih 1024,
controller masih dijalankan pada accept, bukan sebelum bind, dan kebijakan
wildcard/IPv6 serta keepalive/MPTCP/proxy-protocol belum dibuktikan identik.
SlowDNS tetap mengikuti baseline tambahannya, bukan diubah kebijakan bindnya.
Reuse-port bukan bukti parity penuh listener, KCP, gRPC atau XHTTP. H3/REALITY,
pool H1 per-P/GC, h2Params, timeout intermiten rawRequest WebSocket dan gap lain
yang belum digantikan bukti baru tetap terbuka. Inventory masih menunjukkan
277 counterpart wajib hilang; 77 canonical schema beserta descriptor identik.


Verifikasi source final listener:

- Library: 981 passed, 0 failed, 35 ignored (11,69 detik).
- Interop reuse-port di executable final: 1 passed (0,80 detik), IPv4/IPv6.
- Check offline all-targets: lulus (18,48 detik; check awal 1 menit 41 detik).
- XHTTP paralel sesudah perubahan hub: **40 passed, 1 failed** (25,28 detik).
  Matriks downloadSettings tetap lulus 144 kasus; protocol matrix gagal setelah
  mencetak VLESS/stream-one/TLS-H2, Go server=true. Panic terjadi di
  vendor/h2/src/proto/streams/store.rs:231, assertion self.slab.is_empty(),
  bukan AddrInUse. Child gagal 7,02 detik; parent meneruskan status 101.
- Observasi standalone dengan RUST_BACKTRACE=1 sesudah kegagalan lulus matriks
  72 protocol cases (5,67 detik); ini tidak menghapus bukti kegagalan paralel.

Audit h2 menemukan assertion drop Store hanya aktif lewat fitur unstable, yang
saat ini dipakai XHTTP untuk num_active_streams. Komentar upstream menyatakan
assertion ditujukan untuk pengujian cleanup dan tidak mensyaratkan store kosong
ketika runtime mendadak membuang task. Namun sebab pemicu di aplikasi belum
dibuktikan: eksperimen drop driver dengan satu request queued tidak mereproduksi
panic, sehingga eksperimen itu dihapus. Tidak ada assertion yang dinonaktifkan,
fitur yang diganti atau patch vendor baru pada increment61. Lifecycle/cancellation
h2 ini menjadi pekerjaan terbuka berikutnya; tidak ada klaim suite final bersih.

Verifier h2 tetap lulus checksum archive, zero-fuzz patch dan 69 file exact.
Schema final tetap 77 canonical/descriptor identik serta 277 counterpart hilang.
Audit 25 dependency root dengan features eksplisit semuanya default-features=false;
ini belum audit seluruh dependency implicit/transitif. Rustfmt/diff check lulus.


Cleanup increment61 setelah seluruh handle terminal: 15 path /tmp milik tes beserta target/debug dihapus, 2.57 GiB apparent; ruang bebas 51.70 -> 54.27 GiB. Cache, baseline dan artefak tugas lain dipertahankan.


## Increment 62: kredit receive H2 setelah driver berhenti

Increment61 menyisakan panic Store::drop h2 saat matriks protokol paralel.
Regresi XHTTP awal increment62 dengan backtrace dan instrumentasi assertion
kembali lulus 41/41 (25,90 detik), jadi pengulangan suite saja tidak membuktikan
penyebab. Penelusuran menemukan Recv::release_capacity dapat menambahkan stream
ke pending_window_updates sesudah Connection::drop menjalankan recv_eof(true)
dan membersihkan seluruh queue. Response body/FlowControl dapat hidup lebih
lama daripada driver, sehingga urutan tersebut sah tanpa pelanggaran API.

Reproducer deterministik baru menunggu response DATA, membatalkan dan join
driver, lalu melepas kredit receive sebelum semua handle dilepas. Tanpa patch,
1 test FAILED (0,00 detik): assertion Store::drop menyisakan slab len=1.
Tes ini mereproduksi kelas lifecycle yang sama dengan increment61, tanpa sleep,
retry, perubahan timeout atau pengulangan acak. Tidak ada bukti bahwa setiap
panic yang mungkin terjadi mempunyai penyebab yang sama.

Patch lokal vendor/h2/src/proto/streams/recv.rs hanya menambahkan syarat
stream.state.is_recv_streaming() sebelum mengantrekan WINDOW_UPDATE. Kredit
koneksi/stream dan penolakan release berlebihan tetap diperbarui seperti semula.
Frame writer sebelumnya memang mengabaikan update jika receive side tidak
streaming; guard sekarang juga berlaku saat antrean dibuat, sehingga sesudah
EOF cleanup tidak ada entry baru yang memerlukan driver yang sudah hilang.
Assertion Store tetap unchanged/aktif; fitur unstable tetap hanya untuk
observasi stream. Instrumentasi assertion sementara dihapus. Ini patch h2
xray-rs sendiri, bukan perubahan pada baseline client MT-box atau Go.

Reproducer awal lulus setelah patch. Tes kemudian diperluas menjadi empat
skenario: threshold upstream None atau 4096, response masih streaming atau
END_STREAM sudah diterima. Payload 32768 byte diverifikasi seluruhnya; setelah
driver di-abort dan di-join, release berlebihan harus ditolak, kredit yang valid
kembali nol dan num_wired_streams wajib nol setelah handle body/flow/upload
dilepas. Ini memeriksa cleanup nyata, bukan hanya menghindari panic.

Patch rekonstruksi vendor diperbarui dari archive h2 0.4.20 yang sama:
SHA256 archive 7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118;
SHA256 XRAY-PATCH.diff sekarang
c2dae027dae6e5e08e89f6c80c77cee08498b4c921798cf98b1701521fdcc427.
`python3 testing/parity/vendor_h2.py` lulus checksum, zero fuzz dan 69 file exact.
Tidak ada dependency/versi/fitur baru. Komentar sumber Go independen yang dipakai
untuk membandingkan lifecycle adalah x/net/http2 transportResponseBody.Read/Close
dan DefaultDialerClient.Close primer; Go melepaskan kredit koneksi saat body
ditutup dan tidak memerlukan stream update untuk receive yang selesai/gagal.
Tidak ada klaim menyamakan seluruh perilaku body/cancellation Go.
x/net@v0.63.0/http2/transport.go SHA256
65813b29f50cca84bfe9b1df9394662f40417f80653c53f8a97397e9aaff6e35.

Regresi sesudah patch (sebelum perluasan empat skenario): library 982 passed,
0 failed, 35 ignored (17,24 detik); suite XHTTP paralel --include-ignored lulus
42 passed/0 failed/0 ignored (35,91 detik). Suite tetap memakai peer Go primer
read-only, 144 downloadSettings, 72 transport dan 72 protocol cases, wire H2,
flow-control/pipeline serta kapasitas peer 1/2/3. Hasil ini tidak menyatakan
seluruh lifecycle H2 atau parity penuh XHTTP/core selesai.


Verifikasi final perluasan tes: `CARGO_PROFILE_DEV_DEBUG=0 cargo test --offline
--lib h2_release_capacity_after_driver_shutdown_does_not_retain_stream --
--nocapture` lulus 1 tes/empat skenario (0,00 detik), termasuk kredit valid nol,
release berlebihan ditolak dan wired stream nol; source produksi tidak berubah
setelah regresi library/XHTTP di atas. `cargo check --offline --all-targets`
dengan CARGO_PROFILE_DEV_DEBUG=0 lulus (1 menit 37 detik). Rustfmt/diff check,
verifier vendor serta inventory/schema lulus: 77 canonical dan descriptor
identik; 277 counterpart wajib masih hilang. Baseline primer tetap clean pada
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. Store drop assertion byte-identik
dengan archive; perubahan vendor substantif increment62 hanya guard antrean
receive tersebut. Unit vendor yang dicatat increment58 tidak dijalankan ulang;
pengujian root baru dan regresi wire/flow-control Go memakai vendor yang dipatch.

H3, h2Params penuh, pool H1 per-P/GC, global key/lifecycle pool, REALITY, timeout
rawRequest WebSocket dan gap listener/protokol/struktur yang belum mempunyai
bukti baru tetap terbuka. Passing subset ini belum menuntaskan target 1:1.


Cleanup increment62 setelah handle terminal: 9 path milik tes di /tmp beserta target/debug dihapus, 2.53 GiB apparent; ruang bebas 51.74 -> 54.27 GiB. Cache, baseline dan artefak tugas lain dipertahankan.


## Increment 63: sockopt inbound Linux mark/keepalive/congestion

Audit SystemListener menemukan listen_packet mengabaikan semua sockopt dan
helper inbound Linux hanya mencoba mark sambil mengabaikan error; keepalive/
congestion tidak diterapkan. JSON inbound sebelumnya dapat menerima sockopt
yang tidak dihubungkan ke runtime. Baseline primer getControlFunc justru
menerapkan opsi pada socket sebelum bind, mencatat error opsi tetapi melanjutkan
setReusePort dan bind. Product idle*interval negatif ditolak sebelum pembuatan
TCP listener; UDP mengabaikan field khusus TCP.

Perubahan menghubungkan mark, tcpKeepAliveIdle, tcpKeepAliveInterval dan
tcpCongestion dari JSON dan protobuf ReceiverConfig ke StreamInboundHandler,
ListeningInbound dan SystemListener. StoredInbound serta listener/group
meneruskan opsi agar dynamic API dan lifecycle manager memakai jalur yang sama.
JSON mark diparse int32 seperti Go lalu dipakai sebagai pola bit u32 SO_MARK.
JSON non-object, int32 salah tipe/overflow dan congestion bukan string ditolak;
null memakai default. Field inbound sockopt lain ditolak eksplisit sampai
runtimenya tersedia; ini batas implementasi, bukan klaim builder lengkap 1:1.
SlowDNS dengan sockopt ditolak karena belum terhubung pada carrier baseline
tambahan. JSON nonempty opsi Linux pada platform lain juga ditolak.

Helper inbound Linux menggunakan socket2 untuk mark, keepalive, congestion.
Jenis socket diperiksa sehingga UDP hanya menerima mark dan tidak dipasangi
opsi TCP. Setter mengembalikan error; SystemListener mencatat error nonfatal
seperti Go lalu tetap mengatur reuse-port dan bind. TCP idle*interval negatif
memakai perkalian int32 wrapping seperti Go dan ditolak sebelum bind; opsi diterapkan lagi pada accepted
stream untuk meniru KeepAliveConfig Go. Tidak ada nilai default 15/15/9 yang
dipaksakan: primer mengisi Idle/Interval/Count dengan -1 lalu mengganti hanya
field positif, sehingga nilai kernel yang tidak dikonfigurasi tetap diwarisi.
Nodelay tetap diatur pada accepted stream, bukan sebagai opsi listen UDP.
Tidak ada unsafe Rust, dependency, versi atau fitur baru. Outbound sockopt
belum diperbaiki oleh increment ini.

Observer Go baru transport/internet/testdata/sockopt.go menggunakan builder
JSON infra/conf.SocketConfig.Build serta DefaultListener.Listen/ListenPacket
primer tanpa patch checkout. GetSockopt membaca mark/reuse-port pada UDP; pada
TCP accepted juga membaca SO_KEEPALIVE, idle, interval, count dan congestion.
Rust membaca opsi yang sama lewat SockRef. Dua alamat IPv4/IPv6, TCP/UDP dan
14 konfigurasi memberi 56 kasus: default, mark 63/-1, idle/interval individual
dan gabungan, disable negatif, campuran tanda, reno, congestion yang tidak
tersedia, serta gabungan mark/keepalive/congestion. Kasus 50000*50000 memeriksa overflow
int32 dalam validasi baseline. Run awal 52 kasus cocok setelah
normalisasi terminator NUL getter congestion socket2 menjadi nama string Go;
ini normalisasi representasi getsockopt, bukan perubahan opsi atau wire.

Test manager memeriksa mark=63 pada socket UDP yang benar-benar diterima handler
lalu echo datagram, dan rollback handler bila keepalive campuran tanda gagal
sebelum bind. Tes builder memeriksa opsi melewati wrapper TCP/WS/HTTPUpgrade/
XHTTP, protobuf yang dipertahankan dalam StoredInbound, penolakan field yang
belum didukung dan nilai JSON salah. Run awal tes builder gagal karena fixture
memakai port 0 yang dilewati builder lama; fixture diperbaiki ke 1080 dan tidak
melakukan bind pada test builder. Perilaku konfigurasi port 0 belum diperbaiki
atau dianggap cocok dengan Go pada increment ini.

Baseline utama tetap read-only pada commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. SHA256 sumber:

- transport/internet/sockopt_linux.go: 3f0d3dc3bcf286203595b2bc6014701ea093e570f8bd040b514fb3ef482b9022
- transport/internet/system_listener.go: b822d00bb6c6538e96c969db05b1e970f40bf7f0908299dbde1b4b6f9b201e4e
- infra/conf/transport_sockopt.go: 9fba6eab1f52d0dac18c26b12f828a04762dfe44f08c123218da53faf45b32e3
- /usr/local/go/src/net/tcpsockopt_unix.go: 078d4f4b93ddb98e0f668e8652de2975eb768499d0a8c3e064f0d7e3c66f50ff
- Observer sockopt.go: 5e5a0d971eb9203f093935b435d29525adff25e937fa83f62f4f6b4f67a7871e

Masih terbuka: TFO, receive-original-destination/ancillary UDP, TProxy, v6only,
TCP clamp/user-timeout/maxseg, custom options, interface, MPTCP/proxy-protocol,
controller sebelum bind, backlog/wildcard, platform selain Linux serta outbound
sockopt penuh. SO_MARK pada lingkungan tanpa permission belum diberi fault
injection khusus; hasil observer mengikuti permission kernel pada mesin ini.
H3/REALITY, pool H1 per-P/GC, h2Params, timeout rawRequest WebSocket dan gap lain
yang belum ditutup bukti baru tetap terbuka. Nama file baru transport_sockopt.rs
mengurangi missing counterpart dari 277 ke 276 (130 source, 109 test, 10
generated, 27 other), tetapi implementasinya jelas masih parsial. 77 canonical
schema beserta descriptor identik. Nama file bukan bukti parity selesai.


Verifikasi final opsi socket: `CARGO_PROFILE_DEV_DEBUG=0 cargo test --offline
--lib sockopt -- --include-ignored --nocapture` lulus 8 passed/0 failed
(2,83 detik), termasuk 56 pembandingan Go/Rust serta overflow 50000*50000.
Check offline all-targets final lulus (10,33 detik; check awal 1 menit 17 detik).
Library awal lulus 985/0 failed/36 ignored (11,65 detik). Perubahan final
validasi int32 wrapping dan kasus overflow kemudian diuji ulang lewat suite
opsi di atas; regresi library/XHTTP executable source final dicatat berikutnya.


Regresi executable source final tanpa perubahan selanjutnya:

- Library: 985 passed/0 failed/36 ignored (14,13 detik).
- XHTTP paralel dengan --include-ignored --nocapture: 42 passed/0 failed/0 ignored
  (24,82 detik), termasuk 144 downloadSettings, 72 transport dan 72 protocol cases
  memakai peer primer Go read-only. Assertion cleanup h2 increment62 tetap aktif.
- Check all-targets final: lulus 10,33 detik.
- Rustfmt/diff check, verifier vendor h2 69 file exact dan structure.py --check
  --verify-schemas lulus; 77 schema/descriptor identik, 276 counterpart hilang.

Regresi library/XHTTP tersebut mengeksekusi binary test yang dibangun oleh run
cargo test opsi final (target/debug/build/xray-rs/ab64014e5a9231bf/out/
xray_core-ab64014e5a9231bf), tanpa membangun ulang hanya untuk mengubah filter.
Source produksi dan tes yang dipakai identik dengan pemeriksaan final ini.
Tidak ada perubahan Cargo manifest/lock atau vendor pada increment63. Bukti
masih terbatas pada Linux dan field yang dijabarkan di atas.


Cleanup increment63 setelah semua handle terminal: 14 path /tmp milik pengujian beserta target/debug dihapus, 2.57 GiB apparent; ruang bebas 51.69 -> 54.26 GiB. Baseline, cache dan artefak tugas lain dipertahankan.

### Increment 64 — Linux UDP ancillary/original destination dan vendor socket2

`transport/internet/udp/hub_linux.rs` tidak lagi selalu mengembalikan metadata
kosong dari recv_from. Jalur Linux memakai readiness Tokio `async_io` bersama
`SockRef::recv_from_with_control`, sehingga WouldBlock membersihkan readiness
seperti API Tokio. Panjang payload, panjang control, output flags dan alamat
sumber diteruskan dari recvmsg. Parser cmsghdr membaca bytes native-endian tanpa
unsafe atau asumsi alignment input; length/alignment diperiksa sebelum IPv4
SOL_IP/IP_RECVORIGDSTADDR dan IPv6 SOL_IPV6/IPV6_RECVORIGDSTADDR dipilih. Seluruh
list divalidasi sebelum tujuan pertama dipilih, sesuai ParseSocketControlMessage
Go; IPv4-mapped IPv6 dinormalisasi. Implementasi platform lain tetap parsial.

Helper opsi inbound Linux mengaktifkan original destination hanya pada socket
UDP. Urutannya v6 kemudian v4, kedua setter selalu dicoba; error dikembalikan
hanya bila keduanya gagal. SystemListener tetap mencatat error nonfatal seperti
primer. Hub yang memakai MemoryStreamConfig.socket_settings sudah meneruskan
flag penerimaan metadata pada jalur ini. Ini belum membuka konfigurasi
transparent inbound/protobuf yang sebelumnya ditolak: handler datagram inbound
umum belum meneruskan Target. JSON primer tidak mempunyai field publik
receiveOriginalDestAddress; field sockopt JSON baru tidak diciptakan.

socket2 tetap versi 0.5.10, dipin exact dan dipindah ke vendor dengan
`default-features=false`, fitur `all` yang sudah diperlukan oleh opsi socket
sebelumnya. Tidak ada dependency libc baru pada root atau pelonggaran larangan
unsafe. API aman tambahan di vendor menyediakan recvmsg dengan initialized
payload/control buffer serta setter original-destination IPv4/IPv6. Unsafe kecil
berada di dependency dan memakai jalur alamat zero-initialized yang sudah ada;
komentar safety menjelaskan lifetime exclusive dan byte yang tetap initialized.
Manifest, license dan lock terbitan crate dipertahankan. Workspace mengecualikan
vendor/socket2 dan patch crates.io memilih copy tersebut; socket2 0.6 transitif
milik Tokio tidak dipatch atau dianggap versi yang sama.

Provenance: archive socket2-0.5.10.crate SHA256
`e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678`;
XRAY-PATCH.diff SHA256
`f939baca9b1c9c34c171973aee6bc8c5ea22f55aaca736447c6b25eed0fccbb2`.
`python3 testing/parity/vendor_socket2.py` memverifikasi archive, patch zero-fuzz
dan 13 file persis. Verifier h2 tetap lulus 69 file persis. Pilihan lapisan:
std untuk alamat/tipe dasar, socket2 untuk opsi/bind/recvmsg, Tokio untuk async;
libc tetap detail internal dependency ketika API aman belum tersedia.

Observer baru udp/testdata/original_dest.go membangun peer terhadap primary
read-only. DefaultListener.ListenPacket, udp.ReadUDPMsg dan RetrieveOriginalDest
Go asli dipakai tanpa patch baseline. 80 kasus membandingkan IPv4/IPv6, flag
original-destination on/off, control buffer 0/256, dan payload
0/1/8192/8193/65507. Payload bytes, panjang/noob, output MSG_TRUNC/MSG_CTRUNC,
alamat sumber dan original destination cocok. Control bytes dibandingkan persis
setelah hanya port bind ephemeral dinolkan. Raw control hasil Go juga diparse
Rust; tidak hanya hasil parser Rust dibandingkan terhadap dirinya sendiri.

46 kasus parser mencakup input unaligned, unknown cmsg, pesan gabungan dan
urutan first-match, header/length invalid, seluruh truncation prefix IPv4,
IPv6 dan IPv4-mapped. Ada perbedaan malformed input yang tetap merupakan gap:
Go dapat membaca padding di luar declared msg.Data melalui kapasitas slice,
atau panic bila recognized data terlalu pendek; Rust menolak dengan None.
Run awal test menggunakan 3 byte data dikenali menghasilkan 0.0.0.0:0 pada Go
dan None pada Rust, sehingga tes gagal. Kasus final memakai data kosong untuk
membuktikan panic Go yang ditangkap observer dan penolakan Rust. Perbedaan itu
tidak diklaim sebagai kesetaraan parser semua input. Socket kernel valid pada
80 kasus tidak memperlihatkan perbedaan tersebut.

Bukti baseline utama tetap commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, checkout bersih read-only. SHA256:

- udp/hub_linux.go: 4fb8acc4b7d3740dcb59ae05a5dd3722ece167d72c27bf069abcaadde8fee21a
- udp/hub.go: 3b48b19ef335b4e96b3660b425cbba8851fd99e6957fd0a2a6ba9ae8aa21b329
- sockopt_linux.go: 3f0d3dc3bcf286203595b2bc6014701ea093e570f8bd040b514fb3ef482b9022

Regresi source produksi final (sebelum perluasan test peer dua arah, tanpa
perubahan produksi selanjutnya): library 985 passed/0 failed/37 ignored
(15,64 detik), sockopt 8/8 termasuk 56 kasus Go/Rust (7,12 detik), XHTTP paralel
42/42 (30,91 detik) termasuk matrix download/transport/protocol Go. Check offline
all-targets lulus (21,42 detik). Test UDP 80 socket + 46 parser lulus 1,30 detik.
Tidak ada retry bind atau pengiriman payload ditambahkan. Kontrak ini hanya
membuktikan jalur recvmsg/original destination Linux pada kasus yang disebut.

Audit lanjutan Hub menemukan gap yang belum diperbaiki increment ini: buffer
Rust 65535 versus buf.Size Go 8192, enqueue .send().await versus nonblocking drop
saat cache penuh, kapasitas 0 panic versus channel rendezvous Go, dan close
hanya flag atomik sehingga read tertunda/socket dapat tetap hidup. Error read
juga belum selalu mengakhiri loop seperti Go. Selain itu TProxy/NAT integration,
inbound umum/protobuf, custom packet masks, seluruh platform, full sockopt,
H3/REALITY/XHTTP h2Params, H1 pool per-P/GC dan timeout rawRequest WS tetap gap.
276 counterpart wajib masih hilang (130 source, 109 test, 10 generated, 27
other); schema/descriptor 77 identik. Ini kemajuan parsial, bukan full parity.

Verifikasi peer final increment64:
`CARGO_PROFILE_DEV_DEBUG=0 cargo test --offline --lib
independent_go_udp_original_destination_and_recvmsg -- --include-ignored
--nocapture` lulus 1/1 (1,46 detik; build test 31,41 detik). Selain 80 socket
snapshot dan 46 parser cases, empat pertukaran Go -> Rust / Rust -> Go pada
IPv4/IPv6 benar-benar mengirim payload 8193 byte ke penerima 8192 byte; payload,
source, MSG_TRUNC dan tujuan asli diverifikasi pada kedua implementasi.
Observer final SHA256
`67f03c63d35e13fa56b76c410d37525121377366d4c07ffb9b40dd1f2337801a`.
Full library/sockopt/XHTTP sebelumnya memakai produksi yang sama; setelah itu
hanya observer dan test UDP ditambah, tanpa perubahan runtime atau vendor.
Rustfmt/diff check, verifikasi dua vendor dan inventory --check --verify-schemas
juga lulus. Warning manifest smux yang sudah ada tidak diperlakukan sebagai
error kompilasi baru. Baseline primer tetap bersih.


Cleanup increment64: 14 path target/debug dan /tmp milik pengujian dihapus setelah semua proses terminal; 2.56 GiB apparent, ruang bebas 51.69 -> 54.25 GiB. Cache dan baseline tetap dipertahankan.

### Increment 65 — UDP Hub queue, buffer, close/read-error dan Mio EPOLLERR

Alur Hub dibandingkan ulang dengan primer `transport/internet/udp/hub.go`.
Buffer receive kini `DEFAULT_BUFFER_SIZE` 8192 (Go buf.Size), control tetap 256;
datagram kosong dibuang. Paket sumber/tujuan memakai jalur ancillary Linux
increment64. Enqueue kini nonblocking: antrean penuh membuang paket baru,
bukan menunggu ruang atau menahan pembacaan socket. Cache menyimpan packet
ownership secara bounded dengan VecDeque; dropped Buffer dilepas oleh Rust.
Capacity(0) tidak lagi panic. Cache hanya melakukan handoff bila recv sudah
menunggu, mengambil waker pembaca saat commit sehingga satu waiter tidak
menerima dua paket. Pembatalan recv menghapus registrasinya; bila handoff
sudah committed tetapi future dibatalkan sebelum dipoll kembali, paket milik
receive itu dibuang, bukan diberikan kepada receive berikutnya. Pilihan opsi
tetap berurutan last-wins dan flag socket original-destination tetap memaksa
metadata aktif sesudah opsi Hub diterapkan.

Kepemilikan fd dipindah ke HubSocket Mutex<Option<UdpSocket>>. Reader/writer
hanya meminjam socket selama poll nonblocking tanpa menyimpan guard lintas
await. close mengambil/drops socket secara sinkron, lalu membangunkan task
melalui CancellationToken. Reader tidak lagi memegang Arc<UdpSocket> yang
mempertahankan port setelah close. close idempotent; local_addr tetap tersedia,
write_to/send_to setelah close error, buffered packets tetap dapat dikuras.
Drop Hub menutup socket, termasuk sebelum read task pertama kali dipoll.
Writer menggunakan gate agar hanya satu poll_send_to tertunda, sesuai write
lock fd Go dan aturan satu write-waker Tokio. Setiap read error mengakhiri loop
serta menutup cache via PacketSender Drop, bukan diabaikan hingga close.
Read error sendiri mempertahankan socket sampai Close, mengikuti Go. Guard
PacketSender dibuat sebelum spawn agar future task yang belum dipoll juga
menutup cache ketika runtime membuangnya. Return string/error-kind ditujukan
untuk kontrak Rust; identitas error Go net.ErrClosed belum dipetakan global.

read_udp_msg Linux sekarang memakai poll helper: poll_recv_ready, try_io
READABLE dan recvmsg vendor socket2. WouldBlock menghapus readiness dan
mendaftarkan ulang waker tanpa busy loop atau retry payload. Refaktor ini
memungkinkan fd dilepas sinkron tanpa future async memegang borrow socket.
Cabang platform lain menggunakan poll_recv_from; metadata non-Linux tetap
parsial dan belum diberi bukti interop platform tersebut.

Tes read error nyata mengungkap gap dependency: connected UDP ke port loopback
tertutup menghasilkan SO_ERROR=ECONNREFUSED tetapi reader timeout. Diagnosis
sekali membaca SO_ERROR memastikan error ada; diagnostic panic awal juga
meracuni lock yang masih dipegang dan menyebabkan abort saat cleanup. Kode
diagnosis itu dihapus dari test final. Penyebab runtime: Mio epoll hanya
melabeli EPOLLERR sebagai error/write closure, sedangkan mask polling Read
Tokio 1.54.1 hanya READABLE|READ_CLOSED. Go runtime/netpoll_epoll.go memasukkan
EPOLLERR dalam wake baca maupun tulis. Patch kecil vendor Mio 1.2.5 memasukkan
EPOLLERR pada event::is_readable; is_error dan jalur write/closure tetap aktif.
Tes yang sebelumnya timeout kemudian lulus tanpa injeksi error produksi,
penundaan/retry pengiriman, menutup socket pengganti, atau melemahkan assertion.
Perubahan berlaku pada selector epoll Linux/Android yang memakai file tersebut;
verifikasi runtime saat ini hanya Linux. Selector platform lain tidak diubah.

Mio dipin melalui patch crates.io exact 1.2.5, mengikuti versi resolved yang
sudah dipakai. Tidak ada root dependency/fitur baru; Tokio 1.54.1 menggunakan
mio default-features=false dan mengaktifkan os-poll/os-ext/net sesuai fitur net
serta process yang sudah ada. Manifest/license/published lock archive utuh.
Tidak ada unsafe baru atau perubahan vendor h2/socket2. Provenance Mio archive
SHA256 `20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a`;
local patch SHA256
`764ce31a0d15edc7e92901a4ba8f9f181224fbc8d511dd421c7381d9c216aaf8`.
Verifier `python3 testing/parity/vendor_mio.py` menguji checksum archive, patch
zero-fuzz dan 71 file exact. Published .gitignore tidak menyembunyikan file
patch/lock yang diperlukan. h2 69 dan socket2 13 file tetap exact.

Observer `udp/testdata/hub.go` memakai ListenUDP/Hub asli primary read-only dan
controller hanya untuk mengamati fd/ICMP. 14 kasus = IPv4/IPv6 dikalikan buffer,
full capacity1/2/256, zero capacity, idle close dan read error. Go menunggu
socket queue kosong lewat MSG_PEEK nonblocking dan goroutine Hub kembali IO
wait sebelum menguras cache; tidak memakai sleep untuk menebak paket sudah
diproses. Case zero memastikan receiver sudah blocked, membatalkannya lalu
memastikan paket tanpa waiter dibuang sebelum handoff berikutnya. Setiap case
membandingkan close dua kali, retained local address, exclusive immediate
rebind dan write-after-close; idle juga membuktikan WriteTo payload/source.
Buffer case mengirim kosong diikuti 1/8192/8193/65507 byte, memeriksa SHA256,
panjang, source dan original target. Read error memakai UDP connect + datagram
ke port tanpa listener dan ICMP kernel; cache ditutup, port masih dimiliki
hingga Close, lalu exclusive rebind berhasil. Tidak ada NAT diperlukan untuk
original-destination kernel pada datagram langsung.

Rust menjalankan skenario yang sama dan membandingkan setiap hasil JSON
terhadap Go. Test tambahan Rust memeriksa cancelled committed handoff dan Drop
sebelum read task berjalan. Fixture Rust yang memeriksa immediate exclusive
rebind dijalankan dalam subprocess fd table sendiri: spawn paralel test lain
dapat mewariskan CLOEXEC fd sementara sebelum exec, terbukti pada run awal
assert rebind di Drop. Isolasi hanya fixture; suite tidak diserialisasi global
dan tidak ada bind retry. Run awal setelah menambah WriteTo observer juga
membandingkan test binary lama dengan observer baru dan gagal karena field
outbound belum ada pada binary; source final dibangun ulang lalu lulus.

Baseline primer bersih pada commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. SHA256 sumber bukti:

- primary udp/hub.go: 3b48b19ef335b4e96b3660b425cbba8851fd99e6957fd0a2a6ba9ae8aa21b329
- /usr/local/go/src/runtime/netpoll_epoll.go: e4b6d6acbb1cc36a552cd64f7fcbc7f21962f2edf88ca6e75193f673c4e4ae92
- Observer hub.go final: 9061ef3b1ccb9ba1e06a0a1857ebd2120997865f943c2976856da91c9681503b

Verifikasi source produksi dan test final:

- `CARGO_PROFILE_DEV_DEBUG=0 cargo test --offline --lib udp_hub --
  --include-ignored --nocapture`: 4 passed/0 failed, 6,28 detik, termasuk
  14 pembandingan Go/Rust dan test Hub TUN yang sudah ada.
- Library default: 987 passed/0 failed/38 ignored, 16,07 detik.
- XHTTP paralel include-ignored: 42 passed/0 failed, 27,72 detik, termasuk
  matrix Go download/transport/protocol; runtime h2 assertion tetap aktif.
- Original-destination UDP: 1 passed, 2,71 detik, 80 socket cases, 46 parser
  cases dan empat live peer exchanges Go/Rust IPv4/IPv6 dari increment64.
- Shared bind listener Go/Rust: 1 passed, 2,78 detik, kedua family TCP/UDP,
  masing-masing 32 shared + 32 survivor roundtrips dan exclusive owner reject.
- Check offline all-targets final: lulus, 1 menit 09 detik.
- Rustfmt/diff check, tiga verifier vendor dan inventory --check
  --verify-schemas lulus; 77 schema/descriptor identik dan masih 276 counterpart
  hilang. hub_test.rs adalah test lokal tambahan, tidak mengurangi missing
  primary counterpart karena upstream tidak mempunyai udp/hub_test.go.

Regresi executable memakai binary final
`target/debug/build/xray-rs/9857a9131e022b5e/out/xray_core-9857a9131e022b5e`
yang dibangun run Hub source final. Tidak ada perubahan source sesudah hasilnya.
Clippy all-targets dijalankan tetapi gagal: lib 35 dan lib-test 40 error lint
pada modul lama, termasuk collapsible_if, possible_missing_else pada fixture
XHTTP, unnecessary_cast sockopt outbound dan await_holding_lock pada test DNS.
Tidak ada diagnostic di Hub/poll helper baru; kegagalan global ini tetap terbuka
bukan ditulis sebagai gate hijau. Warning manifest vendor kcp/smux juga tetap.

Gap Hub yang ditutup hanya perilaku yang dibuktikan di atas. Receive cache
Rust mendukung satu consumer &mut self, sedangkan channel Go dapat dipakai
banyak consumer; belum ada shared-receive API atau bukti fairness multi-consumer.
Mask packet custom/FinalMask, full inbound worker/protobuf transparent target,
TProxy/NAT integration, error identity global dan platform lain belum selesai.
Malformed ancillary difference increment64 juga tetap terbuka. H3/REALITY,
XHTTP h2Params/H1 pool per-P/GC, rawRequest WS intermittent dan seluruh gap
struktur/logika lainnya tetap dalam goal penuh. Tidak ada klaim full parity.

Regresi opsi socket final juga lulus 8/8 (3,30 detik), termasuk 56 kasus
independen Go/Rust setelah patch Mio; manifest/provenance tidak berubah.


Cleanup increment65 setelah semua test/build handle terminal: 28 path target/debug dan /tmp milik pengujian dihapus; 4.43 GiB apparent, ruang bebas 49.70 -> 54.10 GiB. Cache, baseline dan artefak proyek lain dipertahankan.

### Increment 66 — Dokodemo TCP/UDP runtime dan destination metadata

Dokodemo kini dirakit dari JSON ke protobuf `Config` kanonik dan listener
inbound. `allowedNetwork`/`network`, rewrite address/port, port map,
followRedirect dan user level diteruskan ke runtime. TCP memilih tujuan dari
rewrite atau metadata tujuan asli, lalu melewati dispatcher. UDP menjaga
metadata tujuan tiap Buffer, memakai `UdpWorker` per source dan `connect_packet`
agar routing/outbound memilih tiap tujuan; reply biasa kembali melalui listener,
sedangkan tujuan yang dialihkan memakai FakeUDP Linux dengan mark dan opsi
transparent/reuse yang cocok dengan helper Go.

Listener managed sekarang dapat berupa TCP saja, UDP saja atau keduanya;
alamat IPv6 dikurung saat dirakit dari JSON. `receiveOriginalDestination`
melewati builder dan wrapper, mengaktifkan ancillary metadata UDP Linux serta
getsockopt tujuan asli TCP. Runtime TCP/UDP tetap memakai `socket2` untuk
mengatur opsi sebelum `bind` dan Tokio untuk operasi async. Ancillary data serta
getsockopt tujuan asli memakai API socket2 yang dipatch; kode runtime tidak
memanggil `libc` langsung. Ini juga cocok dengan primary Go: `DefaultListener` memasang
`SO_REUSEPORT` sebelum bind dan mengabaikan error opsinya. Port reuse tidak
menghilangkan `EADDRINUSE` bila ada pemilik eksklusif tanpa reuse-port; TCP dan
UDP pada nomor port sama adalah pasangan socket terpisah.

Schema Dokodemo sekarang dibuat dari `proxy/dokodemo/config.proto` primary.
Generator pin `prost-build` 0.13.5 dengan `default-features=false` dan fitur
`format` yang diperlukan; tes `--check` memastikan hasil generated reproducible.
Builder socket yang dipakai runtime tetap `socket2` 0.5.10, dengan default
features mati dan fitur API `all` karena crate tersebut mengelompokkan API
socket tambahannya di satu fitur itu.

Verifikasi primer read-only `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`; SHA-256:

- `infra/conf/dokodemo.go`: `dc615975e05922bd087d93135c4cb2e0da317a07d0e37b9de4447efbfdc2fd77`
- `proxy/dokodemo/config.go`: `e73aa4d3a878c2acc382683610a950cb07f6e23921b56790ec917da80f5a8e7b`
- `proxy/dokodemo/dokodemo.go`: `dff9629cbf27841f063493659cd64f28c5f13f33f7d2a846e158e1c1b26a9076`
- `proxy/dokodemo/fakeudp_linux.go`: `8989f0b354e51d037ff74d0458c27d1f7b9694e07585ec5145a6bbe2d3b53e16`
- `proxy/dokodemo/fakeudp_other.go`: `36707f2469716caf9d0ae8441632b2492bbb47767fc1d0e32891d21ea422d1b8`

Go peer differential lulus 27 JSON/protobuf cases dan 12 FakeUDP socket
snapshots. Live test membandingkan 16 instance (rewrite TCP, rewrite UDP,
mixed TCP/UDP, port-map UDP; IPv4/IPv6; implementasi Go dan Rust), termasuk
payload 1/8192/8193 byte, relay, alamat sumber balasan dan perilaku UDP-only.
Uji metadata langsung memeriksa followRedirect memilih original destination
dan rewrite tetap menjadi fallback. Rust runtime matrix lulus 8 instance,
library lulus 989/0 gagal/39 ignored, `cargo check --offline --all-targets
--locked`, rustfmt/diff, generated protobuf `--check`, serta inventory/schema
gate (77 schema identik, descriptor identik; 276 padanan path wajib hilang).

Uji shared bind Go/Rust diulang pada source final: IPv4 dan IPv6 masing-masing
32 shared + 32 survivor roundtrip TCP/UDP dan exclusive-owner rejection lulus
(0,93 detik). Ini memperkuat pemilihan socket2 untuk kebijakan bind saat ini.

Belum dibuktikan: trafik melalui aturan kernel TProxy/NAT sesungguhnya,
FakeUDP relay transparan pada interface eksternal, metadata IPv6/kernel pada
platform selain Linux, Dokodemo Unix network (Go menambahkan Unix saat TCP
diizinkan), cabang FakeUDP OpenBSD, konfigurasi listener berbasis Unix socket,
perilaku policy/policy timeout seluruh variasi, dan semua skenario upstream.
Test followRedirect memasukkan metadata tujuan secara langsung karena koneksi
tanpa NAT mengiklankan alamat listener sebagai tujuan asli dan bukan reproducer
transparent redirect. Increment ini menutup jalur TCP/UDP biasa dan jalur
metadata yang diuji; bukan parity penuh atau bukti NAT/TProxy end-to-end.

Cleanup increment66 dilakukan setelah seluruh process terminal: target/debug
dan file/direktori `/tmp/xray-inc66-*` dihapus. Target/debug sebelumnya 2.7 GiB;
ruang tersedia naik dari 60 GiB menjadi 63 GiB. Cache Cargo, target/release,
baseline dan artefak proyek lain dipertahankan.


### Increment 67 — Unix-domain inbound listener

Inbound endpoint selection now preserves the primary's absolute-path and Linux
abstract (`@name`) Unix-domain listener forms. `ListenEndpoint` carries either
a socket address or Unix path from JSON parsing through `BuiltConfig` and the
inbound manager. Unix listeners use the same vendored `socket2` construction
layer as TCP/UDP, are handed to Tokio only after nonblocking setup, and clean
filesystem socket paths during close/drop; abstract names have no filesystem
entry. Dokodemo stream inbounds can therefore accept Unix connections and pass
the stream through the normal destination-aware handler path. UDPGW and
SlowDNS+Unix combinations are rejected explicitly because their carriers
require a datagram/IP or DNS listener.

Read-only primary baseline commit is `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`;
source hashes used for this increment are:

- `infra/conf/xray.go`: `a22f0014ffa4ab6b8767f65b24a98d0a63da07a6eec3a97b4f173023d8433fe0`
- `app/proxyman/inbound/always.go`: `3b6395d1788302710380d98786a90b896faca3da91928556df819b0c5e520b59`
- `app/proxyman/inbound/worker.go`: `822b5c86e06b7a76891d30fd26d550a7cd0c34c1df6407e87ff7620d0e94b083`
- `proxy/dokodemo/dokodemo.go`: `dff9629cbf27841f063493659cd64f28c5f13f33f7d2a846e158e1c1b26a9076`

Rust config and listener tests pass for pathname and Linux abstract Unix sockets.
Linux abstract listener also completed an actual local roundtrip without a
filesystem path. The existing independent Go Dokodemo differential test remains
scoped to the 16 TCP/UDP live cases; an exploratory Go Unix live relay showed
an intermittent connection reset and is not counted as parity evidence. Go
Unix runtime interoperability and platform-specific Unix semantics remain open
gaps.

The separate required WebSocket server handshake verification was rerun against
the actual read-only `dharak36` Go peer: 33 identical handshake/frame scenarios
passed on each Go and Rust inbound, and the Go Dialer completed GET/PATCH/POST
after camouflage against both servers. The Rust full library suite passed
992/0 failed/39 ignored; `cargo check --offline --all-targets --locked`, fmt,
diff, 77 canonical schema/descriptor checks, and exact vendor provenance checks
for socket2 (13 files), Mio (71), and h2 (69) passed. Inventory still reports
276 required baseline file counterparts missing, so this increment is not full
parity. After final verification, target/debug (1.85 GiB) and owned increment
temporary paths were cleaned; baseline checkouts and release artifacts were
left untouched.

### Increment 68 — Unix inbound dispatch and Dokodemo parity

Completed the Unix accept path through `ListeningInbound`, transport wrappers,
and protobuf-backed inbound storage. `supports_unix` is forwarded explicitly;
the primary's HTTP, VMess, VLESS, and Trojan inbounds opt in, and Dokodemo opts
in only when its allowed network includes TCP or UNIX. Unsupported protocols
such as SOCKS fail config construction instead of starting a listener that
cannot handle the selected network. TLS/WebSocket/HTTPUpgrade wrapping remains
in the stream worker before protocol dispatch.

Dokodemo now receives the Unix endpoint directly. Its session source matches
the primary's `UnixConnWrapper` (`0.0.0.0:0`), and its destination logic uses
the Unix local-address fallback (`localhost`) plus the empty-key `portMap`
override, then forwards over TCP. A real echo relay using that empty-key
mapping passed once with the read-only Go peer and once with Rust. The previous
failed Go experiment used a pathname longer than Linux's Unix-socket limit;
shortening the test pathname fixed the setup, and the relay itself now passes.

Verification: the full Rust library suite passed 994/0 failed/39 ignored;
the dedicated Go differential passed 27 config/protobuf, 12 FakeUDP socket,
16 TCP/UDP live, and 2 Unix live relay cases. `cargo check --offline
--all-targets --locked` and `cargo fmt --all --check` passed. Rust pathname and
Linux abstract socket roundtrips also pass. Go abstract-name interoperability
and non-Linux Unix semantics remain unverified. This increment does not resolve
the broader package/file parity gaps recorded above.

### Increment 69 — SSH-over-SlowDNS interop with rust_proxy

The opt-in test reports captured baseline stderr if the reference process exits
before readiness, and its password fixture respects the baseline's eight-character
limit. The read-only `rust_proxy` source compiled with `--locked --offline` into
an external `/tmp` target; its checkout was not modified. After the normal
license check became available, the unchanged production helper and listener
started successfully. The test passed: two independent SSH sessions, each with
two concurrent forwarding channels and a separate SlowDNS carrier, relayed four
distinct payloads through the Rust client, the rust_proxy SlowDNS/SSH inbound
and a loopback echo server. This proves that interop path only; MT-Box client
to xray-rs ingress and the other required carrier scenarios remain unverified.

### Increment 70 — MT-Box SSH-over-SlowDNS baseline interop

The opt-in runner invokes a prebuilt `mt-box` client against the read-only
`rust_proxy` SSH/SlowDNS server with normal license enforcement. Both baseline
executables are built into external `/tmp` targets; neither checkout is changed.
The client runs a local SOCKS5 inbound and routes four concurrent
CONNECT streams over SSH carried by SlowDNS. All four distinct payloads return
exactly through a loopback echo server. Baseline-to-baseline interop is now
verified; this does not exercise xray-rs as either endpoint. MT-Box client to
xray-rs SlowDNS ingress and the remaining required protocol/carrier scenarios
remain open.


### Increment 71 — MT-Box to xray-rs SSH-over-SlowDNS

The opt-in live runner builds xray-rs and the read-only `/root/proyek/xray-rust`
MT-Box client into separate `/tmp` targets. It generates ephemeral SSH host and
Noise keys, starts an xray-rs SSH/SlowDNS inbound and a local MT-Box SOCKS5
inbound, and forwards four concurrent CONNECT channels to a loopback echo
server. All four payloads returned byte-for-byte. The normal baseline license
check remained enabled. This closes that specific client-to-server interop
path; it does not establish parity for other client/server pairs, protocols,
transports, packet-loss conditions or the full compatibility goal.


### Increment 72 — xray-rs SSH HTTP Custom interop with rust_proxy

Built the read-only `rust_proxy` and xray-rs `xray` binaries into distinct
external `/tmp` targets, then ran `testing/interop/ssh/httpcustom_rust_proxy_interop.py`.
The baseline had a raw SSH inbound and a TCP front inbound pointing at it. The
xray-rs client emitted the configured GET/PATCH rawRequest using the inline
`[split_delay=1]` token, consumed the HTTP responses, authenticated SSH, and
relayed four concurrent SOCKS5 TCP CONNECT streams through `direct-tcpip` to a
loopback echo service. All four payloads matched exactly. The baseline license
check stayed active; only its unused API listener was disabled in the fixture.

Read-only source hashes used (the baseline checkout did not provide a Git
revision):

- `src/core/handler.rs`: `fdc2c6383010c8ec269309617d6127f51859871a610ce171e6be770121ca48fa`
- `src/core/prelude/mod.rs`: `41bd0745e588dd2e30e32ff623ce3156217f82a83d86fafda8af5ab3ca9a5e92`
- `src/core/handshake/mod.rs`: `cc8f9baae52becda605b95d0a13e0ffa4cf4d2ae85389a9a7abc59af0e52e624`
- `src/configs/compiler/inbound.rs`: `4b6bd82fa830651de8df3fdf7384c0761ecb1928c4d009022b65281235b58cfc`
- `src/ssh/server.rs`: `0ff078c39c5f9182f95cb1163c070bd813b2bc959f11030fa852d5518aba49d5`

This proves the xray-rs outbound HTTP Custom path against the baseline TCP
front/SSH path. It does not implement or verify an HTTP Custom server in xray-rs,
TLS variants, proxy authentication/redirects, UDPGW or complete SSH parity. Both
owned `/tmp` build targets and the test-created Python bytecode cache were
removed after the test; the project `target/debug` path was absent.

### Increment 73 — dependency feature default audit

An all-manifest audit found two remaining explicit-feature declarations without
`default-features = false`, both in the Windows target dependency on `windows-sys`
inside vendored Mio and socket2. Those declarations now disable defaults while
keeping their existing Win32/Wdk API feature lists. Added
`testing/parity/dependency_features.py` to check all local and vendored manifests
for this policy. It passes across 14 manifests and 70 dependencies with explicit
features; `cargo metadata --no-deps --offline --locked` parses successfully, and
the Windows-target dependency graph resolves. This is a manifest policy check,
not a cross-compilation test or a claim about feature defaults selected inside
unvendored transitive dependencies.

### Increment 74 — ordinary Shadowsocks over SlowDNS

The regular Shadowsocks client now exposes the shared `ByteStreamCarrier` hook.
The config builder applies the configured SlowDNS carrier after TLS/HTTP upgrade
and dialer settings, so an outbound with `protocol: "shadowsocks"` and
`network: "slowdns"` opens its AEAD Shadowsocks stream inside SlowDNS instead of
dialing the server endpoint directly. The inbound already wraps the normal
Shadowsocks handler with the same SlowDNS stream adapter; its method, password,
destination framing and routing remain the regular Shadowsocks behavior.

The configured local matrix in `core/slowdns_ingress_test.rs` now exercises
seven protocols. The test passed concurrent relay, authentication, routing and
shutdown for SSH, SOCKS, HTTP, VMess, VLESS, Trojan and ordinary Shadowsocks
TCP against a UDP-only SlowDNS listener. The UDP-only listener is significant:
the Shadowsocks case would fail if the outbound silently fell back to TCP.
The test command was:

```text
cargo test --offline --locked --lib configured_slowdns_seven_protocols_relay_authentication_routing_and_shutdown -- --nocapture
```

This increment covers ordinary Shadowsocks TCP only. `ByteStreamCarrier` has no
packet interface, so Shadowsocks UDP/UOT over SlowDNS remains an explicit gap;
Shadowsocks 2022 remains excluded. Source files changed in this increment were
`proxy/shadowsocks/client.rs`, `infra/conf/conf.rs` and
`core/slowdns_ingress_test.rs`. After verification, the project
`target/debug` directory was cleaned; baseline checkouts were left untouched.

### Increment 75 — HTTP proxy 100-Continue response relay

Ported the relevant runtime scenario from the primary baseline's
`proxy/http/server_test.go` into `proxy/http/server_test.rs`. The test starts a
configured HTTP inbound and freedom outbound, sends a POST with
`Expect: 100-continue`, and uses a local origin that fragments its interim 100
response byte-by-byte before accepting the body. The client receives the 100
response before sending the body, then receives the final 200 response and
payload. This verifies the HTTP wire behavior through the actual Rust listener
and relay; Rust forwards the origin stream raw, so it does not claim parity
with the baseline's internal 1xx parsing helper or its malformed-response
error path.

Baseline read-only source hashes:

- `proxy/http/server_test.go`: `e25c1fc0b9169380be91af55156c078edbd81095a7ba8c70d5fbcd3ec39e99af`
- `proxy/http/server.go`: `09754fe2f6caae5ec2764819fe8719e0244f20c7c74e6a91d24795b86100dfa8`

Validation passed:

```text
CARGO_TARGET_DIR=/tmp/xray-rs-http-interop-target cargo test --offline --locked --lib configured_http_proxy_forwards_100_continue_then_final_response -- --nocapture
cargo fmt --all -- --check
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 83 — VLESS Multiplex payload length framing

Added the payload framing used after VLESS multiplex metadata: a big-endian
16-bit length followed by exactly that many payload bytes. The reader returns
the consumed wire length without consuming bytes belonging to the next frame;
truncated lengths/payloads and payloads larger than the wire field are rejected.
Tests pin the `0005hello` encoding and payload boundary behavior. This follows
the primary read-only baseline at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`; `reader.go` SHA-256 is
`ee2f0b7deedc10c771f73eec43baadb82c3106595ac2baf41bc2f3b1da9cd416`, and
`writer.go` SHA-256 is
`abe07823fd4884725ff44938e993c8b24b4122b100acef96c7e7b10f6320d033`.

This adds codec coverage only. Frame scheduling, multiplex client/server
workers, XUDP association lifecycle, and VLESS Mux command runtime integration
remain unimplemented and unverified.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-payload-target cargo test --offline --locked --lib vless::multiplex::frame_test -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py --check --verify-schemas
```

The structural inventory now includes this required test path and reports 108
required upstream test files still missing (275 required counterparts overall).
Inventory presence is not behavior parity; remaining HTTP server scenarios and
the Go helper's parser-specific cases are still open. Owned `target/debug`
artifacts were cleaned after verification.

### Increment 76 — ordinary Shadowsocks over SlowDNS, independent Go interop

Added `testing/interop/slowdns/shadowsocks_go_client_interop.py` and recorded
its invocation and limits in the SlowDNS interop README. The runner starts
ordinary `aes-128-gcm` Shadowsocks over SlowDNS on the read-only Go Xray baseline
and xray-rs in both roles, using temporary keys and passwords. Four concurrent
TCP SOCKS CONNECT streams with byte-exact echo passed from Go Xray client to
xray-rs inbound, and four more passed in the reverse direction. This confirms
both the configured xray-rs Shadowsocks client and inbound interoperate with
Go's SlowDNS transport using standard Shadowsocks TCP.

The command used the already-built binaries outside their checkouts:

```text
XRAY_RS_BIN=/tmp/xray-rs-ss-slowdns-target/debug/xray \
XRAY_GO_BIN=/tmp/xray-rs-slowdns-go-reference \
python3 testing/interop/slowdns/shadowsocks_go_client_interop.py
```

Both directions passed. The test covers TCP only, one cipher (`aes-128-gcm`),
and UDP DNS resolver transport. It does not establish Shadowsocks UDP/UOT,
other ciphers, DoT/DoH or Shadowsocks 2022 support. The relevant read-only Go
baseline source hashes were:

- `transport/internet/slowdns/client.go`: `3c9eecd23612d10b62c5fcf133fa76163a18c84bbd5be8343a51a88f538dd548`
- `transport/internet/slowdns/dialer.go`: `d6b6642cd79d3071d8a51cc543cb1be3bb4c4c5286d99613a4a3fcf1d45f3f1a`
- `transport/internet/slowdns/listener.go`: `55b5d27982e388f57acece3f67cb4c1d3986d70b25b0e5fd1b781eb4c967a45a`
- `proxy/shadowsocks/client.go`: `2955955fe742421f667cc00c07a53fd9074dfd5907ff18dc6f188197fd5016bd`
- `proxy/shadowsocks/server.go`: `fbb8c18e9723a414bdabfe10d3428c5858368abceccf30788791fa7d0f526247`
- `infra/conf/transport_internet.go`: `8798acbfe85cc540210cd5b4be627847a30c9ddd540c689c7f93b51e012e77cf`

### Increment 77 — verify Shadowsocks across XHTTP/SplitHTTP modes

The existing ignored Go/Rust XHTTP protocol matrix already included ordinary
Shadowsocks, but the explicit transport request required checking that current
case rather than inferring support from the generic dialer. Re-ran
`independent_go_xhttp_protocols_both_directions` against the read-only primary
baseline at commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. All 72 cases passed:
four protocols (VMess, VLESS, Trojan, ordinary Shadowsocks), three XHTTP modes,
plain/TLS-H1/TLS-H2, and Go server/client roles in both directions. Each case
relayed a byte-exact 32 KiB echo through configured proxy endpoints.

For Shadowsocks this proves TCP stream transport over XHTTP/SplitHTTP for the
tested modes and security combinations. It does not prove native Shadowsocks
UDP over XHTTP, all XHTTP options, H3/REALITY, or complete XHTTP parity. The
test was already present; this increment records its fresh run and does not
claim a source implementation change.

Validation:

```text
CARGO_TARGET_DIR=/tmp/xray-rs-xhttp-ss-target cargo test --offline --locked --lib independent_go_xhttp_protocols_both_directions -- --ignored --nocapture
```

The baseline checkout remained clean and read-only. Source hashes:

- `transport/internet/splithttp/dialer.go`: `06f70a8d17fee0ddde708d2fd957bd3a2ebb02d325660e9a45208b387849af5a`
- `transport/internet/splithttp/hub.go`: `aed38c96e021957f1f285b5b785802bfc16e746e94536d2ab6dfc0ed6fe754ad`
- `transport/internet/splithttp/config.go`: `a840d60915336c789b1720ede020334189d335b70a732ce9dc5deb9b93c7faa2`
- `proxy/shadowsocks/client.go`: `0193b22af44bfeb3c84d5327cf93b65111f3f5dd48be2cee3c0bc60ff94d852e`
- `proxy/shadowsocks/server.go`: `3539533fab38231ea01acd3ea0f489c94d72060409f47943b2bec8ac8aa7e639`
- `infra/conf/transport_internet.go`: `d07fb2fe1f3935f86396564afb26d79e0cfe865adc5dd52bd694f5cff8518d9c`

### Increment 78 — HTTP CONNECT replays bytes buffered after headers

Ported the relevant `handleConnect` behavior from the primary Go HTTP server:
when a client sends tunnel bytes in the same write as the CONNECT request, any
bytes read past the header must be delivered first to the routed destination.
Added a deterministic adapter test using a duplex stream, plus a configured
HTTP-inbound-to-freedom runtime test that sends the CONNECT header and a 2 KiB
payload in one write and verifies an exact echo from a loopback origin. Both
tests passed; the existing configured 100-Continue test passed in the same
regression run. No production code changed in this increment.

This covers CONNECT buffered-byte forwarding, not full HTTP proxy parity. The
Go server additionally parses and rewrites origin responses, returns 503 on a
malformed response, supports Basic auth/407 and handles keep-alive requests;
those paths remain unverified in xray-rs. In particular, Rust currently relays
origin response bytes raw and does not reproduce Go's internal response/1xx
parser or parser-specific errors.

Validation:

```text
CARGO_TARGET_DIR=/tmp/xray-rs-http-connect-target cargo test --offline --locked --lib configured_http_ -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-http-connect-target cargo test --offline --locked --lib http_connect_replays_body_buffered_with_request_headers -- --nocapture
cargo fmt --all -- --check
git diff --check
```

The read-only primary baseline was clean at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Source hashes:

- `proxy/http/server.go`: `09754fe2f6caae5ec2764819fe8719e0244f20c7c74e6a91d24795b86100dfa8`
- `proxy/http/server_test.go`: `e25c1fc0b9169380be91af55156c078edbd81095a7ba8c70d5fbcd3ec39e99af`

### Increment 79 — HTTP Basic authentication and user context

HTTP inbound JSON settings now accept `accounts`, `allowTransparent`, and
`userLevel`; the runtime protobuf builder passes the equivalent account map,
transparent flag, and user level into the handler. With accounts configured,
missing or invalid `Proxy-Authorization: Basic` receives the Xray-compatible
407 challenge before destination dispatch. Valid credentials add the account
name and configured level to the routed session, and proxy authorization
headers are removed before a plain HTTP request is forwarded. Absolute-form
HTTP requests select their destination from the URI, are rewritten to origin-
form for the destination, and may omit `Host` (which is synthesized from the
URI). Relative/origin-form requests receive 400 unless `allowTransparent` is
enabled; when enabled they route by `Host`.

The JSON runtime test sends empty and wrong credentials, then a valid CONNECT
with a pipelined 1 KiB payload through a configured HTTP inbound and verifies
the origin echo. A gRPC AddInbound test supplies accounts through the canonical
protobuf and verifies that the runtime responds with 407. Focused adapter tests
verify session identity, that the Basic credential header does not reach the
origin, transparent-request policy, absolute-URI destination selection, and
origin-form rewriting. The HTTP baseline remains commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Validation:

```text
CARGO_TARGET_DIR=/tmp/xray-rs-http-auth-target cargo test --offline --locked --lib http_ -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-http-auth-target cargo test --offline --locked --lib grpc_adds_runtime_http_inbound_and_freedom_outbound -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
```

The HTTP proxy still lacks Go's valid-response header rewriting and multiple
keep-alive request loop.

### Increment 80 — validate plain HTTP origin responses and map parse failures

Plain HTTP responses now pass through an active adapter that buffers only until
each response header is complete. Complete informational 1xx responses are
forwarded immediately and parsing continues for the final response. A malformed
status/header block, an over-limit response header, or EOF before a final
response produces an HTTP 503 with a zero-length body and close headers; bytes
from the invalid origin response are not exposed. CONNECT stays an opaque
stream. The Go source baseline remains read-only at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` (`proxy/http/server.go` hash
`09754fe2f6caae5ec2764819fe8719e0244f20c7c74e6a91d24795b86100dfa8`).

The configured malformed-origin test passed through the real HTTP inbound and
Freedom outbound. The partial-write 100-Continue test still passed, as did all
focused HTTP tests (40 passed, 8 ignored) and the gRPC AddInbound HTTP test.
The test-process wrapper now captures both stdout and stderr so Go startup
errors are visible in interop diagnostics.

This increment validates response headers but does not reproduce Go's valid
response header rewriting, body framing/parser errors, or its repeated
keep-alive request loop. It is an exercised behavior increment, not full HTTP
proxy parity.

Validation:

```text
CARGO_TARGET_DIR=/tmp/xray-rs-http-response-target cargo test --offline --locked --lib http_ -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-http-response-target cargo test --offline --locked --lib grpc_adds_runtime_http_inbound_and_freedom_outbound -- --nocapture
cargo fmt --all -- --check
git diff --check
```

### Increment 81 — match HTTP origin response headers without a false keep-alive

Valid plain HTTP response headers are checked before relay. Rust removes
`Connection`, proxy-authentication, `TE`, trailer, and upgrade fields, writes
`Connection: close`, and retains extension headers that the Go inbound keeps
after parsing a `Connection` field. The live baseline comparison showed that
`X-Internal` survives `Connection: close, X-Internal`, so the Rust relay
preserves it too. Raw `Transfer-Encoding: chunked` framing is currently kept
because the stream relay does not decode and reframe chunks; the interop runner
does not claim chunked-response parity yet.
Conflicting or invalid `Content-Length`, invalid transfer-encoding values, and
malformed headers map to 503. The original chunked transfer framing is
preserved. Since the current generic dispatcher still owns one request per
client stream, the rewritten response explicitly sends `Connection: close`; it
does not advertise the Go baseline's keep-alive behavior until the inbound can
re-route another request on the same client connection.

The configured 100-Continue test now includes `Connection: close, X-Internal`
from the origin and verifies that the extension header and body survive while
the client receives an explicit close header. A live runner compares xray-rs
with a binary built from read-only `/root/Xray-core`; close-delimited responses
and malformed origin headers matched status, headers, and body on both peers.
This does not cover content-length keep-alive reuse, chunk decoding, or multiple
requests on one client connection.

```text
cargo test --offline --locked --lib configured_http_proxy_forwards_100_continue_then_final_response -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-http-interop-target cargo build --offline --locked --bin xray
cd /root/Xray-core && go build -mod=readonly -o /tmp/xray-rs-http-go-reference ./main
cd /root/proyek/xray-rs && XRAY_RS_BIN=/tmp/xray-rs-http-interop-target/debug/xray XRAY_GO_BIN=/tmp/xray-rs-http-go-reference python3 testing/interop/http-proxy/response_headers.py
cargo fmt --all -- --check
git diff --check
```

### Increment 82 — VLESS Multiplex frame metadata codec

Added the first Rust counterpart in `proxy/vless/multiplex`: the length-prefixed
metadata codec for New/Keep/End/KeepAlive, target network/address, optional
reverse inbound source/local endpoints, XUDP GlobalID on a new UDP session, and
per-packet UDP destination on Keep frames. It keeps bytes after the metadata
block available to the payload reader and rejects truncated/oversized metadata
and invalid address/network values.

The endpoint vectors come directly from upstream `TestFrameEndpoints` and
compare exact bytes, including heartbeat, source-only, and source+local cases.
Added XUDP and malformed-input checks. Against the primary read-only Go
baseline at commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`, the focused Rust
tests passed (3/3). Source hashes: `frame.go`
`8f26d18ef448011c375ff974494ae80866f4513f6d28128c373f2ceae7969502`, and
`frame_test.go`
`104d1bf05b33eaf8d3940ffecfda00599b191264df586575c33cfb2712e58245`.

This is only a codec increment. It does not implement the VLESS multiplex
carrier, client/server workers, frame scheduling, XUDP association lifecycle,
or runtime integration of the Mux command. No VLESS Multiplex runtime support is
claimed.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-target cargo test --offline --locked --lib vless::multiplex::frame_test -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py --check --verify-schemas
```
### Increment 84 — VLESS Multiplex TCP server worker and Mux inbound dispatch

The VLESS inbound now preserves the request command and routes `RequestCommand::Mux`
to a multiplex server worker. The worker admits concurrent TCP New sessions,
forwards DATA payloads to the normal dispatcher through independent duplex child
streams, serializes Keep responses and End frames on the carrier, handles duplicate
session IDs by replacing the previous child, and closes a child when its sender is
removed or the carrier shuts down. A real inbound test opens one VLESS Mux
connection and verifies two simultaneous TCP children against separate echo
backends, including their independent wire replies and End frames.

The focused group passed 8 tests: metadata fixtures, payload framing, worker
behavior, duplicate-ID generation isolation, UDP rejection, and the real inbound
integration. This validates Rust
server-to-Rust dispatcher behavior using upstream Go wire fixtures; it is not yet
a Go-peer interoperability claim. UDP/XUDP association and GlobalID lifecycle,
Multiplex client admission/pooling, scheduler/backpressure parity, reverse mux,
and carrier idle/error semantics remain open.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-server-target cargo test --offline --locked --lib vless::multiplex -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py --check --verify-schemas
```
### Increment 85 — shared streaming VLESS Multiplex metadata reader

`FrameMetadata::read_from` now owns length-prefix reads, the 512-byte metadata
limit, partial-frame handling, and clean EOF between frames. The server worker
uses this codec reader instead of maintaining a second length/parser path, while
payload bytes remain unread for the following payload decoder. Tests cover clean
EOF, a one-byte partial prefix, and payload preservation; the existing upstream
Go endpoint and UDP metadata fixtures remain exact.

The focused frame tests passed 6/6. This removes parser duplication but does not
change the documented runtime gaps: UDP/XUDP association, client pooling,
scheduling/backpressure, reverse mux, and Go-peer runtime interop remain open.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-frame-target cargo test --offline --locked --lib vless::multiplex::frame_test -- --nocapture
cargo fmt --all -- --check
git diff --check
```
### Increment 86 — single-child VLESS Multiplex TCP client stream

Added a TCP child client helper that performs the VLESS Mux request/response
handshake on an already-open protocol transport, sends New metadata immediately
without DATA, frames application bytes as Keep payloads, and sends End when the
local child write side closes. Incoming Keep DATA is exposed through a duplex
byte stream, and remote End half-closes its write side.

The unit peer validates the VLESS command, first New-without-DATA, later Keep
payload, response payload, and End lifecycle. A second path uses this client
helper against the real xray-rs VLESS inbound and Freedom dispatcher; its XOR
echo matches expected bytes. The focused Multiplex group passed 11/11. No Go
peer is involved in this runtime test. This helper currently opens one child per
physical connection, uses fixed ID 1, and is not wired into `OutboundHandler`
configuration or a reusable client pool. Concurrent child IDs/pool scheduling,
XUDP, reverse mux, and independent Go peer interop remain open.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-client-target cargo test --offline --locked --lib vless::multiplex -- --nocapture
cargo fmt --all -- --check
git diff --check
```

### Increment 87 — TCP VLESS Multiplex client pool and outbound configuration

Added a TCP child pool with per-carrier concurrency admission, monotonically
assigned session IDs, stream DATA framing, first-payload timeout behavior,
connection retirement after 1024 admitted children, and idle carrier closure.
The VLESS outbound builder now reads `multiplex.concurrency`, validates negative
limits and the XUDP UDP/443 policy, and routes TCP sessions through the pool.
`xudpConcurrency > 0` is rejected explicitly because XUDP association and
packet-session behavior remain unimplemented; ordinary UDP and XUDP automatic
selection are still separate gaps.

Two concurrent TCP streams shared one physical carrier in the pool protocol test.
A second runtime test built a VLESS outbound configured with `multiplex` and
verified two concurrent streams through the real xray-rs VLESS inbound and
dispatcher against separate XOR replies. The focused Multiplex group passed
13/13. This is Rust-to-Rust runtime interoperability, not Go-peer verification.
Reverse multiplex, UDP/XUDP GlobalID lifecycle, scheduler fairness and
backpressure parity, flow-specific Go interop, and Go client/server runtime
interoperability remain open.

```text
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-pool-target cargo test --offline --locked --lib proxy::vless::multiplex -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-pool-target cargo test --offline --locked --lib infra::conf::vless_test -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py --check --verify-schemas
```



### Increment 88 — independent Go VLESS Multiplex TCP interoperability and idle samples

The first Rust-to-Go runtime test exposed a carrier-opening deadlock: the Go
inbound buffers the VLESS response header until the first child response, while
the Rust client waited for that header before sending New. Carrier opening now
sends the request and uses the existing `VlessStream` response decoder on the
read path, allowing child writes while the response header is still pending.
The pool protocol test deliberately delays its response header until both
children have sent their first frames, so the earlier handshake cannot pass it.

Both independent runtime directions passed against a binary built from the
read-only primary baseline `/root/Xray-core`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`:

- Configured xray-rs VLESS Multiplex outbound to the Go VLESS inbound/Freedom.
- Go VLESS Multiplex outbound, reached through its SOCKS inbound, to the real
  xray-rs VLESS inbound/dispatcher/Freedom.

Each test holds two TCP children concurrently, verifies independent XOR payload
replies, and counts physical connections through a transparent TCP relay: both
children use exactly one VLESS carrier. The Go Freedom test configuration grants
loopback explicitly, matching its default private-address firewall policy.
`XRAY_GO_PEER` must name the independently built binary to exercise these tests;
without it they report a skip message and provide no Go interoperability evidence.
Temporary Go configuration files are removed even if the test panics, and the
child process is killed on drop.

The client carrier timer now follows the Go 16-second sample rule: close only
when both samples have zero active children and the admission count is unchanged.
This also removes a zero-delay timer loop when an active child remains quiet and
avoids keeping the carrier alive through its timer task. Three lifecycle tests
use paused time or ownership checks for empty close, active-child survival,
post-child idle close, and timer ownership.

Validation: 34/34 VLESS tests passed with the Go peer enabled (including 18
Multiplex tests), 2/2 VLESS config tests passed, and the baseline Go Multiplex
package tests passed. Formatting, diff whitespace, dependency-feature audit
(14 manifests, 71 explicit-feature entries), and all 77 canonical protobuf
schema/descriptor comparisons passed. Structure inventory was refreshed; its
file counts remain an inventory rather than a completion percentage.

This proves TCP interoperability without a flow addon over a plain TCP carrier.
It does not prove Vision/REALITY/TLS/other transport combinations, XUDP/UDP,
reverse multiplex, cancellation/error and half-close parity, or full scheduler
and backpressure behavior. Those remain open alongside the broader 1:1 goal.

```text
# Read-only baseline; only the build output is written outside it.
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-pool-target cargo test --offline --locked --lib proxy::vless -- --nocapture
CARGO_TARGET_DIR=/tmp/xray-rs-vless-mux-pool-target cargo test --offline --locked --lib infra::conf::vless_test -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 89 — retain fragmented Multiplex reads and drain control DATA

The Rust server recreated its metadata-read future whenever a child task or
registry event completed. Since that future can consume a length prefix before
awaiting the rest of the frame, a completed child could discard bytes from the
next frame and corrupt the carrier. The server now pins each metadata read and
continues polling the same future while reaping child events. The single-child
client now keeps independent send and receive futures, retaining partial
metadata and payload reads when application uploads become ready.

The primary Go baseline's `carrier.readFrame` consumes a DATA payload for every
recognized status, including End, KeepAlive, ignored New on a forward client,
and unknown Keep IDs. Rust's server, pooled client reader, and single-child
client now preserve those boundaries too. A forward client ignores New without
an accept callback, and the server sends normal End (option 0) for an unknown
Keep ID, matching Go rather than setting the error option.

Four regression tests failed on the original Rust code: interrupted metadata
while a child completed, interrupted response metadata during upload, server
control DATA draining/unknown-ID response, and pooled-client terminal/ignored
DATA draining. The server fragmentation test waits for actual byte consumption
and exercises four split offsets across the prefix and metadata. The client
fragmentation test waits for a consumed prefix and a completed upload before
allowing the rest of the response to arrive.

An independent live scenario sends End+DATA and KeepAlive+DATA, then an unknown
Keep+DATA and a valid New+DATA. It requires a normal End for the unknown ID and
an exact XOR reply from the valid child on the same carrier. Before the fix this
passed against the Go baseline and reset the Rust connection; after the fix it
passed against both. The binary was built from read-only `/root/Xray-core`
commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. The existing Go-to-Rust and
Rust-to-Go two-child tests also passed with physical-carrier counting enabled.

Validation: 39/39 VLESS tests passed with `XRAY_GO_PEER` enabled, including 23
Multiplex tests. Formatting, diff whitespace, dependency-feature audit (14
manifests / 71 explicit-feature dependencies), and the refreshed structure/schema
checks passed. These are focused checks, not a full-library parity assertion.

Remaining gaps include XUDP/UDP and reverse multiplex, scheduler/backpressure
parity, transport/flow combinations, and full terminal/error semantics. In
particular the Rust server still buffers an entire incoming TCP DATA frame
before forwarding it, whereas Go can publish partial stream payloads. Remote
End and duplicate-ID replacement can also still produce Rust End responses
that Go's peer-abort path does not schedule. This increment does not claim those
behaviors match; their existing tests need to follow the Go lifecycle when the
underlying session ownership is ported.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-lifecycle-target cargo test --offline --locked --lib proxy::vless -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 90 — stream partial Multiplex TCP DATA on server and client

The primary Go baseline's `multiplex/reader.go:copyFramePayload` publishes
available TCP bytes before the declared DATA length is complete. Rust instead
read every payload with `read_exact`, withholding all bytes until its frame tail
arrived. A peer that waited for a prefix response before sending the tail could
therefore make no progress against Rust, although the same exchange worked with
Go.

Added the shared `multiplex/reader.rs` stream payload reader. Each read is bounded
by the remaining declared length and 8 KiB, and publishes the bytes already
available. Mid-payload EOF is an error even after a prefix was delivered. The
server's New/Keep input, pooled client's Keep response, and single-child client
response now use it. Control/ignored payloads use the same bounded reader to
discard bytes. If the pooled client's child receiver disappears between pieces,
the remaining payload is discarded before reading the next frame. UDP packet
framing is explicitly outside this TCP stream helper.

Before the patch, four added regression tests failed: the server prefix exchange,
both Rust client receive paths, and the independent live Go/Rust scenario. The
live scenario first passed against Go and then timed out on Rust. After the
patch, it passed against both. It withholds a TCP frame tail until the prefix
has traversed VLESS inbound, dispatcher, Freedom, and an XOR backend and returned
to the sender. It tests New and Keep on the same session, then a second child to
verify that no payload bytes cross frame boundaries. The Go binary was built
from the read-only primary baseline commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Additional tests cover zero-length and 65535-byte TCP payloads followed by valid
metadata, partial length-prefix EOF, payload-prefix delivery followed by truncated
EOF, and a child receiver closing before the tail followed by another child's
response. These assert byte boundaries and observable progress, not TCP read
chunk sizes as an application-level contract.

Validation: 46/46 VLESS tests passed with `XRAY_GO_PEER` enabled, including 30
Multiplex tests and the existing bidirectional Go/Rust interoperability checks.
The Go Multiplex package tests, formatting, whitespace checks, dependency-feature
audit (14 manifests / 71 explicit-feature entries), and refreshed structure/schema
checks also passed. No baseline source was changed.

This closes the TCP whole-frame buffering gap documented in increment89. It does
not establish UDP/XUDP packet semantics, reverse multiplex, Go scheduler fairness
or exact queue/backpressure behavior, remote-End/duplicate-ID terminal ownership,
server idle timing, or all transport/flow combinations. In particular the Rust
server's existing admission/terminal failure handling remains a separate gap.
Client partial-response behavior has focused stream-peer tests; the new live
baseline differential scenario exercises the server receive path.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-streaming-target cargo test --offline --locked --lib proxy::vless -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 91 — peer abort and local End ownership in TCP Multiplex

The primary Go baseline distinguishes local session completion from peer abort:
`Session.close` queues End, whereas `Session.abort` removes the route without
queuing a response. Rust previously closed only the incoming payload channel on
peer End or duplicate New. The old dispatch/response tasks could remain alive
and emit End for an ID already assigned to a replacement. Both Rust clients
also waited for an End acknowledgment after local completion, retaining the
pooled carrier slot even though Go does not send that acknowledgment.

Each server child now owns a cancellation token. Peer End and duplicate-ID New
remove and cancel the previous child under the physical writer lock. Dispatch,
payload forwarding, and response production observe cancellation; queued DATA
and End check child cancellation after acquiring the writer lock. This lets an
already-started frame finish before peer abort while suppressing queued frames
from the old child. Generation checks still protect replacement registry rows.
Local dispatch completion retains its final DATA followed by End. Both clients
finish after sending local End; the pool releases the child slot without a
peer acknowledgment.

Focused regressions cover peer End without an echoed End, cancellation of an old
dispatch on duplicate New, suppression of queued DATA/End after cancellation,
local DATA-before-End ordering, and pool reuse with concurrency one and no End
acknowledgment. The independent live scenario sends peer End with discarded
DATA, waits for the actual backend connection to close, replaces an active ID
with a different backend, and checks subsequent replies and carrier usability.
That scenario passed against both Go and Rust; before this patch Rust emitted
an unexpected End and failed it. The reference binary comes from read-only
`/root/Xray-core` commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Validation: 50/50 VLESS tests passed with `XRAY_GO_PEER` enabled, including 34
Multiplex tests and bidirectional baseline interoperability. Go Multiplex package
tests, formatting, whitespace, dependency-feature audit (14 manifests / 71
explicit-feature dependencies), and refreshed structure/schema checks passed.
This is focused lifecycle evidence, not full-library or full-Multiplex parity.

UDP/XUDP GlobalID ownership, reverse multiplex, Go scheduling/backpressure,
server idle timing, admission failures, complete error/cancellation handling,
and all transport/flow combinations remain open. In particular the ordinary
child-admission failure path and carrier write failures require further parity
work; these tests do not establish every terminal race or half-close behavior.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-session-target cargo test --offline --locked --lib proxy::vless -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 92 — distinguish completed-child DATA discard from carrier write failure

Go's `reader.go:copyFramePayload` discards a TCP DATA frame's remaining bytes
when its child input rejects an offer, then resumes at the next metadata
boundary. Rust's helper already drained the bytes but reported a boolean that
its New caller treated as a fatal admission error. Its Keep caller could
remove the row and schedule another error End after local completion already
sent a normal End. A child finishing during an unfinished frame could therefore
close the physical carrier or produce a stale terminal response.

The shared server input helper now returns only parser/transport errors. A
closed child input switches this frame to discard mode. New and Keep retain
carrier framing and leave the child's local terminal response to its existing
response producer. The regression exercises New and Keep with a 65535-byte
frame: the child consumes one byte and completes, the peer observes its normal
End, releases the tail in separate offers, then exchanges an exact echo on a
new child. The original Rust implementation failed with BrokenPipe; the patched
worker preserves the carrier and emits no extra End for the completed child.

A second regression withholds 99 bytes of an incoming DATA payload and injects
a physical failure when the child sends response DATA or End. Go cancels its
carrier and retains the physical cause on the first failed write. Rust formerly
ignored a response write error and could continue waiting for the missing input
tail indefinitely; the regression timed out before the patch. The server now
supervises the entire input future with an error channel from response writers,
returns that physical error, and cancels/reaps every child task. A DATA write
failure does not attempt another End on the broken physical stream.

A read-only Go test overlay in `testing/interop/vless-multiplex` records five
baseline observations: closed input offers with payload lengths 1/8193/65535,
and physical DATA/End failures with an incomplete incoming frame. The first
three call Go's actual payload reader with a Session bound to a rejecting input
writer, checking discard boundaries and a carrier that stays open. The latter
two use the actual Go ServerWorker with dispatch returning nil, checking one
failed physical write, worker shutdown, and preservation of the injected cause.
Rust tests consume the resulting fixture for parser boundaries, error category,
physical cause and attempt count. The full-worker Rust regression additionally
checks completed-child New/Keep behavior. The baseline is read-only
`/root/Xray-core` commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Validation: 53/53 VLESS tests passed with `XRAY_GO_PEER` enabled, including 37
Multiplex tests and the existing live Go/Rust interoperability scenarios. Both
new full-worker regressions failed on the prior Rust implementation. The five
Go failure observations reproduced with `--check`; upstream Go Multiplex tests,
formatting, whitespace, dependency-feature audit (14 manifests / 71 explicit
features entries), and refreshed structure/schema checks passed.

Remaining error-path work is explicit: ChildDispatch currently represents the
entire Rust relay lifetime, whereas Go's dispatch callback can return an
admission rejection separately from accepted backend failure. The native flow's
input interruption before local completion, all terminal/error races and
half-close behavior are not established by these completed-child tests. This
increment does not implement that admission contract, full scheduling and
backpressure, server idle timing, UDP/XUDP GlobalID lifecycle, reverse mux, or all
transport/flow combinations. Full parity remains unproven.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-failure-target cargo test --offline --locked --lib proxy::vless -- --nocapture
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```


### Increment 93 — separate Multiplex admission from accepted route completion

The primary Go baseline's `ServerWorker.dispatchFlow` cancels its carrier when
the dispatch callback rejects admission. Accepted routing/backend execution uses
the provided link instead: `routedDispatch` closes its writer normally if the
selected handler is missing, while outbound handler processing failures interrupt
the child output. Rust's ChildDispatch previously returned one result for the
whole relay lifetime, so it could not express carrier-fatal admission rejection
separately from a child-local backend failure. A missing route was also encoded
as error End rather than the normal End that Go sends.

ChildDispatch now has an explicit admission future returning a ChildRelay. A
rejected admission reports its original cause to the carrier supervisor and
cancels the rejected child's output. An accepted relay completes independently;
its error sets only that child's End error flag. Peer cancellation still drops
both admission and relay futures through the child token, and carrier teardown
reaps all child tasks. The VLESS inbound adapter immediately admits decoded TCP
destinations: Rust's destination type contains only known networks, which meets
Go DispatchLink's IsValid gate (known network, not a nonzero-port requirement).
Sniffing, route selection, backend dial and copying remain inside the accepted
relay and continue using the normal dispatcher.

DefaultDispatcher adds an accepted-link completion path over the shared stream
relay. A missing selected/default handler completes normally at the selection
site. Backend errors, including a chained backend's own NotFound, retain their
failure meaning. Copy failures are returned to the accepted child after the
existing statistics/online-IP cleanup, instead of being swallowed. The existing
ordinary dispatch API keeps its behavior. The accepted-link path does not
introduce a task detached from the Multiplex child lifecycle.

The read-only Go overlay now records seven observations. Its two new scenarios
prove carrier shutdown with the original rejection cause while another child is
active, and child-local error End from accepted backend interruption followed by
a successful later child. Rust consumes those fixture rows, checks cancellation
of the active sibling for admission rejection, preserves it for backend failure,
and verifies that a withheld DATA tail can be drained before the next child.
A dispatcher regression distinguishes missing handler, backend NotFound and
relay ConnectionReset results.

A new live scenario runs identical configurations against baseline Go and Rust.
It first establishes a healthy XOR child, then targets a rule naming a missing
handler and a TCP socket bound without listen (reserved port with refusal).
Both peers send normal End for the missing handler and error End for refusal,
even while the incoming DATA frame tail is withheld. After each tail is released,
the original child still replies exactly; a new child also succeeds on the same
physical carrier. The Go peer is built from read-only `/root/Xray-core` commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Validation: 55/55 VLESS tests passed with Go interop enabled, including 39
Multiplex tests. Full library testing passed 1043 tests with 0 failures and 39
ignored; ignored tests are not evidence of parity. Go Multiplex package tests
and the seven-observation fixture `--check` passed. Formatting, whitespace,
dependency-feature audit (14 manifests / 71 explicit-feature dependencies), and
refreshed structure/schema checks passed. These results still do not establish
full-core parity.

Remaining gaps include independent input interruption before relay completion,
output half-close timing, Go's normalization of every EOF/canceled/closed-pipe
cause, terminal races and full statistics behavior. In particular the Rust
stream bridge still waits for the accepted relay to finish before its final End;
Go's native link can close its response direction earlier. Native flow policy,
queue/backpressure and scheduler parity, server idle timing, UDP/XUDP GlobalID,
reverse mux, all flow/transport combinations, and upstream scenario coverage
remain open. This increment supplies the admission/relay ownership boundary;
it does not claim those broader lifecycle contracts are complete.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-admission-target cargo test --offline --locked --lib proxy::vless -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-admission-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-admission-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

The offline/locked all-targets Cargo check also passed. After every build/test
process was terminal, the increment93 target, Go peer binary, and temporary logs
were removed. No Go VLESS mux test configs or project `target/debug` remained.


### Increment 94 — response shutdown seals Multiplex input before relay completion

Go's native server Session.Close seals its ordinary input and queues normal End
when the response direction completes. Freedom invokes that close after a
successful response copy, even if its request task has not finished. Rust
instead waited for the entire accepted ChildRelay after reading response EOF.
With an incoming DATA tail withheld, a backend's graceful output shutdown could
therefore wait for an uplink timeout and emit error End. A custom relay that
waited for input EOF before returning could deadlock outright.

The new substantive `multiplex/session.rs` owns the first local terminal flag
and observes explicit successful shutdown of the dispatched stream's output.
An explicit normal shutdown records normal completion independently of the
relay's eventual return. Relay completion without prior output shutdown records
its success/error. The first flag is immutable, so a later relay error cannot
rewrite a normal End or terminate another child using the same wire ID.
The response task drains its buffered bytes before sending End using that flag.

Local completion now closes admission to the child input queue, drains bytes
already accepted there, and shuts down the route input. It does not cancel the
accepted route while that route finishes reading. The parser discards the
remaining wire DATA tail at its original boundary. Peer abort and duplicate New
still cancel a live child; a locally completed child preserves its draining
route while suppressing any queued old output. Carrier teardown still cancels
and reaps all tasks. Registry removal after a local End no longer implicitly
cancels the accepted relay.

The shared copy helper previously called output shutdown on read/write errors
as well as normal EOF. Accepted native links now use its explicit
shutdown-on-error policy with that behavior disabled; their owner reports the
error completion. Ordinary call sites keep their prior policy. This avoids
recording a false normal shutdown before a backend reset is classified.

The added worker regression failed on the old Rust implementation by timeout.
It sends just one byte of a 100-byte New DATA payload; the route writes its last
response, shuts down output, waits for input EOF, and remains pending. The peer
must receive normal End without releasing the wire tail. After it releases that
tail, the same ID is reused; only then can the old route report a late error.
The new child still responds without receiving an old End. A read-only Go
overlay runs the matching Session.Close/late Interrupt scenario and records an
eighth failure/lifecycle observation, consumed by the Rust regression.

A live differential scenario uses a real TCP backend that reads the first byte,
writes its final response, closes only its output direction, and continues
reading. Go sends normal End and closes the backend before the missing DATA tail
is released. Old Rust sent error End instead; the patched Rust matches Go. A
second branch resets the real backend socket and requires error End, verifying
that the new explicit shutdown observer does not hide copy errors. Both branches
then drain the wire tail, reuse the ID through an XOR backend, and exchange
another Keep payload on the same carrier. Baseline peer/overlay sources remain
read-only `/root/Xray-core` commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Validation: 57/57 VLESS tests passed with Go interop enabled, including 41
Multiplex tests. Full library testing passed 1045 tests with 0 failures and 39
ignored. The eight-observation Go fixture reproduced with --check, and upstream
Go Multiplex tests passed. Formatting, whitespace, dependency-feature audit
(14 manifests / 71 explicit-feature dependencies), and refreshed structure/schema
checks passed; all 77 canonical schemas and descriptors remain identical.
A concurrent intermediate run encountered ConnectionRefused while connecting
to a Go peer in the existing control-DATA scenario. Its cause was not proven;
the subsequent VLESS and full-library runs passed. Complete test-harness port
reservation/startup ownership remains unverified.

This closes the observed local response-close timing gap and preserves its
first terminal flag, not every half-close/error race. Input-only interruption
before response completion, precise native flow queue limits/accounting and
scheduler behavior, all Go EOF/cancellation error normalization, server idle
sampling, UDP/XUDP GlobalID ownership, reverse multiplex, and all carrier/flow
combinations remain open. The buffered byte-stream bridge is still not Go's
native flow API; full parity must not be inferred from these focused results.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-halfclose-target cargo test --offline --locked --lib proxy::vless -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-halfclose-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-halfclose-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

The offline/locked all-targets check also passed. After all processes were
terminal, the increment94 target, peer binary, and temporary logs were removed.
No Go VLESS mux test configs or project `target/debug` remained.


### Increment 95 — server Multiplex idle sampling follows logical lifecycle

The primary Go carrier samples active logical sessions and a wrapping uint16
admission counter every 60 seconds on the server. It closes when both the
previous and current samples have zero active sessions and the admission count
has not changed. An initially empty carrier therefore closes at its first
sample. Control traffic, unknown Keep DATA, and partial metadata do not refresh
this timer. This sampling policy differs from a sliding timeout on wire bytes.

Rust now implements this policy in the compiled `multiplex/carrier.rs` module.
Each admitted child gets a shared, idempotent activity handle. Its first local
terminal transition releases activity immediately, independently of response
End transmission, registry housekeeping, or the accepted relay's later return.
Peer End and duplicate-ID replacement also release the old child. Retained
input-draining routes can outlive their logical activity without preventing
idle shutdown. The idle monitor supervises the entire worker receive future,
so expiry interrupts metadata reads, withheld DATA tails and input offers; the
existing carrier teardown cancels and reaps its tasks. Scheduling a late sample
starts a fresh interval, matching Go Timer.Reset rather than replaying missed
timer ticks.

The read-only Go overlay now records eight virtual-time traces from the actual
baseline carrier, using `testing/synctest`: empty startup; completion before the
first sample; active sessions followed by peer End; admissions between empty
samples; duplicate-ID replacement; repeated terminal calls; overlapping
children; and admission count wrap after 65536 sessions. Rust's paused-time
counter/monitor test compares every recorded active/admission/closed state.
No production baseline sources are changed. The baseline remains commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Two full-worker regressions failed against the preceding Rust implementation.
They now require expiry at 60 seconds despite control traffic and a one-byte
metadata prefix, and verify that an active child survives successive samples
while its input tail is withheld. After explicit response shutdown, the latter
must send normal End and expose input EOF, then expire after the required empty
samples while its accepted relay remains pending. Teardown must drop that relay
and close the physical stream. These virtual-time probes complement the
existing real Go socket interop; they do not claim real-socket timing coverage
for every idle race.


Validation: 60/60 VLESS tests passed with real Go peer interop enabled, including
44 Multiplex tests. Full library testing passed 1048 tests, 0 failures and 39
ignored. The Go overlay reproduced both its eight failure/lifecycle observations
and eight idle traces with `--check`; the baseline Go Multiplex package tests
passed. Formatting and whitespace checks passed. The feature audit still checks
14 manifests / 71 explicit-feature dependencies, all with default features
disabled. Refreshed structure inventory reports 527/651 source paths and 149/254
test paths, with 266 required counterparts still absent; the new Rust-only
carrier test has no same-path Go test counterpart and is not counted as one.
All 77 canonical schemas and descriptor sets match. Presence counts are not
behavioral completion measures.

Remaining work includes input-only interruption before output completion, Go
native queue limits/accounting and response scheduling, complete error
normalization, UDP/XUDP GlobalID ownership, reverse multiplex, all carrier/flow
combinations, and races where idle sampling coincides with admission or
terminal transitions. The byte-stream bridge still differs from Go's native
flow API. These results close the demonstrated server idle gap, not full VLESS
or project parity.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-idle-target cargo test --offline --locked --lib proxy::vless -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-idle-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-idle-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

The offline/locked all-targets compile check passed. Once all test/build
processes were terminal, the increment95 target directory, Go peer binary and
logs were removed. No project `target/debug` or Go VLESS mux temporary configs
remained. The primary baseline checkout remained clean.


### Increment 96 — native soft request admission replaces the server input bridge

Go's ordinary server `inboundFlow` admits an entire request offer while the
existing request queue length is at or below its per-connection byte policy.
Negative limits are unlimited, and zero allows one nonempty offer into an empty
queue. A native read claims the whole queue and releases capacity immediately.
Rust previously had a 16-message channel feeding a separate 64 KiB duplex input
buffer, so neither admission nor wakeup followed that policy.

The compiled `multiplex/input.rs` now owns request bytes, admission capacity,
reader wakeup and input terminal state. Server DATA offers enter this queue
directly; the child stream reads it without an input pump or second duplex
buffer. The template's explicit buffer policy takes precedence, otherwise the
existing default buffer policy is used. A byte-stream read claims the current
queue, retains any remainder privately, and releases queue capacity before that
remainder is consumed, like the buffered reader over Go's native flow.
Normal local completion seals admission while preserving accepted bytes for
EOF. Request interruption drops queued bytes and wakes blocked offers/readers
with closed-pipe semantics. Dropping the input reader also rejects later offers.
The existing output duplex, first-terminal flag, generation identity, local
route drain and carrier-wide supervision are retained.

A read-only Go overlay records five request traces from the real `inboundFlow`:
zero limit, positive equality/overshoot, negative unlimited capacity, normal
seal with a waiting offer, and request interruption with a waiting offer. Every
event records queued bytes, completed offers and read bytes/errors. Rust tests
compare all recorded events, plus the byte adapter's early capacity release
on a one-byte read. A full worker scenario uses zero capacity policy: New DATA
fills the queue, the next Keep offer blocks parsing before a sibling New, and
a route read releases that offer. The route then shuts down output, drains
accepted input, and both children send their expected response/normal End.
The baseline source remains read-only at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

These changes address native request capacity semantics, not all flow parity.
Transport read boundaries can produce different offer sizes; attempted-uplink
statistics, native request timeout APIs, input-only abort through dispatcher
links, output scheduling/backpressure, UDP/XUDP association ownership, reverse
multiplex, and concurrent terminal/admission races remain open. The default
buffer policy's architecture/environment selection also needs a separate audit.


Validation: 63/63 VLESS tests passed with Go peer interop enabled (47 Multiplex
scenarios), and the full library passed 1051 tests with 0 failures and 39
ignored. The Go fixture generator reproduced all eight failure observations,
eight idle traces and five native input traces with `--check`. The primary
Go Multiplex tests passed and its checkout remained clean. The dependency
feature audit passed for 14 manifests / 71 explicit-feature declarations;
all 77 canonical protobuf schemas/descriptors match. Structure still has
527/651 source counterparts and 149/254 test counterparts (266 missing paths).
The added Rust queue files have no same-path Go counterparts and are not
credited as new baseline path coverage.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-input-target cargo test --offline --locked --lib proxy::vless -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-input-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-input-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

The offline/locked all-targets check passed. After the broad runs, the worker
regression replaced scheduling yields with observed parser progress and sibling
admission as explicit barriers; that final focused worker run passed. Formatting,
whitespace and refreshed structure/schema checks passed. Once all build/test
processes were terminal, the increment96 target (about 3.3 GiB), Go peer and
temporary logs were removed. No project `target/debug` or Go mux configs remained.


### Increment 97 — TCP responses wait for physical writer admission

The primary Go server passes its Session directly as the ordinary TCP route's
response writer. Session.WriteMultiBuffer serializes a producer's offer,
encodes at most four 8 KiB frames per physical turn, and returns only after the
physical writer accepts them. A physical failure is returned to that producer
and cancels the carrier with the original cause. The native response mailbox
and ready scheduling apply to UDP flow output, not ordinary TCP DATA.

Rust previously acknowledged route writes into a 64 KiB response duplex and
used a separate reader task to send DATA. That let the route report success
before a stalled or broken physical writer accepted its response. The compiled
`multiplex/output.rs` now performs TCP physical admission directly from the
child stream's AsyncWrite implementation. Each poll_write accepts up to 32 KiB,
encoded as up to four complete frames with at most 8 KiB payload each, under
one physical gate. Larger write_all offers continue in subsequent turns. Empty
writes emit no frames. Successful writes include the existing physical flush.
A physical I/O error cancels the carrier under the physical gate, is returned
with its kind/message to the producer, and is sent with its original Error
value to the carrier's failure supervisor. The terminal frame writer also
cancels under this gate on a physical failure.

The child rechecks response cancellation and its local sealed state after
acquiring the physical gate. Existing peer-abort/duplicate-ID retirement uses
that same gate, so an admitted write finishes before retirement and a queued
old write cannot start afterward. Normal output shutdown follows all completed
DATA writes and records the first local terminal state; the response task now
only waits for that terminal flag and emits End. There is no TCP response
duplex or response DATA pump. Input queue/draining behavior remains as in
increment96.

A read-only Go overlay records successful and failing gated direct writes from
the actual Session.WriteMultiBuffer. Both calls must remain pending until the
physical gate is released; failure returns the injected cause and closes the
carrier. Rust compares these observations, decoded wire metadata/payload and
physical failure signaling, and separately checks batching/empty writes. A full
worker regression uses a 128-byte physical pipe with a 1024-byte route response:
its write remains pending until the peer drains DATA, then normal End follows.
The primary baseline remains commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` and receives no source changes.

This addresses TCP direct response backpressure and result propagation. It does
not establish UDP response-mailbox scheduling, native raw MultiBuffer offer
boundaries through every byte-stream adapter, statistics, input-only native
abort, all transport cancellation/partial-write races, XUDP GlobalID ownership,
reverse multiplex, or complete VLESS/project parity.


An intermediate regression run detected a real ordering error in the first
version of this change: returning a DATA failure let the accepted relay queue
error End before the supervisor had canceled the carrier, resulting in two
failed physical attempts instead of Go's one. Cancellation now happens under
the physical gate, before returning the failure. A queued sibling regression
requires only the first failed DATA attempt to reach the physical writer; the
sibling must fail locally after the carrier is canceled.


Validation: 68/68 VLESS tests passed with Go peer interop enabled, including
52 Multiplex tests. Full library testing passed 1056 tests, 0 failures and 39
ignored. The fixture generator reproduced eight failure/lifecycle observations,
eight idle traces, five input traces and three direct TCP output observations
with `--check`. Primary Go Multiplex tests passed; its checkout stayed clean.
The feature audit passed for 14 manifests / 71 explicit-feature dependencies,
all with default features disabled. Formatting/whitespace and refreshed
structure/schema checks passed, including all 77 canonical schemas/descriptors.
Structure counts remain 527/651 source paths and 149/254 test paths, with 266
required counterparts absent. Rust-only output files are not counted as new
baseline counterpart coverage.

```text
python3 testing/interop/vless-multiplex/generate.py --check
(cd /root/Xray-core && go build -o /tmp/xray-rs-go-mux-peer ./main)
(cd /root/Xray-core && go test ./proxy/vless/multiplex)
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-output-target cargo test --offline --locked --lib proxy::vless -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-go-mux-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-output-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-vless-output-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```


A follow-up cancellation audit removed another byte-stream ownership hazard:
dropping a route's pending write must not drop an admitted physical frame
halfway through. Carrier-owned send jobs now retain the frame, report its
result through a one-shot channel, and are explicitly canceled/reaped at carrier
teardown. A per-child activity flag delays End until that offer completes even
when the route future has already returned. One new worker test reads only the
first 64 response bytes, cancels the route while the 128-byte physical pipe is
full, then requires all 1024 payload bytes followed by error End. A third Go
output observation interrupts a Session while its gated DATA send is pending
and confirms complete DATA before error End. The probe uses explicit gate
ownership; an initial synctest.Wait while the baseline control loop waited on a
physical mutex timed out, so that unsupported virtual-time barrier was removed.


The final carrier-owned implementation passed 68/68 VLESS tests with live Go
interop enabled, 1056 full-library tests (0 failed, 39 ignored), and the
offline/locked all-targets check. The three-output Go fixture reproduced with
--check; formatting, whitespace and current structure/schema checks passed.
After every process was terminal, the increment97 target (about 3 GiB), peer
binary and task logs were removed. No project `target/debug` or temporary Go
VLESS mux configs remained. The full goal remains active with the gaps above.


### Increment 98 — default policy buffer environment, units and reload

Primary `features/policy/policy.go` selects the default buffer using the
`xray.ray.buffer.size` flag, with uppercase alias `XRAY_RAY_BUFFER_SIZE` only
when the primary name is absent. Empty or malformed primary values do not fall
through to the alias. Parsing is signed decimal int32; zero selects unlimited
(-1 bytes), -17 selects architecture defaults, and other values multiply MiB
with int32 wrap. The default is 0 bytes on arm/mips32, 4096 on arm64/mips64,
and 512 KiB otherwise. Go caches that value and reloads registered package
settings before building a core instance. Rust previously fixed the core
Buffer default at 512 KiB.

Core Buffer/Session/protobuf defaults now use a cached atomic value with the
same lookup, units, sentinel, wrapping and architecture rules. The new compiled
`common/platform/env_reload.rs` registers callbacks, invokes registration
immediately, reloads every callback outside its registry lock and aggregates
reported errors. It ensures built-in policy registration before explicit
reload, and core Instance construction reloads before building its handlers.
Rust registers the built-in lazily before first policy access or reload; Go
registers during package initialization. EnvFlag now preserves primary-name
presence for non-Unicode OS values too, rather than trying the alias when the
primary cannot be decoded as Unicode. This supports numeric fallback behavior;
byte-identical arbitrary non-Unicode string environment results are not claimed.

A read-only Go test overlay records 47 cases on amd64: primary/uppercase
precedence, missing/empty/malformed values, signs, int32 range, the -17 sentinel,
zero/unlimited, overflow/wrap, and cache before/after environment reload. Rust
launches one isolated child test process per row with its environment set at
process creation. It checks actual EnvFlag lookup and Buffer/Session/protobuf
defaults, then seeds a stale atomic to verify explicit reload and core
construction reload without unsafe global environment mutation. Explicit
configured limits (-1, 0, 17) still override the default; missing levels use it.
Isolated children also check that reload reports both registered callback
errors. Go fixture cache changes use actual environment mutation in its
single-process Go test; Rust cache tests seed stale state instead, a distinct
verification scope.

Architecture branch tests are source-derived, not Go execution on ARM/MIPS.
The fixture's host-architecture check is explicit. Other environment-backed Go
packages, concurrent reload ordering, error identity/aggregation parity,
legacy app policy wrappers, system zero-value buffer semantics, all dispatcher
buffer propagation, native read timeouts and complete policy parity remain
open. The baseline remains read-only at primary commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

For fixture rows whose MiB multiplication wraps to a zero-byte default, the
isolated Rust process also exercises the native Multiplex worker with no
explicit session buffer override. It requires a second offer to block parsing
the next child frame until the first route claims queued bytes, then checks
resumption and normal drain. This verifies default environment propagation to
that worker path; it does not establish propagation to every dispatcher.

Validation: all three policy tests passed, including 47 isolated fixture cases
and the inherited-zero native worker checks. The full library passed 1059
tests, 0 failures and 39 ignored. No XRAY_GO_PEER was set for this increment's
library run; optional live Go peer tests therefore returned early. Independent
baseline evidence here is the executed 47-case Go policy overlay, reproduced
with --check, plus Go common/platform tests. Live Multiplex peer evidence from
increment97 is not reclassified as new evidence for increment98.
The offline/locked all-targets check, formatting, whitespace, dependency audit
(14 manifests / 71 explicit-feature dependencies, all default features off),
and all 77 canonical schema/descriptor checks passed. Structure now has 528/651
source counterparts and 149/254 test counterparts, with 265 required paths
still missing. The new Rust-only policy test file earns no baseline path credit.

```text
python3 testing/interop/policy/generate.py --check
(cd /root/Xray-core && go test ./features/policy ./common/platform)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-env-target cargo test --offline --locked --lib features::policy -- --nocapture
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-env-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-env-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

After all processes were terminal, the increment98 target (about 2.7 GiB) and
its five task logs were removed. The overlay cleaned its own temporary files;
project target/debug was absent. The primary baseline checkout remained clean.
The full goal remains active with the documented gaps above.

### Increment 99 — system policy zero values and protobuf conversion semantics

The primary `features/policy/default.go` returns a zero System, and
`app/policy/config.go` leaves System.Buffer at zero even when session defaults
come from the environment. Rust previously derived SystemPolicy defaults from
the environment-backed Buffer default; both absent and configured system
policies incorrectly inherited session buffer sizes. SystemPolicy now has an
explicit zero buffer, and protobuf system conversion uses it.

Primary direct Policy.ToCorePolicy calls nil-safe Second.Duration for every
member of a present Timeout message. Missing members therefore become zero,
whereas Rust previously retained session timeout defaults. Direct conversion
now uses zero for missing members. Manager construction still merges supplied
members into a full default timeout first, preserving its separate behavior.
Policy.overrideWith accepts statistics only when the receiver has no stats;
Rust now preserves the first present block, including an empty one. Later
buffer overrides and supplied timeout members continue to replace earlier ones.

A new read-only app/policy overlay records 53 independent Go observations:
direct conversion, uint32 timeout limits, all eight user-stats and sixteen
system-stats combinations, override sequencing, manager fallbacks, type and
no-op lifecycle methods, and retained versus refreshed buffer defaults. Under
an initial 2 MiB default, a configured level captures that value; after Go
changes the environment to 7 MiB and reloads, absent levels read 7 MiB while
configured levels retain their merged defaults. Built-in DefaultManager reads
the current default each time, with its special level-1 idle timeout of 600s;
app Manager missing level 1 uses SessionDefault's 300s.

Rust compares those rows in isolated child processes. Input deserialization is
outside panic capture so an invalid fixture cannot satisfy an expected runtime
panic. The second manager observation seeds the Rust atomic cache with Go's
reloaded value; actual Go environment mutation/reload and Rust cache seeding
remain distinct evidence scopes, as in increment98. Four malformed
protobuf-level cases require matching panic boundaries: absent system stats
(direct conversion and manager lookup), and nonempty member overrides on a nil
timeout receiver. An empty override on a nil timeout is a no-op. Normal JSON
builders populate stats and timeout messages. Panic wording and stack traces
are not compared.

This increment does not close Go pointer-alias mutation semantics: Rust clones
stats/config values while Go retains some pointers. Nil Policy/config pointers
and nil map values are not expressible in these Rust value APIs. Legacy
app/policy/policy.rs flat wrappers, other environment-backed packages, complete
dispatcher buffer propagation, timeout enforcement and full policy parity
remain open. No new baseline counterpart is credited for the Rust-only
config_test.rs or fixture files.

The runtime wiring audit also found that Rust always constructed an app policy
manager, even when JSON omitted policy. Primary infra/conf only installs that
app when policy is present; core otherwise supplies DefaultManager. BuiltConfig
now retains an Arc of the PolicyManager trait and selects the built-in manager
for omitted/null policy, or app Instance for present policy. This corrects
level-1 idle from 300s to 600s when policy is omitted, while explicit empty
policy still uses 300s. Four more read-only Go core observations build actual
instances from omitted/null/empty/configured JSON policy. Rust checks built
manager output, core feature registration and dispatcher packet timeout lookup
for levels 0/1/7. The last case verifies a 13s explicit idle and KiB buffer
conversion. This is lookup/wiring evidence, not a full-duration idle timer test.

Validation: 25/25 policy-filtered tests passed, covering the previous 47
environment cases plus 53 app-policy and four core observations in isolated
children. Full-library regression with the primary Go peer enabled passed
1063 tests, 0 failures and 39 ignored. The offline/locked all-targets check
passed. All three Go overlays reproduced with --check; primary app/policy and
common/platform package tests passed, and the checkout remained clean at
commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Formatting, whitespace,
dependency audit (14 manifests / 71 explicit-feature dependencies with defaults
disabled), structure freshness and all 77 canonical schema/descriptor checks
passed. Counterpart counts remain 528/651 source and 149/254 tests, with 265
required counterparts missing; these checks do not establish implementation
parity for present paths.

```text
python3 testing/interop/policy/generate.py --check
(cd /root/Xray-core && go test ./app/policy ./features/policy ./common/platform)
(cd /root/Xray-core && go build -o /tmp/xray-rs-policy-manager-go-peer ./main)
XRAY_GO_PEER=/tmp/xray-rs-policy-manager-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-manager-target cargo test --offline --locked --lib policy -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-policy-manager-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-manager-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-policy-manager-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

After every task process was terminal, the increment99 target (about 2.7 GiB),
Go peer binary and three task logs were removed. No project target/debug was
present; each Go overlay removed its own temporary directory. The full goal
remains active with the documented gaps.

### Increment 100 — prefixed Base64/gzip codec and executable CLI

Primary common/base64 and main/commands/all/base64 had no Rust counterparts.
The new compiled modules implement plain padded standard Base64 with the
base64: prefix, best-compression gzip with base64+gzip:, and decode of those
formats or unprefixed standard Base64. The decoder follows Go's non-strict
padding bits, CR/LF-only skipping and original input-byte error offsets; it
discards partial decoded output when an error occurs, as Xray's wrapper does.
The Go standard-library quantum behavior port is covered by LICENSE-GO.

Gzip decoding checks header options, optional header CRC, Go's 512-byte
name/comment termination limit, CRC32 and wrapping uint32 size. It accepts
concatenated members and Go's ignored reserved header bits, and rejects
truncated members or trailing non-member bytes. Encoding uses zero mtime,
OS 255 and best compression. flate2 1.1.11 was already locked transitively;
the new direct dependency explicitly disables defaults and enables only
rust_backend. Feature unification with existing dependencies still applies.

Base64 is registered in the command tree and connected to the real executable
before clap/logger initialization so decoding preserves arbitrary stdout bytes
and expected exit statuses. The CLI supports input files, '-' and 'stdin:',
optional output files (including '-' for stdout), forced -gzip decoding,
Unicode edge whitespace trimming, Go boolean flag forms, positional termination
of flags, help/usage and covered file errors. The root clap help also lists
Base64. The existing string-based command-tree adapter executes byte output
directly; the full command framework is not otherwise rewritten by this change.

A read-only Go overlay records seven plain/gzip encoding inputs and 94 decode
observations, including malformed padding, Unicode/invalid UTF-8 bytes, header
options, truncation at each gzip byte, concatenation, checksum/size errors and
malformed deflate. Separate executable probes record 75 CLI scenarios in
isolated temporary directories and compare exit code, stdout/stderr bytes and
file contents. Rust decoding of Go gzip fixtures and Go decoding of Rust CLI
gzip output provide independent interoperability in both directions.

The Rust deflate backend can produce a different compressed bitstream than
Go's flate compressor. These probes verify the envelope and independent
decodability, not compressed-byte identity or full compressor algorithm parity.
Arbitrary corrupt-deflate error offsets, Go wrapped-error identities, all OS error messages and interrupted
I/O, non-Unicode path behavior on every platform, and the rest of the CLI
remain unproven. Those gaps remain in the full goal; matching filenames or
these subsets are not complete Base64/CLI parity.

Validation: both codec tests passed all seven encoding and 94 decoding
observations, including decoding Go-generated gzip. Full-library regression
with the primary Go peer enabled passed 1065 tests, 0 failures and 39 ignored.
The locked/offline xray binary build and all-targets check passed. All 75
executable CLI scenarios matched Go for status, stdout/stderr and output files;
gzip encoding was checked by its canonical header and Go decoding instead of
compressed-byte equality. Root executable help lists Base64. Both fixtures
reproduced with --check; primary common/base64 upstream tests passed and its
checkout stayed clean at commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Formatting/whitespace, feature audit (14 manifests / 72 explicit-feature
dependencies, all defaults disabled) and 77 canonical schema/descriptor checks
passed. Six source and two upstream-test counterparts are now present:
534/651 sources and 151/254 tests, with 257 required counterparts absent.
The fixture files and Rust module glue earn no extra counterpart credit.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-base64-go-peer ./main)
(cd /root/Xray-core && go test ./common/base64 ./main/commands/all/base64)
python3 testing/interop/base64/generate.py --check
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-base64-target cargo test --offline --locked --lib common::base64 -- --nocapture
XRAY_GO_PEER=/tmp/xray-rs-base64-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-base64-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-base64-target cargo build --offline --locked --bin xray
python3 testing/interop/base64/cli.py --go /tmp/xray-rs-base64-go-peer --rust /tmp/xray-rs-base64-target/debug/xray --check
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-base64-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

After all increment100 processes were terminal, its target (about 3.4 GiB),
Go peer binary and five task logs were removed. Project target/debug was
absent, and no task CLI/overlay temporary directories remained. The full goal
remains active with the limitations above.

### Increment 101 — executable API CLI with independent gRPC comparison

The API command wrappers previously returned simulated success text without
making RPCs. The real executable now dispatches API commands before clap and
logger initialization, using canonical Go command names, defaults and help.
All 23 command wrappers share the same implementation and metadata. Thirteen
commands issue real RPCs: lsi, lso, inbounduser, inboundusercount, stats,
statsquery, statssys, statsonline, statsonlineiplist, statsgetallonlineusers,
restartlogger, lsrules and rmu. The remaining ten return explicit unsupported
errors instead of fabricated responses.

The new plaintext HTTP/2 unary client sends canonical service/method paths,
protobuf envelopes and timeout metadata, releases receive flow-control
capacity, and handles gRPC status trailers including percent-encoded messages.
Dial and calls share a deadline, including repeated user removals. The JSON
adapter uses checked-in descriptors to reproduce observed Go reflection output:
omitted scalar defaults, enum names, numeric 64-bit values, repeated messages,
maps, TypedMessage expansion, IP/domain and PortList handling, four-space
indentation and the CLI's extra trailing newline. A read-only generator checks
23 command definitions, 246 messages and 18 enums against the primary checkout.

An independent Go service fixture imports the primary generated service and
message definitions. Fifty-four actual CLI scenarios compare status, raw
stdout/stderr, RPC method paths and deterministic protobuf requests. They cover
help and flag validation, empty values, Unicode/HTML characters, signed and
unsigned integer limits, maps, typed protocol settings, RPC errors, deadline
expiry and approximately 100 KiB request/response bodies. The large bodies
exercise HTTP/2 flow control. Additional probes start both actual cores with
HandlerService and an ordinary Shadowsocks inbound; both CLIs agree on
tags/users/count against each core. Stats/Logger/Routing fixture services are
client evidence only, not proof of Rust server implementation or forwarding.

Outstanding CLI commands are bi, bo, adi, ado, rmi, rmo, adu, adrules, rmrules
and sib. Full resolver/reconnect/backoff parity, Unix sockets, compressed
responses, exact transport/malformed-message errors and long timeout metadata
remain gaps. The current extra 4 MiB request cap differs from Go's default
send limit. Reflection decoding still needs full oneof and duplicate-message
merge semantics, non-string map defaults, float/special-type behavior and
malformed-wire comparisons. Numeric flag range/underscore handling and
non-Unicode arguments remain incomplete. User removal currently buffers output
until completion. The legacy public ApiClientConfig helper is not the new
executable parser. These limitations remain required work, not exclusions.

Validation: the 54 CLI scenarios and both live-core comparisons passed.
Full-library regression with the primary Go peer enabled passed 1065 tests,
0 failures and 39 ignored. The locked/offline binary build and all-targets
check passed. All 75 Base64 executable scenarios still match the baseline
(gzip encoding compared by independent Go decoding). Primary API and reflection
packages passed their available tests. Formatting/whitespace, descriptor
generator, dependency audit (14 manifests / 72 explicit-feature dependencies,
defaults disabled), inventory freshness and 77 canonical schema/descriptor
checks passed. Counterpart counts remain 534/651 sources and 151/254 tests,
with 257 required paths absent; no presence count proves behavior parity.
The primary checkout remains clean at
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-cli-go-peer ./main)
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-cli-server /root/proyek/xray-rs/testing/interop/api_cli/server.go)
(cd /root/Xray-core && go test ./main/commands/all/api ./common/reflect)
python3 testing/parity/api_cli_schema.py --check
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-cli-target cargo build --offline --locked --bin xray
python3 testing/interop/api_cli/compare.py --go /tmp/xray-rs-api-cli-go-peer --rust /tmp/xray-rs-api-cli-target/debug/xray --server /tmp/xray-rs-api-cli-server
python3 testing/interop/base64/cli.py --go /tmp/xray-rs-api-cli-go-peer --rust /tmp/xray-rs-api-cli-target/debug/xray --check
XRAY_GO_PEER=/tmp/xray-rs-api-cli-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-cli-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-cli-target cargo check --offline --locked --all-targets
cargo fmt --all -- --check
git diff --check
python3 testing/parity/dependency_features.py
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

After all increment101 processes were terminal, its temporary target (about
3.4 GiB), two Go binaries (about 46 MiB each) and five task logs were removed.
Project target/debug was absent, and no API CLI/schema temporary directories
remained. No other task artifacts or release outputs were removed. The full
goal remains active with the gaps above.


### Increment 102 — API removal commands and runtime mutation interoperability

The previously unsupported rmi, rmo and rmrules commands now call the canonical
HandlerService RemoveInbound/RemoveOutbound and RoutingService RemoveRule RPCs.
The executable prints progress and each JSON response immediately, preserving
stdout before a later dial/RPC failure, and stops after the first RPC error.
Each command uses one connection and deadline for its full request sequence.
Sixteen API commands now issue real RPCs; bi, bo, adi, ado, adu, adrules and
sib remain explicitly unimplemented.

Inbound/outbound removal follows the primary loadArg flow: try file, stdin:
or HTTP/HTTPS content, decode a configuration and collect tags; every load
failure falls back to treating the original argument as a tag. No positional
arguments prints a stdin prompt and reads stdin. Empty and null configurations
produce the upstream no-handler error; missing/null tags become empty tags.
A dash is a filename/tag, not a stdin alias. The JSON decoder consumes one
value and permits trailing content. The shared loader implements direct HTTP
fetching with a 30-second deadline, relative redirects, status validation and
transparent gzip; HTTPS uses the existing verified TLS client. The initial
implementation extracts tag fields rather than validating every conf.Config
field. Full unrelated-setting validation, malformed JSON error text/offsets,
case-insensitive/duplicate fields and invalid UTF-8 remain explicit gaps.
HTTP proxy environment behavior, URL credentials, platform trust roots, full
redirect/header semantics and independent HTTPS verification remain open.

The byte comment-filter state machine was ported into the canonical
infra/conf/json/reader.rs module. It preserves upstream comment, quote, escape,
newline and persistent StateSlash transitions. Fourteen scenarios from the
primary TestReader/TestReader1 pass through this filter. Its current API
operates on a complete byte slice; Go's streaming Reader buffer sizes and
interrupted I/O are not yet mirrored. The general parse_json_value function
is unchanged. Removal uses the new filter before decoding configuration tags.

rmrules intentionally follows the actual primary implementation: without tags
it prints a stdin prompt but sends the literal tag stdin: without reading it.
It does not load rule tags from configuration files. No extra JSON output flag
behavior was invented for these commands.

The independent API probe expanded from 54 to 115 scenarios, comparing actual
Go/Rust executable status, stdout/stderr and deterministic protobuf RPC requests.
New cases cover all three removals, multiple/empty/Unicode tags, positional
termination, flags, file/stdin input, comments, trailing input, empty/null and
truncated configs, failed-file fallback, HTTP/redirect/gzip/non-200 fallback,
partial success before RPC error and deadline expiry. Against each live core,
the Rust CLI removes the ordinary Shadowsocks inbound and direct outbound;
Go queries observe the missing handlers and a TCP probe verifies the listener
closed. Routing fixture results prove the client only: Rust RoutingService
server implementation remains separate work.

One initial comparison exposed a pre-existing gRPC deadline race: rounding
remaining milliseconds down let the Go server deadline precede the local
context, sometimes exposing a cancellation RST as Unavailable. Timeout metadata
now rounds milliseconds up. The expanded comparison passed after that change;
full grpc-go timeout encoding across all durations remains unproven.

Remaining limitations from increment101 still apply. User removal rmu still
buffers its output. The string-based command-tree adapter collects removal
output and cannot expose partial stdout with an error, whereas the actual
executable streams each line. Complete JSON config decoding, native control
plane behavior, all ignored tests and the whole parity objective remain open.

Reproduction uses the read-only primary checkout at
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`:

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-remove-go-peer ./main)
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-remove-server /root/proyek/xray-rs/testing/interop/api_cli/server.go)
(cd /root/Xray-core && go test ./main/commands/all/api ./infra/conf/json ./infra/conf/serial)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-remove-target cargo build --offline --locked --bin xray
python3 testing/interop/api_cli/compare.py --go /tmp/xray-rs-api-remove-go-peer --rust /tmp/xray-rs-api-remove-target/debug/xray --server /tmp/xray-rs-api-remove-server
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-remove-target cargo test --offline --locked --lib upstream_comment_filter_scenarios
XRAY_GO_PEER=/tmp/xray-rs-api-remove-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-remove-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-remove-target cargo check --offline --locked --all-targets
python3 testing/interop/base64/cli.py --go /tmp/xray-rs-api-remove-go-peer --rust /tmp/xray-rs-api-remove-target/debug/xray --check
python3 testing/parity/api_cli_schema.py --check
python3 testing/parity/dependency_features.py
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

Validation: all 115 executable scenarios passed, plus the timing probe that
requires progress before a later blocked RPC, and mutation/listener checks on
both real cores. The filter test passed its 14 upstream observations. Full
library with the primary Go peer enabled passed 1066 tests, 0 failures and
39 ignored. The locked/offline binary build and all-targets check passed;
all 75 Base64 executable regressions passed. Primary API/JSON/serial package
checks, formatting, whitespace, API descriptor freshness, dependency audit
(14 manifests / 72 explicit-feature dependencies with defaults disabled) and
77 canonical schema/descriptor checks passed. No dependency was added. The
baseline checkout stayed clean. Structure counts remain 534/651 sources,
151/254 upstream-test counterparts and 257 required paths absent. Those counts
remain presence evidence only; this increment improves existing paths.

After all increment102 processes were terminal, the task target (about
3.2 GiB), two Go binaries, five task logs and generated Python bytecode were
removed. No project target/debug or API probe temporary directory remained.
Release outputs and other tasks were preserved. The full goal remains active.


### Increment 103 — balancer CLI RPCs and streamed user removal

The bi and bo wrappers now execute GetBalancerInfo and OverrideBalancerTarget
against the canonical RoutingService. bi processes one tag at a time, emits
the upstream prompt and empty tag when none is supplied, and preserves earlier
responses if a later call fails. Default output reproduces Selecting Override
and Selects sections, four-space index fields and fourteen-rune target columns;
JSON uses the existing descriptor/reflection adapter. bo implements b/balancer
and r/remove aliases with last occurrence winning, sends the first positional
target or an empty target for removal, and emits no success output even with
-json. Both use one connection and shared deadline. Eighteen CLI commands now
issue real RPCs; adi, ado, adu, adrules and sib remain explicitly unimplemented.

The executable progress sink moved into shared.rs and is used by removal,
balancer info and rmu. rmu now prints each email before its RPC, prints failures
and continues to subsequent emails, preserving the final success count. This
closes its previously documented buffered-output gap for the actual executable.
The string-based command-tree adapter still collects output and cannot return
partial stdout alongside an error.

The API probe expanded to 155 comparative scenarios. New cases cover bi text
and JSON, absent/empty/multiple balancers, Unicode/combining/emoji/long/empty
targets, partial output before errors, deadline expiry, flags and positional
termination, bo set/remove and interleaved aliases, no JSON success output and
rmu continuation after deadline. Separate timing probes require bi/rmu output
to arrive while an RPC remains blocked. Official generated Go services record
actual RPC paths and protobuf request bytes; a stateful override fixture lets
both executables query changes they made.

An independent real primary core enables RoutingService with a random balancer
and SOCKS ingress. Rust bo sets an ordinary target, an unregistered target and
an empty target; Go bi observes the same state and both CLIs produce identical
responses. Missing balancers and an omitted bi tag compare primary errors.
The forwarding check first echoes TCP through freedom, applies the backup
blackhole override using Rust bo and observes EOF/reset, then clears the
override and verifies TCP echo resumes. This proves client mutation reaches the
real primary routing path. It does not implement RoutingService server in Rust;
Rust config still explicitly supports HandlerService only.

Repeated deadline probes exposed two distinct facts. grpc-go itself emits
both DeadlineExceeded context-deadline text and DeadlineExceeded RST CANCEL
text depending on cancellation order. The comparator equates only those two
observed descriptions in stdout/stderr; every other byte, exit code and
protobuf request sequence stays exact. Identical selection of error-race text
remains unproven. Separately, Rust could start a second rmu RPC after its shared
deadline because timeout_at may poll a ready future once before expiring it.
The unary client now checks an expired deadline before polling/sending the next
request. The fixture caught the extra AlterInbound RPC rather than merely
checking the printed deadline message. Another run received a deadline CANCEL
RST while polling a ready response after expiry; the previous generic mapping
reported Unavailable. Remote stream resets now use grpc-go's status mapping,
including CANCEL to DeadlineExceeded when the context deadline has expired.
Timeout metadata also follows the baseline's upward-rounded smallest fitting
unit (nanoseconds through hours, at most eight digits), replacing the previous
millisecond-only encoding. A boundary test checks fourteen values including
unit transitions and the maximum signed Go duration. The deadline CANCEL path
is exercised by the independent Go probe; other reset-code mappings remain
unproven against a peer that injects each code.

Two invalid-response/invocation differences remain explicit gaps: bo with a
balancer but no target dials then panics in primary Go, whereas Rust returns
outbound target not specified without sending an RPC; a successful response
with nil Balancer can panic in Go while Rust reports a decode error. The probe
records the no-target divergence separately, not as an exact-match case. Full
reflection, malformed wire, resolver/retry, config-builder and all previous
unclosed gaps remain required work. The JSON-to-protobuf handler detour builder
needed for adi/ado was audited but not replaced with a lossy field conversion.


```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-balancer-go-peer ./main)
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-balancer-server /root/proyek/xray-rs/testing/interop/api_cli/server.go)
(cd /root/Xray-core && go test ./main/commands/all/api ./app/router/command)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-balancer-target cargo build --offline --locked --bin xray
python3 testing/interop/api_cli/compare.py --go /tmp/xray-rs-api-balancer-go-peer --rust /tmp/xray-rs-api-balancer-target/debug/xray --server /tmp/xray-rs-api-balancer-server
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-balancer-target cargo test --offline --locked --lib main::commands::all::api
XRAY_GO_PEER=/tmp/xray-rs-api-balancer-go-peer CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-balancer-target cargo test --offline --locked --lib
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=/tmp/xray-rs-api-balancer-target cargo check --offline --locked --all-targets
python3 testing/interop/base64/cli.py --go /tmp/xray-rs-api-balancer-go-peer --rust /tmp/xray-rs-api-balancer-target/debug/xray --check
python3 testing/parity/api_cli_schema.py --check
python3 testing/parity/dependency_features.py
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```


An intermediate full-library run failed its existing configured SlowDNS
seven-protocol shutdown test: the immediate UDP rebind reported AddrInUse
after the VMess case, before the next protocol's completion line. The listener
close path was inspected: it cancels and awaits the accept task, which awaits
SlowDNS listener closure and worker teardown. This does not establish whether
the failed rebind was a retained socket or another concurrent port allocation.
No unrelated SlowDNS production change or weakened assertion was made. The
isolated seven-protocol test subsequently passed all seven relay/auth/routing/
shutdown cases, followed by a full parallel library run with 1067 passed,
0 failed and 39 ignored. The intermittent port failure remains unresolved;
the later passing runs do not prove its cause fixed.

The final locked/offline all-targets check completed successfully. The 155 API
comparisons, three progress probes, live-core checks, 75 Base64 regressions,
primary API/router package tests and recorded schema/dependency/format checks
passed. No dependency was added. Once every build/test process was terminal,
the increment103 target (about 3.4 GiB), two Go binaries and six task logs were
removed. Project target/debug was absent; release artifacts were preserved.
The full goal remains active with the gaps above.

### Increment 104 — SlowDNS transport through Xray HandlerService

The user clarified that SSH/UDPGW/SlowDNS/rawRequest are additions whose API
must follow Xray, even when protocol behavior comes from rust_proxy/MT-Box.
REFERENCE_BASELINES now distinguishes this API contract from peer behavior
and records a discrepancy between the user's original Go version and the
secondary snapshot on disk (which currently contains SlowDNS and HTTPUpgrade
rawRequest schemas). No reference checkout was modified.

SlowDNS now has a protobuf Config and an explicit TypedMessage identity under
xray.transport.internet.slowdns, using the secondary snapshot's fifteen field
numbers. It is carried inside the unchanged primary StreamConfig transport
list. The HandlerService builder selects the first matching transport entry,
builds the existing protocol-neutral SlowDNS ingress or outbound carrier, and
retains original ReceiverConfig/SenderConfig payloads for List responses. All
primary schemas remain unchanged. AddInbound covers the existing stream
HTTP/SOCKS/SSH/Shadowsocks builders; AddOutbound covers SSH and ordinary
Shadowsocks. Existing SSH protobuf options still include optional UDPGW; this
increment does not extend UDPGW management or prove its full protocol behavior.
The user's subsequent clarification excludes UDPGW RPC management from the
required API work; startup configuration and SSH gateway options suffice.

JSON SlowDNS settings can build this protobuf payload with validation. Multiple
resolvers, resolverName and a separate port override are rejected during this
conversion because the chosen schema cannot represent them. Rust JSON's
implicit auto QTYPE is emitted explicitly as auto, while an omitted protobuf
qtype uses TXT. Client/server settings are checked directionally. Unsupported
non-UDP/uTLS, incoming byte-budget overrides, different smux send buffers and
SlowDNS socket/security/address/masks/dialerProxy options are rejected. The
existing Rust resource defaults remain 64 sessions / 256 streams, differing
from the secondary Go RAM-derived defaults. Full limit/default parity remains
open; acceptance of these fields is not claimed as implementation.

Shadowsocks close/shutdown now forwards to its ClientTransport carrier, so
instance teardown cancels a retained SlowDNS client. RemoveOutbound continues
to detach without explicitly closing existing flows, as in primary Xray.

A new independent API probe is built against /root/Xray-core's actual generated
Go HandlerService and envelope messages. Protoc reads the extension schemas;
Go dynamicpb encodes their payloads independently of Rust's protobuf structs.
The probe rejects a mismatched extension type before registration, adds SSH
and Shadowsocks handlers over SlowDNS, compares full List responses using
proto.Equal, and removes the handlers. Between Add and Remove, Rust opens two
concurrent TCP connections through each added outbound, authenticates at the
added inbound, routes through the instance dispatcher and echoes 65,537 bytes
per connection. The test verifies no TCP socket is bound for the UDP carrier
and immediate UDP rebind after RemoveInbound. This proves Xray API envelope /
protobuf interoperability plus actual runtime relay; both protocol peers in
this test are Rust, so independent protocol parity relies on the separate
rust_proxy/MT-Box/Go transport probes recorded earlier.

Remaining requirements include complete JSON detour -> protobuf builders,
adi/ado/adu/adrules/sib execution, API transports and proxy builders not yet
wired, rawRequest configuration through protobuf/API, HTTP Custom,
all primary API services and reflection, plus the previous
protocol/structure/lifecycle/test gaps. No full-goal completion is claimed.

```text
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-slowdns-go-client /root/proyek/xray-rs/testing/interop/handler_api/extensions_client.go)
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-slowdns-go-peer ./main)
XRAY_EXTENSION_API_CLIENT=/tmp/xray-rs-api-slowdns-go-client CARGO_TARGET_DIR=/tmp/xray-rs-api-slowdns-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --offline --locked --lib official_go_handler_api_adds_ssh_and_shadowsocks_over_slowdns -- --ignored --nocapture
XRAY_GO_PEER=/tmp/xray-rs-api-slowdns-go-peer CARGO_TARGET_DIR=/tmp/xray-rs-api-slowdns-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --offline --locked --lib
CARGO_TARGET_DIR=/tmp/xray-rs-api-slowdns-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo check --offline --locked --all-targets
python3 testing/parity/dependency_features.py
cargo fmt --all -- --check
git diff --check
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

Validation: the official Go extension API probe passed for both protocols,
including the wrong-type rejection, Add/List/Remove and concurrent live relays.
The full library with the primary Go peer enabled passed 1068 tests, 0 failed,
40 ignored (the new opt-in probe ran separately). Locked/offline all-targets,
formatting, whitespace, the 14-manifest / 72 explicit-feature dependency audit,
and all 77 primary schema/descriptor checks passed. No dependency was added.
The primary reference checkout remained clean. Structure presence remains
534/651 source, 151/254 tests and 257 required paths absent; this is not a
behavioral completion percentage. The intermittent SlowDNS conflict recorded
in increment103 did not recur here; its cause still has not been proved fixed.

After all processes were terminal, the task target (about 2.7 GiB), two Go
binaries and four task logs were removed. No extension probe temp directory
or project target/debug remained. Release artifacts were preserved. The full
goal remains active.

### Increment 105 — HandlerService AddInbound/AddOutbound/AddUser CLI slice

Implemented `adi` and `ado` with the primary Xray JSON detour input flow and
canonical `InboundHandlerConfig` / `OutboundHandlerConfig` TypedMessage
envelopes. The current inbound builder handles HTTP, SOCKS, ordinary
Shadowsocks, SSH, and Dokodemo; outbound handles Freedom, ordinary Shadowsocks,
and SSH. Stream configuration supports raw/TCP and SlowDNS. `adu` builds
canonical `AddUserOperation` messages for existing ordinary Shadowsocks
inbounds, which have a runtime user manager. Other protocols and configuration
fields not represented by these builders remain unsupported. `adrules` and
`sib` are still unimplemented.

Shadowsocks API settings now validate root keys and nested account/server keys
before deserialization, preventing serde from silently dropping unknown entries.
Outbound `uot: true` is rejected because the current API protobuf builder does
not encode it. This is an explicit supported-subset boundary, not UOT parity.

The optional UDPGW module remains startup-configured. There is no separate
UDPGW Add/Remove RPC or API command. Existing UDP gateway options on the SSH
outbound remain ordinary SSH configuration fields; they do not create a
separately managed UDPGW service.

`testing/interop/api_cli/compare.py` starts both the primary Go core and the
Rust core with HandlerService. Against each, its matching CLI adds a live HTTP
inbound, verifies the listener, adds a Freedom outbound, adds an ordinary
Shadowsocks user, and removes all three. The other CLI observes the mutations,
and the test checks that removing the inbound closes its TCP listener. This
proves the exercised Xray API envelope and runtime operations, not every JSON
field or protocol. The 155 executable scenarios and progress probes still pass.
The live comparison sorts map-backed handler lists before comparing them and
filters one timestamped legacy-Shadowsocks warning from the Go `adu` output.
Those differences remain explicit; those particular outputs are not claimed to
match byte-for-byte.

Validation for this increment: the two API builder unit tests passed; the
freshly rebuilt Rust executable passed live Go/Rust API CLI interop; the full
library passed 1070 tests (0 failed, 40 ignored); and locked/offline
`cargo check --all-targets` passed. The API schema check (23 commands, 246
messages, 18 enums), dependency feature audit (14 manifests / 72 explicit
feature declarations, all with defaults disabled), formatting, Python syntax,
and whitespace checks passed. The baseline `/root/Xray-core` remains read-only.

Remaining API work includes complete config decoding and validation, broader
inbound/outbound protocol builders and transports, `rawRequest` through API,
SSH-only HTTP Custom configuration through API, `adrules`, `sib`, and full
gRPC transport/reflection parity. This increment does not close the project's
other structure, protocol, lifecycle, transport, or upstream-test gaps; the
overall goal remains active.

After all build and test processes were terminal, the temporary API target
(about 3.1 GiB), its two Go binaries, and the API CLI Python cache were removed.
Project `target/debug` was absent and release artifacts were preserved.

### Increment 106 — VLESS HandlerService user mutation and Vision/UDP behavior

Extended the `adu` JSON-to-protobuf builder to accept modeled VLESS users,
preserving the canonical VLESS account message, UUID, email, level and flow.
The dynamic VLESS user manager authenticates by UUID and retains the account
flow for request authorization; email-based list/count operations omit empty
emails, and email lookup/removal follows Go's case-insensitive behavior.
Static VLESS inbound construction now requires the primary config's exact
`decryption: "none"` setting and retains the configured flow. Vision requests
using UDP are rejected before the response header, matching the Go inbound's
"xtls-rprx-vision doesn't support UDP" branch.

The live API probe now runs against both the independently built primary Go
core and the Rust core. For each, it adds a VLESS inbound user with Vision flow
using `adu`, queries the user and count through both CLIs, and removes it with
`rmu`. The same run retains the ordinary Shadowsocks user mutation and live
HTTP/Freedom handler additions/removals. Existing CLI output normalization is
limited to map-backed handler ordering and the timestamped Go deprecation
warning for legacy Shadowsocks; neither is claimed to be byte-identical.

Validation: the live `testing/interop/api_cli/compare.py` run passed 155 CLI
cases, progress-timing probes, both real-core HandlerService mutation suites,
cross-CLI state reads, listener-close verification, and live Go RoutingService
override/forwarding checks. The focused VLESS selection passed 30 tests and the
new Vision/UDP case passed separately; the full library passed 1078 tests, 0
failed, 40 ignored. Locked/offline `cargo check --all-targets`, format and
whitespace checks, the 14-manifest / 72-feature dependency audit, and all 77
canonical protobuf schema/descriptor comparisons passed. The primary baseline
remained read-only.

This is a user-management slice, not complete VLESS parity: reverse accounts,
broader encryption/account behavior, config decoding, other VLESS flows, and
the project's remaining protocol, transport, lifecycle, structure, and
upstream-test gaps remain open. No separate UDPGW management RPC was added;
UDPGW continues to be configured at startup. The overall goal remains active.

### Increment 107 — UDPGW DNS resolver forwarding

UDPGW server now treats frames carrying the DNS flag as DNS queries and
forwards each query through the system resolver addresses from /etc/resolv.conf,
using the reference's 8.8.8.8/1.1.1.1 fallback when no nameserver is
configured. The outbound is selected against the client's requested DNS
destination, then carries the query to the resolver. Responses must match the
DNS transaction ID and have the response bit set; the wire reply retains the
flow ID, DNS flag, and destination address the client requested. DNS packets do
not allocate persistent UDPGW flows. Empty DNS rebind cleanup frames still only
retire their previous flow.

The dispatcher adds connect_packet_to for this routed transport-destination
behavior. The ordinary packet path keeps its existing FakeDNS destination
override behavior; a regression initially found by the dispatcher tests was
fixed before acceptance.

Verification on 2026-12-13: the new local resolver test passed, the complete
dispatcher suite passed (15 tests), and the UDPGW suite passed (13 tests). The
test uses a local UDP DNS responder and does not rely on public DNS. Direct
interop with MT-Box or the rust_proxy UDPGW server remains unverified, as do
the remaining UDPGW policy/statistics and upstream scenario gaps. No baseline
checkout was modified; the full parity goal remains active.

### Increment 108 — RoutingService ListRule on the shared runtime router

The API listener now exposes ListRule using the router shared with the live
dispatcher. JSON ruleTag is retained independently of the outbound target.
Responses preserve configured rule order, empty rule labels and Unicode;
balancer targets report an empty outbound tag, matching the primary router.
The JSON builder chooses outboundTag ahead of balancerTag when both are set,
following the primary builder's target oneof. RoutingService can be enabled
alone or alongside HandlerService; a disabled service returns UNIMPLEMENTED.
Canonical xray.app.router.command and v2ray.core.app.router.command paths are
accepted, and the RoutingService registration name now matches the primary
schema. Complete routing command message types are generated by the existing
protobuf generator from the primary schemas, replacing incomplete serde
counterparts. Message availability does not implement the other RPCs.

Baseline: /root/Xray-core, commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, app/router/router.go,
app/router/command/{command.go,command.proto}, and infra/conf/router.go.
The baseline is read-only.

Verification on 2026-12-13: full library passed 1082 tests, 0 failed, 40
ignored. Transport tests cover both service paths, disabled services, empty
rules, target precedence and ordered labels. The API CLI probe passed its
155 existing executable cases and live HandlerService mutation suites. Its
new matrix independently starts both real cores with RoutingService alone
and with HandlerService; Go and Rust CLIs produce identical output across
cores for empty rules, Unicode labels, unnamed rules and balancer targets.
Existing live Go balancer override/forwarding probes also passed; those still
prove the Rust client against Go, not a Rust balancer RPC implementation.
The generated-message reproducibility check, 77 canonical schema/descriptor
comparisons, dependency feature audit and format/whitespace checks passed.
Locked/offline cargo check --all-targets passed. After every test/build process
was terminal, cargo clean removed 6.3 GiB from the temporary main target and
263 MiB from the protobuf-generator target. Temporary Go probe binaries and
logs were removed; project target/debug was absent and release files retained.

AddRule, RemoveRule, TestRoute, balancer management and routing statistics RPCs
remain unwired on the Rust server. Dynamic rule replacement, transactional
validation, startup validation parity, routed Commander listeners, reflection
and full gRPC lifecycle/deadline behavior remain open. The overall protocol,
transport, package/file and upstream-scenario parity goal remains active.

### Increment 109 — Live RemoveRule and router snapshots

RoutingService RemoveRule now updates the same router used by the dispatcher.
Removal compares ruleTag, rejects the empty label, succeeds for an absent
nonempty label, and preserves the order of surviving rules. Matching an
outbound tag does not remove rules whose ruleTag differs. Both the canonical
and v2ray compatibility method paths accept the canonical protobuf request.

The rule/balancer state is held in shared immutable snapshots. Readers briefly
acquire a snapshot, then evaluate rules and resolve DNS without holding the
state lock; mutations serialize publication of updated state. Router clones
share that state. The routing feature now returns owned outbound tags so the
chosen value remains valid after a snapshot is retired. Both routing interfaces
use this state. Balancer selection can also retain a chosen fallback target
without requiring that target to appear in the candidate/selector strings.

Baseline: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, app/router/router.go RemoveRule
and snapshot reads, and app/router/command/command.go RemoveRule. Rust's lock
and Arc implementation is distinct from Go's atomic pointers; the observable
snapshot behavior, rather than identical synchronization primitives, is tested.

The executable API probe passed all 155 existing CLI cases, live handler/user
mutations, the ListRule matrix, and new removal probes against both real cores.
The Rust CLI removes rules and the independent Go CLI observes the surviving
ordered labels. Both cores reject empty labels, allow repeated/missing labels,
and leave rules intact when given only their outbound tag. A real SOCKS TCP
test starts routed to blackhole, removes its rule through the API, then requires
echo via the default Freedom outbound on both cores. Existing balancer override
tests remain Go-server evidence, not Rust balancer RPC support.

Validation on 2026-12-13: full library passed 1084 tests, 0 failed, 40
ignored. The concurrent resolver test removes a rule while a reader is paused
in DNS resolution: that reader retains its old route, the shared list loses
the rule immediately and the next reader uses the fallback. gRPC tests cover
the compatibility alias, shared Router clones and both routing interfaces.
Locked/offline cargo check --all-targets, formatting, whitespace, the feature
dependency audit, API schema check and 77 schema/descriptor comparisons passed.
The source/test path counts remain unchanged; presence does not prove parity.
After test/build processes finished, cargo clean removed 3.5 GiB of temporary
target data. The two Go binaries and task logs were removed. Project
target/debug was absent; release artifacts and baseline files were retained.

AddRule, full transactional replacement/validation, TestRoute, balancer RPCs
and statistics streaming remain incomplete. Rule webhooks are not yet wired
into the runtime Rule, so the primary notifier shutdown behavior on removal
is still a gap. Routed Commander listeners, reflection and full gRPC lifecycle
parity also remain open. This increment does not complete the full goal.

### Increment 110 — Canonical AddRule batches and compiled runtime conditions

RoutingService AddRule now decodes xray.app.router.Config in TypedMessage,
compiles conditions and publishes a whole append or replace batch through the
shared router snapshot. Replacement clears old rules and balancers; append
retains both. Empty replacement clears the rules. Nonempty ruleTag duplicates,
missing referenced balancers and ineffective rules fail without publishing
partial state. Empty labels may repeat. As in the primary ReloadRules, changing
domainStrategy/script in this request does not reinitialize the router. The
canonical Config, RoutingRule, target oneof and strategy messages are generated
from the read-only primary schemas by the existing reproducible generator.

Runtime conditions support inbound tags, TCP/UDP network lists, target/source
port lists (including an empty list matching nothing), protocol, modeled user
and process/local-OS matching, custom domain conditions, and primary-format IP
rules using the existing geodata IP matcher. Both router interfaces evaluate
the compiled conditions; on-demand DNS recognizes compiled target IP rules.
These use existing matchers whose complete primary behavior is not yet proved.
Canonical custom-domain matching preserves trailing dots and lowercases the
input before regex evaluation, matching the primary path. Protocol prefixes
are case-sensitive; empty inbound/protocol/user entries do not match empty
metadata. A bare user regexp: remains literal while invalid nonempty patterns
are ignored. The Go-generated fixture checks 39 rule builds and 1,368 outcomes,
including those boundaries, ports, IP inversion and condition conjunction.
The Rust regex engine still differs from Go's; full syntax parity is unproved.
An empty canonical target is a successful match whose missing handler is
terminal, not a fallthrough to another rule/default. Compilation serializes
mutations separately from snapshot publication, keeping readers on the old
snapshot while disk-backed conditions are compiled.

Dynamic balancer construction, geosite registry conditions, local IP/port and
VLESS metadata, attributes and webhook lifecycle are not integrated here.
Those configurations are rejected explicitly. Referencing an already configured
balancer while appending is modeled; replacing does not retain old balancers.
These boundaries remain parity gaps, not exclusions from the objective.

Primary sources: /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, app/router/{router.go,config.go,
config.proto}, app/router/command/command.go, and common/geodata. Baseline
checkout remains read-only. testing/interop/routing_api uses the independent
generated Go client and config builder against both real cores, checking
append/replace/clear, rejected batches, label ordering and live SOCKS TCP relay.
CLI adrules/sib, wider condition/strategy support, full error behavior and the
other RPC/lifecycle/structure/protocol/transport requirements remain open.

Verification on 2026-12-13: full library passed 1086 tests, 0 failed, 40
ignored; locked/offline cargo check --all-targets passed. The independent Go
client passed append/replace/clear, atomic rejection, first-match ordering,
empty-target termination and actual SOCKS TCP forwarding against both cores.
The initial live probe selected Go's default router by omitting routing config
and failed with ErrNoClue; an explicit empty routing.rules installs the intended
primary router. This fixture correction is retained in compare.py. Canonical
protobuf regeneration, 77 schema/descriptor comparisons, the 14-manifest /
72 explicit-feature dependency audit, Rust/Go formatting and whitespace checks
passed. File inventory remains 534/651 source and 151/254 test paths present;
257 required counterparts are absent. These counts do not measure behavior.
After all test/build processes finished, cargo clean removed 3.5 GiB from the
temporary main target and 129.0 MiB from the generator target. Task Go binaries
and logs were deleted; project target/debug was absent. Release artifacts and
baseline checkouts were retained. The full goal remains active.

### Increment 111 — Runtime local endpoints, VLESS route and HTTP attributes

Canonical AddRule conditions now compile local IP/port, VLESS route ranges and
attribute regex maps. Conditions require every configured attribute key, match
keys case-insensitively and preserve value regex case. Empty attribute patterns
still require the key to exist. SessionRouteContext and its DNS wrapper expose
these fields. The Go-produced fixture now compares 49 rule builds and 2,400
outcomes, including absent metadata, port wrapping, local IP inversion, VLESS
route zero, and attribute case/conjunction boundaries. Fixture generation
suppresses primary diagnostic logs to keep its stdout valid JSON.

Accepted TCP connections carry their own local endpoint through a scoped
DefaultDispatcher. Handler callbacks and child dispatches inherit that value;
explicit protocol session metadata takes precedence. Managers, routing snapshots
and counters remain shared. UDP listeners carry their bind endpoint, retaining
the wildcard-IP limitation documented by the primary. SOCKS UDP uses its own
ASSOCIATE socket endpoint, rather than the control TCP endpoint. A concurrent
regression test proves scoped connections retain independent metadata, an
explicit session endpoint wins, and the unscoped dispatcher remains unset.
VLESS obtains the route value from bytes 6..8 of the authenticated wire UUID.
PlainHTTP sets http/1.1, uppercased method, URL path without query and first
header values (excluding the separate Host field); an absent user-agent is
represented by an empty attribute. HTTP sniffing collects headers plus method
and request target while preserving existing PlainHTTP attributes.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, app/router/config.go,
features/routing/session/context.go, app/proxyman/inbound/worker.go,
proxy/socks/server.go, proxy/vless/inbound/inbound.go, proxy/http/server.go
and common/protocol/http/sniff.go. The independent generated Go RoutingService
client runs against both real cores. Live matching/mismatching probes prove
SOCKS TCP local IP/port, the separate SOCKS UDP relay IP/port, VLESS UUID route,
HTTP attributes inside a SOCKS tunnel and PlainHTTP attributes/protocol through
actual blackhole/echo or HTTP forwarding. Each UDP association remains alive
through its TCP control connection and the rule uses the returned relay port.

Validation on 2026-12-13: full library passed 1087 tests, 0 failed, 40
ignored; locked/offline cargo check --all-targets passed. The subsequent SOCKS
UDP endpoint correction passed all five SOCKS tests, binary rebuild and the
expanded independent live Go/Rust probe. Formatting, whitespace, API schema
inventory, 77 canonical schema/descriptor comparisons and the 14-manifest /
72 explicit-feature dependency audit passed. Required source/test path counts
remain 534/651 and 151/254; 257 required counterparts are missing. These
inventory counts do not measure behavioral parity.

Startup routing JSON still uses its separate legacy builder and does not wire
localIP/localPort/vlessRoute/attrs; it must be reconciled with canonical config.
Dynamic balancer construction, geosite registry conditions, webhook lifecycle,
TestRoute, balancer/statistics RPCs and CLI adrules/sib remain open. All carrier
metadata paths are not independently verified. Invalid attribute regex is a
Rust config error where Go calls regexp.MustCompile; complete Go regex syntax,
non-UTF8 attributes, duplicate case variants and percent-decoded PlainHTTP paths
are unproved or different. The existing HTTP sniffer protocol label remains
http instead of primary http1. Full DNS, startup validation, lifecycle, transport,
wire, package/file and upstream test parity remain incomplete. Goal stays active.
After all build and test sessions were terminal, cargo clean removed 3.5 GiB
from the temporary target. Task Go binaries and test logs were deleted. Project
target/debug was absent; no release artifacts or baseline files were removed.

### Increment 112 — Canonical startup routing builders and geosite filters

Startup rules now build canonical RoutingRule messages and use the shared
reload/compiler path introduced for AddRule. localIP/localPort, vlessRoute,
attrs and network lists are therefore applied at startup. StringList fields
accept arrays and comma-separated strings. domains overrides domain even when
empty; sourceIP overrides source. Targets choose outboundTag ahead of balancerTag.
Invalid IP/port/custom regex, missing targets, ineffective conditions, duplicate
nonempty labels and missing balancers fail the build instead of dropping rules
or conditions. Empty labels can repeat. The builder preserves numeric port zero
as an empty list, string zero as a real range, numeric uint32 values for wrapping,
and descending ranges without reordering. Unsupported Lua/observatory balancer
integration fails explicitly; it is still required work, not an exclusion.

Domain parsing now builds primary custom/domain rule messages, including dotless
and ext-domain/ext-site aliases. Canonical geosite conditions load asset entries,
require every configured attribute key regardless of its typed value, skip bad
asset regex entries and match no domain when filtering leaves no entries. This
path is available to startup and AddRule. Loading decodes whole protobuf assets;
primary streaming memory behavior, weak-cache sharing and transactional registry
reload remain gaps. No claim is made that the new domain_matcher.rs counterpart
implements all behavior of the primary file. Existing geo-IP loading and regex
engine differences also remain incompletely verified.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, infra/conf/{router.go,common.go},
common/net/port.go, common/geodata/{rule_parser.go,domain_matcher.go,
geodat_loader.go,domain_registry.go}, app/router/{router.go,config.go}.
The independent Go JSON generator produces 42 rule build/error fixtures plus
a small geosite asset. Rust compares canonical protobuf values, preserving map
semantics instead of relying on map serialization order. The real-core startup
probe checks 15 TCP routing decisions and 14 config validation cases on each
core. Live cases cover matching/mismatching local endpoint and attributes,
VLESS route bytes, full-domain trailing dots, alias precedence, geosite key
presence/conjunction/empty filters and numeric-zero/descending-port behavior.

Validation on 2026-12-13: full library passed 1090 tests, 0 failed, 40 ignored;
locked/offline cargo check --all-targets and binary build passed. The independent
AddRule TCP/UDP probe passed on both real cores. All 155 API CLI cases and live
handler mutations, ListRule, RemoveRule and primary balancer override/forwarding
regressions passed. The latter still tests the Rust CLI against Go balancer RPCs,
not Rust balancer RPC implementation. Formatting, whitespace, API schema inventory,
77 canonical schema/descriptor comparisons and the 14-manifest/72 explicit-feature
dependency audit passed. Inventory now has 535/651 source and 151/254 test paths;
256 required counterparts remain absent. File counts do not prove behavior.

Routing scripts, webhook lifecycle, dynamic balancer construction, observatory
strategies and registry reload still need implementation. TestRoute, routing
statistics/other RPCs and CLI adrules/sib remain open. All carrier metadata paths,
error text, non-UTF8 headers, Go regex syntax, HTTP sniff protocol naming and
percent-decoded PlainHTTP paths are not fully aligned. Full package/file, logic,
wire protocol, transport and upstream scenario parity remains incomplete; goal
stays active.
After every build/test session was terminal, cargo clean removed 3.5 GiB
from the temporary target; task Go binaries and logs were deleted. Project
target/debug was absent. Baseline checkouts and release artifacts were retained.

### Increment 113 — Routing mutation CLI adrules and sib

The executable CLI now sends canonical AddRule requests for adrules and sib.
adrules dials before loading input, reads every file before the first mutation,
requires a routing field, then builds/sends each config in sequence. The first
request uses the append flag (default replace); subsequent files append. File,
stdin, comment/trailing-value and existing HTTP source readers are connected.
A single client deadline covers loading and every RPC. Earlier JSON responses
are flushed even if a later build or RPC fails.

sib uses positional values as source addresses, including the primary's literal
stdin: fallback when no values are provided (it prints a prompt but does not
read addresses from stdin). The default label is sourceIpBlock; explicit empty
labels are preserved. Inbound tags and sources are JSON-escaped; ruleTag and
outboundTag use the primary literal interpolation behavior. It builds the config
before mutation, optionally removes the label, then always appends the new rule
under the same deadline. Reset failure stops before AddRule; an AddRule failure
after successful removal remains a partial operation, as in Go.

RoutingConfig now exposes a canonical protobuf builder carrying domainStrategy,
script, rules and balancer config for random/roundrobin/leastping. CLI conversion
does not execute scripts or build runtime balancers. The leastload builder is
still unsupported. Startup behavior continues to reject unsupported Lua and
observatory strategies explicitly; this is not claimed as feature parity.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
main/commands/all/api/{rules_add.go,source_ip_block.go,shared.go},
infra/conf/{router.go,router_strategy.go,serial/loader.go} and the canonical
router command/config protobuf messages. The independent Go capture service
now accepts AddRule, checks nested configs and supplies success/failure/delay
responses. It canonicalizes the opaque Config payload only for capture logging
because Go emits oneofs last while Prost emits field order. The complete decoded
configuration is compared, preserving all fields rather than discarding payloads.

Validation on 2026-12-13: full library passed 1090 tests, 0 failed, 40 ignored;
locked/offline binary build and cargo check --all-targets passed. The new routing
CLI probe passed 41 exact output/status/request cases plus progress timing and
four invalid sib rejections without RPC. Cases include files/stdin/comments,
HTTP/redirect/gzip/slow sources, multi-file append, script/balancer envelopes,
reset ordering, RPC errors and shared deadline. Live Rust CLI probes against
both actual cores changed SOCKS echo to blackhole and back; the independent Go
CLI observed ordered labels after multi-file replacement/append. The previous
155-case CLI comparison and live handler/list/remove/balancer regressions passed.
Formatting, whitespace, the API schema inventory, 77 canonical schema/descriptor
comparisons and the 14-manifest/72-feature dependency audit passed. Source/test
path counts remain 535/651 and 151/254; 256 required counterparts remain absent.

Exact source-IP/JSON/type/file-read diagnostics, unrelated root config validation,
leastload settings and all load/deadline combinations remain unproved or different.
The new commands complete their exercised paths, not every CLI configuration.
TestRoute, runtime balancer RPCs/construction, routing statistics, Lua, geodata
reload, webhook lifecycle and the remaining protocol/transport/structure/test
requirements remain open. The complete goal stays active.
After all task build/test sessions were terminal, cargo clean removed 3.5 GiB
from the temporary target. Task Go binaries/logs were deleted, project
target/debug was absent, and baseline/release artifacts were retained.


### Increment 114 — Live balancer selection, overrides and dynamic pools

RoutingService now implements GetBalancerInfo and OverrideBalancerTarget with
canonical command messages on both Xray/V2Ray service aliases. The response
always includes override information for an existing pool; a strategy unable
to supply principle targets omits that field, as in the primary. Unknown pool
tags return the primary cannot-find-tag error. Nonempty override strings are
accepted without validating registration and apply to the dispatcher immediately;
clearing the target restores strategy selection.

Startup and dynamically added pools now select from the same live outbound
manager used by HandlerService. Named tags are matched by literal case-sensitive
prefixes, deduplicated and sorted; empty prefixes select every named handler,
asterisks have no wildcard meaning, and empty candidate lists do not synthesize
tags from selectors. The selector uses a weak manager reference to avoid a
router/dispatcher/outbound ownership cycle. Router clones and both routing
interfaces see the same snapshot and overrides. A failed balancer terminates
rule matching and dispatcher uses its default; later matching rules are not
visited. Explicit unknown override tags still fail dispatch.

AddRule now constructs random and roundrobin pools before compiling rules and
publishes the batch atomically. Append preserves existing pools and overrides;
duplicate pool tags or failed conditions leave the earlier state intact.
Replacement clears earlier pools. Roundrobin keeps its cursor modulo the current
candidate count on every successful pick, matching candidate shrink/expansion
behavior. Random selection uses the existing RNG dependency instead of wall-clock
nanoseconds. Observatory-dependent strategies remain explicitly unsupported in
startup/dynamic construction; their existing standalone types do not establish
runtime parity.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
app/router/{balancing.go,config.go,router.go,strategy_random.go},
app/router/command/command.go, app/proxyman/outbound/outbound.go and the canonical
RoutingService schemas. The independent generated Go client runs the same
AddRule/override/info/HandlerService operations against both real cores. Actual
SOCKS TCP forwarding proves sorted roundrobin selection, candidate removal and
re-addition with normalized cursor, transactional pool mutation, unknown target
behavior, clearing overrides, and empty/literal-asterisk pools choosing default
instead of a later blackhole rule. Existing TCP/UDP metadata scenarios remain
part of that probe. The CLI comparison now exercises balancer RPCs and forwarding
on both real cores and verifies candidate changes after outbound addition/removal.

Validation on 2026-12-13: final full library passed 1092 tests, 0 failed,
40 ignored; locked/offline binary build and cargo check --all-targets passed.
The independent Go routing/balancer TCP/UDP probe passed on both actual cores.
All 155 API CLI comparisons plus live handler/routing/balancer mutation and
forwarding probes passed. All 41 routing CLI comparisons, progress timing,
four invalid sib rejections and live CLI routing mutation on both cores passed.
Formatting, whitespace, 23-command API schema inventory, 77 canonical schema
and descriptor comparisons and the 14-manifest/72-feature dependency audit
passed. Exact diagnostic, deadline and ordering limitations from earlier
increments remain applicable.

Observatory filtering, fallback integration, leastping/leastload construction,
strategy settings, concurrent override/replacement races, Lua, webhook lifecycle,
geodata registry reload, TestRoute, routing statistics and remaining core parity
are still incomplete or unverified. Source/test inventory remains 535/651 and
151/254 paths, with 256 required counterparts absent. Counts are not behavior
coverage. An initial full-library run failed immediate SlowDNS UDP rebinding;
two subsequent full runs passed without a SlowDNS code change. The intermittent
port ownership/race cause remains unresolved and is not claimed fixed. The full
goal stays active.

After all task build/test sessions were terminal, cargo clean removed 2.8 GiB
from the temporary target. Task Go binaries/logs and Python bytecode caches were
removed, project target/debug was absent, and baseline/release artifacts were
retained.


### Increment 115 — Canonical TestRoute RPC and context projection

RoutingService now executes TestRoute through the shared router, matcher and
live balancer state on both service aliases. Missing contexts return the primary
Invalid-routing-request error, rule misses return the primary common ErrNoClue
text, and an empty balancer returns its routing error without continuing to a
later rule. Explicit empty and unknown outbound targets remain successful API
routing results: dispatch registration is a separate step, as in Go.

The protobuf context adapter retains all source/target/local IPs, attributes,
network enum values, protocol, user, local ports and VLESS route metadata for
matching. All protobuf ports and VLESS route values wrap to uint16. The matcher
now reads the canonical network value so Unknown/UNIX do not become UDP. Response
projection uses the primary prefix-based fieldMap: no selectors or an empty
selector returns every mapped field; unknown or differently cased prefixes
return no matching fields. Raw IP bytes are retained in projection. VlessRoute
is absent from the primary fieldMap and therefore omitted even for select-all.
Rule routing supplies no outbound groups, regardless of input group values.

The core routing-context path now keeps lazy, per-request DNS state shared by
matching and API projection. IPOnDemand wraps before matching; IPIfNonMatch wraps
only after the first pass misses. When wrapped, a nonempty domain is resolved
before using supplied IPs, and supplied IPs remain the fallback. An outbound-only
projection does not trigger DNS. Compiled conditions retrieve target IPs only
when they contain an IP matcher. The existing session dispatch path remains
separately exercised by live forwarding regressions; full DNS resolver choice,
cache/lifecycle and all metadata propagation parity are still not established.

The primary runtime registers RoutingService with no statistics channel. Rust
now mirrors that mode: PublishResult is a no-op and SubscribeRoutingStats returns
the canonical disabled-statistics error. This does not implement the independent
upstream service's injected-channel publication/subscription scenarios. Those
streaming/lifecycle tests remain required work.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
app/router/command/{command.go,config.go,command_test.go,command.proto},
app/router/{router.go,condition.go}, features/routing/dns/context.go and
common/net/network.proto. The independent test_route.go client imports the primary
generated client and context/projection helpers for expected responses. It checks
197 cases per real core for selectors, raw contexts, aliases, uint16 wrapping,
network conditions, multiple and mapped IPs, metadata, errors and shared balancer
override. Six more checks per core cover IPOnDemand/IPIfNonMatch static DNS-host
resolution and response context. The Rust unit test additionally proves DNS is
lazy for outbound-only projection and that shared router replacement is visible.

Validation on 2026-12-13: final full library passed 1093 tests, 0 failed,
40 ignored; locked/offline binary build and cargo check --all-targets passed.
The independent TestRoute client passed 197 context/condition cases plus six
DNS cases on each real core. Existing AddRule/balancer TCP/UDP forwarding probes,
15 live startup routing decisions and 14 startup validation cases passed on both
cores. All 155 API CLI comparisons plus live handler/routing/balancer mutations,
forwarding and progress/deadline probes passed. Formatting, whitespace, the
23-command API schema inventory, 77 canonical schema/descriptor comparisons
and the 14-manifest/72-feature dependency audit passed. Existing documented
output/deadline-race differences remain applicable. Source/test inventory stays
535/651 and 151/254 paths, with 256 required counterparts absent; these are path
counts rather than behavioral coverage.

An initial full run failed the preexisting Shadowsocks API test's immediate TCP
reconnect-after-removal assertion. The next full run passed without a listener
code change; the port ownership/race cause remains unresolved. The earlier
intermittent SlowDNS UDP rebind gap also remains open. These failures are not
claimed fixed by TestRoute changes. Observatory/fallback strategies, injected
routing-statistics channels, Lua, geodata reload, webhook lifecycle and remaining
package/file/protocol/transport/upstream test parity remain incomplete. The full
goal stays active.

After all build/test sessions were terminal, cargo clean removed 1.6 GiB from
the temporary target. Task Go binaries/logs were deleted, project target/debug
was absent, and baseline/release artifacts were retained.


### Increment 116 — Injected routing statistics and server streaming

RoutingService now accepts an explicitly injected routing-statistics channel,
matching primary NewRoutingServer's unit-test mode. The regular runtime still
registers the service with no channel, as the primary does. TestRoute publishes
only when requested, using a four-second background cancellation context.
SubscribeRoutingStats streams separate protobuf messages over HTTP/2 with flow
control and canonical trailers on both service aliases. Stream cancellation drops
the subscription; the first runnable subscription starts the channel and the
last removal stops it. Subscriber-limit, malformed-event and upstream-close
errors retain primary status code and message.

StatsChannel now uses a bounded publication queue and bounded subscriber queues,
including real zero-buffer rendezvous. Blocking publication can wait for queue
admission and can be cancelled; nonblocking publication dispatches asynchronously.
Unsubscribe removes future membership without closing the receiver or changing
an already captured broadcast. Typed routing events replace an i64-only channel
for this service. Explicit external route groups survive field projection;
TestRoute's selected rule supplies no groups, matching the primary route.
Flume 0.11.1 was already in the dependency lock and is now declared explicitly
with default-features=false and only its async feature.

Published routes own their original context and retain the selected route's
lazy DNS cache. Matching, unary projection and every stream projection therefore
share one resolution. Publishing or projecting only outbound does not force DNS;
subsequent IP projection resolves at most once. This closes the eager projection
mismatch found while checking the injected channel implementation.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
app/router/command/{command.go,config.go,command_test.go},
app/stats/{channel.go,channel_test.go} and features/stats/stats.go.
The independent stats.go probe imports the actual primary generated client,
NewRoutingServer, stats.Channel and projection helpers. stats.py first runs it
against that Go service; the ignored Rust interop test runs the identical client
against the Rust injected-channel service. Both pass 30 checks covering multiple
publications, independent unary/stream selectors, both aliases, publish=false,
subscriber limit, explicit groups, cancellation, stop/restart, malformed/closed
upstream and 100 KiB attributes exceeding an HTTP/2 stream window. Rust unit
coverage additionally verifies rendezvous/backpressure, cancellation, nonblocking
delivery, retained in-flight broadcast and shared lazy DNS projection.

Validation on 2026-12-13: final full library passed 1095 tests, 0 failed,
41 ignored; the new ignored Go/Rust statistics interop was run explicitly and
passed. Primary Go tests for app/stats and app/router/command passed. Locked,
offline binary build and cargo check --all-targets passed. The independent
TestRoute probe passed 197 base
checks and six DNS checks on each real core. AddRule/balancer mutation and
TCP/UDP forwarding probes, 15 startup routing decisions and 14 invalid startup
configurations passed on each core. All 155 API CLI comparisons and live
handler/routing/balancer/progress/deadline probes passed. Dependency audit passed
14 manifests and 73 explicit-feature declarations; 77 canonical schemas and
descriptor sets, the 23-command API schema inventory, formatting and whitespace
checks passed. Source/test path inventory remains 535/651 and 151/254, with
256 required counterpart paths absent; these are not behavior percentages.

Remaining channel differences are explicit: Rust close cancels current broadcasts
and removes subscribers synchronously; primary close only signals its worker,
which can remain inside a broadcast until its context ends. Concurrent restart,
pre-start publication races, every background-deadline race and integration with
the separate feature/manager channel abstraction still require comparison.
The synchronous publish compatibility helper is not the canonical cancellable
blocking API. All ignored upstream/interop tests have not been claimed as run.
Existing intermittent Shadowsocks TCP removal and SlowDNS UDP rebind failures
remain unresolved despite passing final full suites. Observatory/fallback,
leastping/leastload, Lua, geodata reload, webhook lifecycle, package/file and
remaining protocol/transport/test parity stay in scope. The full goal is active.

After every build/test process was terminal, cargo clean removed 2.9 GiB from
the task target. Task-prefixed Go peers/core, logs and target directories were
removed from /tmp. Project target/debug is absent, Python bytecode caches were
removed, and release artifacts and all read-only baselines were retained.


### Increment 117 — Context-controlled stats channel close and buffered delivery

StatsChannel Close now follows the primary asynchronous lifecycle: it signals
the worker and immediately marks Running false, while the worker removes and
closes subscribers after its current publication completes or its context is
cancelled. Close before Start does nothing, so queued publication remains valid.
A publisher that already passed the open check is controlled by its context,
not aborted by a later Close. Nonblocking publication and broadcast attempt a
ready-buffer send first and spawn only when full, including when the publication
context is already cancelled, as the primary helpers do.

Receive drains buffered values and prioritizes a committed rendezvous delivery
before reporting closure. The new independent Go fixture exposed an actual Rust
race: a completed send followed immediately by worker closure could previously
return EOF first and leave the value for the next read. Prioritizing the receive
future after checking queued data fixes that ordering. Existing close tests now
wait for worker cleanup instead of assuming synchronous subscriber removal.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
app/stats/{channel.go,channel_test.go}, features/stats/stats.go and
app/router/command/command.go. testing/interop/stats_channel/channel.go imports
and executes the actual primary Channel. Its JSON fixture records twelve
observations: pre-start Close and queueing, blocked Close retaining subscribers,
delivery after Close, subsequent EOF, restart after cleanup, a publisher that
remains blocked after Close, publication cancellation, buffered drain and ready
nonblocking sends under an already-cancelled context. All twelve observations
were stable across ten primary Go runs; the Rust test executes the same operations
and compares their complete resulting values. Existing rendezvous/cancellation,
nonblocking, subscriber-limit and unsubscribe tests also passed.

Final full library validation on 2026-12-13 passed 1096 tests, 0 failed,
41 ignored. Locked/offline cargo check --all-targets passed. Primary Go app/stats
and app/router/command tests passed. The primary
injected-service probe again passed its 30 streaming checks against Go.
The same generated Go client passed all 30 checks against the revised Rust
service. The Rust lifecycle fixture also passed twenty repeated executions after
the receive-order fix; the entire stats channel test group passed another twenty
repetitions. No ignored tests beyond the named interop were implied
by the full-suite count. Formatting, whitespace, API command inventory,
14-manifest/73-feature dependency audit and all 77 canonical schema/descriptor
comparisons passed. Required source/test path counts remain 535/651 and 151/254;
256 required counterparts are absent, and file counts do not prove behavior.

Concurrent Start before an old worker finishes remains a primary race: the
worker rereads the current Close signal, so a reset can leave multiple workers.
Rust now follows that lookup, but all schedules and outcomes are not verified.
A Go nonblocking send racing a closed subscriber can panic; Rust's channel handles
do not reproduce a process panic. Explicit Rust ownership Drop cancels pending
tasks to release memory, while explicit Close retains context-controlled behavior.
The synchronous publish helper, separate feature/manager channel abstraction,
all background-deadline races and full stats integration remain incomplete.
The previously recorded Shadowsocks TCP removal/SlowDNS UDP rebind races and all
other core parity gaps remain in scope. The goal stays active.

After all build/test processes were terminal, cargo clean removed 1.3 GiB.
Task-prefixed temporary peers, logs and target directories were removed from
/tmp; project target/debug and Python bytecode caches are absent. Existing
release artifacts, unrelated task files and read-only baselines were retained.


### Increment 118 — Shared manager channels and runtime feature lifecycle

Application StatsManager and runtime DefaultStatsManager now share one channel
registry and the canonical StatsChannel implementation. The old integer-only
tokio broadcast implementation is removed. The feature Channel interface accepts
arbitrary owned values, subscriptions and publication cancellation, so the
routing service consumes a manager-created channel through the same interface.
Malformed routing events now exercise an actual wrong value type. The limited
injected-channel test remains separate from the manager default, whose buffer
size is 64, publication is nonblocking and subscriber count is unlimited.

Registration and atomic get-or-register preserve identity under concurrent
callers; duplicate registration returns the primary error. Register publishes
the map entry before starting it, while GetOrRegister starts a new channel before
publication, preserving the primary's ordering on Start failure. A Rust test
exercises failure without a Tokio runtime; that runtime error is Rust-specific
and is not claimed as an independently observed Go failure. Unregister removes
and closes a channel, Close clears channels and online maps while retaining
counters, and channels registered while running start immediately. Core Instance
now starts/closes its statistics feature alongside its other runtime features.
GetAllOnlineUsers filters empty online maps, following the primary.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768, app/stats/stats.go,
features/stats/stats.go, app/stats/channel.go and core/xray.go.
The new testing/interop/stats_channel/manager.go fixture imports the actual
primary Manager and NoopManager and records 18 observations. These cover
duplicate errors, reuse identity, 64 pre-start queued values with cancelled
publication contexts, live registration, empty names, filtering active users,
unregister-close, retained counters/cleared maps at shutdown, registration after
Close, concurrent atomic registration and noop behavior. Rust executes the same
sequence and compares its complete values to manager.json. Application-manager
heterogeneous publication and Instance lifecycle have additional direct tests.
The manager test group passed twenty repeated executions. Primary Go app/stats
and app/router/command tests passed.

The same independent generated Go client passed 30 limited-channel streaming
checks against Go and Rust, and 29 managed-channel checks against Go and Rust.
The managed mode omits only the single-subscriber-limit assertion because the
primary manager default is unlimited. Both ignored Rust interop tests were
explicitly executed and passed. Regular API service registration stays
stats-disabled, matching the primary registration rather than enabling the
unit-test-only injected channel by default.

Final full library validation on 2026-12-13 passed 1099 tests, 0 failed and
42 ignored. Locked/offline binary build and cargo check --all-targets passed.
TestRoute passed 203 checks per actual core. API CLI comparison passed 155
output/status/protobuf cases, progress/deadline probes and live handler, routing
mutation and forwarding probes on both cores. Formatting, whitespace, 23-command
API inventory, 14-manifest/73-feature dependency audit and 77 canonical schema/
descriptor comparisons passed. Required counterpart counts remain source
535/651, tests 151/254 and generated files 73/83, with 256 required paths absent.
These are path counts, not behavioral completion percentages.

Two observed failures remain explicit. The first library run failed when the
dokodemo fixture bound a TCP echo listener to an ephemeral port already chosen
by its UDP socket (Address already in use); later complete runs passed without
a fixture/listener change. The first CLI regression run passed its 155 cases and
live handler/rule probes but timed out waiting for echo after RemoveRule. The
repeat added executable labels only in the in-memory probe source and passed
both cores. The first failure did not identify which core timed out. Neither
repetition proves that these intermittent failures are fixed; the previously
recorded Shadowsocks removal and SlowDNS UDP rebind races also remain open.

This unifies channel plumbing only. Application/runtime counters and online-map
contracts still differ from the primary in duplicate errors, visitation, loopback
handling and time/refcount semantics; the application command counter registry
and runtime registry are not yet fully reconciled. Channel synchronous publish,
concurrent worker restart, Go panic behavior and all deadline races remain
incomplete. The Rust feature boundary uses a Result and cannot return a channel
and an error simultaneously as the Go RegisterChannel signature can. Full stats
integration and all outstanding protocol, transport, structure and upstream-test
requirements remain in scope. The full goal stays active.

After every build/test process was terminal, cargo clean removed 1.6 GiB from
the task target. Task-prefixed temporary peers, logs and target directories were
removed from /tmp; project target/debug and testing Python bytecode caches are
absent. Existing release artifacts and read-only baselines were retained.


### Increment 119 — Canonical counter and online-map manager contracts

Application and runtime statistics paths now expose one concrete StatsManager,
Counter and OnlineMap implementation. The manager has one read/write lock over
counters, online maps, channels and running state, following the primary access
boundary. RegisterCounter/RegisterOnlineMap reject duplicate names with the
primary error; GetOrRegister is atomic and reuses the existing identity. Empty
names remain accepted because the implementation accepts them despite the
interface's stricter comment. Unregister is idempotent and retained external
values stay usable. Close clears online maps/channels and retains counters.
Noop registration now returns the canonical not-implemented error rather than
manufacturing detached values. Both feature helper functions use the atomic
manager methods instead of a separate get-then-register sequence.

Counter operations use sequentially consistent atomics and explicit signed
wrapping for Add's returned value, including in debug builds. Add returns the
new value, following actual Go atomic.AddInt64 and its upstream test rather
than the stale interface comment saying previous value. OnlineMap uses Unix
seconds rather than Instant/SystemTime values, updates last-seen on every Add,
and preserves reference counts across repeated connections. It literally
ignores only 127.0.0.1 and [::1], matching Go: raw ::1, mapped IPv6, empty strings
and invalid strings are tracked. Runtime source IP formatting now uses Address
so IPv6 passes the bracketed spelling used by the primary dispatcher.

VisitCounters/VisitOnlineMaps retain the manager read lock and stop on false;
OnlineMap ForEach retains the map lock and stops on false. Its Count uses an
atomic value so it is callable inside the visitor. StatsService helper queries
and MetricsHandler can now consume the very same manager values as the runtime.
Dispatcher consumers use atomic GetOrRegister and treat absent optional counters
and online maps as disabled, following the primary noop flow. A real TCP/UDP echo
test verifies that a noop manager does not prevent relay. Legacy internal
callers and tests were migrated to Result-based registration; the former async
application-only register method is replaced by the canonical synchronous
contract.

Primary sources: read-only /root/Xray-core commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
app/stats/{stats.go,counter.go,counter_test.go,online_map.go},
features/stats/stats.go, app/dispatcher/default.go and
app/proxyman/inbound/always.go. The new independent registry.go fixture imports
actual primary types and records 28 observations, including overflow, duplicate
errors, empty identifiers, early visitor stop, literal loopback filtering,
Unix timestamp bounds and refresh, refcounts, noop behavior, unregister/Close,
32 concurrent callers sharing one identity, and visitor lock exclusion across
manager/map mutations. All observations were stable across five Go runs. Rust
performs the same operations and compares the complete result object to
registry.json. The bounded negative lock waits occur after the mutation thread
signals its attempt; these observations do not prove every possible scheduler
outcome. Existing channel and manager lifecycle fixtures remain required.

The first complete library run exposed a pre-existing probabilistic assertion
in proxy/proxy_test.rs: it required short random XTLS padding to be positive.
Primary proxy.go:XtlsPadding samples [0, testseed[3]), and Rust already allowed
zero. The assertion now checks the encoded padding range, exact frame length
and existing unpadding roundtrip. Production padding behavior was unchanged.

StatsService wire RPCs remain unsupported by regular API configuration. Full
query/reset/error/users/system service behavior, policy-controlled counter
creation, online tracking lifetime and broader runtime accounting remain open.
Existing channel synchronous publication, restart/deadline races, Go panic
behavior and the boundary that cannot return both a channel and error are still
incomplete. All previously documented protocol, transport, structure and
upstream-test requirements remain in scope. This is not full stats/core parity;
the full goal remains active.


Validation on 2026-12-13: final full library passed 1101 tests, 0 failed and
42 ignored. The two ignored routing-statistics interop tests were executed
explicitly and passed 30 limited-channel and 29 manager-channel checks with
the independent Go client; both probe modes also passed against the primary Go
service. The manager test group passed ten repetitions and the corrected XTLS
padding test passed one hundred repetitions. Primary Go app/stats and
app/router/command tests passed. Locked/offline binary build and cargo check
--all-targets passed. TestRoute
passed 203 checks per actual Go/Rust core. API CLI regression passed 155 cases,
progress/deadline checks and live handler/routing mutation/forwarding probes on
both cores. Formatting, whitespace, all 77 canonical schema/descriptor sets,
23-command API inventory and the 14-manifest/73-feature dependency audit passed.
Required source/test/generated counterpart path counts remain 535/651, 151/254
and 73/83, with 256 required paths absent. Counts remain an inventory rather
than a behavioral completion estimate. Historical intermittent listener/rebind
and CLI forwarding failures remain unproven rather than being declared fixed
by this increment's successful runs.


After all build/test processes were terminal, cargo clean removed 1.6 GiB.
Task-prefixed temporary targets, peers and logs were removed from /tmp;
project target/debug and testing Python bytecode caches are absent. Existing
release artifacts, unrelated task files and all read-only baselines were retained.

### Increment 120 — StatsService and system counter policy

The primary for this increment is /root/Xray-core at
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. The implementation follows
app/stats/command/command.go and command.proto, core/xray.go,
infra/conf/xray.go and the counter registration rules in
app/proxyman/inbound/always.go and app/proxyman/outbound/handler.go.
The Rust generator now includes StatsService messages. The compiled h2
bindings dispatch GetStats, GetStatsOnline, GetStatsOnlineIpList, QueryStats,
GetAllOnlineUsers and GetUsersStats under both Xray and V2Ray service names.
The original GetStats and QueryStats cases are represented in command_test.rs.

The API uses the same stats manager as the dispatcher. An absent or null stats
field selects NoopStatsManager. An object enables the real manager. Tagged
listeners and outbounds register counters according to system policy, even
before the first connection. Accepted streams count reads and writes. The
outbound dispatcher applies the policy to TCP and packet traffic. The DNS,
SOCKS and UDPGW tests now request the counters they observe explicitly.

Validation on 2026-12-13 used the [independent Go peer and startup probes](../testing/interop/stats_api/README.md).
Each seeded service passed 1,720 checks including per-entry checks of large
replies. Each core passed six real TCP transfer scenarios using the other
implementation's CLI. These verified initial zero values, policy direction,
missing/null stats, final bytes and reset after EOF. Go app/stats,
app/stats/command and app/router/command passed. Rust library results were
1,105 passed, 0 failed, 43 ignored. Four ignored tests ran separately and
passed, covering StatsService, two routing streams (30 and 29 checks), and
remote/local DNS. The binary build, all-target check, formatting, whitespace,
77 schema/descriptor sets, protobuf regeneration check, 23-command inventory,
14-manifest/73-dependency audit and 155 CLI cases with live handler and routing
checks passed. The CLI comparison still accepts two deadline descriptions.
The temporary Cargo targets released 1.6 GiB and 125.8 MiB. Probe binaries and
logs were removed and project target/debug was absent.

GetSysStats returns gRPC Unimplemented until runtime metrics have a verified
mapping. Go's Linux splice path can report zero downlink until ReadFrom
returns, while Rust may count earlier. Exact timing, UDP inbound accounting,
transport framing, synthesized tags for unnamed handlers and dynamic counter
lifecycle require further comparison. Rust skips malformed traffic names when
the seven-byte slice cannot form a valid string. Go can panic for a short
prefix. The 256 missing paths and earlier protocol and test gaps remain open.

### Increment 121 — UDP inbound counters and SOCKS5 association routing

The inbound listener passes its policy-selected counter handles to protocols.
The UDP worker counts bytes drained by the handler and successful socket
writes. Dropped queue entries never count. Shadowsocks counts the encrypted
envelope; dokodemo-door counts the ordinary reply path, following Go's
separate transparent reply socket. SOCKS shares the inbound counters used
by its TCP control stream. Its TempUdpConn filters by expected source,
uses the policy inactivity timer, and accounts for the SOCKS envelope only
after filtering. The association routes on its first destination and reuses
that outbound for later packets with their own destination metadata. It
accepts nonzero reserved bytes, discards fragments and empty bodies, and
uses Go's 8192-byte read and reply buffer boundaries.

The read-only primary baseline at 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768
reproduced the [queue fixture](../testing/interop/udp-worker/README.md).
[Live CLI probes](../testing/interop/stats_api/README.md) passed against
both cores for dokodemo-door UDP, SOCKS5 UDP (including two destinations on
the same outbound socket), Shadowsocks AES-128-GCM, and six TCP transfers per
core. The Rust library suite passed serially with 1105 passed and 43 ignored.
Two earlier parallel runs had intermittent listener or address failures;
the affected tests passed in isolation. This does not establish parallel
lifecycle parity.

SOCKS idle expiry, blocking sends and all outbound packet connector types
still need independent traces. Other gaps include UDP counting timing,
transparent socket writes, IPv6 association behavior and GetSysStats.
TempUdpConn adds one source counterpart. 255 required paths remain missing.

### Increment 122 - SOCKS4 and SOCKS4a inbound

The SOCKS inbound now dispatches SOCKS4 CONNECT to the same TCP relay as
SOCKS5. Its SOCKS4 branch reads the command before checking authentication,
recognizes SOCKS4a when the first IP octet is zero, and applies the primary
buffer limit separately to the user ID and domain. It sends the eight-byte
SOCKS4 response once and preserves payload buffered after the handshake.

The [loopback probe](../testing/interop/socks/README.md) passed against each
executable, including the primary Go core at
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. The probe includes SOCKS4/4a TCP,
SOCKS5 method selection and shared-port HTTP CONNECT fallback with and without
accounts. Raw non-UTF-8 SOCKS4a names and broader SOCKS5 parity remain open.
Required counterpart path counts are unchanged.

### Increment 123 - shared SOCKS and HTTP listener behavior

The socks inbound now reads the protocol's first byte once, then routes
SOCKS4/5 to the SOCKS handshake or replays any other byte to the configured
HTTP inbound handler. The mixed protocol uses this same server path.
HTTP Basic accounts are passed from SOCKS configuration only when auth is
password; an account list alone does not change the configured no-auth
method. An empty password-account map and unrecognized JSON auth strings retain
the Go config behavior instead of failing construction. Both protocol paths
receive the policy handshake deadline after the initial byte, and the HTTP
session is identified as http.

Four live CONNECT HTTP cases (missing, invalid, and valid credentials plus
accounts with no-auth mode) passed on both binaries. The probe also repeats
SOCKS4/4a CONNECT and SOCKS5 method selection. The HTTP parser still uses the
separately implemented Rust HTTP inbound, so broader request parsing, keepalive,
policy, and response parity remain outstanding. The SOCKS5 protocol reader now
preserves credential bytes, but end-to-end binary credentials through config
loading have not been independently probed. Path inventory counts are
unchanged.

### Increment 124 - SOCKS5 request parsing and gateway reply metadata

The SOCKS5 username/password reader consumes the two-byte header and keeps
credentials as raw bytes, matching the primary parser. Request parsing ignores
the version and RESERVED octets as the Go implementation does; an unsupported
ATYP closes the connection without synthesizing a SOCKS reply. The listener
now supplies both the accepted socket's local address and the configured
inbound gateway to protocol handling. SOCKS CONNECT success replies advertise
the gateway address and listening port, including a wildcard bind.

The primary is `/root/Xray-core` at
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. Go's `proxy/socks` and
`common/protocol` tests passed. The live [SOCKS probe](../testing/interop/socks/README.md)
passed against the independently built Go and Rust binaries, covering the
new parser cases, wildcard gateway reply, and existing SOCKS4/4a and HTTP
fallback exchanges. Rust's serial library suite passed with 1,109 tests, 0
failures and 43 ignored; all-target check, binary build, formatting, and the
77 canonical protobuf schemas and descriptor sets passed. The path inventory
remains 842/1,097 (76.8% path presence only), which is not a behavioral parity
completion score.

Full SOCKS5 parity, including IPv6 and all request/error edge cases, is still
open. HTTP request parsing, keepalive, policy and response parity also remain
open, as do the rest of the project goal.

### Increment 125 - SOCKS5 IPv6 CONNECT interop

The independent SOCKS loopback probe now opens an IPv6 client connection to
an Xray inbound bound to `::1`, then sends a SOCKS5 CONNECT request with an
IPv6 destination. It checks the 22-byte IPv6 success reply, including the
inbound listener address and port, and relays payload and response bytes
through a real IPv6 TCP destination. Listener ports are allocated uniquely
across IPv4 and IPv6 to avoid an unrelated dual-stack bind conflict in the
test harness.

The probe passed against the primary Go binary at
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` and the current Rust binary. The
Go SOCKS and address-parser package tests pass. This increment adds runtime
interop evidence for the existing IPv6 implementation; other SOCKS5 command,
timeout, malformed-frame, and UDP IPv6 cases remain unverified, as do the
broader project parity requirements.

### Increment 126 - SOCKS5 command ordering and Tor resolve codes

The Rust inbound now reads VER/CMD/RSV, selects the command behavior, then
parses ATYP/address. BIND, UDP ASSOCIATE when UDP is disabled, and unknown
commands receive status 7 with the zero IPv4 bind endpoint before an address
is sent, matching the Go handshake order. Tor resolve and PTR commands
(0xF0/0xF1) follow the primary's TCP CONNECT path.

The independent probe sent only the three-byte command header for each
rejection and matched the full 10-byte reply plus connection close on both
binaries. For 0xF0 and 0xF1 it checked the success reply, then relayed bytes
through a real TCP destination. Go proxy/socks and common/protocol tests
passed against the primary at
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768; the serial Rust library suite
passed with 1,110 tests, 0 failures and 43 ignored, and the Rust binary built.
SOCKS5 timeout and malformed-frame edges, UDP IPv6, and broader project parity
remain open.

### Increment 127 - SOCKS5 domain address normalization

The SOCKS5 ATYP DOMAIN parser now applies the primary's address interpretation:
numeric IP literals and bracketed IP literals become IP destinations, including
IPv4-mapped IPv6 normalization; domain bytes must be ASCII alphanumeric, dot,
hyphen, or underscore. A live route sends `127.0.0.1` as ATYP DOMAIN while a
`full:127.0.0.1` rule points to blackhole. The payload reaches a real TCP echo
destination on both the Go primary and Rust, proving that the literal was parsed
as an IP before domain routing. An invalid `bad@name` request closes before the
port bytes are read on both.

Go `proxy/socks` and `common/protocol` tests passed. Rust's full serial library
suite passed with 1,112 tests, 0 failures, and 43 ignored; the Rust executable
built, the live SOCKS probe passed on both binaries, and formatting plus
structure/schema verification passed. The empty-domain edge remains an explicit
difference: Go indexes the first byte before validating, while Rust rejects the
empty name cleanly; the live Go probe avoids triggering that malformed-input
path. SOCKS timeout and other malformed-frame cases, UDP IPv6, and the rest of
the project goal remain open.

### Increment 128 - SOCKS5 UDP ASSOCIATE over IPv6

The independent SOCKS probe now enables UDP on an IPv6 `::1` inbound. It keeps
the control TCP connection open, requests UDP ASSOCIATE with an unspecified
IPv6 client endpoint, checks the advertised IPv6 relay address and port, sends
an RFC 1928 datagram to a real IPv6 UDP echo socket, and verifies the echoed
payload and returned IPv6 source header. This exercises the actual relay and
packet dispatcher instead of only the codec. The scenario passed against the
read-only Go primary and Rust binaries.

This adds evidence for the IPv6 loopback association path. It does not cover
idle expiry, malformed datagram timing, non-loopback IPv6 advertisement, all
packet connector types, or the remaining protocol and transport parity goal.

### Increment 129 - SOCKS UDP failed-write activity timer

Comparing `proxy/socks/temp_udp_listen.go` with the Rust wrapper confirmed that
both refresh the association idle timer before attempting the UDP reply write,
including when the OS write fails. Rust already matched this order; a focused
regression test now binds an IPv4 socket, targets an IPv6 endpoint to force an
I/O error, waits beyond the original two-second deadline, and confirms the
association timer remains active. No runtime behavior change was needed.

The targeted test passed, followed by the full serial Rust library suite
(1,113 passed, 0 failed, 43 ignored). Go `proxy/socks`, `common/signal`, and
`common/buf` tests passed against the read-only primary. This verifies the Rust
timer edge against the Go source contract; it is not a full SOCKS UDP lifecycle
comparison. Parallel teardown, timeout races, malformed frames, and remaining
project parity are still open.

### Increment 130 - SOCKS UDP route pinning across idle ray expiry

The primary at commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` stores the
first decoded request destination in `proxy/socks/server.go` and passes that
same destination to `udp.Dispatch` for
every datagram in the association. The UDP dispatcher expires its transport ray
after one minute, then recreates it from that pinned destination. Per-datagram
`payload.UDP` metadata still carries a later destination to the selected
outbound. Rust already retained the same first destination when reopening its
ray; the code comment now records that contract.

The live SOCKS probe establishes an IPv6 UDP echo ray, keeps the TCP association
open for 62 seconds, then sends a datagram to a second IPv6 UDP port that a
fresh route would send to blackhole. The packet reaches that UDP socket through
the original outbound on both the read-only Go primary and Rust, verifying the
route anchor remains stable after idle expiry while per-packet destination
metadata is preserved. The complete live SOCKS probe passed on both binaries.
Rust's targeted SOCKS tests passed (10/10); Go `proxy/socks`,
`common/signal`, and `common/buf` tests passed; the Rust binary built; format
and whitespace checks passed. No runtime behavior change was needed.

This covers one IPv6 loopback association and one route change after idle
expiry. Other SOCKS address families, malformed datagrams, route/flow
combinations, and the broader 1:1 project goal remain open.

### Increment 131 - HTTP outbound config, templated headers and CONNECT runtime

The HTTP outbound protobuf counterpart now follows the primary
`proxy/http/config.proto`: Rust generates `Account`, `Header`, and the single
`ServerEndpoint` plus repeated header fields in `ClientConfig`. JSON and API
builders accept the primary flat form and one-entry `servers` form, preserve
HTTP credentials and user metadata, reject multiple servers or users, and emit
the canonical TypedMessage account. Runtime HandlerService construction now
decodes this client message, supports custom headers, `dialerProxy`, and the
shared SlowDNS carrier.

HTTP CONNECT request construction follows the primary order and precedence:
account authentication is inserted first, custom headers override it, Go-style
`.Source`/`.Target` templates are rendered, default navigation headers are
applied, `Proxy-Connection: Keep-Alive` is forced, and Host plus hop-by-hop
request fields are controlled by the client. UDP remains rejected. The Rust
client retains bytes received after the 200 response header, matching the
current Rust transport contract and covering server-first protocols.

Focused HTTP unit/config tests passed (3 runtime client cases and 3 builder
cases). The serial library suite before the final focused test passed 1,119
tests with 0 failures and 43 ignored; locked/offline all-target checking,
protobuf regeneration, formatting, whitespace, and all 77 canonical schemas
and descriptor sets passed. The remaining HTTP gaps are independent Go wire
interop, HTTP/2 client transport, retry/policy lifecycle, and the broader
upstream HTTP test matrix. This increment is partial evidence, not full HTTP
or project parity.


### Increment 132 - HTTP JSON inbound compatibility and bidirectional CONNECT interop

The primary Go HTTP inbound builder accepts accounts and users as arrays of
{user, pass} objects, while older xray-rs startup tests used a map under
accounts. The Rust startup parser now accepts both representations and keeps
Go's precedence: a present accounts field wins over users, including when the
array is empty. API and protobuf paths remain unchanged.

The independent probe testing/interop/http-proxy/outbound_connect.py builds
the Rust binary and the read-only Go primary separately, starts an authenticated
HTTP inbound on each side, and exercises both directions. A SOCKS client sends
a CONNECT request through the HTTP outbound to a real loopback origin. The
origin sends bytes before reading client data, then echoes a payload. Rust to
Go and Go to Rust both passed authentication, server-first bytes, and the full
payload exchange against primary commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.

The targeted Rust HTTP set passed 101 tests with 0 failures and 16 ignored;
locked/offline all-target checking, formatting, and the standalone Go/Rust
builds passed. At that point HTTP/2 ALPN transport and pooling were still open;
Increment 133 below adds those behaviors for direct-dial sequential CONNECT.
Retry/policy timing and the broader HTTP parser/test matrix remain open.


### Increment 133 - TLS/ALPN HTTP/2 CONNECT and cached connection reuse

HTTP outbound now dispatches TLS connections negotiated as h2 to a streaming
HTTP/2 CONNECT tunnel. The client uses the same destination-keyed cache shape
as primary proxy/http/client.go; a live SendRequest handle multiplexes
sequential CONNECT streams, and a closed or unavailable cached handle is
evicted before a fresh dial. Non-200 responses and request/response transport
errors close and discard the physical H2 connection, matching the primary
client's close-on-failure path. HTTP/1.1 remains on its existing CONNECT path.
HTTP/2 connections carried by SlowDNS stay session-local so a process-wide
destination cache cannot accidentally reuse a stream from another carrier.

The independent testing/interop/http-proxy/h2_connect_server.go peer uses
Go net/http2, a temporary CA and a SAN-bearing server certificate. The live
probe verified Rust and primary Go Xray as senders, each negotiating TLS/ALPN,
passing Basic proxy authentication, receiving server-first bytes, and relaying
a complete bidirectional payload. The same run rechecked HTTP/1 CONNECT in
both Rust-to-Go and Go-to-Rust directions against the primary at commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. A focused Rust H2 test and the live
interop probe each prove sequential CONNECT streams reuse one TLS connection;
the live probe now checks the same behavior for primary Go Xray by asserting
that both CONNECT requests arrive from the same server-side TCP peer address.
Rust HTTP client tests passed 5/5, API TLS builder tests 2/2, locked/offline
all-target checking, binary build, formatting, and the full live probe passed.

This does not prove concurrent stream admission, GOAWAY behavior, stale
connection recovery across every race, timeout/policy lifecycle, SlowDNS H2
pooling, all TLS configuration fields, or the primary HTTP test matrix. Those
cases and the broader 1:1 project goal remain open; passing this HTTP slice is
not project completion.

### Increment 134 - HTTP CONNECT retry, first payload and HTTP/2 admission

The HTTP client follows /root/Xray-core/proxy/http/client.go and common/retry
at 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. With instant failures the five
attempts begin at 0, 0, 100, 300 and 600 ms. After the last failure another
400 ms elapses before the caller receives the retry error. Both retry paths
group adjacent equal errors and retain the retry failure as the root cause.
The dispatcher passes previously sniffed data to the handler. Otherwise HTTP
reads once for up to 500 ms. HTTP/1 sends these bytes after 200 and HTTP/2
queues DATA before the response. The same bytes survive retries and successful
setup accounts for them once. Standalone connect calls have no inbound reader.

The HTTP/2 cache reserves pending and open tunnels against the peer limit,
using the tunnel lifetime pattern from the Rust client reference in
crates/xray-transport/src/stream/http2_connect.rs. A replacement connection
keeps active tunnels on the old connection alive. The Go primary determines
which failures discard a connection.

Both senders passed testing/interop/http-proxy/outbound_connect.py against
an independent Go HTTP/2 peer. Sequential requests reused one connection.
Overlapping requests used two connections at limit 1 and one at limit 2.
Graceful GOAWAY allowed the first tunnel to continue. A cached 503 forced a
redial. Four initial 503s followed by success and five failures ending in EOF
both required the same initial DATA on each attempt. HTTP/1 passed in both
directions. The response probe matched close-delimited and malformed replies.

### Increment 135 - HTTP outbound policy and TCP activity checks

The flat account and servers[].users[] retain level and email in the endpoint
protobuf. HTTP returns the selected outbound policy level with the stream.
Inbound user accounting remains separate. The shared TCP relay now uses
common/signal/ActivityTimer, following common/signal/timer.go. Each check
consumes at most one activity token. Half-close switches to uplinkOnly or
downlinkOnly even if the new interval is longer or zero. Paused-clock tests
cover those cases. The live HTTP/1 policy probe selected outbound level 7
(connIdle 1) versus level 0 (connIdle 20). After one greeting the Go and Rust
senders closed after 1.971 s and 2.003 s respectively.

Locked offline library tests passed 1131 with 43 ignored. Two of the ignored
probes ran separately and passed against the primary checkout, covering
protocol clients over dialerProxy and 72 XHTTP cases across ordinary
Shadowsocks, VMess, VLESS and Trojan in both directions. Formatting, all-target
checking and the debug binary build passed. HTTP/2 pending resets, all cache
races, full frame-level parity, SlowDNS pooling, other outbound policy levels,
independent inbound timers and complete cancellation behavior remain open.

### Increment 136 - HTTP/2 opening frames and buffered replies

HTTP CONNECT and XHTTP use the same client builder. The primary Go transport
sends a 1 GiB connection window increment, so it takes precedence over the
16 MiB credit in the supplemental Rust client. The Go HTTP/2 fixture checks
the exact initial SETTINGS and WINDOW_UPDATE from both senders on each new
connection, including retries. All seven scenarios passed for both binaries.

GOAWAY testing exposed intermittent loss of a buffered reply when the H2
driver finished before the reader. Response and DATA readers now drain the
h2 queues. Ten repeated GOAWAY probes and a deterministic test reading the
last DATA after driver exit passed. The library passed 1132 tests with 43
ignored. Independent XHTTP probes passed five header blocks and all 72
protocol cases after sharing the builder. These XHTTP checks do not prove
CONNECT HPACK parity, late resets or every flow-control transition.

### Increment 137 - HTTP/1 CONNECT response parsing

Primary proxy/http/client.go calls net/http.ReadResponse with a buffered
reader. Its 4096-byte buffer is not a limit on the response head or field
count. Follow this behavior over the supplemental client limit of 16 KiB in
crates/xray-proxy/src/http/outbound.rs. Retain the supplemental client's
fragmented response and server-first tunnel scenarios.

The Go sender closed immediately on an invalid status line, invalid length,
conflicting lengths and unsupported transfer encoding. The old Rust sender
timed out on the first response. Both now reach the fifth attempt and accept
21,116 bytes including a folded field, 64 repeated fields, a 20,000-byte
value, duplicate equal lengths and mixed line endings. The server greeting
and first client payload each arrive once. Draining positive-length or
chunked bodies during Go's deferred Response.Body.Close remains unverified.

### Increment 138 - Freedom TCP policy and Linux splice

Go proxy/freedom/freedom.go uses config.UserLevel for its timer. A SOCKS
TCP inbound calls DispatchLink without a second idle timer. In the primary
proxy/proxy.go, CopyRawConnIfExist parks the timer for 24 hours and counts
the download when ReadFrom returns. Follow this behavior over per-chunk
traffic and ordinary timeout checks in xray-client/src/policy/splice.rs.
With splice disabled, the Go loopback probe closes after 2.001 s at level
7 with connIdle 1, whether the SOCKS level uses 20 s or 0 s. With splice
enabled, the same baseline stays connected past the 4 s probe deadline.

Both binaries passed two disabled cases and an enabled transfer after 2.6 s
idle. The StatsService CLIs queried the opposite core before and after EOF
in seven cases each. The Linux splice case deferred both download counters.
Only direct Freedom TCP with SOCKS, HTTP CONNECT or dokodemo-door is eligible.
Linux listeners retain Tokio TCP sockets when splice is enabled. The direct
dialer keeps the same address lookup and uses SystemDialer::dial_addr to
retain socket access. TLS, framed streams and dialerProxy use normal copying.
The pipe uses nix 0.31.4 with only zerocopy requested and defaults disabled.
One test moved 2 MiB plus 137 bytes, checked deferred accounting and then
used the surviving upload. Android, Vision switching, fallback on kernel
errors, pipe pooling and cancellation under load still need comparison.

### Increment 139 - Protocol account levels and separate TCP timers

Follow the primary per-account outbound timers in proxy/shadowsocks/client.go,
proxy/trojan/client.go, proxy/vmess/outbound and proxy/vless/outbound. The
ordinary Shadowsocks and Trojan servers own separate activity timers, while
SOCKS TCP, HTTP CONNECT and normal VMess/VLESS inbound use DispatchLink.
Use independent checks where both timers exist. Simply taking the shorter
interval as in the supplemental client's socks/mod.rs loses activity tokens
when the checks run on different schedules.

VMess, VLESS, Trojan and ordinary Shadowsocks now carry the selected account
level to TCP dispatch. Trojan uses its protocol-specific JSON builder, with
byte levels, flat address precedence, one target per outbound and rejection
of removed flow settings. The server keeps the authenticated email and
level, gives clients precedence over users and rejects duplicate named
emails independent of case. An empty registry no longer accepts requests.

The two independent server relays use an in-memory duplex link. Each timer
retains its own activity token across half-close. The first buffered
Shadowsocks response does not update the server timer. SOCKS downlink EOF
leaves the TCP connection open for the upload as Go's BufferToBytesWriter
does. Cancelling a relay removes its registered online IP.

The loopback probe testing/interop/http-proxy/protocol_policy.py passed 16
cases against primary 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768 across both
directions. With one upload and greeting, connIdle 1 and uplinkOnly 1,
the socket next to the expiring timer closed at about 2 seconds. SOCKS EOF
arrived at 2 seconds for client expiry, 4 for server expiry and 6 for
Freedom expiry on the two protocols with a separate server relay. Before
the fix Rust exposed EOF at 2 seconds for all three cases. A paused-clock
test also checked different periods with activity at 0 and 4.5 seconds.

The library passed 1139 tests with 43 ignored. Six selected independent
tests passed separately, including 72 XHTTP combinations. The HTTP CONNECT,
SOCKS and StatsService probes passed. Cargo checked all targets offline.
These tests do not establish identical pipe backpressure or buffer grouping,
UDP policy, native multiplex lifetime, timing during outbound handshakes or
first-upload-only activity. Dynamic HandlerService user management for other
protocols still requires implementation and comparison.

### Increment 140 - Trojan HandlerService and live accounts

Startup and API Add share the Trojan protobuf builders and live user registry.
The account, server and client messages follow primary Xray commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. The named index omits anonymous
accounts. Removing a named account leaves an established connection running.

testing/interop/handler_api/trojan.py passed in both directions with the
opposite CLI controlling each core. The probe checked Add, List, user
operations, traffic after removal and handler removal. The generated Go
HandlerService client also added and listed SSH, ordinary Shadowsocks and
Trojan over SlowDNS. Two Rust streams per protocol each echoed 65,537 bytes
concurrently and removal released the UDP port. Primary Go supplied the API
envelope and Trojan messages. The SlowDNS data peers were both Rust.

The library passed 1140 tests with 43 ignored. The SlowDNS API test passed
separately. All targets checked offline. The TCP policy probe passed 16
cases and the XHTTP matrix passed 72. Shared passwords with different
emails and full API transport and security options still require comparison.

### Increment 141 - Trojan fallback construction and relay

JSON startup and HandlerService Add use the primary Trojan fallback protobuf
fields. Number destinations normalize to localhost TCP ports. Path validation,
network inference, Unix sockets and the supported PROXY versions are checked.
Fallback examines the primary core's first 8 KiB before authentication,
preserves those bytes, resolves name/ALPN/path buckets with the same precedence,
and relays directly to TCP, UDP or Unix backends. PROXY v1 and v2 retain the
peer addresses. UDP relay preserves datagram boundaries.

testing/interop/handler_api/trojan_fallback.py passed against primary commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768 in both directions. Five raw cases
covered TCP default, raw-request path routing, UDP datagrams and Unix sockets.
Three TLS cases checked SNI/ALPN bucket inheritance and path routing. Each
direction verified first bytes and a reply, with PROXY v1 and v2 headers.
The fallback builder unit test passed. The full library passed 1140 tests with
43 ignored; the independent official-Go SlowDNS HandlerService test passed for
SSH, ordinary Shadowsocks and Trojan. All targets checked offline. serve-ws-none,
Unix packet networks and non-proxy behaviors have not
been verified. TLS certificate handoff to non-TLS fallback destinations is not
part of the HTTP-only fallback test.

### Increment 142 - SlowDNS client interoperability for five Xray protocols

Added `testing/interop/slowdns/rust_clients_go_server.py`. For SOCKS5, HTTP,
VMess, VLESS and Trojan it starts the supplemental read-only Go Xray with the
protocol inbound on SlowDNS, then starts xray-rs with a SOCKS ingress and the
matching protocol outbound configured over SlowDNS. Three concurrent CONNECT
streams per case relayed distinct payloads (16 KiB or larger) through an echo
server with byte-for-byte checks. The independent runner passed all five cases
using the supplemental Go fork `/root/proyek/Xray-core` and Rust build
`/root/proyek/xray-rs` from external temporary paths. Neither reference checkout was changed.

This closes the previously missing reverse direction for the shared transport
matrix. It is specific to the supplemental fork because the user confirmed the
primary Go baseline does not implement SlowDNS. It proves TCP streams with the
tested settings, not UDP/UOT, DoT/DoH, automatic QTYPE fallback, SSH, ordinary
Shadowsocks (covered separately in increment 76), or remaining protocol options.

### Increment 143 - SOCKS outbound authentication over SlowDNS

The SOCKS outbound now parses Xray flat `user`/`pass` and nested
`servers[].users[]` account forms. It offers username/password only when an
account is configured, sends the RFC 1929 credential message, checks the
server's authentication result, and rejects configurations with multiple users
for a single endpoint, matching the primary Go client contract.

Local SOCKS client/server handshake tests accepted the valid account and
rejected a wrong password. Config builder tests accepted both supported JSON
shapes and rejected multiple endpoint users. The SlowDNS interoperability runner
passed nine cases against the supplemental Go Xray: unauthenticated, nested
account and flat account SOCKS; the same three HTTP cases; and VMess and VLESS
with UUIDs plus Trojan with a password. Each case relayed three concurrent TCP
streams with distinct payloads. Authenticated SOCKS cases used password auth
and authenticated HTTP cases used Basic auth. `cargo build --offline --locked --bin xray`, the
selected Rust tests, `rustfmt --check` and runner syntax check passed. UDP SOCKS
over SlowDNS and other client options remain outside this increment.

### Increment 144 - SOCKS outbound configuration, transport and HandlerService

The SOCKS outbound now uses the primary Go protobuf shape for a single server,
account, level and email. Startup JSON and HandlerService Add share this builder;
List returns the same typed configuration, while live Add/Remove registers and
shuts down a routable outbound. Flat `address`/`port`/`user`/`pass` takes
precedence over `servers`, matching Go. Nested configuration is limited to one
server and one user. Account-bearing configurations use RFC 1929; an upstream
rejection ends the request before origin data is forwarded. The runtime retains
its policy level and dialer-proxy relationship. Raw TCP, TLS and configured
transport carriers are built through the common Xray client transport path.

`testing/interop/socks/outbound_auth.py` passed both core directions against
primary Go, covering flat and nested accounts, three concurrent streams larger
than 64 KiB, and invalid credentials with rejection diagnostics and no origin
traffic. `testing/interop/handler_api/socks_outbound.py` passed primary-Go
HandlerService Add/List/Remove and routed TCP traffic in both directions,
checking typed protobuf metadata and removal. The HTTP CONNECT policy probe
passed eight SOCKS cases for client, server, Freedom and Freedom-without-splice
policy timers in both directions. The official Go HandlerService extension
probe separately passed SSH, ordinary Shadowsocks, Trojan and SOCKS over
SlowDNS, with two concurrent 65,537-byte streams per protocol and UDP listener
release after Remove.

The full library passed 1,143 tests with 43 ignored. All targets checked
successfully offline. The supplemental Go SlowDNS runner passed nine cases.
Raw TCP and SlowDNS are wired to CLI Add. The API builder handles a subset of
TLS settings. CLI Add does not yet offer TLS, WebSocket or XHTTP for SOCKS.
The initial combined XHTTP run hit an intermittent Store assertion. The
isolated rerun passed all 90 cases. See increment 145 for the teardown test.

### Increment 145 - H2 upload reset after EOF

A failed upload can call send_reset after the driver has drained its queues.
The old code queued reset expiration for a closed stream, retaining one slot
in the deterministic regression. Track EOF separately from GOAWAY because
existing streams can remain usable after GOAWAY. Skip user resets only after
EOF. The Store assertion is still enabled. The new regression and the previous
late receive-credit test passed. The patch reconstructs all 69 vendored files
from the pinned archive. The intermittent failure lacked a trace identifying
the retained stream, so other teardown races remain possible.

The combined run passed after the patch. Primary Go and Rust completed 90
XHTTP protocol cases across three modes, plain HTTP, TLS H1 and TLS H2 in both
directions. With six concurrent H2 streams, limits of 1, 2 and 3 required 6,
3 and 2 TCP connections respectively for each implementation. The supplemental
Go fork supplied rawRequest peers. WebSocket passed eight frame cases and 80
Rust-client cases. HTTPUpgrade passed 80 combinations of Go/Rust clients and
servers, including same-core pairs. Both matrices included ordinary Shadowsocks
and password-authenticated SOCKS alongside VMess, VLESS and Trojan.

### Increment 146 - SOCKS5 outbound UDP association

Use primary `/root/Xray-core/proxy/socks/{client,protocol}.go` for the wire
contract. The secondary `xray-rust/crates/xray-proxy/src/socks/outbound.rs`
declares a real client endpoint and discards malformed replies individually.
Primary Go specifies 0.0.0.0:0, substitutes the SOCKS server address for
a wildcard relay reply, and propagates decode errors. Its TCP connection holds
the association open while a separate connected UDP socket carries SOCKS
framed datagrams, including each packet's individual destination. The relay
endpoint follows Go's standard UDP transport path. Startup JSON and API Add share
the account, transport, dialerProxy and policy-level settings.

Loopback primary-Go/Rust interop passed three datagrams to two different UDP
echo destinations in one association, for flat and nested accounts and both
core directions. Replies retained the correct SOCKS source header. A local
regression verifies wildcard substitution, UDP packet wrapping/unwrapping and
that closing the packet association releases its TCP control stream. Both
outbound cores expired a stalled account-level handshake at 1.000-1.002 seconds
for JSON startup and HandlerService Add. UDP relay TLS/SlowDNS combinations,
large truncated datagrams, malformed relay responses, non-loopback advertised
addresses, UOT, and all socket options still require independent comparison.

The UDP fixture also verifies that domain-encoded IPv4 literals and IPv4-mapped
IPv6 addresses return canonical IPv4 headers. The final library suite passed
1,145 tests with 43 ignored. The locked offline check passed for all targets.
The feature audit covered 74 explicit dependency declarations in 14 manifests.
The structure check verified 77 schemas and descriptor sets. Strict path
coverage still failed with 255 absent counterparts at this increment.

### Increment 147 - HandlerService TLS on TCP

The API JSON builders emit the primary TLS TypedMessage using generated
`transport/internet/tls/config.pb.rs`. Trust roots come from embedded bytes,
as in the primary cert pool. Inline PEM sets OneTimeLoading. File paths are
retained as metadata. Startup retains allowInsecure. RPC rejects true because
the primary schema has no field for the option.

Against primary Go 4d0bfb4d, 16 TCP cases passed across SOCKS5, HTTP CONNECT,
Trojan and ordinary Shadowsocks. Both CLIs controlled the opposite core,
compared List output and relayed 32,771 bytes each way. Python independently
verified TLS 1.2/1.3 and ALPN and rejection outside listener bounds. Wrong SNI
failed. In the Go-only control and both cross-core directions, the native
client (fingerprint unsafe) enforced a 1.2 maximum against a 1.3-only server.
HelloGolang succeeded because primary tls.copyConfig omits version bounds
for uTLS. Rust models this distinction. Two SSH cases used Rust on both ends.
Trojan fallback passed five raw, three startup TLS and three dynamic TLS
cases on each server.

This covers one server identity. Certificate hot reload, client identities,
TLS 1.0/1.1, the complete uTLS ClientHello, ECH, pinning, advanced options,
all aliases and non-TCP HandlerService combinations remain incomplete.

### Increment 148 - Shared MPH and Aho-Corasick domain matching

Router and DNS now use the same domain rule builder with separate asset
loaders. The MPH table uses suffix hashes, collision retries and packed
records. The Go fixture from 4d0bfb4d compares ordered results, duplicates
and MatchAny for 153 rules and 411 inputs. It exposed repeated substring
hits on the AC failure chain for fonts.googleapis.com, now reproduced.
Primary strmatcher tests passed for MPH, AC and SimpleMatcherGroup.
Startup compared 20 live rules and 14 config cases per core. Rust passed
1,151 library tests with 43 ignored, the explicit independent Go DNS proxy
test and the all-targets check. One earlier full run saw an HTTP connection
succeed after inbound removal. The next full run and 30 isolated repeats
passed. The cause remains unresolved.

Linear and compact matching, weak caches, shared hashing for multiple sites,
streamed asset reads and regex engine differences need further work.

### Increment 149 - Linear and compact matchers, GeoSite registry and asset loader

The router and DNS proxy now share DomainRegistry. Desktop caches weak MPH
references by ordered ruleset when GeoSite is present. Android and iOS use
linear custom rules and a shared MPH per site. The combiner hashes parent
suffixes once and falls back for collision multipliers. Reload builds all
active replacements before publishing any. Reads use RwLock and Arc snapshots.
A failed rebuild preserves all live matchers. The loader checks local asset
paths, selects entries by tag and code, reads GeoSite fields in 64 KiB windows
and decodes only the selected GeoIP body. Strict domain pattern validation
uses idna Punycode. Regular configuration uses raw matcher construction.

Primary checkout 4d0bfb4d passed the full Go strmatcher package and selected
geodata tests for custom indices, result ownership, lookup, overflow, unusual
encodings, large fields and truncated windows. The Go overlay uses a synthetic
asset for ten mixed desktop and compact cases and two live reload handles.
Ordered linear results and membership agree for 153 patterns and 411 inputs.
The Rust suite also compares 12,001 entries against whole-message decoding,
including a 90,000 byte field and mutations around the window boundaries.
The Freedom oracle verified 33 configs with 1,377 queries per valid config.

One parallel run failed exclusive TCP rebind after the shared TCP/UDP test.
Forty isolated runs passed. The test now half-closes the echo client and
reads through EOF before checking exclusive TCP and UDP binds. The cause is
unproven. No runtime listener change was made. The separate HTTP removal
failure from increment 148 remains unexplained.

The primary resources directory is absent. Native Android/iOS operation,
full IDNA and regex behavior, all malformed assets, legacy DNS paths, GeoIP
bulk operations and dynamic reload, automatic scheduling and asset updates
remain open. Rust bounds empty substring enumeration to one result because
the primary linear LastIndex loop cannot advance for that input.

The final run passed 1,168 library tests with 43 ignored. The independent
Go DNS proxy TCP/UDP case also passed explicitly. Go and Rust each passed
23 live startup rules and 19 validations including inverted GeoIP, invalid
asset paths and damaged neighbors. All targets checked. All 77 primary
schemas and descriptor sets matched. The structure gate still reports 220
missing paths (96 sources, 87 tests, 10 generated and 27 other).

### Increment 150 - GeoIP registry and nameserver filters

Router conditions, Freedom and DNS now share dynamic IP sets. Rust aggregates
CIDRs per family, preserves four independent positive/negative custom/asset
unions and uses /24 and /64 buckets only for eligible prefixes. Reload stages
all live handles before applying any changes and preserves reverse overrides.
Tests cover dropped handles, replacement assets and a failed second file.

The primary Go probe in `testing/interop/routing_api/ip_matcher.go` covers
405 cases across 9 rule sets, 5 reverse/reload stages and 9 answer lists.
All any/all decisions agree. For 380 completed filters, sorted matched and
unmatched lists agree including duplicates. In 25 cases the primary panics
at `common/geodata/ip_matcher.go:664` because precise and bucket views both
contribute matches and the capacity becomes negative. Rust returns a checked
error in these cases. Invalid raw IP byte slices cannot be expressed as
`IpAddr`. The upstream CN/RU data files are unavailable in this checkout.

DNS now builds one domain matcher with rule to server indices, including
local rules. The server selection tests use the shared registry. DNS parses
`expectedIPs` with `expectIPs` fallback, `unexpectedIPs` and literal `*`
preferences. JSON `actPrior` and `actUnprior` no longer set those flags
independently. Programmatic server insertion returns a Result. Go and Rust
both passed 19 live DNS scenarios and seven invalid configurations, plus
23 routing scenarios and 19 validations. Primary DNS fixtures regenerated
unchanged including 2,800 filter and 768 selection cases. The firewall
oracle verified 33 configurations with 1,377 queries each.

The library passed 1,171 tests with 43 ignored. Four independent DNS and
firewall tests also passed explicitly. All targets checked and all 77
schemas and descriptors matched. 218 counterparts remain missing (95 source,
86 tests, 10 generated and 27 other). Scheduled asset updates, real data,
DNS parallel grouping, scripts and full host mapping remain open.

### Increment 151 - Parallel DNS by policy

`enableParallelQuery` launches all selected clients. Only adjacent equal
policy IDs race. A later successful group waits for earlier failures and
returns its first available success in selection order when eligible. IDs
use normalized configured client IP, skip-fallback, query strategy, tag,
domains and all three IP lists before tag/client-IP inheritance. Queries
use `timeoutMs` or four seconds. Unselected results can still populate caches.
The lifetime of outstanding work during cancellation or shutdown, upstream
cache deadlines and scripts still require comparison.

The loopback test `testing/interop/dns/ip_filters.py` passed eight additional
parallel scenarios per binary. The Rust library passed 1,172 tests, 43
ignored. Four independent DNS and firewall cases passed explicitly. A prior
full run failed the immediate refusal assertion after dynamic TCP listener
removal in `listener_test.rs`. Both the isolated test and the subsequent full
suite passed without a listener change. The cause remains unconfirmed.

### Increment 152 - Shared static DNS hosts

Static host keys now use the shared domain registry with full matching by
default. All matching rules contribute addresses. A replacement domain in
an array takes priority over IPs. Hosts support a five-step recursive
lookup, `#0`, other RCODES, family filtering, empty records, ten-second TTL
and optional system hosts. System-file parsing was exercised with synthetic
comments, aliases, duplicate names, bad addresses and rule syntax. Windows,
invalid byte sequences, ordering between overlapping entries from Go maps,
cache-only helper behavior and full protobuf construction remain unverified.

Primary `TestStaticHosts` passed. Per binary the loopback DNS probe passed
19 serial, 8 parallel, 10 static and 8 invalid cases. Static cases check
that the local upstream receives no query. Rust passed 1,174 library tests
with 43 ignored. Four independent DNS and firewall tests passed explicitly.
All targets checked. 77 primary schemas and descriptors matched. There are
still 218 missing paths.

### Increment 153 - DNS JSON builder and protobuf runtime

Startup now builds `app/dns/config.proto` and passes the typed message to
`DnsClient::from_protobuf`. Static mappings and server rules stay typed.
Policy IDs precede inheritance. Explicit false and zero override global
cache settings. The primary Go builder and Rust produced identical bytes
for 12 inputs and rejected 11 more. Tests feed decoded Go bytes to Rust.
Script conflicts are checked during configuration. Execution of DNS Lua
scripts still returns an explicit unsupported error.

`UseSystem` checks local IPv4 and IPv6 routes at lookup time. The two
binaries passed 19 serial, 8 parallel, 10 hosts, 4 system route and 8
invalid cases each. The Rust library passed 1,176 tests with 43 ignored.
Four independent DNS and firewall tests passed separately. The Go fixture
overlay failed once then passed unchanged. The cause was not established.
All targets checked. All 77 primary schemas and descriptors matched.
The structure check still lacks 217 counterparts. Dialer and cache-only
helpers, H2C, Lua execution and cross-platform behavior need further work.

### Increment 154 - DNS H2C lokal dan routed

Acuan utama Xray 26.11.9 pada commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768` adalah app/dns/nameserver.go,
nameserver_doh.go, dnscommon.go dan dns_internal_test.go.
Kedua skema H2C memakai HTTP/2 langsung tanpa TLS di lapisan DNS. URL
permintaan tetap HTTPS. Mode routed membawa tag, protokol https,
SkipDNSResolve, nama server dan flag ALPN melalui SessionContext. Mode lokal
melewati dispatcher. DoH dan H2C menggunakan ID nol, ECS bila dikonfigurasi,
padding EDNS dan header fetch. Setelah HTTP non-200, pembaca menguras body
agar koneksi dapat digunakan kembali. Driver koneksi lama tidak menghapus
sender penggantinya. Shutdown membatalkan kueri yang masih menunggu.

Pada binary Rust sebelum perubahan, tiga URL H2C rusak diterima saat startup.
Setelah perubahan, testing/interop/dns/h2c.py menguji binary Go dan Rust di
loopback. Masing-masing menolak enam URL rusak dan lulus enam sesi dengan
24 POST, termasuk 503 dan kueri berikutnya pada koneksi yang sama. Peer Go
terpisah melayani 48 kombinasi lookup TCP, UDP, DoH dan H2C. Uji Rust memeriksa
metadata dan pelepasan dispatcher. ip_filters.py tetap lulus 41 skenario dan
8 konfigurasi negatif per binary. Fixture DNS Go lulus --check. TestStaticHosts
dan empat subkasus TestMayUseSystemResolver lulus di Go. Rust menguji empat
bentuk tersebut dan dua konfigurasi H2C. Integrasi pemeriksaan resolver sistem
ke TUN masih terbuka.

Rust lulus 59 tes DNS terarah dengan satu diabaikan. cargo test --locked
--offline lulus 1.179 tes library dengan 43 diabaikan. Empat dari 43 lulus
terpisah memakai peer Go untuk DNS, proxy DNS dan firewall. Pemeriksaan semua
target, format, whitespace, fitur dependensi dan 77 skema beserta descriptor
lulus. Rustfmt juga merapikan satu konstanta uji matcher. Pada host ini build
awal gagal tanpa CMake. Verifikasi memakai Go 1.27.5, CMake, Python h2,
Tomli sebagai backport tomllib dan protoc 3.12 dengan flag proto3 optional.
Inventaris diperbarui termasuk dua berkas restore md/status.txt dan
md/tracked.patch. Masih kurang 94 source, 85 tes, 10 generated dan 27 lainnya.

Sisa perbedaan mencakup timeout idle dan ping HTTP/2, retry pada GOAWAY,
padding bersama untuk dua keluarga, validasi sertifikat DoH, konsumsi metadata
fromMitm di dialer TLS dan kasus tepi URL. Loopback tidak membuktikan semua
perilaku itu. Checkout MT-Box tidak ada pada 14 Desember 2026. Verifikasi
client terhadap baseline tersebut, Lua DNS, helper cache/dialer dan seluruh
pekerjaan lintas protokol yang tersisa tetap aktif.

### Increment 155 - Lifecycle HTTP/2 DNS, tenggat dan padding bersama

Acuan meliputi app/dns/nameserver_doh.go, nameserver.go, nameserver_cached.go,
common/net/net.go, x/net v0.63.0 dan implementasi HTTP/2 di Go 1.27.5.
Rust menghitung frame masuk lengkap untuk timer PING dan menghitung pemakai
per koneksi untuk timer idle. REFUSED_STREAM sebelum header dan GOAWAY pada
stream yang belum diproses dapat mengulang POST dengan header dan isi sama.
Batas waktu server berlaku sepanjang kueri termasuk jeda retry. Kueri A dan
AAAA dari satu fetch berbagi padding EDNS. Refresh data stale memakai tenggat
terpisah delapan detik.

Probe awal GOAWAY pada Rust tidak mendapat koneksi pengganti. Setelah retry
pertama diterapkan, probe timeoutMs 450 masih menerima A tambahan saat sudah
mengharapkan AAAA. Tenggat absolut sampai ke operasi fetch memperbaikinya.
Overlay TestXrayRustCacheFlow di Go menunjukkan pemanggil kedua menunggu hasil
pertama meski tenggat kedua lebih pendek. Tanpa jawaban, tenggat pertama yang
habis menghasilkan errRecordNotFound untuk satu dan dua keluarga. Rust kini
mengikuti kedua hasil tersebut.

Pada 14 Desember 2026, h2c_lifecycle.py lulus 18 skenario retry per binary
untuk Go dan Rust, masing-masing sembilan lokal dan sembilan routed. Cakupan
meliputi GOAWAY dengan stream awal, lanjutan dan sudah diproses, REFUSED_STREAM
satu atau dua kali, reset setelah header, CANCEL serta tenggat saat backoff.
H2C biasa tetap lulus enam sesi dengan 24 POST dan enam URL ditolak per binary.
ip_filters.py lulus 41 skenario serta delapan konfigurasi negatif per binary.
Peer Go terpisah memeriksa 48 lookup, termasuk delapan sesi HTTP/2 dengan
empat POST per sesi dan padding EDNS yang sama untuk pasangan A dan AAAA.
Fixture DNS Go lulus pemeriksaan ulang.

Dua uji waktu nyata H2C lokal per binary mengukur PING pertama pada detik
45,01 untuk Go dan 45,00 untuk Rust tanpa ACK. EOF tiba pada detik 60,01
dan 60,00. Dengan ACK, keduanya mengirim enam PING dan menutup koneksi
pada detik 300,00. Jam virtual menguji frame terfragmentasi dan dua stream
yang melepas koneksi pada waktu berbeda.

Rust lulus 63 tes DNS dengan satu diabaikan dan 1.183 tes library dengan 43
diabaikan. Empat dari 43 lulus terpisah memakai peer Go. Pemeriksaan semua
target, format, whitespace, fitur dependensi, 77 skema serta descriptor lulus.
Pemeriksaan --require-all-paths gagal dengan 94 source, 85 tes, 10 generated
dan 27 lainnya belum ada. MT-Box belum tersedia.

Sisa gap termasuk validasi sertifikat DoH yang masih dilewati, fingerprint
uTLS, konsumsi metadata fromMitm pada TLS outbound, kasus tepi URL, parameter
HTTP/2 dan race GOAWAY serentak. Batas internal TCP dan UDP, respons UDP
terlambat serta pembatalan dari pemanggil masih perlu dibandingkan. DoQ masih
memakai resolver sistem. Lua DNS, TUN dan jalur lintas protokol tetap terbuka.

### Increment 156 - Penyusutan dan migrasi cache DNS

Mengikuti app/dns/cache_controller.go dan common/task/periodic.go, pemindaian
memakai kunci baca, lalu penghapusan memeriksa ulang waktu kedaluwarsa di
bawah kunci tulis. Tabel kosong dibangun ulang mulai puncak 512 entri.
Untuk tabel yang masih berisi data, pengurangan harus melewati 10.240 entri
dan 65 persen dari puncak. Migrasi Tokio berjalan per 4.096 entri. Pembacaan
memakai tabel lama jika kunci belum ada di tabel baru. Publikasi tetap bisa
mengambil keluarga lain dari tabel lama. Penggabungan mempertahankan tiap
keluarga yang sudah diperbarui. Pemanggil sinkron di luar Tokio menyelesaikan
migrasi langsung. Timer 300 detik berhenti ketika pemindaian dimulai dengan
cache kosong dan aktif kembali saat ada pembaruan.

Go overlay TestXrayRustCacheFlow dan tes Rust memeriksa enam pasangan ukuran
puncak dan sisa, pembaruan di antara dua tahap cleanup, pembacaan serta
publikasi selama migrasi. Rust juga menguji perpindahan 6.999 entri dari
puncak 20.000, pembaruan kedua keluarga dan dua siklus timer virtual. Build
awal overlay gagal karena impor strconv terlewat. Setelah diperbaiki,
generate.py --check lulus termasuk seluruh fixture DNS.

Pada 14 Desember 2026, cache_flow.py lulus delapan sesi per binary Go dan
Rust. Untuk H2C lokal dan routed, peer menguji data segar, kedaluwarsa tanpa
serveStale, serta serveExpiredTTL 0, 1 dan 30 detik. Saat data stale dapat
disajikan, tiga kueri berbagi satu refresh yang selesai setelah timeoutMs
750. Alamat baru menggantikan alamat lama. Kueri AAAA berikutnya memakai
stream 5. Regresi per binary lulus 18 skenario retry, enam sesi H2C dengan
24 POST, enam penolakan URL, 41 skenario DNS dan delapan konfigurasi negatif.
Pengukuran PING lima menit dicatat pada increment 155.

Rust lulus 67 tes DNS terarah dengan satu diabaikan dan 1.187 tes library
dengan 43 diabaikan. Empat dari 43 lulus terpisah dengan peer Go. Pemeriksaan
semua target, format Rust dan Go yang diubah, whitespace, fitur dependensi,
77 skema dan descriptor lulus. Pemeriksaan --require-all-paths tetap gagal
dengan 216 jalur belum ada. Belum ada pengukuran memori saat beban tinggi,
uji penghentian executor di tengah migrasi atau pembuktian semua race.
Verifikasi sertifikat DoH, DoQ, helper dialer, Lua DNS dan sisa roadmap
termasuk perbandingan client terhadap MT-Box tetap terbuka.

### Increment 157 - Verifikasi sertifikat DoH dan pemilihan CA TLS

Acuan primer 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768 meliputi
app/dns/nameserver_doh.go, infra/conf/transport_security.go dan
transport/internet/tls/config*.go. Snapshot MT-Box 0.10.1 kini tersedia.
Hash manifest dan sumber tercantum di REFERENCE_BASELINES.md. MT-Box juga
memverifikasi DNS dengan IP atau nama host tujuan. Untuk DoH, acuan primer
menentukan CA sistem dan ALPN yang ditawarkan oleh HelloChrome_Auto.
Untuk allowInsecure saat startup berlaku keputusan proyek mengikuti MT-Box.

- Sebelumnya DoH memakai bypass sertifikat tanpa syarat. Sekarang DoH lokal
  dan routed memeriksa identitas URL walau freedom mengalihkan tujuan TCP.
  CA sistem dimuat di luar worker async dan dipakai bersama. Di Linux dan
  Android, SSL_CERT_FILE dan SSL_CERT_DIR mengganti daftar berkas dan
  direktori secara terpisah mengikuti crypto/x509 Go 1.27.5. Pingora pernah
  panic saat SSL_CERT_DIR memuat dua direktori. Dial TCP sekarang langsung
  memakai konektor L4 yang sama dan tetap mengikuti pilihan antarmuka TUN.
- Saat penolakan routed, peer awalnya hanya melihat EOF. Penelusuran I/O
  menunjukkan enam byte ChangeCipherSpec terkirim tanpa 24 byte alert TLS 1.3.
  Adaptor cnc kini meneruskan write_vectored. Setelah error InvalidData pada
  handshake routed, DoH menutup sisi tulis dan menunggu relay menyampaikan
  alert sampai EOF dengan batas 250 ms dan 64 KiB dalam tenggat kueri.
- useSystemCA dan ejaan protobuf JSON useSystemCa mencapai field 23 serta
  pemilihan CA untuk startup dan outbound RPC. disableSystemRoot menang.
  Sertifikat verify tambahan hanya masuk ke salinan lokal. Mode CA sistem
  transport biasa kembali ke bundle bila pemuatan gagal. DoH tetap gagal
  jika CA sistem gagal dimuat. Peer Go untuk 48 kombinasi DNS membuat CA
  sementara dan sertifikat IP. Tes Rust mengisolasi CA dalam proses anak.

Bukti loopback pada Linux amd64 dengan baseline baca-saja

- testing/interop/dns/doh_tls.py lulus per binary untuk 16 sesi terverifikasi
  dengan 32 POST serta 32 penolakan. Peer Python memeriksa TLS 1.2 dan 1.3,
  h2, SNI domain dan tanpa SNI untuk IP, CA dari berkas dan daftar direktori,
  CA asing, SAN salah, sertifikat kedaluwarsa dan EKU khusus client. Alert
  wajib diterima. Go mengirim bad_certificate untuk empat penyebab. Rust
  mengirim bad_certificate untuk SAN salah, unknown_ca, certificate_expired
  dan unsupported_certificate untuk tiga sisanya. Kode wire belum setara.
- testing/interop/handler_api/system_ca.py lulus 10 kasus startup dan 10 RPC
  lintas Go dan Rust. Kedua CLI membaca hasil lso dan trafik diuji sebelum
  penghapusan. Enam kasus tambahan menguji allowInsecure false dan true dari
  MT-Box ke Go dan Rust serta dari Rust ke Go. Saat TLS gagal, MT-Box membalas
  SOCKS status 1. Go dan xray-rs membalas 0 lalu EOF. Tujuan tidak terhubung.
- Regresi tls.py lulus 16 kasus lintas core untuk SOCKS, HTTP, Trojan dan
  Shadowsocks biasa serta dua kasus SSH Rust ke Rust. mtbox_xray_rs_interop.py
  lulus empat relay TCP SOCKS serentak melalui SSH di atas SlowDNS. Regresi
  DNS per binary lulus enam sesi H2C dengan 24 POST, enam URL ditolak,
  18 skenario retry, delapan cache, 41 skenario filter dan delapan konfigurasi
  ditolak. Pengukuran PING lima menit tetap mengacu ke increment 155.

Rust lulus 97 tes terarah dengan satu diabaikan. Suite lengkap lulus 1.191
uji library dengan 43 diabaikan. Empat dari 43 lulus terpisah dengan peer Go.
Pemeriksaan semua target Linux, format Rust dan Go yang diubah, whitespace,
fitur dependensi dan 77 skema beserta descriptor lulus. Pemeriksaan ketat
--require-all-paths masih gagal dengan 216 jalur tanpa padanan, terdiri dari
94 sumber, 85 tes, 10 berkas generated dan 27 lainnya.

Belum ada bukti kesamaan bundle webpki dengan semua root dan constraint Go,
verifikasi native di platform lain, ClientHello uTLS, seluruh kode alert,
pinning, verifyPeerCertByName dan semua alur client MT-Box. DoQ, Lua DNS,
helper dialer dan sisa roadmap masih terbuka.

### Increment 158 - Verifikasi peer TLS dan Freedom RAW

Pada 15 Desember 2026, acuan Go tetap 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.
Hash manifest, lockfile, parser stream dan TLS MT-Box 0.10.1 cocok dengan
REFERENCE_BASELINES.md. Alur mengikuti infra/conf/transport_security.go,
transport/internet/tls/config.go, pin.go dan transport/internet/tcp/dialer.go
di baseline utama serta parser dan verifikator TLS client MT-Box.

- JSON startup dan HandlerService outbound membawa pinnedPeerCertSha256
  dan verifyPeerCertByName melalui field protobuf 22 dan 17. Pin heksadesimal
  menerima pemisah titik dua. Panjang hasil harus 32 byte. Kombinasi dengan
  allowInsecure aktif ditolak bila daftar pin atau nama berisi entri.
- Pin leaf mencakup DER penuh dan menang setelah rantai dibaca. Tanda tangan
  handshake TLS tetap diperiksa. CA pertama yang cocok di rantai menjadi
  satu-satunya akar. Verifikator memeriksa waktu, keyCertSign serta EKU CA,
  rantai, lalu nama server atau salah satu nama alternatif. Verifikator
  dengan batasan ini menonaktifkan resumption.
- Freedom TCP startup dan API menerapkan TLS sebelum fragmentasi, termasuk
  saat memakai dialerProxy. Sesi RAW membaca serverName, daftar nama dan
  ALPN fromMitm. Daftar kosong setelah ekspansi tidak memakai SNI sebagai
  cadangan. Bila sesi mengharuskan h2, hasil negosiasi lain menutup koneksi.

Bukti independen pada loopback dicatat terpisah dari hitungan tes library.

- Tiga tes Go TestCalculateCertHash, TestVerifyPeerLeafCert dan
  TestVerifyPeerCACert lulus. testing/interop/handler_api/tls_pin.py menguji
  tiga konfigurasi diterima dan tujuh ditolak per binary. SOCKS lintas Go
  dan Rust lulus 48 kasus startup dan 48 RPC, mencakup TLS 1.2 tanpa CA
  di wire dan TLS 1.3 dengan CA. Kedua CLI memeriksa isi ListOutbounds.
  MT-Box ke Rust lulus 16 kasus startup. Tambahan 20 kasus TLS 1.3 dua arah
  memakai CA valid, kedaluwarsa, belum berlaku, tanpa izin menandatangani,
  atau khusus client. Setiap variasi diuji dengan pin CA saja serta dengan
  pin leaf kedua. Probe awal salah mengasumsikan base64 untuk pin pada JSON
  CLI. Kedua CLI mengeluarkan array byte.
- Freedom RPC lulus empat kasus per core dengan peer Python TLS. Dua kasus
  menukar payload dua arah dan dua lainnya masing-masing menghasilkan lima
  alert. Kedua core mengirim RST pada SOCKS dengan data tertunda. Pemeriksaan
  awal hanya menerima EOF. Probe sekarang mencatat cara koneksi berakhir.
  testing/interop/dns/freedom_tls.py lulus lima sesi H2C dengan dua POST per
  sesi dan dua penolakan per core. SNI, nama induk, nama cadangan, pin,
  negosiasi h2 dan lima percobaan pada tiap kegagalan diperiksa di peer.
- Regresi tls.py lulus 16 kasus lintas core serta dua SSH internal. system_ca.py
  lulus 20 kasus startup dan API lintas core beserta enam kasus allowInsecure.
  Per core, DoH lulus 16 sesi dan 32 penolakan. H2C lulus enam sesi, enam
  penolakan URL, 18 kasus retry dan delapan skenario cache. Filter DNS lulus
  41 skenario dan delapan penolakan konfigurasi. Saat banyak pengujian
  jaringan dijalankan bersamaan, dua probe DNS mengalami timeout, RPC rmo
  melaporkan broken pipe dan satu tes dialerProxy gagal bind dengan AddrInUse.
  Pengulangan dengan paralelisme lebih rendah lulus tanpa mengubah timeout.

Tes Rust terarah lulus 109 dengan lima diabaikan. Suite library lulus 1.199
dengan 43 diabaikan. Enam dari 43 lulus terpisah dengan peer Go dan satu
thread uji. Semua target Linux, format Rust, whitespace, fitur dependensi
serta 77 skema dan descriptor lulus. --require-all-paths tetap gagal untuk
216 jalur, terdiri dari 94 sumber, 85 tes, 10 generated dan 27 lainnya.

Gap tetap mencakup kesetaraan semua constraint X.509, bundle CA, resumption
eksplisit, ClientHello uTLS, kode alert dan pengujian tiap client. Ekspansi
dinamis fromMitm baru dihubungkan pada Freedom RAW. Inbound API menolak
opsi verifikasi peer ini. Redirect Freedom melalui API belum didukung.
DoQ, Lua DNS, helper dialer serta pekerjaan lintas protokol masih terbuka.

### Increment 159 - Resolver lokal DNS-over-QUIC

Pada 15 Desember 2026, acuan produksi adalah checkout resmi XTLS/Xray-core
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768. Alur mengikuti NewServer,
nameserver_quic.go, nameserver_cached.go dan dnscommon.go. Snapshot klien
MT-Box 0.10.1 masih dalam pengembangan. Hash crates/xray-transport/src/dns.rs
cocok dengan REFERENCE_BASELINES.md.

- quic+local memakai QUIC melalui Quinn 0.11.12, TLS 1.3 dan CA bawaan.
  Resolver sistem hanya membantu mencari alamat server. A dan AAAA menggunakan
  stream dua arah terpisah, ID DNS nol, prefiks panjang dua byte, ECS tanpa
  padding dan FIN pengirim. Koneksi dibagi per resolver. Handshake yang gagal
  dicoba sekali lagi. Cache, deadline, refresh dan shutdown memakai alur DNS
  bersama. Uji internal menahan dua stream lalu membalas dalam urutan terbalik,
  memeriksa cache per keluarga serta pembatalan saat handshake.
- Binary produksi Go dan Rust masing-masing menerima delapan alamat dan
  menolak lima. Pada tiga URL dengan host kosong, validasi awal Rust lebih
  ketat dari Go. Setelah koreksi, host kosong tetap terdaftar dan gagal saat
  kueri tanpa fallback lokal. Kedua binary menolak CA buatan dua kali.
- testing/interop/dns/doq_build.py mengganti hanya pilihan trust store pada
  overlay Go dan salinan Rust sementara untuk kasus CA lokal. doq.py menguji
  kedua core dengan peer quic-go independen. Per core lulus sembilan sesi
  dengan 36 permintaan pada IPv4, IPv6 dan localhost, empat penolakan handshake,
  dua pilihan ALPN tambahan, retry, cache hit, reconnect, delapan kasus framing
  dan timeout diikuti stream baru. Respons terpotong dengan bagian pertanyaan
  lengkap memberi NOERROR kosong pada Go. Ekspektasi awal diam dikoreksi.
- Tiga tes DoQ internal MT-Box lulus terpisah. doq_mtbox.py menghubungkan
  fungsi exchange_dns_quic_candidates milik snapshot ke peer Go yang sama.
  Enam pertukaran A/AAAA, reuse dan koneksi baru setelah perubahan jaringan
  lulus. Tambahan byte ditolak dengan ErrorKind::Other, bukan InvalidData
  seperti perkiraan awal uji. MT-Box hanya menawarkan doq dan memeriksa FIN.
  Xray resmi menawarkan http/1.1, h2 dan doq serta menerima pesan lengkap
  tanpa FIN dan dengan byte tambahan. xray-rs mengikuti perilaku resmi.
- Regresi Go dan Rust lulus pada doh_tls, h2c, h2c_lifecycle tanpa timer
  lima menit, cache_flow, ip_filters dan freedom_tls. Fixture DNS Go lulus.
  Rust terarah lulus 116 dengan dua diabaikan yang lulus terpisah memakai
  peer Go. Suite lengkap satu thread lulus 1.203 dengan 43 diabaikan.
  Dua run paralel gagal pada rebind TCP dan connect setelah penghapusan
  inbound dinamis serta Shadowsocks RPC. Satu dari 15 pengulangan empat
  tes bersama subprocess policy mereproduksi kegagalan inbound dinamis.
  Penyebab masih diperiksa. Tidak ada pelonggaran assertion atau timeout.
- Semua target Linux, format, whitespace, audit fitur dan 77 skema beserta
  descriptor lulus. Uji struktur ketat tetap gagal untuk 216 jalur, terdiri
  dari 94 sumber, 85 tes, 10 generated dan 27 lainnya.

Belum dibuktikan koneksi ke resolver publik dalam nameserver_quic_test.go,
kesamaan bundle CA, semua bentuk URL, timer idle handshake dan efek respons
terlambat setelah deadline. Go membuka koneksi di luar konteks pemanggil.
Rust memberi batas delapan detik per handshake dan mengikuti deadline kueri.
Perubahan jaringan pada pool MT-Box hanya diuji sebagai pembanding.

### Increment 160 — lifecycle inbound, daftar port dan penutupan API (15 Desember 2026)

Acuan produksi /root/Xray-core 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768,
khususnya app/proxyman/inbound/{inbound,always,worker}.go, infra/conf/{common,xray}.go
dan transport/internet/{tcp_hub,tcp/hub}.go. MT-Box tidak menjadi peer
HandlerService pada kelompok ini.

- Manager menyerialkan mutasi sampai Start atau Close tuntas. List dan Get
  menunggu mutasi. Start dan Close mendahulukan tag, sedangkan List mendahulukan
  handler tanpa tag. Uji Go mandiri inbound_manager.go membuktikan urutan,
  rollback dan pesan galat. Uji Rust juga membatalkan Add yang sedang menunggu.
- Startup dan CLI adi menerima daftar serta rentang port dalam urutan input,
  termasuk duplikat. Inbound tanpa tag tetap tanpa tag. Angka nol membuat
  daftar kosong. TCP pada string nol gagal saat worker dimulai. Tipe Rust
  InboundConfig.port berubah dari Option<u16> menjadi Option<PortList>.
- listener_lifecycle.py lulus 24 skenario dengan CLI silang Go dan Rust pada
  IPv4 dan IPv6. Uji mencakup CONNECT aktif sesudah penghapusan, dua handler
  berbagi port, grup, pemulihan saat bind kedua gagal, penolakan koneksi
  baru dan penggunaan kembali tag serta port. Galat RPC untuk tag duplikat,
  hapus ulang dan bind TCP sibuk dibandingkan hingga penyebab OS Linux.
  Regresi Trojan lulus dua arah, SOCKS empat relay dan empat batas waktu.
- Eksperimen terkontrol fork sebelum exec pada Linux membuktikan TCP dan UDP
  kedua keluarga IP bisa tertahan walaupun CLOEXEC aktif. Penyebab masing-masing
  kegagalan lama belum dapat dipastikan. Delapan tes pelepasan port memakai
  proses terisolasi dengan verifikasi nama tes. Satu uji Stats API sempat gagal.
  Instance.close kini melepas soket API langsung sebelum kembali. Uji retensi
  guard melakukan bind ulang tanpa menunggu. Sembilan tes termasuk policy
  lulus 30 kali berurutan pada dua thread tanpa mengulang assertion yang gagal.
- Rust terarah lulus 164 dan empat diabaikan. Keempatnya lulus terpisah
  memakai Go untuk List/Remove, mutasi user, ekstensi dan reuse TCP/UDP.
  Suite paralel lulus 1.207 dengan 43 diabaikan. Semua target Linux, format,
  whitespace, fitur dependensi dan 77 skema beserta descriptor lulus. Uji
  struktur ketat masih gagal untuk 94 sumber, 85 tes, 10 generated dan 27 lainnya.

Belum ada bukti untuk semua transport, semua metadata ListInbounds startup,
pembatalan RPC saat Close tertunda atau diagnostik OS lain. Rentang protobuf
melebihi uint16 masih ditolak Rust. Go mengonversi port worker ke uint16.

### Increment 161 — resolver sistem dan pengendali soket DNS (15 Desember 2026)

- Acuan Go resmi 4d0bfb4d, features/dns/localdns, app/dns/nameserver_local
  dan transport/internet/dns_skip. Tiga tes Go untuk skip dan deteksi resolver
  sistem lulus. Reproduksi ada di testing/interop/dns/README.md.
- LocalNameServer meneruskan opsi keluarga ke LocalDnsClient. Hasil memakai
  TTL 300, konversi IPv4-mapped, pemilihan alamat sumber dan urutan ala Go.
  Pengendali DNS berjalan sebelum dial TCP/UDP, melewati IP yang dikecualikan
  tanpa bergantung pada port dan menggabungkan galat controller.
- Driver Go dan Rust cocok pada 80 kasus LookupIP dan QueryIP termasuk urutan,
  opsi IPv4/IPv6/Fake dan dua mode controller. Peer Go memeriksa 16 permintaan
  loopback lewat UDP terpotong lalu TCP untuk A/AAAA di kedua keluarga IP.
  MT-Box 0.10.1 dengan hash dns.rs di REFERENCE_BASELINES.md cocok pada
  15 himpunan alamat dan port 443. Untuk localhost dual stack di mesin ini,
  MT-Box mendahulukan IPv4 dan tidak mengembalikan TTL. Rust mengikuti Go
  yang mendahulukan ::1.
- Regresi cache sempat gagal karena menambahkan titik akhir ke localhost
  sebelum lookup OS. Kunci cache tetap absolut dan resolver sistem kini
  menerima ejaan pemanggil. Perilaku lintas OS untuk localhost dengan titik,
  search domain, timeout dan semua sockopt belum terbukti. Tes google.com
  belum dijalankan. Alias local yang sudah ada di Rust masih berbeda dari Go.

### Increment 162 — DNS sistem pada TUN Linux (15 Desember 2026)

- Acuan Go resmi 4d0bfb4d, infra/conf/tun dan proxy/tun. Lima tes Go untuk
  config dan WFP serta 15 tes Go DNS TUN lulus. Generator menghasilkan
  config TUN dari skema kanonik. Runner memasang gateway, memeriksa rute
  DNS dengan tag dan alamat sesi, mencegah loop resolver, menerapkan DNS
  lalu memulihkan konfigurasi parsial atau saat berhenti.
- Peer Go memeriksa 64 input konfigurasi (40 diterima dengan perbandingan
  protobuf dan 24 ditolak) dan empat balasan A/AAAA dari stack Rust.
  Dua binary menjalankan masing-masing sepuluh skenario pada TUN kernel
  di namespace terisolasi dengan resolvectl simulasi. Delapan balasan per
  binary, rute hilang, resolver campuran, pengalihan berdasarkan sumber,
  tiga kegagalan perintah dan pemulihan lulus. SIGTERM semula menghentikan
  Rust dengan kode -15 tanpa revert. Sesudah penanganan sinyal Unix, kedua
  binary memanggil revert dan keluar dengan kode nol untuk SIGINT/SIGTERM.
  Rincian dan syarat eksekusi di testing/interop/tun/README.md.
- Regresi gabungan 161–162 lulus 124 tes terarah dan lima tes terpisah
  dengan Go. Suite paralel lulus 1.220 dengan 46 diabaikan. Semua target
  Linux, format, whitespace, fitur dependensi, generator dan 77 skema
  beserta descriptor lulus. Audit ketat gagal untuk 91 sumber, 80 tes,
  10 generated dan 27 berkas lain.

Belum ada bukti systemd-resolved nyata, WFP Windows saat runtime, FreeBSD,
pemantauan rute, autoOutboundsInterface, file descriptor eksternal, seluruh
jalur TCP/GSO atau aturan port sumber dinamis. Tes namespace menyamakan
indeks dan nama antarmuka sesudah memeriksa keduanya menunjuk perangkat uji.

### Increment 163 — fondasi Lua dan skrip DNS (15–16 Desember 2026)

- Acuan Go resmi 4d0bfb4d, `common/lua`, `app/dns` skrip dan
  `features/dns` script. Fondasi bersama di `common/lua` memuat berkas
  skrip, membatasi fungsi yang tersedia, memberi batas waktu dan
  pembatalan, serta mengelola pool state. State yang rusak oleh galat
  eksekusi dibuang; jawaban DNS kosong tetap memakai state yang sama
  seperti Go. Penutupan pool menghentikan skrip yang masih berjalan.
- `HandleDNSQuery` menerima modul `xray.dns` dengan daftar server dan
  pemilihan lewat ID, opsi IPv4/IPv6/Fake, TTL, `xray.geodata` untuk
  pemilah IP/domain termasuk hasil kosong dan argumen salah, serta
  `xray.log`. Konfigurasi skrip yang bertentangan dengan
  disableFallback/parallel query dan opsi server yang tidak cocok ditolak
  saat konfigurasi, mengikuti Go.
- Driver Go mandiri di `testing/interop/dns/script.go` menerima berkas
  skrip dan konfigurasi yang sama dengan Rust. Matriks pertama cocok pada
  empat kegagalan startup dan 24 kueri, termasuk timeout enam detik,
  pemakaian ulang dan penggantian state, masker keluarga, validasi TTL dan
  host statis; galat dibandingkan per kategori. Matriks kedua memakai dua
  server UDP segar per core: kedua core mengirim empat pertanyaan dalam
  urutan yang sama, termasuk satu pengalihan ke server cadangan, dan tiga
  jawaban beserta TTL-nya cocok. Reproduksi ada di
  `testing/interop/dns/README.md`. Tes `TestDNSScriptGeoIPFallback` resmi
  lulus dengan data sintetis satu prefiks di direktori sementara; cakupan
  basis data GeoIP produksi belum teruji.
- MT-Box 0.10.1 menolak `dns.script` dan `dns.servers[].id` pada tahap
  parsing. Perilaku Go resmi dipertahankan dan perbedaan itu dicatat;
  probe MT-Box hanya memeriksa diagnostik parser dan tidak mengirim trafik.
- Kegagalan suite penuh pada
  `grpc_adds_runtime_http_inbound_and_freedom_outbound` (gRPC status 2 dari
  AddInbound, dan pada pengulangan lain port masih menerima koneksi
  sesudah inbound dihapus) ditelusuri ke artefak tes, bukan lifecycle
  produksi: `close()` manager sudah menunggu task listener selesai sebelum
  RPC sukses. Tes lama melepas reservasi port sebelum inbound bind,
  sehingga proses hasil fork dari tes lain bisa menahan soket reservasi
  (EADDRINUSE walau CLOEXEC aktif, dibuktikan eksperimen terkontrol pada
  increment 160) atau tes paralel bisa mengambil port itu. Reservasi kini
  memakai SO_REUSEPORT — sama seperti listener inbound dan Go
  `getControlFunc` — dan dipegang sampai inbound terikat, lalu dilepas
  sebelum trafik agar kernel tidak membagi koneksi ke reservasi. Pola yang
  sama diterapkan pada tes Shadowsocks API dan HTTP terkonfigurasi.
  Isolasi proses anak tetap dipakai untuk assertion pelepasan port segera,
  yang memang tidak bisa dibuktikan di proses bersama. Tes gRPC lulus
  20 pengulangan terarah dan di dalam suite paralel penuh.
- Suite penuh di VPS lulus 1.233 dengan 48 diabaikan. Di sandbox Muse,
  suite yang sama mencatat 1.197 lulus, 35 gagal, 48 diabaikan dan satu
  tes UDP WireGuard menggantung; kegagalan tersebut adalah kiriman UDP
  dari soket terikat yang ditolak sandbox dengan EPERM dan juga menimpa
  driver Go pada matriks fallback, sedangkan matriks skrip utama lulus.
  Angka sandbox tidak dipakai sebagai bukti regresi perilaku UDP.
- Inventaris struktur naik dari 889 menjadi 905 dari 1.097 jalur wajib:
  568 dari 651 sumber, 182 dari 254 tes, 73 dari 83 generated, 77 dari 77
  skema protobuf dan 5 dari 32 lainnya; 192 jalur masih kurang. Ini
  inventaris keberadaan path, bukan bukti parity implementasi, flow atau
  perilaku. Direktori paket yang belum ada padanannya termasuk
  `main/commands/all/lua` dan `transport/internet/masque/connectip`.

Belum ada bukti Lua untuk routing dan observatory balancer, perintah CLI
Lua, basis data GeoIP produksi, seluruh permukaan modul Go, atau perilaku
skrip lintas platform. Goal tetap aktif; increment berikutnya mengikuti
sisa gap di roadmap ini.

### Increment 164 — skrip Lua routing (16 Desember 2026)

- Acuan Go resmi 4d0bfb4d, `app/router/script.go` dan `app/router/lua.go`.
  `routing.script` yang sebelumnya ditolak saat build kini dikompilasi
  saat konfigurasi (`failed to prepare routing script`), pool state
  dimulai saat instance start (`failed to initialize routing script`),
  dan ditutup saat instance close, mengikuti fase Init/Start Go.
  Kombinasi skrip dengan `domainStrategy` atau `rules` ditolak saat
  konfigurasi JSON; balancer tetap boleh menyertai skrip.
- `HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
  targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)`
  menerima domain huruf kecil dan konteks snapshot dengan
  `GetSourceIPs`, `GetTargetIPs`, `GetLocalIPs` dan `GetAttributes`
  baca-saja. Pembacaan hasil `(outboundTag, ruleTag, err)` mengikuti
  `readLuaRouteResult`: galat menang atas tag tidak valid, outbound
  nil/kosong mengabaikan rule tag dan menjadi ErrNoClue. Di dispatcher,
  ErrNoClue jatuh ke outbound default seperti Go, sedangkan galat skrip
  lain terminal dan tidak diam-diam memakai default. Batas waktu enam
  detik dan pool bersama fondasi increment 163 dipakai ulang: galat
  validasi hasil mempertahankan state, galat eksekusi membuangnya.
- Modul `xray.router` menyediakan konstanta `NetworkUnknown/TCP/UDP/UNIX`,
  `LocalOS`, `PickOutbound` ke balancer pada snapshot router saat
  panggilan (reload dan override terlihat) dan `FindProcess`.
  `FindProcess` kini diimplementasikan di Linux mengikuti pencarian
  inode `/proc/net/{tcp,udp}{,6}` dan tautan soket `/proc/<pid>/fd` Go,
  termasuk fallback port wildcard UDP; jalur yang sama mengaktifkan
  `ProcessFinder::find_process_by_socket` dan aturan proses di Linux.
  Modul `xray.dns` pada skrip routing menyediakan `Query` klien DNS
  terkonfigurasi beserta daftar `Servers` ber-ID; tanpa server
  terkonfigurasi, resolver lokal tampil sebagai server `localhost`
  seperti fallback localdns Go. `xray.geodata` dan `xray.log` berasal
  dari fondasi bersama. Galat native kini punya `__tostring` berisi
  pesannya, seperti userdata galat Go.
- Tes terarah baru: 3 tes binding `lua_test`, 9 tes engine/konfigurasi
  `script_test` dan 1 tes pencarian proses Linux, semuanya lulus lokal;
  gabungan `app::router`, skrip DNS dan `common::lua` lulus 62 dengan
  5 diabaikan. Driver Go mandiri di `testing/interop/router/script.go`
  menjalankan core resmi lengkap dengan berkas skrip dan konfigurasi
  JSON yang sama: 11 permintaan cocok, meliputi hitungan state yang
  dipertahankan sesudah galat validasi hasil dan diganti sesudah galat
  eksekusi, domain huruf campuran, no-clue dari hasil nil dan kosong,
  galat yang dikembalikan, kueri DNS host statis dan `PickOutbound`
  balancer; TTL hasil DNS dinormalisasi karena cache kedua core dapat
  berbeda. Reproduksi ada di `testing/interop/router/README.md`.
- Suite penuh di VPS lulus 1.246 dengan 0 gagal dan 49 diabaikan
  (naik 13 lulus dan 1 diabaikan dari increment 163, sesuai tes baru).
  Verifikasi lokal sandbox memakai tes terarah dan `cargo check`;
  suite penuh sandbox tidak dijalankan ulang karena batas UDP EPERM
  yang sudah dibuktikan pada increment 163.
- Inventaris struktur naik dari 905 menjadi 909 dari 1.097 jalur wajib:
  570 dari 651 sumber, 184 dari 254 tes, 73 dari 83 generated, 77 dari
  77 skema protobuf dan 5 dari 32 lainnya; 188 jalur masih kurang.
  Empat jalur baru adalah `app/router/lua.rs`, `app/router/script.rs`,
  `app/router/lua_test.rs` dan `app/router/script_test.rs`; padanan
  `lua_benchmark_test.go` masih kurang. Ini inventaris keberadaan path,
  bukan bukti parity implementasi, flow atau perilaku.

Belum ada bukti Lua untuk observatory balancer, perintah CLI Lua, basis
data GeoIP produksi, seluruh permukaan modul Go, atau perilaku skrip
lintas platform. Konteks routing adalah snapshot per panggilan, bukan
nilai interface hidup Go, dan daftar IP kosong tidak dapat dibedakan
dari nil seperti slice Go. Goal tetap aktif; increment berikutnya
mengikuti sisa gap di roadmap ini.

### Increment 165 — observatory dan balancer (16 Desember 2026)

- Klarifikasi acuan: Go resmi 4d0bfb4d tidak memiliki modul Lua di
  `app/observatory` dan tidak ada strategi balancer Lua; sebutan
  "Lua observatory balancer" pada penutup increment 164 adalah
  singkatan untuk integrasi observatory/balancer yang masih terbuka.
  Increment ini mengerjakan prasyarat fondasi itu ujung-ke-ujung dan
  tidak mengarang API Lua yang tidak ada di Go. CLI Lua tetap alur
  terpisah berikutnya.
- Konfigurasi tingkat atas `observatory` (`subjectSelector`,
  `probeURL`, `probeInterval`, `enableConcurrency`) kini di-parse dan
  di-build; sebelumnya field itu diabaikan dan strategi
  `leastping`/`leastload` ditolak dengan Unsupported saat startup
  maupun reload dinamis. Loop probing mengikuti `observer.go`:
  hanya berjalan bila selektor subjek tidak kosong, memilih outbound
  berdasarkan awalan selektor, membersihkan status outbound yang
  hilang, interval nol menjadi 10 detik, mode sekuensial mengurutkan
  tag dan tidur sesudah tiap outbound, mode konkuren memprobe semua
  sekaligus lalu tidur. Probe adalah GET HTTP melalui outbound yang
  dipin (`forced_outbound_tag`), URL bawaan
  `https://www.google.com/generate_204`, batas waktu total 5 detik,
  header penyamaran "nav", redirect tidak diikuti, respons HTTP apa
  pun berarti alive. Status mati berdelay 99999999, alasan galat
  berbentuk `the outbound <tag> is dead: GET request failed:<galat>with
  outbound handler report underlying connection failed` seperti Go
  (teks galat OS di dalamnya dapat berbeda), `lastSeenTime` lama
  dipertahankan saat mati dan diperbarui saat alive. Urutan status
  adalah urutan pertama terlihat, seperti slice Go.
- Balancer dibangun lewat builder bersama
  `build_balancing_strategy` untuk startup JSON, konfigurasi kanonis,
  dan reload dinamis `AddRule`: strategi kosong menjadi `random`,
  strategi tak dikenal galat konfigurasi, `leastping`/`leastload`
  selalu mewajibkan observatory, `random`/`roundrobin` hanya
  mewajibkan dan membaca observatory bila `fallbackTag` tidak kosong.
  Tanpa observatory yang wajib, build gagal; Go gagal start dengan
  dependensi tak teratasi pada konfigurasi yang sama (dibuktikan
  menjalankan biner Go resmi). Kandidat yang belum dikenal observatory
  dihitung alive, kandidat mati yang dikenal disaring, daftar kosong
  membuat balancer memakai fallback, dan principle target mengikuti
  Go per strategi (leastping satu elemen berisi pilihan atau string
  kosong, leastload daftar node terpilih).
- `leastload` kini membaca settings sungguhan: `costs`
  (`regexp`/`match`/`value`, diskalakan `value * sqrt(cost)`),
  `baselines` dan `maxRTT` sebagai durasi Go yang disimpan nanodetik,
  `expected`, dan `tolerance`, dengan normalisasi konfigurasi Go
  (tolerance dijepit 0..1, expected/maxRTT negatif menjadi 0,
  baseline nonpositif dibuang). Node hanya dari kandidat alive yang
  teramati, delay harus di bawah maxRTT bila terisi, rasio gagal
  health-ping tidak boleh melewati tolerance, pengurutan dan pemilihan
  baseline/expected mengikuti `strategy_leastload.go`, pilihan akhir
  acak dari node terpilih. Parser durasi bersama kini mengikuti
  `time.ParseDuration` (komposit, pecahan, `us`/`µs`/`μs`, nol tanpa
  satuan, tanda, overflow ditolak).
- Tes terarah baru: loop probing observatory dengan dispatcher palsu,
  status/sentinel/prune, penyaringan alive random/roundrobin,
  fallback leastping, reload dinamis leastping/leastload dan
  penolakannya tanpa observatory, settings/filter/biaya leastload,
  parser durasi Go, ujung-ke-ujung instance dengan outbound freedom
  sehat dan SOCKS mati, serta penolakan konfigurasi tanpa observatory.
  Gabungan filter `observatory least_load balancer duration` lulus 28
  dengan 1 diabaikan lokal; `app::router` dan konfigurasi router
  lulus 57 dengan 3 diabaikan; `cargo check -j 2 --lib` dan
  `cargo fmt --check` bersih.
- Driver Go mandiri di `testing/interop/observatory/balancer.go`
  menjalankan core resmi lengkap dengan konfigurasi JSON yang sama
  (server probe HTTP lokal, `out-good` freedom, `out-bad` SOCKS ke
  port tertutup, fallback freedom): status alive/dead, sentinel delay
  mati, dan pilihan leastping/leastload/random cocok dengan Rust.
  Nilai delay terukur dan teks galat OS tidak dibandingkan.
  Reproduksi ada di `testing/interop/observatory/README.md`.
- Suite penuh di VPS lulus 1.252 dengan 0 gagal dan 50 diabaikan
  (naik 6 lulus dan 1 diabaikan dari increment 164, sesuai tes baru
  dan tes interop yang diabaikan tanpa driver Go). Hash 18 berkas
  yang di-sync cocok antara workspace dan VPS; berkas VPS sebelum
  sync terbukti sama dengan backup increment 164.
- Inventaris struktur tidak berubah: 909 dari 1.097 jalur wajib
  (570/651 sumber, 184/254 tes, 73/83 generated, 77/77 skema
  protobuf, 5/32 lainnya); 188 jalur masih kurang. Increment ini
  tidak menambah padanan path baru, hanya mengisi perilaku pada path
  yang sudah ada. Ini inventaris keberadaan path, bukan bukti parity
  implementasi, flow atau perilaku.

Belum ada bukti burst observatory tingkat atas (`burstObservatory`
masih diabaikan parser tingkat atas), API ObservatoryService yang
ter-wire ke instance terkonfigurasi, perintah CLI Lua, basis data
GeoIP produksi, atau perilaku skrip lintas platform. Goal tetap
aktif; increment berikutnya mengikuti sisa gap di roadmap ini, dengan
CLI Lua sebagai kandidat konsumen Lua terakhir yang sebenarnya.

### Increment 166 — CLI Lua dan fondasi privileged (16 Desember 2026)

- Klarifikasi acuan: Go resmi 4d0bfb4d memiliki kode `main/commands/all/lua`
  (`lua sign`), `main/commands/all/ed25519.go`, dan
  `common/lua/privileged.go`, tetapi semuanya dinonaktifkan dari permukaan
  biner: import dan entri `lua.CmdLua`/`cmdEd25519` di `commands.go`
  di-comment dengan TODO, flag `--lua-privileged-pubkey` di `main/run.go`
  di-comment, dan `Compile` tidak memanggil `verifyPrivilegedSignature`
  sehingga `Program.privileged` selalu false dan semua skrip sandbox.
  Increment ini meniru keadaan itu persis dan tidak mengaktifkan
  otorisasi privileged lebih dulu dari upstream.
- `common/lua/privileged.rs` mengikuti `privileged.go`: setter kunci
  publik sekali-saja (nilai kosong menonaktifkan), dekode Base64URL
  tanpa padding yang ketat dengan panjang persis dan perbandingan
  encode ulang (bit tak terpakai nonzero ditolak), lokasi baris tanda
  tangan pada baris non-kosong pertama yang berupa komentar bermarker,
  digest SHA-256 atas body ter-trim whitespace Unicode, header
  `-- @xray:privileged-signature=` yang disisipkan (mengikuti CRLF
  berkas) atau menggantikan header lama termasuk bentuk terindentasi,
  serta verifikasi Ed25519 dengan pesan galat berformat
  `common/lua: ... > common/lua: ...` seperti `errors.Base` Go.
  Dependensi langsung baru `ed25519-dalek =3.0.0-pre.7` (sudah ada di
  lockfile lewat russh).
- Perintah `lua sign [-key seed] [-o output-file] <input-file>` dan
  `ed25519 [-i seed]` lengkap: semantik flag Go (berhenti di argumen
  non-flag pertama, `-flag value`/`-flag=value`/`--flag`, `-h` usage
  exit 2, flag tak dikenal/kurang argumen exit 2), teks help grup dan
  subperintah, penolakan ekstensi bukan `.lua` (case-insensitive),
  pesan stat/read/sign/write dengan exit 1, output `-` ke stdout, dan
  penulisan atomik via berkas sementara `.xray-lua-sign-*` di direktori
  yang sama dengan mode berkas tujuan dipertahankan. Keduanya tidak
  didaftarkan di root; entry biner menolak `lua`, `lua sign ...`,
  `help lua`, `help lua sign`, `ed25519`, dan `help ed25519` dengan
  pesan stderr dan exit code 2 yang identik dengan biner Go resmi
  (enam bentuk argumen dibandingkan langsung, stdout/stderr/exit cocok).
- Tes terarah baru: 3 tes privileged (kasus tanda tangan upstream yang
  di-comment, seed tidak valid, dekode ketat), 3 tes sign/help/penolakan,
  2 tes ed25519, 1 tes perintah nonaktif, dan 1 tes interop diabaikan
  tanpa driver. Gabungan filter terkait lulus 9 dengan 1 diabaikan
  lokal; `cargo check -j 2 --lib --bins` dan `cargo fmt --check` bersih.
- Driver Go mandiri di `testing/interop/lua/sign.go` memanggil
  `SignPrivilegedScript` resmi; output sign Rust identik byte demi byte
  untuk skrip biasa, CRLF, header terindentasi, dan kosong, dan teks
  galat seed tidak valid sama. Reproduksi di
  `testing/interop/lua/README.md`.
- Suite penuh di VPS lulus 1.261 dengan 0 gagal dan 51 diabaikan
  (naik 9 lulus dan 1 diabaikan dari increment 165, sesuai tes baru).
  Hash 17 berkas kode/inventaris yang di-sync cocok antara workspace
  dan VPS; berkas VPS sebelum sync tidak berubah sejak increment 165.
- Inventaris struktur naik 909 menjadi 914 dari 1.097 jalur wajib
  (574/651 sumber, 185/254 tes, 73/83 generated, 77/77 skema
  protobuf, 5/32 lainnya); 183 jalur masih kurang dan direktori paket
  yang hilang tinggal `transport/internet/masque/connectip`. Lima
  jalur baru: `common/lua/privileged.rs`,
  `common/lua/privileged_sign_test.rs`, `main/commands/all/lua/lua.rs`,
  `main/commands/all/lua/sign.rs`, `main/commands/all/ed25519.rs`.
  Ini inventaris keberadaan path, bukan bukti parity perilaku.

Belum ada bukti otorisasi privileged yang aktif (memang dinonaktifkan
upstream: verifikasi tidak dipanggil `Compile`, flag pubkey dan kedua
perintah CLI tidak terdaftar), burst observatory tingkat atas, API
ObservatoryService yang ter-wire ke instance terkonfigurasi, basis data
GeoIP produksi, atau perilaku skrip lintas platform. Goal tetap aktif;
increment berikutnya mengikuti sisa gap di roadmap ini, dengan burst
observatory/API ObservatoryService atau gap struktural besar
`transport/internet/masque/connectip` (22 berkas) dan `proxy/tun`
(12 berkas) sebagai kandidat.

### Increment 167 — Burst observatory dan API ObservatoryService (16 Desember 2026)

- Konfigurasi: `burstObservatory` tingkat atas kini di-parse
  (`subjectSelector`, `pingConfig{destination, connectivity,
  interval, sampling, timeout, httpMethod}`) mengikuti
  `infra/conf/observatory.go` Go. `pingConfig` hilang adalah galat
  startup `BurstObservatory requires a valid pingConfig`; durasi
  harus string yang dapat di-parse `time.ParseDuration` (nilai
  non-string/tidak valid ditolak); `httpMethod` kosong menjadi
  `HEAD`. Normalisasi `NewHealthPing`: trim string, destination
  kosong menjadi `https://connectivitycheck.gstatic.com/generate_204`,
  interval 0 menjadi 1 menit dan di bawah 10 detik menjadi 10 detik,
  sampling <= 0 menjadi 10, timeout <= 0 menjadi 5 detik.
- Runtime: scheduler health-ping mengikuti `healthping.go` Go —
  ronde awal satu kali segera, lalu ticker `interval*sampling`
  dengan `sampling` ping per tag tersebar acak dalam periode,
  pembatalan ronde terjadwal sebelumnya yang belum selesai, dan
  cleanup hasil handler yang tidak lagi terpilih. Validity hasil
  dua kali periode sampling. Ping adalah permintaan HTTP nyata
  melalui dispatcher dipin ke tag (header penyamaran "nav", TLS
  untuk https, redirect tidak diikuti, status HTTP apa pun sukses,
  body dibuang untuk GET), menggantikan dial TCP langsung lama.
  Kegagalan dicatat sebagai RTT gagal kecuali pemeriksaan
  connectivity langsung gagal, yang berarti jaringan mati dan tidak
  ada sampel dicatat. Status mengikuti `createResult` burst Go
  (alive = tidak semua gagal, delay rata-rata ms, timestamp nol,
  alasan galat kosong, health-ping lengkap) sehingga leastload
  membaca data health-ping sungguhan. Lifecycle instance memulai
  dan menutup observer reguler dan burst; bila keduanya
  dikonfigurasi balancer/API memakai yang reguler (feature pertama
  Go) sementara scheduler burst tetap berjalan.
  `Observatory::check` meniru `BurstObservatory.Check`.
- API: `ObservatoryService` diterima di `api.services` dan ter-wire
  ke observatory efektif instance; gRPC
  `/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus`
  (plus alias v2ray) mengembalikan status termasuk health-ping.
  Method tak dikenal dan service yang tidak diminta menghasilkan
  status 12. Proto `app/observatory/config.pb.rs` dan
  `command/command.pb.rs` kini prost dengan tag .proto.
- Perbedaan jujur: urutan status burst deterministik first-seen
  (Go: iterasi map acak); `check` sebelum start adalah no-op (Go:
  dispatcher ada sejak konstruksi); ObservatoryService tanpa
  observatory/burst gagal saat start API (Go: resolusi feature
  non-opsional dapat tertunda); nama service API tak dikenal tetap
  ditolak Rust sedangkan Go diam-diam mengabaikannya.
- Tes terarah baru 11 (10 lulus, 1 interop diabaikan tanpa driver):
  4 konfigurasi burst, 2 normalisasi/cleanup health-ping, e2e burst
  leastping/leastload + Check, connectivity-mati tidak mencatat,
  galat konfigurasi/API, transport gRPC ObservatoryService, dan
  interop Go. Lokal: filter burst 15 lulus; filter observatory
  21 lulus 2 diabaikan; filter balancer/grpc/api 30 lulus
  1 diabaikan; `cargo check -j 2 --lib --bins` dan
  `cargo fmt --check` bersih.
- Interop peer independen Go dari baseline read-only
  (`testing/interop/observatory/burst.go`, konfigurasi JSON
  identik): status alive/dead, bentuk health-ping all/fail,
  timestamp nol, alasan galat kosong, status API GetOutboundStatus,
  dan pilihan leastping/leastload cocok; delay terukur tidak
  dibandingkan.
- Suite penuh di VPS lulus 1.271 dengan 0 gagal dan 52 diabaikan
  (naik 10 lulus dan 1 diabaikan dari increment 166, sesuai tes
  baru). Hash 14 berkas kode/interop yang di-sync cocok antara
  workspace dan VPS; berkas VPS sebelum sync tidak berubah sejak
  increment 166. Tanpa backup tar sesuai keputusan pengguna.
- Inventaris struktur tidak berubah: 914 dari 1.097 jalur wajib
  (83,3%); 183 jalur masih kurang dan direktori paket yang hilang
  tinggal `transport/internet/masque/connectip`. Increment ini
  mengisi perilaku pada path yang sudah ada. Ini inventaris
  keberadaan path, bukan bukti parity perilaku.

### Increment 168 — Fondasi MASQUE dan lapisan protokol CONNECT-IP (16 Desember 2026)

- Peta paket: `transport/internet/masque` Go terdiri dari config
  (proto host/path/headers/warp/xmux), conn, dialer (HTTP/3 via
  quic-go atau HTTP/2 bila ALPN h2, WARP Cloudflare dengan
  cf-connect-ip dan datagram draft-00), hub (listener H3+H2),
  http2/http2_server (implementasi HTTP/2 manual untuk Extended
  CONNECT), warp (sertifikat client ECDSA + pinning SPKI), dan
  subpaket `connectip` (22 berkas: capsule, address, iprange,
  checksum, icmp, request, conn, client, proxy, http2 beserta tes).
  Konsumen: `masqueSettings` streamSettings, proxy `masque`
  client/server (account/pool, konfigurasi `infra/conf/masque`),
  dan skenario testing masque. Di Rust sebelumnya hanya ada
  config.proto; tidak ada kode masque sama sekali.
- Konfigurasi: `config.pb.rs` prost mengikuti config.proto;
  `config.rs` mengimplementasikan JSON `masqueSettings` persis
  `MasqueConfig.Build` Go — path bawaan
  `/.well-known/masque/ip/*/*/`, substitusi `{target}`/`{ipproto}`
  termasuk bentuk query, penolakan variabel lain, validasi host
  (round-trip URL), validasi header httpguts, larangan header
  Host/Capsule-Protocol, Authorization Basic dari user/pass,
  larangan user/pass bersama warp, xmux (maxConnections dan
  maxConcurrency tidak boleh bersamaan; default 1 dan
  hMaxReusableSecs 1800-3000), dan WARP (privateKey PEM/base64
  ECDSA P-256 PKCS#8 atau SEC 1 yang di-marshal ulang ke PKCS#8,
  publicKey PKIX, address maksimal satu IPv4 dan satu IPv6 dengan
  normalisasi prefix, host `cloudflareaccess.com`, path `/`).
  Dependensi langsung baru `p256` (sudah ada di lockfile).
  `streamSettings.masqueSettings` di-build kapan pun hadir seperti
  Go dengan pembungkus galat `Failed to build MASQUE config.`;
  `network: "masque"` mengembalikan Unsupported jujur sampai
  runtime dialer/hub ada.
- CONNECT-IP: codec capsule ADDRESS_ASSIGN, ADDRESS_REQUEST,
  ROUTE_ADVERTISEMENT dan DATAGRAM (framing varint QUIC, batas
  8192 entri per capsule dengan galat capsule-limit, validasi
  versi IP/panjang prefix/bit bawah nol, urutan dan tumpang tindih
  route), `AddressRequest` (validasi Respond Go: jumlah assignment,
  penolakan prefix nol menjadi `0.0.0.0/32`/`::/128`, prefix
  tambahan ber-ID 0, anti-jawab-dua-kali dengan reset saat gagal
  kirim, flag restrict-peer), range IP ke daftar prefix,
  checksum header IPv4, komposisi ICMP Packet Too Big IPv4
  (type 3 code 4) dan IPv6 (type 2, pseudo-header) termasuk batas
  MTU minimum 68/1280, serta validasi `NewRequest` (tolak URI
  template, wajib https absolut) dan `ParseProxyRequest` (405/501/
  400 beserta teks Go). LICENSE upstream connect-ip ikut dibawa.
- Perbedaan jujur: belum ada binding stream apa pun — `connectip`
  conn/client/proxy/http2, masque conn/dialer/hub/http2/
  http2_server/warp, proxy masque, dan `infra/conf/masque` belum
  dikerjakan. quinn yang sudah ada belum menyediakan HTTP/3
  Extended CONNECT dan datagram per-stream; itu prasyarat runtime
  berikutnya (HTTP/2 bisa memakai h2 vendored). Validasi kunci
  publik WARP bersifat struktural SPKI (Go mem-parse penuh);
  penolakan kunci privat non-P256 dibedakan dari kunci rusak
  secara struktural.
- Tes baru 25 (24 lulus, 1 interop diabaikan tanpa driver):
  capsule 8, address 2, iprange 1, checksum 1, icmp 3, request 2,
  konfigurasi 6, integrasi streamSettings 1, interop 1. Lokal:
  filter masque 24 lulus 1 diabaikan; `cargo check -j 2 --lib
  --bins` dan `cargo fmt --check` bersih.
- Interop peer independen Go dari baseline read-only
  (`testing/interop/masque/config.go`): delapan kasus
  masqueSettings (defaults, auth, template, warp, dan empat galat)
  menghasilkan byte proto deterministik dan teks galat yang sama;
  validasi request CONNECT-IP dan prefix route cocok. Tes paket
  upstream connectip yang murni lulus di baseline; tes QUIC
  upstream gagal di sandbox karena UDP EPERM (bukan regresi).
- Suite penuh di VPS lulus 1.295 dengan 0 gagal dan 53 diabaikan
  (naik 24 lulus dan 1 diabaikan dari increment 167, sesuai tes
  baru). Hash 27 berkas kode/interop/inventaris yang di-sync cocok
  antara workspace dan VPS; berkas VPS sebelum sync tidak berubah
  sejak increment 167. Tanpa backup tar sesuai keputusan pengguna.
- Inventaris struktur naik 914 menjadi 929 dari 1.097 jalur wajib
  (84,7%); 168 jalur masih kurang dan tidak ada lagi direktori
  paket yang hilang. Sisa masque: connectip 9 berkas, transport
  masque 11 berkas, proxy masque 9 berkas. Ini inventaris
  keberadaan path, bukan bukti parity perilaku.

### Increment 169 — Vendor + patch h3/h3-quinn untuk MASQUE HTTP/3 (16 Desember 2026)

- Arah pengguna: patch H3 di folder `vendor/`, termasuk h3-quinn,
  mengikuti konvensi patch yang ada. Dipilih h3 0.0.9 dan h3-quinn
  0.0.12 dari crates.io (kompatibel quinn 0.11.12 proyek), checksum
  arsip diverifikasi terhadap API crates.io sebelum ekstraksi
  (h3 `1f4e2c6a…`, h3-quinn `41dac2c8…`), lisensi dan lockfile
  upstream utuh, dipilih lewat `[patch.crates-io]`,
  `default-features = false` tanpa fitur. Dokumentasi per crate di
  `vendor/h3/XRAY-PATCH.md` dan `vendor/h3-quinn/XRAY-PATCH.md`
  beserta `XRAY-PATCH.diff` rekonstruksi dari arsip.
- Kemampuan upstream apa adanya: Extended CONNECT
  (SETTINGS_ENABLE_CONNECT_PROTOCOL), setting HTTP Datagrams
  (RFC 9297), `:protocol` termasuk `connect-ip`, dan I/O DATA mentah
  untuk capsule. Patch hanya yang kurang untuk CONNECT-IP Go:
  token protokol `cf-connect-ip` untuk WARP (enum upstream tertutup),
  akses peer SETTINGS (`peer_settings`/`wait_peer_settings`, padanan
  quic-go `Settings()`/`ReceivedSettings()` yang dipakai
  `connectip.Client.Dial` untuk menolak server tanpa Extended
  CONNECT/datagram), additional settings yang dipertahankan dan bisa
  dikirim (padanan `Settings.Other`/`AdditionalSettings`, mis.
  datagram-draft-00 `0x276`; kapasitas SETTINGS 8 menjadi 16), dan
  di h3-quinn handle datagram QUIC mentah yang bisa di-clone
  (`send_datagram`/`recv_datagram`/`max_datagram_size` untuk ICMP
  Packet Too Big) tanpa crate `h3-datagram`. Framing quarter
  stream ID tetap tanggung jawab pemanggil, seperti quic-go.
- Tes: unit vendor h3 5 lulus di salinan terisolasi (cf-connect-ip,
  additional settings round-trip, unknown settings dipertahankan,
  settings frame); suite lib vendor penuh di sandbox 194 lulus/64
  gagal karena UDP terblokir, dan tes yang sama gagal identik pada
  salinan upstream murni, jadi bukan regresi patch. Tes integrasi
  baru `connectip/client_test.rs` (loopback Extended CONNECT
  connect-ip, pemeriksaan peer settings termasuk `0x276`, capsule
  ADDRESS_REQUEST/ASSIGN, datagram quarter-stream-ID dua arah)
  gagal timeout di sandbox (UDP) dan lulus di VPS. Lokal: filter
  masque 25 lulus/2 diabaikan (tes UDP dilewati), `cargo check
  --lib --bins` dan `cargo fmt --check` bersih.
- Interop peer independen Go (`testing/interop/masque/h3/main.go`,
  proxy connectip resmi di atas quic-go HTTP/3, dibangun dari
  baseline read-only): client Rust melakukan Extended CONNECT,
  capsule assignment 192.0.2.2/32, dan echo datagram paket IP
  (TTL berkurang satu oleh WritePacket Go) — 1 lulus di VPS.
  Catatan alur: capsule ADDRESS_REQUEST dikirim sebelum membaca
  respons karena proxy Go mem-flush header respons bersama capsule
  pertamanya.
- Suite penuh di VPS lulus 1.296 dengan 0 gagal dan 54 diabaikan
  (naik 1 lulus dan 1 diabaikan dari increment 168, sesuai tes
  baru). 69 berkas vendor ter-sync dengan manifest hash identik
  (rsync direktori terputus di proxy, dikirim sebagai tar.gz lewat
  SSH lalu diverifikasi); berkas lain ter-sync hash-terverifikasi;
  tidak ada konflik VPS. Tanpa backup tar.
- Inventaris struktur naik 929 menjadi 930 dari 1.097 jalur wajib
  (84,8%); 167 masih kurang (`connectip/client_test.rs` baru).
  `--verify-schemas` lulus (77 skema identik). Ini prasyarat
  runtime, bukan runtime MASQUE: `network: "masque"` masih
  Unsupported jujur. Sisa masque: connectip conn/client/proxy/http2
  (8 berkas), transport masque conn/dialer/hub/http2/http2_server/
  warp (11 berkas), proxy masque + `infra/conf/masque` (9 berkas).

### Increment 170 — Binding runtime CONNECT-IP (16 Desember 2026)

- `connectip/conn.rs`: `Conn` mengikuti `conn.go` — task reader
  capsule (ADDRESS_ASSIGN/REQUEST/ROUTE_ADVERTISEMENT/DATAGRAM,
  capsule tak dikenal dan DATAGRAM capsule di HTTP/3 dibuang
  streaming dengan peringatan sekali, batas antrean terima 128
  menjadi capsule-limit), task writer dengan antrean capsule 128
  (penuh: tutup lokal + cancel H3_EXCESSIVE_LOAD), FIN saat EOF
  bersih, cancel H3_MESSAGE_ERROR/H3_EXCESSIVE_LOAD saat galat
  baca, `AdvertiseRoute`/`RequestAddresses`/
  `ReceiveAddressAssignment`/`ReceiveAddressRequest`+`Respond`/
  `AssignAddresses`/`Routes` (update terakhir saja),
  `ReadPacket` (context ID 0, bare Cloudflare, validasi sumber
  peer dan tujuan assigned/route+protokol, buffer pendek galat),
  `WritePacket` (TTL/hop-limit turun di tempat, checksum IPv4,
  paket tak bisa di-proxy dibuang diam-diam, ICMP Packet Too Big
  saat datagram QUIC terlalu besar), `MaxPacketSize`, `Close`
  idempoten dengan `CloseError{remote}`. Datagram HTTP/3
  di-demux `DatagramRouter` per koneksi QUIC berdasarkan quarter
  stream ID (quic-go melakukannya di dalam RequestStream;
  h3-quinn hanya memberi handle mentah), antrean 128 per stream.
  HTTP/2 memakai DATAGRAM capsule; tulis datagram memblokir
  pemanggil lewat ack writer seperti writeMu Go.
- `connectip/client.rs`: `ClientConn::dial` mengikuti `client.go`
  — tunggu peer SETTINGS, tolak server tanpa Extended CONNECT
  atau datagram dengan teks galat Go, varian Cloudflare
  `cf-connect-ip` + datagram draft-00 (`0x276`), header
  Capsule-Protocol + header tambahan dari `Request.headers`,
  status non-2xx galat `server responded with <status>`.
- `connectip/proxy.rs`: validasi request HTTP/3/HTTP/2
  (`parse_proxy_request` increment 168) dan accept proxy
  (200 + Capsule-Protocol) untuk stream h3 dan h2.
- `connectip/http2.rs`: `Http2ClientConn::dial` mengikuti
  `http2.go` (Extended CONNECT `:protocol connect-ip`, varian
  Cloudflare header Cf-Connect-Proto/Pq-Enabled + bare tanpa
  context ID), adapter stream h2 ke capsule stream dengan flow
  control, dan `StreamBuffer` 32KiB (blokir saat penuh, close,
  close-with-error, deadline tulis).
- Tes baru 15 (13 lulus, 2 interop diabaikan tanpa driver):
  conn 9 (assignment/route/echo capsule, penolakan alamat,
  capsule tak dikenal + datagram malformed dibuang, drop
  WritePacket, buffer pendek, batas antrean tulis/terima,
  closing, MaxPacketSize), http2 3 (loopback client↔proxy,
  StreamBuffer), proxy 1 loopback HTTP/3 + 1 interop Go client,
  client 1 interop ClientConn lawan proxy Go. Lokal: conn+http2
  12 lulus; tes HTTP/3 gagal timeout di sandbox (UDP EPERM) dan
  lulus di VPS; `cargo check --lib --bins` dan `cargo fmt
  --check` bersih.
- Interop dua arah di VPS melawan baseline read-only: client
  Rust (`ClientConn::dial`) ↔ proxy connectip Go resmi
  (assignment 192.0.2.2/32, route, echo paket IP) dan proxy Rust
  ↔ client Go resmi (`testing/interop/masque/h3client`, driver
  baru). Driver proxy Go kini advertise route sebelum menerima
  address request agar header ter-flush seperti server MASQUE
  asli (assign/advertise saat accept) dan membalas dengan
  src/dst tertukar. Filter masque di VPS 42 lulus termasuk
  interop (tes konfigurasi interop lama di-skip: flaky urutan
  header map Go pada byte proto, sudah ada sebelum increment
  ini).
- Suite penuh di VPS lulus 1.309 dengan 0 gagal dan 56
  diabaikan (naik 13 lulus dan 2 diabaikan dari increment 169,
  sesuai tes baru). Berkas ter-sync hash-terverifikasi; tidak
  ada konflik VPS. Tanpa backup tar.
- Inventaris struktur naik 930 menjadi 937 dari 1.097 jalur
  wajib (85,4%); 160 masih kurang. `--verify-schemas` lulus
  (77 skema identik), label baseline tetap `/root/Xray-core`.
  Sisa masque: transport conn/dialer/hub/http2/http2_server/
  warp (11 berkas), proxy masque + `infra/conf/masque`
  (9 berkas). `network: "masque"` masih Unsupported jujur
  sampai dialer/hub ada.

Belum ada bukti basis data GeoIP produksi, perilaku skrip lintas
platform, atau otorisasi privileged aktif (dinonaktifkan upstream).
Goal tetap aktif; increment berikutnya mengikuti sisa gap di
roadmap ini, dengan runtime MASQUE di atas h3 vendored ini
(dialer/hub + binding connectip), proxy masque, dan `proxy/tun`
(12 berkas) sebagai kandidat.

### Increment 171 — Transport MASQUE dialer/hub (16 Desember 2026)

- `masque/conn.rs`: `Conn` mengikuti `conn.go` — `LocalAddrs`,
  `Read`/`Write` paket IP (gagal tulis menutup tunnel,
  `PacketTooBigError` membawa ICMP Packet Too Big),
  `serveAddressAssignments` (tunnel ditutup saat alamat lokal
  ditarik proxy), `serveAddressRequests` (semua request alamat
  dari proxy ditolak), alamat lokal/remote dan close idempoten
  (HTTP/3: H3_NO_ERROR). `ServerConn` dari hub: request
  (method/`:protocol`/path/authority/header), `Accept` sekali
  saja (`the request was already answered`), `Reject`
  status+header, baca/tulis sebelum accept `io.ErrClosedPipe`,
  `Close` menolak 500 bila belum dijawab. Endpoint QUIC dan
  client connectip dipertahankan selama umur tunnel (drop
  endpoint/`SendRequest` menutup koneksi quinn/h3).
- `masque/dialer.rs`: `Dial` mengikuti `dialer.go` — TLS nil
  galat `tls config is nil`; ALPN h2 tanpa h3 memilih HTTP/2,
  selain itu QUIC+HTTP/3 (ALPN dipaksa h3, idle 30s, keepalive
  xmux atau 10s, packet size awal 1350, datagram aktif,
  `MaxIncomingStreams -1` sebagai 0 stream bidi masuk; stream
  uni masuk tetap default agar control/QPACK dan peer SETTINGS
  tiba). HTTP/2: TCP+TLS, ALPN negosiasi harus h2 (kosong hanya
  boleh untuk WARP), keepalive xmux atau 45s. Keepalive xmux
  bertanda seperti Go: 0 = default, positif = periode, negatif
  = nonaktif. `establish`: request `https://authority+path`,
  header konfigurasi, User-Agent (preset chrome/firefox/edge
  dari util browser proyek; safari/curl statis, Go mengacak
  versi), galat dial dibungkus `CONNECT-IP request failed`,
  `MaxPacketSize` di bawah 1280 ditolak, WARP memakai alamat
  konfigurasi (kosong: `WARP needs an address`), selain itu
  request `0.0.0.0/32` + `::/128` dan menunggu assignment
  (`no address assigned`). `localAddrs` dan `authority`
  mengikuti Go persis.
- `masque/hub.rs`: `Listen` mengikuti `hub.go` — alamat domain
  dan TLS nil ditolak, `pathMatcher` (path+query persis,
  `%2A` ter-decode menjadi `*`), versi server dari ALPN (h2
  bila ada h2; h3 bila ada h3 atau tanpa h2), listener HTTP/3
  dan/atau HTTP/2 pada port yang sama (port 0: pilihan H3
  dipakai TCP juga), handshake TLS HTTP/2 timeout 10s dan ALPN
  harus h2, path tak cocok 404, galat validasi request
  405/501/400, `ServerConn` diserahkan ke handler dan handler
  HTTP diblokir sampai conn ditutup.
- `masque/http2.rs` + `http2_server.rs`: perilaku wire
  `http2.go`/`http2_server.go` di atas crate h2 vendored
  (bukan hand-rolled seperti Go): SETTINGS client (header table
  64KiB, push mati, window stream 6MiB, window koneksi 15MiB,
  header list 256KiB, frame 16KiB), satu stream saja
  (`errHTTP2StreamUsed`), Extended CONNECT wajib, keepalive
  ping dengan timeout 15s, idle 30s; server maks 100 stream,
  window sama, `ENABLE_CONNECT_PROTOCOL=1`, handshake timeout
  10s, keepalive 10s.
- `masque/warp.rs`: sertifikat client WARP self-signed ECDSA
  (serial acak 128-bit, berlaku -1 jam sampai +24 jam, tanpa
  subject/SAN) dan `useWarp`: selalu menyajikan sertifikat itu;
  kecuali insecure, SPKI leaf peer dibandingkan dengan
  `publicKey` konfigurasi (pinning), galat teks Go bila tak
  cocok/tak ada sertifikat. Dep langsung baru `time` 0.3
  (sudah ada di lockfile lewat rcgen).
- Wiring `infra/conf`: `network: "masque"` pada protokol
  non-masque kini galat persis Go (`the masque transport can
  only be used by the masque outbound/inbound`); protokol
  `masque` masih Unsupported jujur karena proxy masque belum
  ada (increment berikutnya), bukan lagi karena transport.
- Tes baru 19 lulus + 2 interop diabaikan tanpa driver:
  dialer 7 (kasus usesHTTP2/authority/localAddrs/User-Agent,
  loopback hub HTTP/3 dan HTTP/2, dial tanpa TLS), hub 5
  (serverVersions, pathMatcher, ServerConn reject/500/
  accept-sekali), warp 3 (sertifikat, useWarp, dial WARP
  HTTP/2 lawan peer mirip Cloudflare + pin salah gagal),
  http2 2 (satu stream + SETTINGS + round trip, keepalive
  ping), http2_server 2 (round trip 200/404 +
  ENABLE_CONNECT_PROTOCOL, preface rusak). Lokal sandbox:
  semua kecuali loopback HTTP/3 lulus (UDP EPERM); loopback
  HTTP/3 lulus di VPS. `cargo check --lib --bins` dan
  `cargo fmt --check` bersih.
- Interop transport dua arah di VPS melawan baseline
  read-only (`testing/interop/masque/transport`, driver baru):
  dialer Rust ↔ hub Go resmi (`masque.Listen`) dan dialer Go
  resmi (`masque.Dial`) ↔ hub Rust, keduanya HTTP/3 dengan
  assignment 192.0.2.2/32 dan echo paket IP.
- Perbedaan jujur: HTTP/2 memakai crate h2, bukan implementasi
  hand-rolled Go (perilaku SETTINGS/window/keepalive
  disamakan); QuicParams (window QUIC, congestion
  reno/bbr/brutal), FinalMask, sockopt dial, dan fingerprint
  UClient HTTP/2 belum diport (default quinn/rustls);
  User-Agent safari/curl statis; xmux pooling antar-dial belum
  ada (satu tunnel per dial seperti jalur non-pool Go).
- Suite penuh di VPS lulus 1.328 dengan 0 gagal dan 58
  diabaikan (naik 19 lulus dan 2 diabaikan dari increment 170,
  sesuai tes baru). Berkas ter-sync hash-terverifikasi; tidak
  ada konflik VPS. Tanpa backup tar.
- Inventaris struktur naik 937 menjadi 948 dari 1.097 jalur
  wajib (86,4%); 149 masih kurang. `--verify-schemas` lulus
  (77 skema identik), label baseline tetap `/root/Xray-core`.
  Sisa masque: proxy masque (9 berkas) + `infra/conf/masque`
  (2 berkas) + `connectip/cert_test.go` +
  `testing/scenarios/masque_test.go`.

## Increment 172 — proxy MASQUE + infra/conf/masque (2026-12-16)

- `proxy/masque/account.rs`: `MemoryAccount` + validator
  (email lowercase, tolak kosong/berkolon, password kosong,
  duplikat; `get` perbandingan konstan; contains identitas
  pointer; del/getByEmail/getAll/count) dengan teks galat Go.
  Penolakan tipe account non-MASQUE Go tidak terwakili di API
  Rust bertipe.
- `proxy/masque/pool.rs`: pool alamat round-robin persis Go
  (tolak 4-in-6/zone, alamat network/broadcast, prefix tanpa
  alamat tersisa; alokasi melewati terpakai + server, wrap).
- `proxy/masque/client.rs`: outbound client — validasi Go
  (`no target server found`, `failed to get server spec`,
  `invalid remote DNS server`), DNS remote default Cloudflare
  disaring keluarga alamat ter-assign, pool tunnel xmux
  (prune closed/leftUsage/leftRequests/kedaluwarsa, sampling
  concurrency/connections, cache galat retry-interval 1s +
  fallback tunnel sehat, establish timeout 10s), tiap tunnel
  stack IP user-space dengan pump paket dua arah + ICMP Packet
  Too Big kembali ke stack, dial TCP/UDP dengan resolusi domain
  lewat DNS remote di dalam tunnel.
- `proxy/masque/server.rs`: inbound server — validator user,
  satu pool per keluarga, MTU default 1280, stack IP bersama,
  auth Basic (401 + `WWW-Authenticate`), alokasi alamat
  (503 bila habis), accept, register, assign /32+/128 +
  advertise route penuh, `serveAddressRequests`, routing paket
  tunnel (client-to-client antrean 512 drop-bila-penuh,
  link-local/multicast/self/in-pool-tak-dikenal dibuang, sisanya
  ke stack), flow stack didispatch dengan inbound name
  `masque`, tag, user, sniffing; Add/Remove/Get user
  (UserManager, RemoveUser menutup tunnel user itu), lifecycle
  start/close. Listener lewat hook `masque_server()` (preseden
  slowdns) di `ListeningInbound`; conf tidak membungkus
  StreamInboundHandler.
- Stack IP: Go memakai gVisor netstack
  (`wireguard.CreateNetTUN`) di kedua sisi; Rust memperluas
  `proxy/tun/ipstack` yang ada (bukan smoltcp baru): active-open
  TCP (SynSent, SYN retransmit 1s×5, RST→refused), dial TCP/UDP,
  packet device satu paket per read/write, mode client
  `accept_enabled=false` (SYN tak dikenal dibalas RST/ACK),
  `accept(&self)`, Drop stream non-blocking (sebelumnya
  `block_in_place` panik di runtime current-thread).
- `infra/conf/masque.rs`: JSON client `{address, port,
  remoteDNS}` dan server `{users|clients, address[], mtu}`
  dengan teks galat Go persis (clients menimpa users, pass
  berkolon boleh, email duplikat case-insensitive, mtu
  1280–65535). Wiring `infra/conf/conf.rs`: protokol `masque`
  tidak lagi Unsupported; urutan validasi Go (transport masque
  dulu, lalu security tls); ALPN dari tlsSettings.
- Tes baru 14 lulus + 2 interop diabaikan tanpa driver:
  account 2, pool 4, client 1, server 4 (packetDestination,
  basicAuth, e2e HTTP/2 TCP 64KiB+UDP, password salah ditolak),
  conf masque 3; tes conf lama diperbarui (proxy kini build).
  Lokal sandbox terarah 15/0/2 (termasuk conf_full masque);
  `cargo check --lib --bins` dan `cargo fmt --check` bersih.
- Interop proxy dua arah lawan instance Go resmi
  (`testing/interop/masque/proxy`, driver baru; server Go =
  masque inbound + freedom redirect/allow ke echo, client Go =
  dokodemo → masque outbound): client Rust↔server Go dan
  client Go↔server Rust, TCP 256KiB dua arah lulus HTTP/2 di
  sandbox; di VPS HTTP/3 dan HTTP/2 lulus termasuk UDP
  (UDP sandbox EPERM, terbukti dari log Go `sendto: operation
  not permitted`).
- Perbedaan jujur: stack IP ipstack proyek vs gVisor (perilaku
  TCP congestion/window/retransmit tidak identik); hitungan
  `running` xmux dilepas setelah dial, bukan selama Process
  penuh seperti Go; penolakan tipe account non-MASQUE tidak
  terwakili; skenario `testing/scenarios/masque_test.go`
  (client-to-client mentah, 1MiB×3, IPv6) belum diport sebagai
  berkas skenario — perilaku intinya tercakup e2e + interop.
- Suite penuh di VPS lulus 1.342 dengan 0 gagal dan 60
  diabaikan (naik 14 lulus dan 2 diabaikan dari increment 171,
  sesuai tes baru). Berkas ter-sync hash-terverifikasi; tidak
  ada konflik VPS (912 berkas berubah sebelum sync). Tanpa
  backup tar.
- Inventaris struktur naik 948 menjadi 959 dari 1.097 jalur
  wajib (87,4%); 138 masih kurang, tanpa direktori paket
  hilang. `--verify-schemas` lulus (77 skema identik), label
  baseline tetap `/root/Xray-core`. Kelompok terbesar tersisa:
  `proxy/tun` 12, finalmask mkcp header 10, `infra/conf` 8,
  finalmask realm 8.

## Increment 173 — proxy/tun Linux: packet + tun_fd

- `proxy/tun/packet.rs`: port `packet.go` (parse, verified,
  putIPHeader/setIPLength, transportChecksum/pseudoSum,
  writeFragments, reassembly 64/30s). Dipakai handler parse
  (IPv6 + penolakan total-length tidak valid seperti Go; dua
  tes parse lama diperbaiki total-length-nya).
- `proxy/tun/tun_fd.rs`: port `tun_fd.go` Linux (FdTun
  read_packet/read_parts/write_packet/write_segment GSO,
  virtio_net_hdr) tanpa unsafe (nix uio/socket/net), plus
  `FdTunDevice::from_env` dan wiring runner Linux untuk
  `xray.tun.fd`/`XRAY_TUN_FD` (dup via /proc/self/fd, tanpa
  setup alamat/route/DNS — milik pemanggil, seperti Go).
- `proxy/tun/README.md` adaptasi README upstream.
- Tes baru 9: handler 4 (parse v4/v6, checksum rusak,
  fragmentasi+reassembly v4/v6 MTU 576, overlap ditolak),
  stack 2 (injeksi UDP accept+reply terverifikasi checksum,
  mode client menolak unsolicited), tun_fd 2 (socketpair
  SEQPACKET read_parts strip vnet, write/GSO header), 
  udp_fullcone 1 (NAT expiry). Lokal terarah gabungan
  13 lulus termasuk wintun lama; check+fmt bersih. Tes UDP
  hub/device lama gagal di sandbox karena UDP EPERM
  (pre-existing, lulus di suite VPS).
- Suite penuh VPS 1.351/0/60 (naik 9 dari 1.342/60).
  Inventaris 959 -> 966/1.097 (88,1%), 131 kurang,
  `--verify-schemas` 77 skema, label `/root/Xray-core`.
- Perbedaan/sisa jujur: `tcp_lightweight.go` belum diport
  sebagai berkas (perannya ipstack proyek; perilaku TCP
  tidak identik), `tun_windows_wfp.go` dan tes
  darwin/freebsd/windows belum ada, TUN device nyata belum
  dibuktikan end-to-end di netns pada increment ini.
  Kelompok terbesar berikutnya: finalmask mkcp header 10,
  `infra/conf` 8, finalmask realm 8.

## Increment 174 — finalmask mkcp header

- `transport/internet/finalmask/mkcp/header/` lengkap 10 berkas
  padanan Go: `config.rs` (marker HeaderConn + wrap client/server),
  `config.pb.rs` prost (ID=1, domain=2), `conn.rs` (headerConn
  in-place: ReadFrom = len-Size, WriteTo = Serialize, tanpa I/O
  seperti Go), `header.rs` (trait Header, HeaderID dns=0..
  wireguard=5), dan `header_{dns,dtls,srtp,utp,wechat,wireguard}.rs`
  dengan state awal nol persis Go (dtls epoch/length/sequence 0,
  srtp number mulai 1, utp semua nol, wechat sn mulai 1).
- `packDomainName` diport termasuk escaped dot, batas label
  64 (`bad rdata`), dan buffer 256 (`buffer size too small`);
  galat ID `transport/internet/finalmask/mkcp/header: invalid id N`.
- `HeaderConn: HeaderMask` untuk `HeaderManager` dengan semantik
  headerManagerConn Go (headroom, serialize in-place, strip
  Size tanpa validasi isi header).
- `infra/conf`: settings `header`/`value` + `build_mkcp_legacy`
  mengikuti `MkcpLegacy.Build` (kosong=original, value saja=
  aes128gcm, dns default domain `www.baidu.com`, nama header
  case-insensitive, tak dikenal = `infra/conf: invalid header X`);
  layer `mkcp-legacy` divalidasi/di-build saat build konfigurasi.
- Tes baru 3 lulus + 1 interop ignored: vektor byte semua ID
  (3 paket, state nol), galat ID/domain, conf mkcp-legacy.
  Interop driver Go resmi `testing/interop/finalmask/mkcp_header.go`
  lulus lokal (vektor byte identik, txid DNS dimask karena acak;
  kasus galat + MkcpLegacy.Build cocok). Filter finalmask lokal
  53 lulus; check lib+bins dan fmt bersih.
- Suite penuh VPS 1.354/0/61 (naik 3+1 dari 1.351/60).
  Inventaris 966 -> 976/1.097 (89,0%), 121 kurang,
  `--verify-schemas` 77 skema, label `/root/Xray-core`.
- Perbedaan/sisa jujur: `finalmask/header/*` lama tetap ada
  dengan state acak (bukan jalur mkcp); runtime transport
  mKCP/finalmask UDP penuh belum ter-wire dari konfigurasi,
  traffic mkcp dua arah belum dibuktikan. Kelompok terbesar
  berikutnya: `infra/conf` 8, finalmask realm 8,
  header/custom 7, xdns 7.

## Increment 175 — infra/conf: geodata, transport_finalmask, transport_method, env

- 8 berkas `infra/conf` yang kurang kini ada padanannya:
  `geodata.rs`, `transport_finalmask.rs`, `transport_method.rs`,
  `env_test.rs`, `geodata_test.rs`,
  `transport_finalmask_filter_test.rs`,
  `transport_finalmask_noise_test.rs`,
  `transport_finalmask_xmc_test.rs`; ditambah
  `app/geodata/config.pb.rs` (prost `Asset`/`Config`).
- `geodata` top-level di-build seperti Go: validasi URL asset
  HTTPS, migrasi URL rules-dat `.dat` -> `.dat.gz` + peringatan
  deprekasi, validasi cron gaya robfig `ParseStandard`
  (deskriptor, `@every`, 5 field, nama bulan/hari, `?`).
  Hasil build tersimpan di `BuiltConfig.geodata`.
- `env` root diterapkan sebelum build lain. Perbedaan jujur:
  Go `os.Setenv` mengubah environment proses nyata; Rust memakai
  registry override proses (`common/platform::apply_env_overrides`)
  karena crate melarang `unsafe` (`std::env::set_var` unsafe di
  edition 2024). Terlihat lewat `EnvFlag`/`env_var` dan handler
  reload, bukan `std::env::var` sembarang/proses anak.
- `transport_finalmask`: dispatch build tcp/udp persis tabel Go
  (filter, proxy-protocol, fragment, header-custom, mkcp-legacy,
  noise, salamander/gecko, xdns, realm, udphop); tak dikenal /
  salah jaringan = `unknown config id: X`. Sudoku/XMC/XICMP tetap
  `Unsupported` (pengecualian proyek). Setiap layer finalmask +
  `quicParams` kini di-build saat build konfigurasi, jadi setting
  invalid gagal startup seperti Go. Noise: exp segments, konflik
  script/noise dan rand/packet, script Lua dikompilasi.
  QuicParams: validasi bbr/brutal/window/timeout seperti Go.
- `transport_method`: bandwidth (`Bps` satuan desimal), build
  tcp/raw header, websocket/httpupgrade (`?ed=`, host header),
  grpc (clamp negatif), kcp (default + validasi), hysteria
  (versi 2, udpIdleTimeout). `tcpSettings`/`rawSettings`/
  `kcpSettings`/`hysteriaSettings` divalidasi saat build.
- Interop Go resmi `testing/interop/conf/conf175.go` dari baseline
  read-only: byte proto geodata/filter/proxy-protocol/fragment/
  noise/salamander/gecko/udphop/header-custom/realm/quicParams/
  kcp/hysteria/websocket identik; teks galat cron/URL/filter/
  fragment/noise/gecko/udphop/realm/unknown/quic/bandwidth/kcp/
  hysteria/httpupgrade cocok (substring persis). Tes interop
  ignored `geodata_interop_go` lulus lokal.
- Tes lokal: filter terarah 40 lulus/1 ignored; `infra::conf::`
  107 lulus/1 ignored; check lib+bins dan fmt bersih.
- Suite penuh VPS 1.367/0/62 (naik 13+1 dari 1.354/61).
  Inventaris 976 -> 985/1.097 (89,8%), 112 kurang,
  `--verify-schemas` 77 skema, label `/root/Xray-core`.
- Sisa jujur: runtime `app/geodata` (download/scheduler cron)
  belum ada, jadi konfigurasi geodata belum dikonsumsi runtime;
  runtime realm/xdns/header-custom tetap kelompok terpisah
  (build konfigurasinya saja yang kini ada; validasi xdns lebih
  dangkal dari Go, TLS/portMapping realm diterima tapi belum
  di-build); build SplitHTTP/MASQUE tetap di modul transportnya.
  Kelompok terbesar berikutnya: finalmask realm 8,
  header/custom 7, xdns 7.

## Increment 176 — finalmask realm runtime

- 8 berkas `transport/internet/finalmask/realm` yang kurang kini
  ada padanannya: `client.rs`, `config.rs`, `config.pb.rs`
  (prost `Family`/`PortMapping`/`Config`), `http.rs`,
  `portmap.rs`, `punch.rs`, `server.rs`, `stun.rs`.
- Client: STUN discovery di socket yang sama (timeout 4s,
  urutan string, insert alamat port-mapping), connect signaling,
  filter kandidat per family, ekspansi symmetric-NAT (gap <= 4,
  +4 port, maks 32/host), punch Hello/Ack interval 100ms timeout
  10s, WriteTo selalu ke peer, Close membatalkan loop port-map
  tanpa menutup socket mentah — persis Go.
- Server: register dengan backoff 1s..30s, heartbeat TTL/2
  (401/404 = session invalid, lewat TTL = session lost), events
  SSE `event: punch`, connect-response lalu punch, cache locals
  STUN 10s, ReadFrom menyaring paket STUN/punch dari jalur data.
- Punch packet: magic `HYRLMv1\0`, nonce 16B + obfs 32B hex,
  padding acak 0..1024, salt 8B, XOR SHA256(obfs||salt).
- Signaling HTTP: `/v1/<id>[/heartbeat|/connect|/events|
  /connects/<nonce>]`, Bearer token/session, StatusError
  `realm server returned <code>: <error>: <message>`; HTTPS via
  rustls webpki roots + serverName dari tlsConfig.
- Port mapping: NAT-PMP (RFC 6886) dan UPnP IGD (SSDP+SOAP)
  diimplementasikan langsung sebagai padanan libp2p/go-nat;
  renew tiap Lifetime/2, deskripsi `hysteria-realm`.
- Build konfigurasi: `tlsConfig` dan `portMapping` kini di-build
  ke `realm::Config` (sebelumnya diterima lalu dibuang);
  `BuiltMask::Realm` memegang config runtime langsung.
- Interop Go resmi `testing/interop/finalmask/realm.go` dari
  baseline read-only (signaling + STUN responder + conn realm Go):
  di VPS client Rust <-> server Go dan client Go <-> server Rust
  lulus, echo `hello-realm` sesudah hole punching (paket punch
  telat yang ter-echo sebagai data dilewati di tes).
- Tes lokal: realm 5 lulus/1 ignored (punch, STUN parse,
  kandidat/ekspansi, portmap default, http signaling mock);
  check lib dan fmt bersih.
- Suite penuh VPS 1.372/0/63 (naik 5+1 dari 1.367/62).
  Inventaris 985 -> 993/1.097 (90,5%), 104 kurang
  (go_source 617/651, go_test 214/254, generated 78/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`.
- Sisa jujur: wiring manager finalmask UDP dari konfigurasi
  (WrapPacketConnClient/Server dipanggil transport) belum ada,
  jadi realm belum terpakai dari streamSettings; TLS realm hanya
  serverName + webpki roots (pinning/allowInsecure/fingerprint
  tlsConfig belum diterapkan); gateway discovery portmap hanya
  default-route Linux + SSDP. Kelompok terbesar berikutnya:
  header/custom 7, xdns 7, `.github/workflows` 5, proxy/tun 5.

## Increment 177 — finalmask header/custom runtime

- `evaluator.rs` + `state.rs` baru (7 berkas kelompok ini
  tertutup): evaluator DSL penuh mengikuti Go — nilai
  bytes|u64, variabel capture/reuse, metadata endpoint
  (`local_/remote_port`, alias `src_/dst_port_u16`,
  `*_ip4_u32`; remote=src, local=dst), operasi
  concat/slice/xor16/xor32/be16/be32/le16/le32/le64/
  pad/truncate/add/sub/and/or/shl/shr dengan teks error Go,
  fungsi measure (metadata measure = "metadata not
  implemented"), `collectSavedUDPSizes`. State store TTL
  key->vars dengan clone, seperti Go.
- `config.pb.rs` ditulis ulang sebagai tipe prost asli
  (`Expr`/`ExprArg` oneof, `TCPItem` delay/rand/packet/
  save/var/expr, `TCPSequence`, `TCPConfig`, `UDPItem`,
  `UDPConfig`, `UDPStandaloneConfig`), menggantikan dummy
  `Config{data}`; `config.rs` entry point wrap client/server
  TCP+UDP+standalone gaya Go.
- TCP: handshake client pada write pertama, server pada read
  pertama, sequence errors saat mismatch, state TTL 5s key
  `local|remote`, kegagalan auth `header auth failed`, delay
  `RandBetween` ms. Conn wrapper lazy-handshake; pemicu
  handshake dari sisi poll mana pun (conn single-task tidak
  bisa menunggu seperti goroutine Go; byte handshake sama),
  stream dipertahankan saat auth gagal seperti Go.
- UDP: prefix mask Serialize (evaluate tanpa konteks,
  fallback merged)/Match (capture ke state), WriteTo dengan
  metadata+state, drop saat error eval/ukuran mismatch;
  standalone client (paket handshake sendiri, tunggu reply
  ukuran persis, queue) dan server (handshake ukuran persis
  -> reply + consume, selain itu passthrough) sebagai state
  machine level paket, buffer 4096.
- Wiring konfigurasi: tipe `infra/conf` header-custom kini
  alias tipe runtime (`BuiltMask::HeaderCustomTcp` memegang
  `custom::TCPConfig` langsung; UDP `udp_config()`/
  `standalone_config()`), jadi JSON capture/reuse/transform
  mode prefix/standalone menghasilkan config runtime.
- Interop Go resmi `testing/interop/finalmask/custom.go`
  dari baseline read-only: di VPS TCP, UDP prefix, dan UDP
  standalone dua arah (client Rust <-> server Go dan
  sebaliknya, reuse var capture, 2 round trip UDP) lulus.
  Di sandbox hanya TCP yang bisa (UDP EPERM).
- Tes lokal: header::custom 22 lulus/1 ignored (evaluator
  10, metadata 5, state 3, tcp_runtime 2, udp_runtime 2 —
  skenario Go), infra/conf transport_finalmask 6 lulus;
  check lib+bins dan fmt bersih.
- Suite penuh VPS 1.394/0/64 (naik 22+1 dari 1.372/63).
  Inventaris 993 -> 1.000/1.097 (91,2%), 97 kurang
  (go_source 619/651, go_test 219/254, generated 78/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`.
- Sisa jujur: wiring manager finalmask (TCP/UDP) dari
  streamSettings masih belum ada secara umum (realm, mkcp,
  custom runtime belum dikonsumsi dari konfigurasi);
  standalone UDP baru state machine level paket, belum
  wrapper PacketConn queue penuh. Kelompok terbesar
  berikutnya: xdns 7, noise 5, proxy/vless/multiplex 5,
  filter 4, proxy/vless/reverse 4.

## Increment 178 — finalmask xdns runtime

- 7 berkas kelompok ini tertutup: `domain.rs` (validasi +
  cap/lenMax persis Go, base32 NoPadding alphabet kustom,
  encode/decode label, IsDomain/HasType/Show), `frag.rs`
  (reassembly per (clientID,fragID), TTL 4s, cap 4096/4096),
  `resp.rs` (cap per qtype/edns0, encode/decode jawaban
  A/CNAME/TXT/AAAA dengan fragmen berindeks, SendManager
  stash 1 + ch 128 TTL 4s), `resolver.rs` (dispatch
  tcp/udp/https, "unknown type"), `resolver_udp.rs`
  (dial + redial), `resolver_tcp.rs` (worker, prefix
  panjang 2 byte, reconnect), `resolver_doh.rs` (POST
  application/dns-message, H2 atau H3 bila ALPN persis
  ["h3"], cooldown 429 Retry-After detik, QuicParams
  windows/idle/keepalive/MTU-discovery).
- `client.rs`/`server.rs`/`config.rs` ditulis ulang sebagai
  port Go (protokol lama TXT-only yang menyimpang dibuang):
  clientID acak + addr fd00::/8, query RD + OPT edns0,
  poll 500ms dobel s/d 10s + extraPoll, fragmentasi
  cap-15, subpacket 0xC000; server error response
  (NotImplemented/FormatError/BADVERS/NameError), piggyback
  downlink max delay 1s, "err size" untuk paket
  kosong/>4096. `dns.rs` lama dipertahankan (pack/unpack
  kompresi nama).
- Wiring konfigurasi: `infra/conf` build_xdns mengikuti Go
  `XDNS.Build` — default lenLimit 255/labelLimit 63,
  validasi NewDomain dengan 4 tipe untuk semua nama (Types
  disalin apa adanya), worker default 32, alamat resolver
  tanpa skema -> udp, tcp/udp JoinHostPort port default 53,
  https URL penuh, selain itu "invalid protocol",
  tlsConfig/quicConfig dibangun, extraPoll 0..3 divalidasi
  terakhir; `BuiltMask::Xdns` memegang `xdns::Config`
  runtime langsung seperti realm/custom.
- Interop Go resmi `testing/interop/finalmask/xdns.go` dari
  baseline read-only: di VPS dua arah lulus (client Rust
  <-> server Go dan client Go <-> server Rust, payload
  kecil + 600 byte terfragmentasi, edns0 4096), loopback
  Rust<->Rust juga lulus (2 ignored test dijalankan
  eksplisit di VPS; sandbox UDP EPERM).
- Tes lokal xdns 14 lulus/2 ignored (domain cap/validasi/
  alphabet, resp semua qtype + TXT panjang/kosong, frag,
  clientID, dns lama); check lib+bins dan fmt bersih.
- Suite penuh VPS 1.397/0/66 (naik 3+2 dari 1.394/64).
  Inventaris 1.000 -> 1.007/1.097 (91,8%), 90 kurang
  (go_source 626/651, go_test 219/254, generated 78/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`.
- Sisa jujur: wiring manager finalmask dari streamSettings
  masih belum ada secara umum (xdns/realm/custom runtime
  belum dikonsumsi dari konfigurasi; resolver dial langsung
  tanpa layer mask di bawahnya); DoH tanpa fingerprint
  uTLS/ChromeParrot, congestion quic bbr/brutal tidak
  diterapkan (quinn cubic), Retry-After bentuk HTTP-date
  tidak diparse, koneksi per-worker bukan pool bersama.
  Kelompok terbesar berikutnya: noise 5,
  proxy/vless/multiplex 5, proxy/tun 5, .github/workflows 5,
  filter 4, proxy/vless/reverse 4.

### Increment 179 — finalmask noise

- Runtime `transport/internet/finalmask/noise` mengikuti Go:
  `config.pb.rs` prost asli (SegmentKind/Item/Config),
  `conn.rs` noise sebelum payload pertama per peer dan lagi
  sesudah reset (RandBetween reset_min/reset_max detik),
  mutex ditahan selama noise+delay+payload, segment
  bytes/timestamp BE/counter mulai 1/nonce 8/random ukuran
  RandBetween(min,max+1)/ascii/digit, legacy rand
  RandBetween(rand_min,rand_max) nilai dalam range, delay
  per item; `config.rs` wrap client/server dari Arc<Config>
  (identitas engine script seperti pointer Go).
- Script Lua: `script.rs` engine ter-cache per Config
  (config lain file sama dapat pool/state sendiri), compile
  + pool saat conn dibuat, timeout eksekusi 1s/init 120s,
  validasi HandleNoise function; `lua.rs` modul
  xray.finalmask.noise (Random/RandomBetween 0..65535) dan
  plan Add/AddRandom limit 64 paket + 65535 byte per call,
  delay 0..65535 ms, teks galat Go. Return string/error:
  paket dibuang, payload tetap terkirim, state dipertahankan;
  exception: state dibuang; HandleNoise dihapus script:
  tanpa noise, payload tetap terkirim.
- Wiring konfigurasi: `BuiltMask::Noise` memegang
  `noise::Config` runtime langsung (alias tipe di infra/conf,
  parsing exp + teks galat Go dipertahankan); ekspor lama
  NoiseGenerator/NoisePacketConn dihapus.
- Interop Go resmi `testing/interop/finalmask/noise.go` dari
  baseline read-only: di VPS dua arah lulus mode statis +
  script (client Rust <-> server Go, client Go <-> server
  Rust, noise terverifikasi sebelum payload, echo payload).
- Tes lokal noise 38 lulus/2 ignored (segment, script
  string/delay/address/binary/random/state/reset/failure/
  load/limit/konkurensi 40 peer, benchmark sebagai loop
  kebenaran); check+fmt bersih.
- Suite penuh VPS 1.423/0/67 (naik 26+1 dari 1.397/66).
  Inventaris 1.007 -> 1.012/1.097 (92,3%), 85 kurang
  (go_source 628/651, go_test 222/254, generated 78/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`.
- Sisa jujur: wiring manager finalmask dari streamSettings
  masih belum ada secara umum (noise/realm/custom/xdns
  runtime belum dikonsumsi dari konfigurasi); benchmark Lua
  berupa loop kebenaran, bukan harness bench. Kelompok
  terbesar berikutnya: proxy/vless/multiplex 5, proxy/tun 5,
  .github/workflows 5, common/net 4, proxy/vless/reverse 4,
  finalmask/filter 4.

### Increment 180 — proxy/vless/multiplex (XUDP)

- 5 berkas kelompok multiplex tertutup: `connection.rs`
  (responseReader/OpenLink: response dibuka lazy pada read
  pertama, empty read dilewati, activity diperbarui, terminal
  sticky, interrupt membatalkan; dipakai di client `open`),
  `writer.rs` (SessionWriter encodeBatch: stream dipecah
  8 KiB maks 4 frame, UDP satu paket per frame dengan
  GlobalID pada New dan destinasi per paket pada Keep,
  endFrame; dipakai client pool, client tunggal, dan
  response sender server), `xudp.rs` (InboundFlow +
  XUDPManager), `multiplex_test.rs`, `session_test.rs`.
- Server: frame New UDP kini diterima (sebelumnya
  Unsupported). GlobalID nonzero masuk registry asosiasi
  persisten: dispatch packet relay sekali per flow segar,
  carrier berikutnya dengan GlobalID sama me-rebind tanpa
  redispatch, response terantre diklaim binding aktif,
  unbind memulai expiry 60 detik + sweep tiap menit,
  binding lama menerima End. GlobalID nol adalah sesi UDP
  biasa yang seal saat unbind. Backpressure accept/response
  mengikuti buffer policy per-connection; paket >8192
  ditolak seperti Go readPacket. Inbound vless meng-wire
  packet dispatch ke dispatcher connect_packet +
  relay_packet_destinations (destinasi per paket utuh).
- Client: pool XUDP terpisah dari pool TCP; `xudpConcurrency`
  tidak lagi ditolak konfigurasi, teks galat NormalizeConfig
  mengikuti Go. UDP memakai pool XUDP bila dikonfigurasi,
  selain itu pool multiplex TCP seperti Go Client.Dispatch;
  xudpProxyUDP443 reject/skip/allow diterapkan. Outbound
  vless kini punya connect_packet (socks/dokodemo/shadowsocks/
  tun UDP -> XUDP) dan jalur stream UDP lewat child paket.
  GlobalID diturunkan dari source inbound socks/dokodemo/
  shadowsocks/tun dengan base key proses
  (`xray.xudp.basekey` bila dikonfigurasi).
- Interop Go resmi (binary baseline read-only) di VPS dua
  arah lulus: client Rust terkonfigurasi xudpConcurrency ->
  server Go (2 paket satu carrier, destinasi utuh) dan
  client Go (socks UDP associate, xudpConcurrency) -> server
  Rust. Filter multiplex VPS dengan XRAY_GO_PEER: 67 lulus/
  1 ignored. Lokal multiplex 63 lulus (2 gagal nama-sama
  dns/slowdns UDP EPERM sandbox); check lib+bins dan fmt
  bersih.
- Suite penuh VPS 1.435/0/67 (naik 12 dari 1.423/0/67).
  Inventaris 1.012 -> 1.017/1.097 (92,7%), 80 kurang
  (go_source 631/651, go_test 224/254, generated 78/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: GlobalID memakai SHA-256 (common/xudp lama),
  bukan blake3 keyed Go — stabil dalam proses, nilai tidak
  identik lintas implementasi; New UDP client selalu
  membawa paket pertama + GlobalID (Go mengirim New kosong
  tanpa GlobalID bila payload pertama >100 ms); connect_packet
  vless tanpa multiplex masih Unsupported (single-XUDP
  PacketWriter Go belum diport); konflik binding saat flow
  masih starting disederhanakan menjadi replace+End;
  statistik uplink flow dan scheduler carrier Go tidak
  direplikasi persis. Kelompok terbesar berikutnya:
  .github/workflows 5, proxy/tun 5, common/net 4,
  proxy/vless/reverse 4, finalmask/filter 4.

### Increment 181 — proxy/vless/reverse

- 4 berkas kelompok reverse tertutup: `config.rs`
  (internalDomain `reverse`, FillInRandom 1..64 byte),
  `config.pb.rs` (Control ACTIVE/DRAIN, random tag 99),
  `intranet.rs` (StartIntranet: maintenance 2 detik, prune
  worker non-ACTIVE/tertutup, carrier baru bila rata-rata
  koneksi aktif >16, konsumsi sesi kontrol), `public.rs`
  (PublicEndpoint sebagai outbound handler: Accept carrier
  Rvs sebagai mux ClientWorker, heartbeat ACTIVE tiap
  10 detik, DRAIN bila total sesi >256, admission
  ACTIVE-dulu lalu paling sepi, stream + packet UDP dengan
  endpoint inbound eksternal dan override destinasi
  sniffing). `mod.rs` lokal tambahan seperti paket lain.
- Wiring konfigurasi->runtime penuh: user inbound
  `reverse.tag` menjadi portal (endpoint terdaftar
  non-default di outbound manager, dibuat saat carrier Rvs
  pertama, dihapus saat user dihapus/handler tutup);
  outbound gaya flat `reverse.tag` (+ sniffing) menjadi
  bridge intranet yang dial command Rvs dan dispatch anak
  lewat routing dengan inbound tag bridge/nama
  `vless-reverse`; gaya vnext dengan reverse ditolak
  seperti Go; testpre diabaikan pada reverse; user reverse
  yang memakai forward proxy ditolak teks Go; root
  `reverse` lama ditolak pesan migrasi Go. Multiplex:
  ClientWorker/ServerWorker, frame New reverse membawa
  source/local eksternal (bukan GlobalID), sesi kontrol
  UDP `reverse:0` berbingkai stream.
- Interop Go resmi (binary baseline read-only) di VPS dua
  arah lulus: bridge Rust -> portal Go dan bridge Go ->
  portal Rust (dokodemo eksternal -> portal -> bridge ->
  freedom -> xor backend; probe + sekuensial 1K/8K/64K +
  4 konkuren 64 KiB). Filter reverse VPS dengan
  XRAY_GO_PEER 13/0/0; skenario Rust<->Rust lokal lulus
  (compile tes lokal -j 1, -j 2 OOM sandbox); check
  lib+bins dan fmt bersih.
- Suite penuh VPS 1.439/0/67 (naik 4 dari 1.435/0/67).
  Inventaris 1.017 -> 1.021/1.097 (93,1%), 76 kurang
  (go_source 634/651, go_test 224/254, generated 79/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema,
  label `/root/Xray-core`. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: registry endpoint proses-global (Weak map)
  menggantikan type-assert Go; registrasi non-default
  menggantikan loop tunggu Go; watchdog heartbeat cek
  per jam (Go timer aktivitas 24 jam); pesan kontrol yang
  menyatu dalam satu read digabung prost (state terakhir
  menang); domainsExcluded/ipsExcluded sniffing reverse
  dari JSON belum diteruskan; endpoint source/local hanya
  bila alamat IP; jalur Vision dan UDP reverse ter-wire
  tapi belum teruji interop; half-close anak mux masih
  mengabort respons (semantik End lama). Kelompok terbesar
  berikutnya: .github/workflows 5, proxy/tun 5,
  common/net 4, finalmask/filter 4.

### Increment 182 — proxy/tun sisa (tcp_lightweight, WFP, tes platform)

- 5 berkas kurang tertutup: `tcp_lightweight.rs`,
  `tun_windows_wfp.rs`, `tun_darwin_test.rs`,
  `tun_freebsd_test.rs`, `tun_windows_test.rs`; plus
  `wfp_block.rs` ditulis ulang ke tipe `Leak` Go
  (parseLeak/covers/blocksDNS/over, ExpandWfpBlockLeak dan
  BlocksSystemDNS dipertahankan), dan helper murni baru di
  `tun_darwin.rs`/`tun_freebsd.rs` (sebelumnya re-export
  satu baris).
- `tcp_lightweight.rs`: state machine koneksi mengikuti
  `tcp_lightweight.go` — konstanta window/shift/held/
  smallest/stamps/start, `nextOption`, parse segment,
  accept (synchronize + SYN-ACK) dan dial (SYN) dengan
  negosiasi MSS/window-scale/SACK-permitted/timestamp,
  header+checksum lewat `packet.rs`, sendAck dengan blok
  SACK dari segmen held, receive in-order/held
  out-of-order (batas 1024) + FIN, acknowledge (sndUna,
  slow-start/congestion-avoidance, dup-ACK + fast-retransmit
  threshold, blok SACK masuk), write terikat MSS dan
  min(cwnd, sndWnd), close FIN, retransmit SYN/SYN-ACK/
  segmen unacked tertua/FIN, reset RST (refused saat
  SynSent). Tes unit di berkas yang sama: handshake dua
  sisi murni tukar paket, data round-trip + ACK, out-of-
  order held + SACK, FIN close + RST refused, retransmit,
  nextOption.
- `tun_windows_wfp.rs`: konstanta fwptypes/fwpmtypes,
  GUID layer/kondisi fwpmu.h, SID DNS Client, struktur
  `#[repr(C)]` FWP/FWPM dengan layout persis tabel
  `TestWFPStructLayout` Go (64-bit), `newLeakFilters`
  (misconfigtun hanya di versi IP tanpa route),
  `systemDNS`, `prefixes`, `lanWithin`, `dnsOutsideTUN`,
  bobot filter, gerbang build DNS Client. Panggilan engine
  fwpuclnt.dll/dnsapi.dll belum diport: `block_leaks` dan
  `flush_dns_cache` mengembalikan Unsupported di semua
  platform, bukan sukses palsu.
- `tun_darwin.rs`/`tun_freebsd.rs`: select gateway
  (default 169.254.10.1/30, IPv4 pertama, alamat lokal
  usable sesudah gateway, teks galat Go), next local IPv4,
  build system routes (masked, dedup, default dipecah 8
  prefix terlindungi), default-route family, prefix mask;
  freebsd juga exclusiveNameserver/hasDirective/
  shellAssignment/resolvconfApplied dari isi berkas.
  Tes platform menjalankan skenario Go yang murni logika
  (gateway, routes, family, resolvconf, layout WFP,
  leak filters, lanWithin, dnsOutsideTUN persis tabel Go).
- Verifikasi: tes terarah lokal 38 lulus/0 gagal
  (tcp_lightweight + 3 tes platform + wfp_block); filter
  `tun::` lokal 69 lulus/2 gagal/1 ignored (2 gagal UDP
  EPERM sandbox, bukan tun baru); filter `tun::` VPS
  71/0/1; `cargo check --lib --bins` dan fmt berkas
  berubah bersih; baseline bersih dua sisi.
- Suite penuh VPS 1.476/0/67 (naik 37 dari 1.439/0/67).
  Inventaris 1.021 -> 1.026/1.097 (93,5%), 71 kurang
  (go_source 636/651, go_test 227/254, generated 79/83,
  schema 77/77, other 7/32), `--verify-schemas` 77 skema
  identik, label `/root/Xray-core`. Ini persen keberadaan
  berkas, bukan parity perilaku.
- Sisa jujur: tcp_lightweight belum ter-wire ke data path
  TUN (runner tetap ipstack proyek; perilaku TCP live
  belum berubah), timer/RTT/backoff/linger Go jadi
  panggilan retransmit eksplisit, bukan clock; engine WFP
  Windows belum diport (filter tidak benar-benar
  terpasang); device utun/kqueue darwin, escape
  FIB/resolvconf(8) freebsd, dan skenario tes yang butuh
  host platform/elevated tidak diklaim; TUN device nyata
  tetap belum dibuktikan end-to-end di netns (hindari
  ganggu jaringan VPS). Kelompok terbesar berikutnya:
  .github/workflows 5, common/net 4, finalmask/filter 4.

### Increment 183 — common/net (FindProcess darwin/iOS, tes linux/darwin)

- 4 berkas kurang tertutup: `find_process_ios.rs`,
  `find_process_darwin.s`, `find_process_darwin_test.rs`,
  `find_process_linux_test.rs`; plus `find_process_darwin.rs`
  ditulis ulang dari stub Unsupported menjadi port
  `find_process_darwin.go`, `find_process_others.rs`
  menjadi padanan `find_process_others.go` (sebelumnya
  re-export nama proses windows), dan `net.rs` memport
  `IsLocal`/`ErrNotLocal` dari `net.go`.
- `find_process_darwin.rs`: konstanta offset
  socket_fdinfo/in_sockinfo persis Go, matcher
  (protokol/kind, family+vflag dual-stack IPv4-mapped,
  port native/byte-swap, alamat lokal/unspecified,
  foreign zero UDP), ranking exact>local>remote>port,
  seleksi best dengan exact-menang-segera dan tie
  ambiguous, urutan validasi Go (IsLocal dulu sehingga
  sumber tak terparse = ErrNotLocal, panic network tak
  dikenal, destinasi hanya bila IP+port terisi) dan
  teks galat Go. Enumerasi proses/descriptor/path di
  macOS lewat helper crate baru
  `common/net/darwin_libproc` (xray-rs-darwin-libproc,
  dependensi path khusus target macos, di-exclude dari
  workspace): FFI libproc proc_listpids/proc_pidinfo/
  proc_pidfdinfo/proc_pidpath diisolasi di sana karena
  crate utama `unsafe_code = forbid`, pola sama dengan
  xray-rs-window; API aman mengembalikan byte/string
  milik sendiri. Daftar PID memakai proc_listpids,
  bukan sysctl kern.proc.all Go — himpunan hasilnya
  sama, mekanismenya beda. `find_process_darwin.s`
  adalah counterpart struktural trampoline Go yang
  terdokumentasi; Rust menautkan ABI C libproc
  langsung sehingga tidak ada assembly yang
  dikompilasi.
- Wiring: dispatch `find_process` mengikuti build tag
  baseline (linux !android, android, windows, macos,
  ios, others) dan `ProcessFinder::find_process_by_socket`
  kini aktif di macOS selain linux/windows, jadi rule
  `process` routing dan Lua `FindProcess` tidak lagi
  selalu kosong/unsupported di macOS. `net::is_local`
  kini semantik Go (sama persis dengan alamat
  interface, IPv4-mapped dinormalisasi, cache 1 menit)
  menggantikan tebakan loopback/link-local lama dan
  trik bind UDP di jalur linux; jalur linux juga
  disamakan urutan validasinya dengan Go.
- Verifikasi: filter `find_process` lokal 11 lulus/1
  gagal — yang gagal tes linux IPv4-mapped baru, dan
  tes Go baseline yang sama juga gagal di sandbox
  dengan galat yang sama (socket v6-mapped sandbox
  diterjemahkan ke alamat ULA dan tidak terlihat di
  /proc/net), jadi kegagalan sandbox, bukan regresi.
  Di VPS filter `find_process` 12/0/0 (termasuk mapped
  TCP+UDP) dan `go test ./common/net/ -run
  TestFindProcessIPv4Mapped` dari baseline read-only
  juga lulus — skenario yang sama, dua implementasi.
  Ini bukan wire protocol, jadi tidak ada interop dua
  arah; buktinya kesetaraan skenario tes. `cargo
  check --lib --bins` dan fmt berkas berubah bersih;
  helper crate ter-check di linux dan ter-type-check
  dengan cfg target_os=macos dipaksa (rustc
  --emit=metadata), tanpa host Mac.
- Suite penuh VPS 1.484/0/67 (naik 8 dari
  1.476/0/67). Inventaris 1.026 -> 1.030/1.097
  (93,9%), 67 kurang (go_source 637/651, go_test
  229/254, generated 79/83, schema 77/77, other
  8/32), `--verify-schemas` 77 skema identik, label
  `/root/Xray-core`. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: backend libproc macOS belum pernah
  dijalankan di Mac nyata (skenario live darwin
  cfg-gated macos, belum teruji runtime; layout
  socket_fdinfo mengikuti konstanta Go); iOS tetap
  unsupported persis Go; `ProcessFinder::find_process`
  (by-destination) tetap khusus windows seperti
  sebelumnya. Kelompok terbesar berikutnya:
  .github/workflows 5, finalmask/filter 4, lalu
  beberapa kelompok 3 (app/geodata, strmatcher,
  proxyprotocol, udphop, .github templates/build).
  Saran increment 184: finalmask/filter (nilai
  runtime), bukan workflows.

### Increment 184 — finalmask/filter (runtime TCP/UDP)

- 4 berkas kurang selesai: `config.rs`, `config.pb.rs`
  (prost `Config` dengan `blocked_source_ips` tag 1 /
  `allowed_source_ips` tag 2 sebagai `IpRule` geodata),
  `filter.rs`, `filter_test.rs` (plus `mod.rs` paket).
  Sebelumnya filter hanya ada sebagai bentuk konfigurasi
  di `infra/conf`; kini `BuiltMask::Filter` memegang
  `filter::Config` runtime langsung, pola realm/custom/
  xdns/noise.
- Runtime mengikuti Go: `build_filter` kosong (kedua
  daftar kosong) berarti tanpa filter dan listener/socket
  dipertahankan (`Ok(None)`); matcher dibangun lewat
  registry geodata `IP_REG.build_ip_matcher` (padanan
  `geodata.IPReg.BuildIPMatcher`, termasuk aturan geoip
  dan reload dinamis). `rejects`: sumber unknown/missing
  ditolak hanya bila ada allowlist; blocked cocok ditolak;
  di luar allowlist ditolak. TCP: `FilterListener`
  menutup koneksi tertolak dan melanjutkan accept
  sebelum mask berikutnya, tanpa membaca data handshake;
  alamat yang dinilai adalah yang dilaporkan koneksi
  (`SourceConn::remote_ip`), jadi koneksi PROXY-protocol
  dinilai dari alamat header seperti Go. UDP:
  `FilterPacketConn` membuang datagram tertolak tanpa
  menutup socket bersama; galat baca yang datang bersama
  data tertolak dikembalikan tanpa data, data parsial
  tak tertolak diteruskan apa adanya. Wrap client dan
  wrap server per-koneksi identitas, persis Go.
- Verifikasi: tes lokal filter 6 lulus (matriks
  blacklist/whitelist/both v4+v6+unknown+missing,
  alamat header PROXY, UDP, filter kosong, galat baca
  UDP, listener TCP nyata loopback), `transport_finalmask`
  conf 6 lulus, check/fmt berkas berubah bersih.
  Interop Go resmi di VPS (`testing/interop/finalmask/
  filter.go`, dibangun read-only dari baseline)
  `filter_interop_go` lulus dua arah TCP+UDP: server
  filter Go vs client Rust dan server filter Rust vs
  client Go, loopback terblokir (127.0.0.0/8) tanpa echo
  dan sumber diizinkan echo utuh. (Kegagalan awal
  terbukti artefak tes: `read_line` blocking membuat
  task echo kelaparan di runtime current-thread;
  diperbaiki dengan spawn_blocking.)
- Suite penuh VPS 1.490/0/68 (naik 6+1 ignored dari
  1.484/0/67). Inventaris 1.030 -> 1.034/1.097
  (94,3%), 63 kurang (go_source 639/651, go_test
  230/254, generated 80/83, schema 77/77, other 8/32),
  `--verify-schemas` 77 skema identik. Ini persen
  keberadaan berkas, bukan parity perilaku.
- Sisa jujur: wiring manager finalmask dari
  streamSettings masih belum ada secara umum, jadi
  filter (seperti realm/custom/xdns/noise) belum
  dikonsumsi dari konfigurasi end-to-end; parsing
  header PROXY nyata adalah milik paket proxyprotocol
  yang belum ada (tes memodelkan alamat laporan
  koneksi). Kelompok terbesar berikutnya:
  .github/workflows 5, lalu kelompok 3 (app/geodata,
  common/geodata/strmatcher, finalmask/proxyprotocol,
  finalmask/udphop, .github templates/build/windows).
  Saran increment 185: app/geodata (runtime
  download/scheduler, menutup sisa GeoIP produksi)
  atau finalmask/proxyprotocol (pasangan filter ini).

### Increment 185 — app/geodata (runtime download/scheduler)

- 3 berkas kurang selesai: `geodata.rs`, `download.rs`,
  `download_test.rs` (plus wiring `mod.rs`, `core/xray.rs`,
  `filesystem::resolve_asset`, `TYPE_GEODATA`).
  Sebelumnya konfigurasi `geodata` hanya di-build di
  `infra/conf` dan tersimpan di `BuiltConfig.geodata`
  tanpa dikonsumsi runtime (sisa increment 175); kini
  Instance geodata dibangun dari konfigurasi itu dengan
  dispatcher, terdaftar sebagai feature, dan
  start/close mengikuti lifecycle instance.
- Konstruksi mengikuti Go `New`: cron kosong berarti
  instance no-op tanpa validasi; lebih dari 100 asset
  ditolak; ekstensi asset harus `.dat`
  (case-insensitive); asset harus lolos ResolveAsset
  (path lokal di dalam direktori asset + berkas reguler
  yang ada); cron ParseStandard robfig (descriptor,
  `@every`, lima field, nama bulan/hari, `?`); interval
  `@every` di bawah 1 menit ditolak (truncation detik
  robfig, jadi 59.999s ditolak); dispatcher wajib bila
  ada asset. Teks galat mengikuti Go (tanpa prefix
  `app/geodata:` dari paket errors Go).
- Scheduler: next-fire dihitung di waktu lokal seperti
  robfig (TZ unset = /etc/localtime TZif, nama zona =
  zoneinfo, selain itu aturan POSIX; footer TZif untuk
  sesudah transisi terakhir). Tick yang terlewat saat
  execute berjalan di-skip (SkipIfStillRunning) dan
  jadwal tetap terjangkar ke waktu fire. Start/Close
  idempoten; Close menunggu reload yang sedang berjalan
  kecuali di runtime tokio current-thread (di sana
  menunggu akan deadlock task scheduler sendiri).
- Downloader mengikuti Go: HTTPS/HTTP2 lewat dispatcher
  dengan outbound ter-pin dari konfigurasi (forced tag +
  skip DNS resolve bila outbound terisi), ALPN harus
  h2, header kamuflase "nav", redirect hanya ke https
  dengan batas 20 seperti CheckRedirect Go, status
  non-2xx ditolak, Content-Length dan body ter-decode
  dibatasi 256 MiB, body kosong ditolak, idle timeout
  30 detik per read dan handshake. File hasil diawali
  header Lua guard `\x12\x01\x00` persis Go (diabaikan
  loader geodata, ditolak Lua), gzip di-sniff dari magic
  byte dan di-decode streaming multistream dengan
  verifikasi CRC32/ISIZE. Download di-stage ke file
  temp 0600 di direktori target lalu chmod 0644;
  swap semua asset dengan backup, reload registry
  IP+domain, rollback penuh bila reload gagal, commit
  menghapus backup.
- Verifikasi: tes lokal `download_test` 9 lulus
  (Lua guard tiga kasus Go, tabel validasi Go, cron
  next, gzip/redirect/error fetch, swap
  rollback/commit, execute download-swap-reload
  termasuk rollback saat unduhan korup, scheduler
  fire+close, client produksi h2 lewat dispatcher ke
  fixture TLS lokal, wiring konfigurasi ke lifecycle)
  + `infra/conf` geodata 3 lulus; check lib+bins dan
  fmt berkas berubah bersih. Interop Go resmi
  (`testing/interop/geodata/geodata.go`, dibangun
  read-only dari baseline) `geodata_interop_go` lulus
  lokal dan VPS di TZ UTC, Asia/Jakarta, dan
  America/New_York: 20 next-fire robfig identik
  (termasuk DST fall-back/spring-forward dan kabisat)
  dan teks galat validasi cocok. Suite penuh VPS
  1.499/0/69 (naik 9+1 ignored dari 1.490/0/68).
  Inventaris 1.034 -> 1.037/1.097 (94,5%), 60 kurang
  (go_source 641/651, go_test 231/254, generated
  80/83, schema 77/77, other 8/32), `--verify-schemas`
  77 skema identik. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: fingerprint TLS chrome hanya profil
  cipher rustls, bukan ClientHello uTLS HelloChrome
  persis Go; kegagalan dial dispatcher muncul sebagai
  galat handshake, bukan teks "cannot dial remote
  address" Go; Close tidak menunggu di runtime
  current-thread; aturan POSIX TZ tanpa rule memakai
  default historis AS; download dari internet sungguhan
  tidak diuji (fixture lokal saja, sesuai arahan).
  Kelompok terbesar berikutnya: .github/workflows 5,
  lalu kelompok 3 (strmatcher, finalmask/proxyprotocol,
  finalmask/udphop, .github templates/build/windows,
  root). Saran increment 186:
  finalmask/proxyprotocol (pasangan filter increment
  184, nilai runtime) atau finalmask/udphop.

### Increment 186 — finalmask/proxyprotocol (runtime PROXY v1/v2)

- Tiga berkas yang kurang selesai (`config`, `config.pb`,
  `config_test`); sebelumnya proxy-protocol hanya bentuk
  konfigurasi di `infra/conf`, kini `BuiltMask::ProxyProtocol`
  memegang `proxyprotocol::Config` runtime langsung, pola
  filter/realm/custom/xdns/noise. Ini pasangan filter increment
  184: parsing header PROXY nyata yang alamat sumbernya dinilai
  filter.
- Client mengikuti Go `WrapConnClient`: versi 0 berarti 2,
  selain 1/2 ditolak `PROXY protocol version must be 1 or 2`;
  header membawa source dialer (sumber inbound) bila ada, selain
  itu alamat lokal koneksi, destination alamat remote koneksi;
  kegagalan tulis dibungkus `failed to write PROXY protocol
  header > ...`. Inferensi keluarga go-proxyproto
  `HeaderProxyFromAddrs`: hanya bila kedua ujung sejenis
  (TCP/UDP/unix stream/datagram), v4 hanya bila keduanya v4
  (mapped dihitung v4), selain itu v6 dengan sisi v4
  ter-serialisasi v4-mapped; jenis tak cocok (mis. sumber UDP di
  dial TCP) tetap LOCAL/UNSPEC tanpa alamat.
- Server mengikuti Go `WrapConnServer` (policy REQUIRE,
  go-proxyproto v0.16.0): header wajib ada (v1 atau v2,
  terlepas versi konfigurasi client) dalam timeout header 10
  detik, timeout terbaca sebagai signature tidak ada lalu
  ditolak REQUIRE; pemrosesan header sekali secara lazy pada
  read/write pertama, galatnya sticky untuk semua panggilan
  berikutnya dan koneksi tidak ditutup wrapper. Alamat
  remote/local yang dilaporkan berasal dari header untuk
  command PROXY, alamat socket untuk LOCAL. Parsing persis:
  v1 baris maks 107 byte CRLF yang harus utuh dalam satu buffer
  baca pertama (pertahanan slow-loris go-proxyproto), token
  TCP4/TCP6/UNKNOWN, keluarga IP dan port (leading zero
  ditolak) divalidasi dengan teks galat go-proxyproto; v2
  command LOCAL/PROXY, transport terdaftar saja (UNSPEC hanya
  untuk LOCAL), panjang divalidasi per keluarga, LOCAL dengan
  panjang tak pas di-skip utuh dan dinormalisasi UNSPEC, batas
  `MaxV2HeaderSize` 4096, TLV mentah dipertahankan dan
  ter-serialisasi ulang, alamat unix 108 byte. `ProxyConn`
  mengimplementasikan `SourceConn` filter: IP sumber header
  (mapped dinormalisasi ke v4) yang dinilai, terbukti listener
  filter di atas koneksi PROXY membuang sumber header terblokir
  di atas peer loopback yang diizinkan.
- Verifikasi: tes lokal proxyprotocol 7 lulus (matriks Go
  `TestClientHeader` versi 0/1/2 x sumber kosong/IPv4/IPv6,
  vektor format v1/v2/unix/UNSPEC+TLV, parse v1/v2/UNKNOWN/
  LOCAL, tabel galat parse, header v1 terbelah ditolak +
  sticky, validasi versi client, pasangan filter) +
  `transport_finalmask` conf 6 lulus; check lib+bins dan fmt
  berkas berubah bersih, compile tes lokal `-j 1`. Interop Go
  resmi (`testing/interop/finalmask/proxyprotocol.go`, dibangun
  read-only dari baseline) `proxyprotocol_interop_go` lulus
  lokal dan VPS dua arah: client Rust ke server Go
  (v0/1/2 x sumber kosong/IPv4/IPv6, alamat header dilaporkan
  Go cocok) dan client Go ke server Rust, plus penolakan
  REQUIRE untuk client polos di kedua sisi. Suite penuh VPS
  1.506/0/70 (naik 7+1 ignored dari 1.499/0/69; compile tes
  VPS sempat SIGKILL OOM pada paralel default dan `-j 2` saat
  daemon gradle/kotlin pengguna aktif, selesai di `-j 1`).
  Inventaris 1.037 -> 1.040/1.097 (94,8%), 57 kurang
  (go_source 642/651, go_test 232/254, generated 81/83,
  schema 77/77, other 8/32), `--verify-schemas` 77 skema
  identik. Ini persen keberadaan berkas, bukan parity perilaku.
- Sisa jujur: wiring manager finalmask dari `streamSettings`
  masih belum ada secara umum — proxy-protocol (seperti
  filter/realm/custom/xdns/noise) belum dikonsumsi dari
  konfigurasi end-to-end, dan urutan mask filter-vs-proxy di
  manager belum terbukti; accessor alamat sinkron tidak bisa
  menggerakkan baca header async seperti `RemoteAddr` Go, jadi
  alamat header dilaporkan setelah pemrosesan header selesai
  (read/write pertama atau `proxy_header` eksplisit); TLV hanya
  dipertahankan mentah, belum di-split per tipe seperti
  `Header.TLVs` go-proxyproto; deadline baca pengguna tidak
  di-clamp ke timeout header seperti Go (tokio TcpStream tanpa
  deadline). Kelompok terbesar berikutnya:
  .github/workflows 5, lalu kelompok 3 (strmatcher,
  finalmask/udphop, .github templates/build/windows, root).
  Saran increment 187: finalmask/udphop atau
  common/geodata/strmatcher (nilai runtime), bukan workflows.

### Increment 187 — finalmask/udphop (runtime client-only)

- 3 berkas kurang selesai: `config.rs`, `config.pb.rs` (prost
  `Config`: local/remote/remote_once/interval_min/interval_max/
  remote_ips/remote_ports, field 1 reserved), `conn.rs`
  (+ `mod.rs` paket). Sebelumnya udphop hanya bentuk konfigurasi
  di `infra/conf` (build_udphop sejak increment 175); kini
  `BuiltMask::UdpHop` memegang `udphop::Config` runtime langsung,
  pola proxyprotocol/filter/realm/custom/xdns/noise.
- Runtime mengikuti Go `conn.go`: client-only, server ditolak
  `udphop: client only`; interval min/max < 5 ditolak
  `invalid interval`; draw satu kali untuk remote/remote_once
  memutasi dest (IP acak dalam prefix terpilih via `randPrefix`
  persis Go termasuk batas byte, port acak dari daftar) sebelum
  dial pertama; ticker hop acak `RandBetween(min, max+1)` detik
  di-reset tiap hop; hop remote menggambar ulang IP/port, hop
  local redial lewat dialer finalmask (gagal dial = alamat remote
  dipulihkan + log `hop err`), socket sebelumnya tetap terbaca
  sebagai `pre` sampai hop berikutnya; write selalu ke alamat
  remote terkini (alamat argumen diabaikan), read dari channel
  receiver per socket (timeout baca diteruskan sebagai galat,
  galat lain menghentikan receiver), deadline
  deadline/read/write tersimpan dan terbawa ke socket hasil hop
  seperti Go, close idempoten menghentikan ticker+receiver.
  Socket/dialer diabstraksi trait `HopSocket`/`UdpDialer`
  (padanan `net.PacketConn`/`finalmask.Dialer.DialUDP`, fake
  in-memory di tes); dialer sistem bind ephemeral sekeluarga
  dest, tidak connected agar hop bisa retarget.
- Verifikasi: tes lokal udphop 5 lulus (randPrefix tetap dalam
  prefix v4/v6 + single-IP + prefix invalid, interval invalid +
  server ditolak, remote_once memutasi dest + write mengabaikan
  alamat argumen, hop local redial + pre tetap terbaca + hop
  kedua menutup receiver pertama + gagal dial memulihkan alamat,
  ticker hop sesudah interval dengan jam paused) +
  `transport_finalmask` conf 6 lulus; check lib+bins dan fmt
  berkas berubah bersih, compile tes lokal `-j 1`. Interop Go
  resmi (`testing/interop/finalmask/udphop.go`, dibangun
  read-only dari baseline) `udphop_interop_go` lulus di VPS dua
  arah: client Rust hop local+remote lawan echo Go di
  127.0.0.0/8 (echo utuh, >1 port remote terpakai) dan client
  Go resmi hop socket lokalnya lawan echo Rust (echo utuh
  sesudah hop, alamat lokal berubah). Catatan proses: echo harus
  bind 0.0.0.0 (client hop melintasi 127.0.0.0/8, bukan hanya
  127.0.0.1) dan deadline baca Go harus dibersihkan sebelum
  tidur melewati hop karena deadline basi terbawa ke socket baru
  dan mengantre galat timeout di depan balasan berikutnya —
  perilaku Go yang sama dipertahankan runtime Rust. Suite
  penuh VPS 1.511/0/71 (naik 5+1 ignored dari 1.506/0/70).
  Inventaris 1.040 -> 1.043/1.097 (95,1%), 54 kurang
  (go_source 644/651, go_test 232/254, generated 82/83,
  schema 77/77, other 8/32), `--verify-schemas` 77 skema
  identik. Ini persen keberadaan berkas, bukan parity perilaku.
- Sisa jujur: wiring manager finalmask dari `streamSettings`
  masih belum ada secara umum — udphop (seperti
  proxy-protocol/filter/realm/custom/xdns/noise) belum
  dikonsumsi dari konfigurasi end-to-end, dan urutan mask
  HandleDial di manager belum terbukti; channel baca berbuffer
  1 (Go unbuffered), close meng-abort receiver alih-alih
  menunggu WaitGroup lalu menutup channel, dan prefix invalid
  di config langsung menjadi galat (Go `MustParsePrefix`
  panic; builder konfigurasi sudah memvalidasi). Kelompok
  terbesar berikutnya: .github/workflows 5, lalu kelompok 3
  (common/geodata/strmatcher, .github templates/build/windows,
  root) dan kelompok 2 (common/geodata, common/lua, common/task,
  common/utils, proxy/hysteria, testing/coverage,
  transport/internet/grpc/encoding). Saran increment 188:
  common/geodata/strmatcher (nilai runtime di jalur routing),
  bukan workflows.

### Increment 188 — common/geodata/strmatcher (prefilter regex)

- 3 berkas kurang selesai, semuanya tes Go:
  `benchmark_indexmatcher_test.rs`,
  `benchmark_matchers_test.rs`, `matchers_regex_test.rs`.
  Gap fungsional nyatanya bukan di tes: `Matcher::Regex`
  sebelumnya regex polos, sedangkan Go `RegexMatcher`
  punya prefilter. Kini `RegexMatcher` di `matchers.rs`
  memegang pola terkompilasi + required literals (setiap
  match memuat semuanya, terpanjang dulu; literal
  case-insensitive tidak ikut karena HIR menurunkannya
  menjadi class, sama seperti Go melewati FoldCase;
  literal berisi U+FFFD dilewati; alternation menyumbang
  prefix literal bersama cabangnya, padanan factoring
  `syntax.Simplify` Go untuk abc|abd -> "ab") dan tail
  guard (`tail[8]` byteSet posisi sebelum akhir input +
  `rest`, walk mundur persis `tailGuard` Go termasuk
  charge hanya untuk repeat bersarang dengan
  tailBudget 100000, lebar karakter non-ASCII 4 byte,
  byte >= 0x80 berbagi bit 0x7f). AST walk diport dari
  `matchers.go` di atas HIR regex-syntax (dep langsung
  baru `regex-syntax = "0.8"`, versi 0.8.12 sudah ada di
  lockfile sebagai dependensi transitif regex; diff
  lock hanya entri dependensi paket). Dot dikenali
  sebagai OpAnyChar/OpAnyCharNotNL dari class-nya,
  `(?m)$` EndLine tidak memberi guard seperti Go, dan
  `\Q...\E` RE2 diterjemahkan ke literal ter-escape
  karena crate regex tidak mendukungnya. Prefilter hanya
  menolak input yang tidak mungkin cocok; hasil match
  tidak berubah.
- Benchmark Go menjadi loop kebenaran (bukan harness
  bench): `prepareMatchers` yang sama (domain 1024,
  full 64, substr 4, regex dotless `^[^.]*$`) atas group
  simple/full/domain/substr/AC/MPH dan index
  linear/MPH, skenario Match/MatchAny succ/fail
  termasuk Dotless dan First-Full/Domain/Substr, plus
  benchmark regex geosite 20 pola x 20 domain yang
  membandingkan engine polos vs prefilter. Fuzz Go
  menjadi korpus seed deterministik: pola/input seed
  yang sama, `sampleMatch` diport di atas HIR dengan
  budget 256 dan RNG terseed hash input, hasil
  prefilter harus sama dengan regex polos. Input Go
  berbyte UTF-8 tidak valid ditulis sebagai U+FFFD,
  yang memang dicocokkan regexp Go terhadap byte itu;
  input Rust `&str` tidak bisa memuat byte mentahnya.
- Verifikasi: tes lokal filter `strmatcher` 43 lulus
  (termasuk interop dengan `--include-ignored`), check
  lib+bins dan fmt berkas berubah bersih, compile tes
  lokal `-j 1`. Interop Go resmi
  (`testing/interop/strmatcher/regex.go`, dibangun
  read-only dari baseline) `regex_matcher_interop_go`
  lulus lokal dan VPS: matriks 16 pola x 20 input lewat
  `strmatcher.Regex.New` cocok semua dengan
  `RegexMatcher`. Suite penuh VPS `-j 1`
  1.521/0/72 (naik 10+1 ignored dari 1.511/0/71).
  Inventaris 1.043 -> 1.046/1.097 (95,4%), 51 kurang
  (go_source 644/651, go_test 235/254, generated 82/83,
  schema 77/77, other 8/32), `--verify-schemas` 77
  skema identik. Ini persen keberadaan berkas, bukan
  parity perilaku.
- Sisa jujur: benchmark berupa loop kebenaran, bukan
  pengukuran performa, jadi klaim kecepatan prefilter
  tidak terukur di sini; fuzz berupa korpus seed
  deterministik, bukan fuzzer berjalan; semantik regex
  di luar prefilter tetap crate regex (mis. `\w`/`\d`
  Unicode, bukan ASCII seperti RE2 Perl; oktal tidak
  didukung), dan `DomainMatcher::Regex` di
  app/router/condition masih regex polos tanpa
  prefilter. Kelompok terbesar berikutnya:
  .github/workflows 5, lalu kelompok 3 (.github
  templates/build/windows, root) dan kelompok 2
  (common/geodata, common/lua, common/task,
  common/utils, proxy/hysteria, testing/coverage,
  transport/internet/grpc/encoding), plus wiring
  manager finalmask dari streamSettings yang masih gap
  lintas kelompok. Saran increment 189:
  transport/internet/grpc/encoding atau common/task
  (nilai runtime), bukan workflows.

### Increment 189 — transport/internet/grpc/encoding (remoteaddr)

- 2 berkas kurang selesai: `remoteaddr.rs`,
  `remoteaddr_test.rs`. Port `remoteAddrFromContext`,
  `parseTrustedXForwardedFor`, dan
  `localAddrFromContext` dari remoteaddr.go: alamat peer
  dioverride hop pertama `X-Forwarded-For` (port 0)
  hanya bila salah satu header marker
  `sockopt.trustedXForwardedFor` hadir di metadata
  masuk (marker boleh `X-Forwarded-For` itu sendiri;
  nilai marker kosong tetap dihitung hadir; hanya nilai
  XFF pertama yang dinilai; kunci metadata dicocokkan
  case-insensitive seperti `metadata.MD.Get` grpc-go).
  Header tak terpercaya di-log persis Go (warning bila
  trusted list kosong, error "potentially forged" bila
  marker tidak hadir) dan alamat peer asli dipertahankan;
  hop pertama berupa domain juga mempertahankan peer;
  tanpa peer alamatnya `0.0.0.0:0`. Input konteks Go
  (`peer.Peer` + metadata masuk) dibawa eksplisit sebagai
  `GrpcPeerContext` karena jalur Rust ini tidak punya
  konteks tonic. `common/net.ParseAddress` diport persis
  sebagai `parse_address_go` (bracket dilepas hanya bila
  membungkus seluruh string, TrimSpace hanya bila byte
  ujung non-alfanumerik, IPv4-mapped menjadi IPv4,
  selain itu domain verbatim) — berbeda dari
  `Address::from_str` yang trim dulu dan akan menerima
  `" [2001:db8::1] "` sebagai IP padahal Go domain.
- Wiring pemakai nyata: `HunkConnection::new` dan
  `MultiConnection::new` menyelesaikan remote/local addr
  dari konteks saat konstruksi seperti
  `NewHunkConn`/`NewMultiHunkConn` Go;
  `GrpcListener` memegang daftar trusted dari
  `SocketOptions.trusted_x_forwarded_for`
  (`bind_with_socket_options`, konstruktor `tun`/
  `tun_multi` seperti `Listener.Tun`/`TunMulti`, accept
  polos menyelesaikan alamat lewat fungsi yang sama).
  `sockopt.trustedXForwardedFor` kini dibangun dari JSON
  (`infra/conf/transport_sockopt`, array string verbatim
  seperti Go) dan dari protobuf
  (`app/proxyman/command/builder`, tidak lagi ditolak
  sebagai field tak ter-wire) ke `SocketOptions`.
- Verifikasi: tes lokal remoteaddr 5 lulus termasuk
  interop (3 kasus `TestRemoteAddrFromContext` Go
  verbatim + matriks tanpa peer/metadata kosong/domain/
  IPv6/mapped/case-insensitive/marker kosong) dan
  sockopt 2 lulus; check lib+bins dan fmt berkas berubah
  bersih, compile tes lokal `-j 1`. Interop Go resmi
  (`testing/interop/grpc/remoteaddr.go`, dibangun
  read-only dari baseline) lulus lokal dan VPS: matriks
  ParseAddress 16 input cocok semua, dan
  `TestRemoteAddrFromContext` baseline sendiri lulus di
  kedua tempat (fungsinya unexported, jadi tidak ada
  driver wire dua arah untuk increment ini). Suite
  penuh VPS `-j 1` 1.525/0/73 (naik 4+1 ignored dari
  1.521/0/72). Inventaris 1.046 -> 1.048/1.097 (95,5%),
  49 kurang (go_source 645/651, go_test 236/254,
  generated 82/83, schema 77/77, other 8/32), 77 skema
  identik. Ini persen keberadaan berkas, bukan parity
  perilaku.
- Sisa jujur: framing HTTP/2 gRPC transport belum aktif
  (`dial.rs` masih membuka TCP biasa, hub accept belum
  membaca metadata h2), jadi trusted XFF baru terbukti
  di level konteks/konstruktor, belum wire gRPC nyata;
  network `grpc` belum ter-wire sebagai carrier dari
  streamSettings konfigurasi; hub websocket/httpupgrade/
  splithttp Rust belum menerapkan trusted list yang sama
  (websocket masih mempercayai XFF tanpa syarat).
  Kelompok terbesar berikutnya: .github/workflows 5,
  lalu kelompok 3 (.github templates/build/windows,
  root) dan kelompok 2 (common/geodata, common/lua,
  common/task, common/utils, proxy/hysteria,
  testing/coverage), plus wiring manager finalmask dari
  streamSettings yang masih gap lintas kelompok. Saran
  increment 190: common/task (nilai runtime), bukan
  workflows.

### Increment 190 — common/task (ParallelForN)

- 2 berkas kurang selesai: `parallel.rs`,
  `parallel_test.rs`. Port `task.ParallelForN` dari
  parallel.go: `n == 0` no-op tanpa memanggil fn
  (negatif Go tidak terwakili `usize`), worker
  `min(max(available_parallelism, 1), n)` sebagai
  padanan `runtime.GOMAXPROCS(0)`, chunk kontigu
  `ceil(n/workers)`, worker yang start-nya melewati `n`
  (overshoot pembulatan chunk) tidak jalan. Semantik
  errgroup dipertahankan persis: error pertama yang
  tercatat menang (sync.Once), worker yang error
  berhenti di indeks itu dan melewati sisa chunk-nya,
  worker lain tidak dibatalkan dan menyelesaikan
  chunk-nya (atau error pertamanya sendiri), pemanggil
  menunggu semua worker selesai seperti
  `errgroup.Wait` — komentar doc Go "other workers may
  still be finishing briefly afterwards" tidak diikuti
  karena errgroup sebenarnya menunggu. Panic di fn
  diteruskan ke pemanggil setelah worker lain selesai,
  padanan panic goroutine yang menjatuhkan proses Go.
  Varian worker eksplisit `parallel_for_n_with_workers`
  (crate-private) memisahkan aritmetika chunk agar bisa
  dites deterministik.
- Wiring pemakai nyata seperti Go: `build_users` vless,
  build users shadowsocks, dan build clients trojan di
  infra/conf kini memproses user paralel ke slot
  terindeks `Mutex<Option<User>>` (pola slice
  teralokasi Go), urutan hasil tetap urutan konfigurasi.
  Konsekuensi semantik yang sama dengan Go: bila
  beberapa user tidak valid, error yang dikembalikan
  adalah yang pertama tercatat secara waktu, bukan
  indeks terkecil seperti collect sekuensial sebelumnya.
  Go juga memakai ParallelForN di vmess, hysteria, dan
  wireguard; builder vmess/hysteria Rust belum punya
  jalur build users yang sama untuk di-wire, wireguard
  pengecualian proyek.
- Verifikasi: tes lokal parallel_for_n 7 lulus termasuk
  interop (3 kasus TestParallelForN Go verbatim: empty,
  10000 indeks tercakup tepat sekali, error boom;
  chunk kontigu + overshoot + clamp worker; error
  menghentikan chunk sendiri saja; slot terindeks) dan
  conf vless/shadowsocks/trojan 16 lulus; check
  lib+bins bersih, fmt berkas berubah bersih, compile
  tes lokal `-j 1`. Interop Go resmi
  (`testing/interop/task/parallel.go`, dibangun
  read-only dari baseline) lulus lokal dan VPS: 9
  skenario GOMAXPROCS ter-pin (empty, cover, probe
  error di batas chunk n=10/workers=4, overshoot
  n=5/workers=4, clamp workers>n, single worker)
  cocok semua baris error + rentang indeks terlihat,
  dan `TestParallelForN` baseline sendiri lulus di
  kedua tempat. Ini bukan wire protocol, jadi buktinya
  kesetaraan skenario, bukan interop dua arah. Suite
  penuh VPS `-j 1` 1.531/0/74 (naik 6+1 ignored dari
  1.525/0/73). Inventaris 1.048 -> 1.050/1.097 (95,7%),
  47 kurang (go_source 646/651, go_test 237/254,
  generated 82/83, schema 77/77, other 8/32), 77 skema
  identik. Ini persen keberadaan berkas, bukan parity
  perilaku.
- Sisa jujur: worker adalah thread OS, bukan goroutine
  — biaya spawn per panggilan lebih tinggi dari Go
  untuk n kecil (tetap di-spawn seperti Go, termasuk
  n=1); `available_parallelism` membaca afinitas CPU
  proses, GOMAXPROCS Go bisa diubah runtime/env
  sehingga jumlah worker bisa berbeda dari Go pada
  mesin yang sama (hasil dan batas chunk per worker
  tetap setara untuk jumlah worker yang sama).
  Kelompok terbesar berikutnya: .github/workflows 5,
  lalu kelompok 3 (.github templates/build/windows,
  root) dan kelompok 2 (common/geodata, common/lua,
  common/utils, proxy/hysteria, testing/coverage),
  plus wiring manager finalmask dari streamSettings
  yang masih gap lintas kelompok. Saran increment 191:
  common/utils (unixsocket + weak_cache, nilai
  runtime), bukan workflows.

### Increment 191 — common/utils (unixsocket + weak_cache)

- 2 berkas kurang selesai: `unixsocket.rs`, `weak_cache.rs`.
  `resolve_socket_path` memport `ResolveSocketPath` Go: path
  filesystem dan `@` tunggal apa adanya, `@@` di Linux/Android
  dilucuti jadi `@` dan di-pad NUL sampai 108 byte
  (`syscall.RawSockaddrUnix{}.Path`, nama lebih panjang
  terpotong seperti `copy` Go), platform lain apa adanya.
  `split_http_unix_url` memport `SplitHTTPUnixURL`: target
  bukan absolut dan bukan `@` dikembalikan utuh tanpa socket,
  pemisah `:/` pertama membelah socket path dari HTTP path
  (`http://localhost` + sisa), tanpa pemisah path-nya `/`;
  `filepath.IsAbs` mengikuti platform (`\` bukan absolut di
  Unix). `WeakCacheMap` memport `weak_cache.go` di atas
  `Arc`/`Weak`: `load` hanya mengembalikan nilai yang masih
  hidup di pemilik lain, `store` tidak memperpanjang umur
  nilai dan penggantian entri tidak terhapus kematian nilai
  lama, `range` snapshot di bawah lock lalu iterasi tanpa
  lock melewati nilai mati dan berhenti saat callback
  `false`. Go menghapus entri mati lewat
  `runtime.AddCleanup`; Rust tidak punya callback drop
  `Arc`, jadi entri mati dibersihkan malas saat `load`
  menemukan kuncinya mati atau entri ditimpa — kontrak
  teramati sama, entri mati bisa menempati map lebih lama.
- Wiring pemakai nyata seperti Go: webhook router
  `parse_url`/`resolve_socket_path` kini delegasi ke
  `common::utils::unixsocket` (sebelumnya `@@` hanya
  dilucuti tanpa padding dan `\` dianggap absolut di Unix);
  `SystemListener::bind_unix` menyelesaikan path lewat
  fungsi yang sama sehingga listener `@@` benar-benar
  ter-bind ke nama abstrak ter-pad seperti listener Go
  (sebelumnya nama abstrak ikut memuat `@` kedua).
  Confloader external ditulis ulang mengikuti
  `external.go`: `FetchHTTPContent` nyata (GET HTTP/HTTPS
  atau HTTP di atas Unix socket filesystem/abstrak/`@@`,
  timeout klien 30 detik, redirect diikuti maks 10, hanya
  status 200 diterima, teks galat `invalid URL` /
  `failed to dial to` / `unexpected HTTP status code`
  persis Go) menggantikan stub error lama,
  `isRemoteSource` (http(s), `@`, `/abs:/api`, atau path
  absolut yang benar-benar socket) dan
  `httpUnixToCanonical` untuk bentuk deprecated
  `http+unix://` beserta warning deprecation-nya.
  Factory domain/IP geodata dan kedua registry kini
  memakai `WeakCacheMap` seperti Go (registry ber-kunci
  UUID), menggantikan `HashMap`/`Vec` weak manual dengan
  retain berkala.
- Verifikasi: tes lokal terarah 32 lulus termasuk interop
  (matriks resolve/split, weak cache load/store/replace/
  range/reentrancy, webhook, external canonical/remote/
  fetch unix+TCP, geodata matcher/registry) dan fetch
  abstrak `@`/`@@` lawan listener `bind_unix` Rust lulus;
  check lib+bins bersih, fmt berkas berubah bersih,
  compile tes lokal `-j 1`. Interop Go resmi
  (`testing/interop/utils/unixsocket.go`, dibangun
  read-only dari baseline) lulus lokal dan VPS: matriks
  16 input ResolveSocketPath + SplitHTTPUnixURL cocok
  semua termasuk padding `@@`, dan pemeriksaan
  WeakCacheMap driver (store/load identitas, replacement,
  range) lulus; filter VPS unixsocket/weak_cache/webhook/
  external 18 lulus. Ini bukan wire protocol dua arah —
  buktinya kesetaraan matriks + fetch nyata dua bentuk
  abstrak. Suite penuh VPS `-j 1` 1.541/0/75 (naik 10+1
  ignored dari 1.531/0/74). Inventaris 1.050 ->
  1.052/1.097 (95,9%), 45 kurang (go_source 648/651,
  go_test 237/254, generated 82/83, schema 77/77, other
  8/32), 77 skema identik. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: entri mati WeakCacheMap dibersihkan malas,
  bukan saat nilai mati seperti cleanup Go; fetch
  confloader adalah HTTP/1.1 manual (Go memakai
  http.Client dengan HTTP/2 dan dekompresi gzip otomatis;
  di sini `Accept-Encoding: identity`, redirect relatif
  sederhana, tanpa proxy env), dan `readConfigFile`
  Go (cek ekstensi config saat command run) belum diport;
  webhook notifier Rust sendiri belum benar-benar
  mem-POST (hanya parse/resolve yang ter-wire).
  Kelompok terbesar berikutnya: .github/workflows 5,
  lalu kelompok 3 (.github templates/build/windows,
  root) dan kelompok 2 (common/geodata, common/lua,
  proxy/hysteria, testing/coverage), plus wiring manager
  finalmask dari streamSettings yang masih gap lintas
  kelompok. Saran increment 192: proxy/hysteria atau
  common/lua (nilai runtime), bukan workflows.

### Increment 192 — proxy/hysteria (client_test + protocol_test)

- 2 berkas kurang selesai: `client_test.rs`, `protocol_test.rs`,
  dan stub palsu di belakangnya diganti implementasi nyata.
  Protocol: TCP request/response persis Go (padding acak
  alfanumerik 64..512 / 128..1024, batas alamat 2048, pesan
  2048, padding 4096, teks galat `invalid address length` /
  `invalid padding length` / `invalid message length`),
  UDPMessage serialize/parse (Serialize tidak menulis session
  ID seperti Go; transport yang menstempelnya), FragUDPMessage
  (header size varint, hasil kosong bila header tidak muat)
  dan Defragger (satu packet ID, state tidak dibersihkan
  setelah lengkap, metadata fragmen penutup dipertahankan).
  Account: MemoryAccount + Validator persis Go (auth UUID
  dicocokkan per ID dengan byte 6..8 dinolkan, VR dari byte
  tersebut, salinan user bila VR berbeda, tanpa fallback
  exact-auth untuk UUID tak dikenal).
- Transport internet/hysteria ditulis ulang: dialer QUIC
  (window stream 8 MiB, conn 20 MiB, idle 30 detik, datagram
  aktif), auth HTTP/3 manual di atas quinn (POST
  https://hysteria/auth, status 233, header Hysteria-Auth /
  Hysteria-UDP / Hysteria-CC-RX / Hysteria-Padding 256..2048)
  dengan QPACK stateless dari vendor h3 (feature
  i-implement-a-third-party-backend diaktifkan di Cargo.toml;
  SETTINGS mengiklankan kapasitas QPACK 0 sehingga peer tidak
  memakai dynamic table), stream TCP raw berawalan frame type
  0x401 seperti StreamDispatcher Go, sesi UDP
  (udpSessionManager: ID mulai 1, channel 1024, cleanup idle
  udpIdleTimeout, feed membuat sesi + addConn sekali).
  Hub: listener QUIC, auth validator/config-auth persis Go
  (validator kosong + config auth tetap bisa, UDP hanya bila
  validator ada), masquerade 404/string/file, dispatch stream
  0x401 hanya setelah auth. Config proto transport/proxy/
  account kini prost dengan tag Go.
- Proxy client/server + wiring konfigurasi: outbound
  `hysteria` wajib network hysteria + security tls +
  hysteriaSettings (auth dari sana), settings version 2
  address/port, satu koneksi terautentikasi di-cache dan
  di-redial bila tertutup, TCP request/response dan UDP
  writer/reader (fragmentasi saat melebihi max datagram,
  packet ID acak, cache alamat/destinasi dengan salinan
  keluar) persis skenario client_test Go. Inbound `hysteria`
  baru: settings version 2 users/clients (clients menimpa
  users, ParallelForN ke slot terindeks), validator +
  UserManager, hook listener-owning `hysteria_server()`
  sejajar masque (trait, listener, worker, builder, conf
  tanpa stream wrap), dispatch TCP dan UDP (paket pertama
  dibaca untuk destinasi lalu di-replay), user/email/level/
  VLESS-route masuk session.
- Verifikasi: tes lokal terarah hysteria 16 lulus (4 skenario
  client_test Go, 2 protocol_test Go, validator UUID/VR,
  conf build version/clients-override, transport padding/
  QPACK auth header, congestion/udphop lama), check lib+bins
  bersih, fmt berkas berubah bersih, compile tes lokal
  `-j 1`. Interop wire dua arah di VPS lawan Go resmi
  26.11.9 (binary baseline dibangun read-only): rust-server/
  go-client dan go-server/rust-client TCP 7.000 byte + UDP +
  UDP besar 2.000 byte (fragmentasi datagram) semua lulus,
  rust/rust dan go/go sebagai kontrol juga lulus, auth salah
  ditolak. Suite penuh VPS `-j 1` 1.547/0/75 (naik 6 dari 1.541/0/75).
  Inventaris 1.052 -> 1.054/1.097 (96,1%), 43 kurang
  (go_source 648/651, go_test 239/254, generated 82/83,
  schema 77/77, other 8/32), 77 skema identik. Ini persen
  keberadaan berkas, bukan parity perilaku.
- Sisa jujur: congestion reno/bbr/brutal dan quicParams
  selain BrutalDown (header CC-RX) belum diterapkan ke quinn
  (cubic); ChromeParrot/fingerprint, finalmask packet conn,
  sockopt, dan path MTU discovery Go belum diport di jalur
  ini. Masquerade proxy belum dilayani (502; http/https/unix
  reverse proxy Go belum), masquerade file tanpa content-type/
  directory listing Go. Auth HTTP/3 manual hanya header
  (body request dibuang; masquerade yang butuh body tidak
  setara), QPACK dynamic table ditolak lewat kapasitas 0.
  Client manager Go (cache per destinasi+streamSettings,
  ticker cleanup 1 detik) disederhanakan jadi satu koneksi
  per outbound dengan redial saat tertutup. UDPWriter
  memfragmentasi berdasarkan max_datagram_size sebelum kirim,
  bukan bereaksi ke DatagramTooLargeError seperti Go (hasil
  wire sama). Kelompok terbesar berikutnya:
  .github/workflows 5, lalu kelompok 3 (.github
  templates/build/windows, root) dan kelompok 2
  (common/geodata, common/lua, testing/coverage), plus
  wiring manager finalmask dari streamSettings yang masih
  gap lintas kelompok. Saran increment 193: common/lua
  (nilai runtime), bukan workflows.

### Increment 193 — common/lua (lua + geodata_security_watchdog_test)

- 2 berkas kurang selesai: `lua.rs`,
  `geodata_security_watchdog_test.rs`. `lua.go` Go hanya
  doc paket ("shared GopherLua programs, state management,
  and value conversion and validation helpers"); padanan
  Rust memuat doc yang sama plus pintu parse chunk teks
  bersama `parse(source, name)` yang mengembalikan bytecode
  hasil dump dan `SyntaxError` (baris yang dilaporkan
  parser + pesan verbatim). `Program::compile` kini
  memakainya menggantikan compile inline, jadi semua
  skrip (DNS, routing, noise, custom) melewati satu pintu
  parse seperti watchdog Go mencapai
  `gopher-lua/parse.Parse` langsung. Privileged Lua tetap
  nonaktif seperti upstream (increment 166): `Program`
  tetap selalu sandboxed, tidak ada aktivasi baru.
- Watchdog memport `TestGeodataLuaGuard`: sumber
  `"\x12\x01\x00function HandleRoute() end"` (header guard
  `luaGuardHeader` app/geodata di depan skrip) ditolak
  parser pada baris 1 dengan byte guard itu sendiri
  (`unexpected symbol near 'char(18)'`), dan kontrol skrip
  sama tanpa guard ter-parse, jadi header-lah yang
  ditolak. Ini menjaga aset geodata hasil download tidak
  pernah bisa dimuat sebagai skrip.
- Verifikasi: tes lokal filter lua 39 lulus termasuk
  interop (watchdog, pool, program, privileged sign,
  noise lua), check lib+bins bersih, fmt berkas berubah
  bersih, compile tes lokal `-j 1`. Interop Go resmi
  (driver `testing/interop/lua_guard/guard.go` dibangun
  read-only dari baseline) lulus lokal dan VPS: Go
  melaporkan posisi error 1 1 persis watchdog baseline,
  Rust menolak di baris yang sama; tes Go baseline
  `TestGeodataLuaGuard` lulus di kedua tempat, baseline
  bersih 0 perubahan. Suite penuh VPS `-j 1`
  1.548/0/76 (naik 1+1 ignored dari 1.547/0/75).
  Inventaris 1.054 -> 1.056/1.097 (96,3%), 41 kurang
  (go_source 649/651, go_test 240/254, generated 82/83,
  schema 77/77, other 8/32), 77 skema identik. Ini persen
  keberadaan berkas, bukan parity perilaku.
- Sisa jujur: parser Lua tertanam (mlua) melaporkan baris
  tetapi tidak kolom seperti `parse.Error` gopher-lua,
  jadi kolom 1 Go dibuktikan lewat driver interop dan
  byte yang dinamai pesan Rust, bukan field posisi Rust.
  Ekstraksi baris dari pesan parser bersifat best-effort
  untuk nama chunk tak biasa. Kelompok terbesar
  berikutnya: .github/workflows 5, lalu kelompok 3
  (.github/ISSUE_TEMPLATE, .github/build/windows, root)
  dan kelompok 2 (common/geodata, testing/coverage),
  plus wiring manager finalmask dari streamSettings yang
  masih gap lintas kelompok. Saran increment 194:
  common/geodata (geodat.pb + rule_parser_test, nilai
  runtime di jalur geodata), bukan workflows.

### Increment 194 — common/geodata (geodat.pb + rule_parser_test)

- 2 berkas kurang selesai: `geodat.pb.rs`,
  `rule_parser_test.rs`. Definisi pesan `geodat.proto`
  dipindah dari salinan generated `core/wire/` ke
  package-nya sendiri seperti `geodat.pb.go` Go;
  `core::wire::common::geodata` me-re-export tipe yang
  sama sehingga pesan config generated (router, dns,
  proxyman, freedom) dan semua pemakai lama tidak
  berubah, dan salinan lama dihapus di kedua sisi.
  `common::geodata` juga me-re-export tipe pb di level
  package seperti Go.
- `rule_parser.rs` ditulis ulang mengikuti
  `rule_parser.go`: `cut_reverse_prefix`,
  `parse_geoip_rule`, `parse_custom_ip_rule`,
  `parse_cidr` lewat `common::net::parse_address`
  (padanan `net.ParseAddress`, termasuk bracket IPv6
  dan IPv4-mapped menjadi 4 byte), `parse_domain_rule`
  singular baru (dipakai jalur hosts DNS seperti
  `ParseDomainRule(rule, Domain_Full)` Go),
  `parse_domain_rules_with_default`, konstanta
  `DEFAULT_GEOIP_DAT`/`DEFAULT_GEOSITE_DAT`. Rantai
  galat persis Go termasuk prefix package di tiap level
  dan teks `strconv.ParseUint` (prefix `+24` ditolak,
  overflow `value out of range`); keanehan upstream
  bahwa galat `ParseDomainRule` menamai rule hasil
  rewrite `ext:geosite.dat:...` dipertahankan.
  `geodat_loader` membungkus galat seperti Go:
  `failed to open`, `failed to check code` (checkFile),
  `failed to load code`, `error unmarshal IP/Site`.
- Verifikasi: tes lokal rule_parser 5 lulus (3 skenario
  Go dengan aset temp RU/CN/IR + CN/GEOLOCATION-!CN
  ditulis lewat geodat.pb, matriks galat/bentuk custom,
  round-trip pb termasuk oneof Attribute), filter
  geodata lokal 53 lulus, conf router 4 + dns 6 lulus,
  check lib+bins bersih, fmt berkas berubah bersih,
  compile tes lokal `-j 1`. Interop Go resmi (driver
  `testing/interop/rule_parser/rule_parser.go` dibangun
  read-only dari baseline, aset ditulis driver sendiri)
  lulus lokal dan VPS: 30 baris matriks IP/domain —
  bentuk parse dan rantai galat — identik baris per
  baris. Suite penuh VPS `-j 1` 1.553/0/77 (naik 5+1
  ignored dari 1.548/0/76). Inventaris 1.056 ->
  1.058/1.097 (96,4%), 39 kurang (go_source 649/651,
  go_test 241/254, generated 83/83, schema 77/77, other
  8/32), 77 skema identik. Ini persen keberadaan berkas,
  bukan parity perilaku.
- Sisa jujur: teks galat OS di dasar `failed to open`
  adalah teks Rust (`No such file or directory (os
  error 2)`), bukan teks Go (`open <path>: no such file
  or directory`); struktur rantai dan prefix-nya sama.
  Aset `resources/` untuk tes Go asli diisi CI upstream
  dan tidak ada di baseline, jadi tes Rust memakai
  fixture temp dengan kode yang sama, bukan berkas
  geoip.dat/geosite.dat produksi. Kelompok terbesar
  berikutnya: .github/workflows 5, .github/build 4,
  .github/ISSUE_TEMPLATE 3, lalu kelompok 2
  (.github/docker, testing/coverage) dan sisa tunggal
  runtime (proxy/drop, transport salamander/gecko,
  app/metrics/observatory test, masque cert_test,
  hysteria congestion test), plus wiring manager
  finalmask dari streamSettings yang masih gap lintas
  kelompok. Saran increment 195: proxy/drop +
  salamander/gecko (2 go_source terakhir, nilai
  runtime), bukan workflows.

### Increment 195 — proxy/drop + salamander/gecko (2 go_source terakhir)

- `proxy/drop.rs` memport `DropUDP` Go: drain reader ke
  `buf.Discard` dengan `CancelAfterInactivity`
  30+rand(60) detik dan update aktivitas per chunk;
  cancel parent/timer menginterupsi copy. Karena model
  outbound Rust menyerahkan conn ke pemanggil (bukan
  memiliki link reader), perilaku yang sama diekspos
  sebagai `DropPacketConn`/`DropStream`: kirim/tulis
  ditelan dan memperbarui aktivitas, terima/baca baru
  closed/EOF sesudah timer tidak aktif. Wiring nyata:
  penolakan UDP/443 XUDP (`xudpProxyUDP443`
  reject/kosong, Go multiplex `Client.Dispatch`) dan
  flow Vision (Go outbound `process`) kini
  mengembalikan drop conn/stream di `connect` dan
  `connect_packet`, bukan galat seketika, dengan log
  teks galat Go (`XUDP rejected UDP/443 traffic` /
  `XTLS rejected UDP/443 traffic`).
- `transport/internet/finalmask/salamander/gecko.rs`
  memport codec frame Go (marker 0x80, msgID,
  chunkIdx:4|totalChunks:4, padLen big-endian, padding
  acak; total di luar 2..8 atau idx>=total invalid,
  buffer/padding kurang truncated, teks galat persis).
  `conn.rs` mengikuti `conn.go`: salamander polos
  header conn in-place (`Size()` 8, manager memiliki
  socket), gecko packet conn nyata — fragmentasi
  long-header QUIC (chunk acak 2..8, msgID naik mulai
  1, padding acak agar wire dalam rentang
  min/max packetSize, default 512/1200, validasi
  `gecko: invalid min/max packet size`), passthrough
  short-header, baca melewati paket < salt, frame
  rusak dibuang, reassembly per (addr,msgID) dengan
  cap 4096 global + 8 per sumber, evict deadline
  tertua, GC TTL 8 detik tiap 4 detik, duplikat dan
  total tidak konsisten dibuang. Kunci salamander
  diperbaiki: Go `blake2b.Sum256(psk||salt)` tanpa
  kunci (sebelumnya Rust memakai keyed BLAKE2b,
  terbukti beda vektor dan tidak akan interop);
  `ErrPSKTooShort` persis Go. `config.pb.rs` prost
  `Config`+`GeckoConfig` (tag .proto), `config.rs`
  wrap client/server seperti Go, dan `BuiltMask`
  infra/conf memegang tipe transport langsung
  (packetSize>0 membangun Gecko, selain itu Salamander,
  validasi build persis Go).
- Verifikasi: tes lokal salamander 11 lulus +1 ignored
  (vektor kunci independen, header in-place, matriks
  frame, byte proto, validasi/default config,
  fragmentasi+reassembly acak urutan/duplikat/rusak,
  cap per sumber + total tidak konsisten), drop +
  wiring udp443 6 lulus (timer paused-time, cancel
  parent, packet/stream swallow), filter finalmask
  lokal 140 lulus, check lib+bins bersih, fmt berkas
  berubah bersih, compile tes lokal `-j 1`. Interop Go
  resmi (driver `testing/interop/finalmask/gecko.go`
  dibangun read-only dari baseline) lulus di VPS dua
  arah: Rust gecko client <-> Go gecko server dan
  sebaliknya (long-header 1200 byte terfragmentasi +
  short-header echo), Rust salamander header conn <->
  Go dan sebaliknya. Suite penuh VPS `-j 1`
  1.566/0/78 (naik 13+1 ignored dari 1.553/0/77).
  Inventaris 1.058 -> 1.060/1.097 (96,6%), 37 kurang
  (go_source 651/651 tuntas, go_test 241/254,
  generated 83/83, schema 77/77, other 8/32), 77
  skema identik. Ini persen keberadaan berkas, bukan
  parity perilaku.
- Sisa jujur: wiring manager finalmask dari
  streamSettings masih gap lintas kelompok, jadi
  salamander/gecko (seperti realm/custom/xdns/noise/
  filter/proxy-protocol/udphop) belum dikonsumsi
  end-to-end dari konfigurasi; urutan mask di manager
  belum terbukti. Drop conn Rust tidak mengembalikan
  galat penolakan ke pemanggil sesudah drain selesai
  seperti Go (galat hanya di-log saat drain mulai),
  dan `Close` gecko menutup sink trait; untuk
  `UdpSocket` bersama, penutupan hanya membatalkan
  operasi conn ini, bukan socket-nya. Kelompok
  terbesar berikutnya: .github/workflows 5,
  .github/build 4, .github/ISSUE_TEMPLATE 3, lalu
  kelompok 2 (.github/docker, testing/coverage) dan
  sisa tunggal go_test runtime (app/metrics,
  app/observatory, masque cert_test, hysteria
  congestion/hysteria_test, main/run_test).
  Saran increment 196: wiring manager finalmask dari
  streamSettings (gap lintas kelompok bernilai runtime
  tertinggi; mengonsumsi semua mask yang sudah
  terbukti), bukan workflows.

### Increment 196 — wiring manager finalmask dari streamSettings

- Manager nyata di `transport/internet/finalmask/finalmask.rs`
  mengikuti `finalmask.go` Go: daftar mask dibalik
  (terakhir dikonfigurasi = paling dalam di wire),
  `dial_tcp` membungkus berurutan dari dalam (filter
  identitas di client, proxy-protocol menulis header
  dengan source sesi, fragment, header-custom),
  `wrap_conn_server` membungkus dari dalam dengan
  filter menolak sumber terblokir sebelum mask luar
  berjalan (segmentasi `Listen` Go dilipat per koneksi;
  filter menilai IP socket, bukan sumber header PROXY
  yang lazy), `dial_udp`/`listen_packet` dengan cek
  `incorrect index: %d %T` untuk mask HandleDial
  (udphop) yang bukan paling dalam, header conn
  (mkcp-legacy original/aes128gcm/header, salamander)
  digrupkan menjadi `headerManagerConn` Go persis:
  buffer 4096, headroom jumlah Size, tulis oversize
  dibuang `Ok(0)`, baca pendek/invalid dibuang dan
  loop, tulis header terbalik, baca berurutan dengan
  slicing. Realm/xdns-server harus paling dalam di
  Rust (runtime-nya butuh `Arc<UdpSocket>` nyata, Go
  menerima PacketConn apa pun); xdns client mengabaikan
  conn bawah seperti Go. Sudoku/XICMP/XMC tetap
  Unsupported, dicek sebelum validasi layer lain.
- Konsumsi JSON: `build_finalmask_manager` di
  infra/conf mengubah layer `streamSettings.finalmask`
  menjadi manager; dipakai outbound freedom, vless,
  trojan, shadowsocks, vmess, socks, http (di bawah
  TLS/upgrade seperti dialer Go) dan inbound lewat
  `StreamInboundHandler` (TCP di bawah TLS/reality/ws/
  httpupgrade/xhttp; UDP lewat `listen_packet` di
  listener dengan socket balas `DatagramSocket`).
  Fragment dari finalmask tidak lagi diterapkan dua
  kali (jalur `parse_fragment_config` lama dihapus;
  `settings.fragment` freedom yang deprecated tetap).
- Konsumsi prost: `StreamConfig.tcpmasks/udpmasks`
  TypedMessage di-decode langsung ke config prost
  tiap mask (filter, proxyprotocol, fragment,
  header-custom TCP/UDP/standalone, noise, salamander,
  gecko, udphop, mkcp original/aes128gcm/header,
  realm, xdns) di builder proxyman command untuk
  inbound dan outbound trojan/shadowsocks/http/socks/
  freedom; SSH menolak finalmask Unsupported.
  `fragment/config.pb.rs` dan
  `mkcp/aes128gcm/config.pb.rs` kini prost dengan tag
  .proto Go.
- Dua bug nyata ditemukan dan diperbaiki: (1)
  `FragmentConn` mengantre chunk ber-delay dan hanya
  menguras saat tulis/flush berikutnya, sehingga relay
  yang menunggu echo deadlock untuk payload besar;
  `poll_read` kini ikut menguras antrean. (2)
  `headerManagerConn` memberi ruang tag 16 byte ke
  setiap header conn dan header non-aes mengembalikan
  panjang termasuk ruang itu, sehingga tiap header
  menambah 16 byte sampah di wire (+32 untuk dua
  header); trait header kini menerima batas payload
  eksplisit.
- Verifikasi: tes manager baru 5 (urutan TCP dua arah
  + bukti urutan wire, filter menolak, grup header UDP
  salamander+mkcp-legacy termasuk drop oversize,
  udphop incorrect index); lokal filter finalmask
  144 lulus + 1 gagal EPERM UDP sandbox (grup header,
  lulus di VPS), check lib+bins bersih, fmt berkas
  berubah bersih, compile tes lokal `-j 1`. Interop
  konfigurasi JSON nyata di VPS lawan Go 26.11.9
  (`testing/interop/finalmask/manager_config.py`,
  socks -> freedom finalmask -> dokodemo finalmask ->
  echo) lulus 8/8 dua arah: TCP [proxy-protocol,
  header-custom], TCP [fragment], UDP [salamander,
  mkcp-legacy], UDP [header-custom, salamander].
  Suite penuh VPS `-j 1` 1.571/0/78 (naik 5 dari
  1.566/0/78). Inventaris struktur tetap
  1.060/1.097 (96,6%), 37 kurang (go_source 651/651,
  go_test 241/254, generated 83/83, schema 77/77,
  other 8/32), 77 skema identik. Ini persen
  keberadaan berkas, bukan parity perilaku.
- Sisa jujur: transport QUIC (kcp/hysteria/masque/
  xhttp-QUIC) dan grpc belum mengonsumsi finalmask
  packet conn dari streamSettings (endpoint quinn di
  atas socket kustom belum diport); realm/xdns-server
  hanya bisa paling dalam; filter TCP menilai IP
  socket bukan sumber header PROXY; urutan
  [header-custom, proxy-protocol] macet juga di
  Go-client -> Go-server upstream (wire Rust identik
  byte-per-byte, Rust-Rust justru jalan), jadi bukan
  regresi Rust; noise tidak dipakai di interop socks
  karena paket noise memang tidak bisa dibedakan
  penerima (passthrough di Go dan Rust). Kelompok
  terbesar berikutnya: .github/workflows 5,
  .github/build 4, .github/ISSUE_TEMPLATE 3, lalu
  kelompok 2 (.github/docker, testing/coverage) dan
  sisa tunggal go_test runtime. Saran increment 197:
  sisa go_test runtime tunggal bernilai runtime
  tertinggi (hysteria congestion / masque cert_test /
  app/observatory), bukan workflows.

### Increment 197 — runtime app/metrics

- Top-level JSON `metrics` dikonsumsi end-to-end:
  field di infra/conf Config, build ke Config prost
  app/metrics (tag 1/listen 2), BuiltConfig membawa
  config-nya, tag metrics ikut daftar tag router/
  balancer, Instance membangun MetricsHandler dengan
  stats manager + observatory efektif + outbound
  manager, Start sesudah outbound manager dan sebelum
  inbound, Close melepas listener dan outbound.
- MetricsHandler ditulis ulang mengikuti metrics.go
  Go: Start bind TCP langsung bila listen terisi lalu
  mendaftarkan outbound tag (remove-then-add, gagal
  add menutup server), tag kosong + listen = tanpa
  outbound, keduanya kosong = galat persis Go
  `metrics must have a tag or listen address`; Close
  idempoten. HTTP manual di atas stream TCP maupun
  outbound duplex: `/debug/vars` JSON terurut
  (cmdline, memstats, observatory, stats) dengan
  stats bersarang type>>>tag>>>traffic>>>direction
  dan seed inbound/outbound/user, observatory null
  tanpa fitur atau map status dengan nama field proto
  json + omitempty; `/debug/pprof/` index, cmdline,
  symbol (`num_symbols: 1`), goroutine, profile/trace
  dan profil runtime lain, profil tak dikenal 404
  `Unknown profile`, path lain 404 Go, redirect
  `/debug/pprof` -> `/debug/pprof/`. Formatter
  Prometheus karangan lama dihapus (Go tidak punya).
- Koreksi temuan pemetaan awal: build() infra/conf
  yang mengisi tag "Metrics" saat JSON listen-only
  ternyata persis Go infra/conf/metrics.go
  (kompatibilitas), jadi dipertahankan dan
  didokumentasikan; perilaku listen-only tanpa
  outbound berlaku untuk Config proto yang dibangun
  langsung, seperti metrics_test.go Go.
- OutboundListener accept kini bangun saat Close
  (Notify) dan menguras antrean, seperti done channel
  Go; DefaultOutboundManager mendapat
  remove_handler_sync untuk jalur Close sinkron.
- Verifikasi: metrics_test.rs baru 7 tes (3 skenario
  Go: restart satu proses, multi-instance,
  listen-only tanpa outbound; plus JSON listen-only
  default tag, bentuk vars + jalur outbound, permukaan
  pprof + galat, lifecycle listener); lokal filter
  metrics 12 lulus, check lib+bins bersih, fmt berkas
  berubah bersih, compile tes lokal `-j 1`. Interop
  JSON nyata lokal dan VPS lawan Go 26.11.9
  (`testing/interop/metrics/metrics_config.py`) lulus
  4/4: listen (stats/policy/observatory, trafik socks
  dulu, counter inbound > 0) dan tag (dokodemo ->
  routing -> metrics_out) di kedua biner. Suite penuh
  VPS `-j 1` 1.575/0/78 (naik 4 dari 1.571/0/78).
  Inventaris 1.060 -> 1.061/1.097 (96,7%), 36 kurang
  (go_source 651/651, go_test 242/254, generated
  83/83, schema 77/77, other 8/32), 77 skema identik.
  Ini persen keberadaan berkas, bukan parity perilaku.
- Sisa jujur: profil pprof Go (goroutine stack, heap,
  CPU profile, trace) tidak punya padanan persis di
  Rust; endpoint menjaga path/status/content-type dan
  header `goroutine profile: total N` (N = task tokio
  hidup), tetapi body bukan payload pprof Go dan
  dinyatakan apa adanya di body. memstats hanya Sys
  dari RSS /proc, counter heap Go nol. HTTP server
  manual: satu request per koneksi, tanpa keep-alive/
  pipelining seperti net/http Go. Kelompok terbesar
  berikutnya: .github/workflows 5, .github/build 4,
  .github/ISSUE_TEMPLATE 3, lalu kelompok 2
  (.github/docker, testing/coverage) dan sisa tunggal
  go_test runtime (app/observatory, masque cert_test,
  hysteria congestion/hysteria_test, main/run_test,
  benchmark lua). Saran increment 198: sisa go_test
  runtime tunggal berikutnya (app/observatory
  observer_test atau hysteria congestion), bukan
  workflows.

### Increment 198 — hysteria congestion + quicParams runtime

- Tiga berkas go_test terakhir kelompok hysteria
  ditutup: `congestion/bbr/bbr_sender_test.rs` (4 tes
  Go: rescale SetMaxDatagramSize, clamp window, tabel
  profil, ParseProfile), `congestion/brutal/brutal_test.rs`
  (TestBrutalLossCompensation), dan
  `hysteria_test.rs` (TestDatagram: datagram oversized
  ditolak TooLarge; ukuran persis Go 1197/1243
  ChromeParrot tidak bisa direproduksi quinn, jadi
  rentang MTU quinn yang diasertakan; ignored di
  sandbox UDP, lulus di VPS).
- Stub congestion lama (~348 baris) diganti port Go
  nyata: BBR sender penuh (sampler delivery-rate +
  max-ack-height tracker, windowed filter Nichols,
  ring buffer, packet-number queue, pacer Go
  bytes/s, profil standard/conservative/aggressive
  persis tabel Go, mode Startup/Drain/ProbeBw/ProbeRtt,
  recovery, gain cycle) dan Brutal (slot ack/loss
  5 detik, min 50 sampel, floor ack-rate 0,8,
  debug HYSTERIA_BRUTAL_DEBUG). Konstanta internal
  quic-go yang tidak ada di baseline (InitialPacketSize
  1252, MinPacingDelay 200us, MaxCongestionWindowPackets
  10000, MaxPacketBufferSize 1500) dipakai dari
  pengetahuan quic-go, bukan terverifikasi baseline.
- Seleksi congestion persis Go sesudah auth:
  client reno = biarkan sender default (cubic quinn,
  sama seperti quic-go), bbr = profil, ""/brutal =
  BBR bila BrutalUp 0 selain itu Brutal
  min(BrutalUp, CC-RX server), force-brutal =
  Brutal(BrutalUp); server cermin dengan CC-RX client
  dan cap BrutalUp server. Congestion tak dikenal
  menjadi galat awal (Go panic). Karena quinn
  menetapkan factory sebelum connect dan tidak punya
  API swap, tiap koneksi memakai CongestionHandle
  dinamis (mulai cubic, di-swap sesudah auth; server
  per-koneksi via Incoming::accept_with).
- Vendor patch baru `vendor/quinn-proto` 0.11.19
  (checksum arsip crates.io tercatat di
  XRAY-PATCH.md, diff rekonstruksi 3 berkas): pacer
  quinn menghormati `ControllerMetrics::pacing_rate`
  bila terisi (refill token pada rate itu, burst
  capacity rate x 2ms di-clamp [10,256]xMTU); cubic/
  NewReno (pacing_rate None) tidak berubah. Tanpa ini
  rate Brutal rendah di RTT rendah tidak bisa
  ditegakkan lewat window saja (floor window satu
  datagram bahkan deadlock terhadap cek kirim quinn
  `in_flight + segment >= window`; floor window
  Brutal kini dua datagram, rate ditegakkan pacing).
- quicParams dikonsumsi runtime (sebelumnya hanya
  brutalDown untuk header CC-RX): init stream/conn
  receive window (default Go 8 MiB / 20 MiB), max idle
  timeout (default 30 dtk), keep-alive client, max
  incoming streams server (default 1024), disable
  path MTU discovery (+ aturan OS Go), disableGSO.
  Wiring infra/conf membawa QuicParamsBuilt penuh ke
  DialSettings/ListenSettings; config.pb QuicParams
  dilengkapi field proto yang kurang.
- Matrix contoh konfigurasi baru
  `examples/config-matrix/`: 38 pasangan
  client+server (76 JSON) protokol x transport x
  security utama + congestion hysteria + finalmask
  representatif, indeks README memetakan kombinasi
  dan menandai yang belum didukung (Sudoku/XICMP/XMC
  Unsupported, finalmask di QUIC/grpc belum
  dikonsumsi, udphop client-only, xdns/realm/tun
  butuh infrastruktur). Semua 76 berkas lulus
  `xray test -c`.
- Verifikasi: lokal filter hysteria 25 lulus/1
  ignored, check lib+bins bersih, fmt berkas berubah
  bersih, compile tes lokal `-j 1`. Interop JSON
  nyata di VPS lawan Go resmi 26.11.9
  (`testing/interop/hysteria/congestion_config.py`)
  lulus 10/10: rust-client/go-server dan
  go-client/rust-server x bbr-standard,
  bbr-aggressive, reno (256 KiB echo 0,03-0,04 dtk),
  brutal (512 KiB, cap 1 mbps kedua kaki, 4,31 dan
  4,34 dtk, sekitar 121.000 B/s) dan force-brutal
  (256 KiB, 2,16 dan 2,17 dtk). Tes datagram
  ignored lulus di VPS (1/0). Suite penuh VPS `-j 1`
  1.584/0/79 (naik 9/1 dari 1.575/0/78). Inventaris
  1.061 -> 1.064/1.097 (97,0%), 33 kurang
  (go_source 651/651, go_test 245/254, generated
  83/83, schema 77/77, other 8/32), 77 skema
  identik. Ini persen keberadaan berkas, bukan
  parity perilaku.
- Sisa jujur: ChromeParrot (fingerprint/zero-length
  CID), disable stateless reset, cap max receive
  window, dan MaxDatagramFrameSize/Omit/AssumePeer
  persis Go tidak punya padanan quinn — nilai
  quicParams-nya divalidasi tetapi tidak diterapkan.
  Sampler BBR menerima ack batch quinn (satu sampel
  per batch pada packet terbesar), loss batch tanpa
  send-state sehingga exit-startup-due-to-loss tidak
  terpicu dari event loss saja; ECN diabaikan seperti
  BBR Go; SetMaxDatagramSize yang mengecil me-rescale
  (Go panic). Masquerade proxy https/unix tetap 502,
  client manager satu koneksi cache. Kelompok
  terbesar berikutnya: .github/workflows 5,
  .github/build 4, .github/ISSUE_TEMPLATE 3, lalu
  kelompok 2 dan sisa go_test tunggal
  (app/observatory observer_test, masque cert_test,
  main/run_test, benchmark lua, system_dialer
  windows, udp hub_openbsd). Saran increment 199:
  app/observatory observer_test + masque cert_test
  (go_test runtime tunggal), bukan workflows.

## Increment 199 — app/observatory observer_test + masque cert_test

- `observer_test.rs` memport 2 skenario Go
  `TestObserverUpdateStatusPrunesStaleOutbounds` dan
  `...ClearsWhenNoOutboundsRemain` persis (status
  keep/drop dengan field Alive/Delay/LastSeen/
  LastTry utuh sesudah prune, kosong untuk daftar
  kosong). `prune_removed` sudah dipanggil di awal
  tiap putaran background sejak increment 165;
  helper `seed_statuses` cfg(test) meniru konstruksi
  `Observer{status: ...}` Go.
- `cert_test.rs` memport helper `cert_test.go`:
  `generate_ca` (RSA-2048, serial 2019, subjek
  kosong, IsCA, KU digital-signature+cert-sign, EKU
  client+server, 24 jam), `generate_leaf_cert`
  (serial 1, SAN DNS `localhost`+`127.0.0.1`, KU
  digital-signature, EKU client+server, 24 jam),
  dan `init()` sebagai OnceLock `test_certs` +
  `cert_pool`/`tls_conf` (ALPN h3). ring tidak bisa
  generate kunci RSA, jadi dev-dependency `rsa`
  0.10.0-rc.18 + `rand010` (rand 0.10.4, keduanya
  sudah ada di lock tree) hanya untuk tes; signing
  rcgen PKCS_RSA_SHA256 seperti default Go.
- Tes connectip client/proxy kini memakai helper
  itu seperti Go memakai tlsConf/certPool
  (sebelumnya self-signed ECDSA per tes dengan
  ServerName 127.0.0.1); dial memakai ServerName
  `localhost` seperti `dialHTTP3` Go, dan driver
  interop `h3client` memverifikasi leaf terhadap CA
  yang diteruskan (argv base64 kini CA, bukan leaf).
- Verifikasi: lokal filter observatory+cert 25
  lulus/2 ignored (compile tes `-j 1`), tes Go
  baseline `TestObserverUpdateStatus*` 2 lulus,
  `go vet` connectip bersih, baseline bersih.
  VPS terarah 5 lulus (observer 2, cert shape 2,
  loopback H3 capsule/datagram 1), loopback proxy
  1 lulus, interop Go resmi h3client (ignored,
  driver dibangun read-only dari baseline) 1 lulus.
  Suite penuh VPS `-j 1` 1.588/0/79 (naik 4 dari
  1.584/0/79). Inventaris 1.064 -> 1.066/1.097
  (97,2%), 31 kurang (go_source 651/651, go_test
  247/254, generated 83/83, schema 77/77, other
  8/32), 77 skema identik. Ini persen keberadaan
  berkas, bukan parity perilaku.
- Sisa jujur: cert_test adalah helper tes, bukan
  runtime; bentuk sertifikat dibuktikan lewat parse
  x509 + verifikasi webpki leaf terhadap pool, dan
  handshake QUIC loopback/interop di VPS. Kelompok
  terbesar berikutnya: .github/workflows 5,
  .github/build 4, .github/ISSUE_TEMPLATE 3, lalu
  kelompok 2 dan sisa go_test tunggal (main/run,
  benchmark lua, common/log lua, masque scenarios,
  system_dialer windows, udp hub_openbsd). Saran
  increment 200: sisa go_test runtime tunggal
  berikutnya (main/run_test), bukan workflows.

## Matrix contoh konfigurasi lengkap (2026-12-17)

- Atas permintaan pengguna, `examples/config-matrix/`
  diperluas dari 38 pasangan representatif (increment
  198) menjadi matrix lengkap 146 pasangan
  client+server (292 JSON) + README tabel matrix +
  `generate.py` (regenerasi deterministik, nilai
  contoh tertanam) + 2 berkas Lua. Cakupan per
  dimensi: protokol x transport x security 56,
  carrier 18, protokol lain 16, finalmask 23, fitur
  top-level 17, varian settings 16.
- 28 kombinasi invalid/tidak didukung dicatat di
  README dengan alasan, bukan contoh palsu: reality
  di ws/httpupgrade/kcp (12), kcp+tls (4), finalmask
  sudoku/xicmp/xmc, wireguard/ss2022/xdrive,
  loopback outbound (belum ter-wire di infra/conf),
  shadowsocks method none, finalmask di transport
  QUIC/grpc, legacy reverse (diganti VLESS reverse),
  httpcustom non-SSH, slowdns + layer lain,
  hysteria/masque tanpa tls, finalmask salah arah.
- Temuan saat validasi: rule geosite:/geoip:
  membutuhkan berkas .dat saat build sehingga contoh
  memakai domain:/CIDR eksplisit; mkcp-legacy header
  adalah string (`{"header":"srtp"}`); sockopt di
  jalur outbound hanya dialerProxy (trustedXForwardedFor
  di jalur listener grpc); script Lua adalah path
  berkas .lua; reverse outbound wajib gaya flat.
- Validasi persis: 292/292 lulus `xray test -c`
  lokal dan 292/292 di VPS (biner hasil increment
  199); sync rsync + manifest SHA-256 296 berkas
  cocok lokal=VPS. Tanpa backup tar/commit/push.

## Increment 200 — main/run_test + CLI run/convert (2026-12-17)

- Port `main/run_test.go` (12 skenario) ke
  `main/run_test.rs`; runtime CLI di belakangnya
  dibuat persis Go: run flags/confdir/format/test/dump,
  default command, help, exit code 0/1/2/23/255,
  pesan galat load config, convert json/pb, loader
  JSON/YAML/TOML + merge Override + dump.
- Bukti: probe biner lawan Go resmi identik kecuali
  baris versi; tes terarah 12 lulus lokal+VPS; suite
  VPS 1.592/0/79; struktur 1.067/1.097 (97,3%),
  go_test 248/254 (bukan parity perilaku).
- Sisa: protobuf handler config Unsupported, convert
  pb settings handler, registry convert json terbatas,
  dispatch wg/mldsa65/mlkem768/vlessenc.
- Berikutnya atas arahan pengguna: increment 201
  kelengkapan API gRPC, lalu increment ssh/udpgw
  infra/conf + host key generate pola rust_proxy.

## Increment 201 — kelengkapan API gRPC (2026-12-17)

Audit method-by-method lawan Go resmi (sebelum -> sesudah):

| Service | Method | Sebelum | Sesudah |
| --- | --- | --- | --- |
| HandlerService | AddInbound/RemoveInbound/AlterInbound/ListInbounds/GetInboundUsers/GetInboundUsersCount/AddOutbound/RemoveOutbound/ListOutbounds | ada | ada |
| HandlerService | AlterOutbound | Unimplemented (tidak ter-dispatch) | ada: inbound operation -> "not an outbound operation", lain -> "unknown operation" (Go tidak mendaftarkan outbound operation) |
| StatsService | GetStats/GetStatsOnline/QueryStats/GetStatsOnlineIpList/GetAllOnlineUsers/GetUsersStats | ada | ada |
| StatsService | GetSysStats | Unimplemented 12 | ada: uptime/threads/RSS/VmSize dari /proc, field GC nol (tidak ada GC) |
| RoutingService | SubscribeRoutingStats/TestRoute/GetBalancerInfo/OverrideBalancerTarget/AddRule/RemoveRule/ListRule | ada | ada |
| ObservatoryService | GetOutboundStatus | ada | ada |
| LoggerService | RestartLogger | service tidak terdaftar, config ditolak | ada (restart no-op, logger global) |
| ReflectionService | ServerReflectionInfo v1+v1alpha | config ditolak | ada: list services, file by filename/symbol, descriptor dari .proto in-repo via protoc |
| Commander | routed listener (api tanpa listen) | ditolak | ada: outbound tag api, dokodemo/routing ke api |
| Commander | listen unix /path dan @abstract | ditolak | ada |
| Commander | service tak dikenal / services kosong | ditolak | diabaikan / server tanpa service, persis Go |
| Transport | unknown service/method, grpc-timeout deadline, gzip encoding | pesan generik, tanpa deadline/gzip | pesan grpc-go, DeadlineExceeded 4, gzip decode |
| Builder proxyman | sniffing domainsExcluded/ipsExcluded | Unsupported | ada (exclude domain + IP CIDR di dispatcher) |

- Interop VPS: client gRPC Go resmi -> server Rust
  (semua service + reflection list/symbol + GetSysStats
  + AlterOutbound + unknown) PASS, termasuk routed
  dokodemo; client Rust `xray api statssys/lsi/
  restartlogger` -> server Go PASS.
- Matrix: pasangan baru feature-api-grpc (147 pasangan,
  294 JSON), validasi VPS 294/294 `xray run -test -c`.
- Sisa jujur: builder AddInbound/AddOutbound transport
  ws/grpc/xhttp/kcp + reality + sockopt outbound di luar
  dialerProxy masih Unsupported (jalur JSON outbound
  sockopt juga hanya dialerProxy); GetSysStats field
  GC/malloc nol; RestartLogger no-op; reflection
  extension lookup kosong.

## Increment 202 — infra/conf ssh.rs + udpgw.rs, host key generate (2026-12-17)

- Berkas baru `infra/conf/ssh.rs` dan
  `infra/conf/udpgw.rs`: build JSON ssh (inbound +
  outbound settings/validasi stream) dan udpgw
  (loopback-only) dipindah dari conf.rs mengikuti
  konvensi infra/conf per protokol.
- Field `host_key`/`host_key_passphrase` dihapus dari
  InboundSettings SSH (JSON, protobuf InboundConfig
  tag 1/2 reserved, builder API). Host key digenerate
  otomatis mengikuti referensi rust_proxy
  `SshServer::create_ssh_config` (server.rs): previous
  keys dipakai ulang, bila kosong generate Ed25519,
  ECDSA NIST P-256, RSA SHA256; gagal per algoritma
  di-log dan lanjut, error hanya bila semua gagal.
  Previous reuse dalam proses per tag inbound
  (registry), jadi reload/restart in-process stabil.
- Konfigurasi lama yang masih memuat hostKey/
  hostKeyPassphrase ditolak sebagai field tak dikenal
  (deny_unknown_fields yang sudah ada), bukan diabaikan.
- Matrix contoh ssh/udpgw tanpa hostKey; validasi
  ulang 294/294 di VPS.

## Increment 203 — finalmask dikonsumsi transport QUIC/gRPC (2026-12-17)

- Sisa jujur increment 196 ditutup: manager
  finalmask dipasang per transport mengikuti Go
  (DialTCP/DialUDP/Listen/ListenPacket di bawah
  TLS/reality dan framing): hysteria udp, masque
  udp-H3/tcp-H2, xhttp udp-H3/tcp-H1H2, grpc tcp,
  kcp udp. Wiring JSON (infra/conf, carrier,
  vless outbound, worker/listener inbound) +
  prost builder (grpc/kcp/xhttp transport
  settings + tcpmasks/udpmasks).
- Carrier grpc/kcp dan xhttp-H3 yang sebelumnya
  stub/belum ada kini diimplementasikan (lihat
  SYSTEM_STATUS increment 203 untuk rincian dan
  sisa jujur per transport).
- Interop JSON nyata VPS lawan Go 26.11.9 18/18
  dua arah (9 kombinasi representatif).
  header-custom di bawah grpc terbukti stall
  juga Go -> Go upstream; dicatat di matrix
  sebagai kombinasi tidak dipakai, contoh grpc
  memakai fragment.
- Matrix 159 pasangan/318 JSON, validasi VPS
  318/318. Suite VPS 1.605/0/86. Struktur
  1.067/1.097 (97,3%), go_source 651/651,
  go_test 248/254.

## Increment 204 — builder API ws/reality (2026-12-18)

- Sisa Unsupported builder sesudah 203 ditutup:
  transport websocket/httpupgrade, security
  REALITY, splithttp field penuh, hysteria/masque
  prost hub, quic_params prost.
- REALITY client/server kini interop nyata dua
  arah lawan Go 26.11.9 (sebelumnya client tidak
  menyegel auth; contoh matrix reality hanya
  tervalidasi konfigurasi). Vendor rustls
  0.23.46 dengan hook session_id + force
  Ed25519 CertificateVerify; kx hybrid
  X25519MLKEM768 recording; cert temp Ed25519
  HMAC-SHA512.
- Interop client gRPC Go resmi AddInbound/
  AddOutbound trojan ws+reality, trafik 4/4 PASS
  dua arah VPS+lokal. Suite VPS 1.610/0/86.
  Struktur 1.067/1.097 (97,3%).
- Sisa: vless/vmess prost builder, mldsa65/
  limitFallback/masterKeyLog REALITY,
  acceptProxyProtocol ws/httpupgrade,
  fingerprint uTLS penuh.

## Increment 205 — builder API prost vless/vmess (2026-12-18)

- Builder prost kini mencakup vless + vmess
  inbound/outbound (flow Vision, multiplex/XUDP,
  reverse, testpre, fallback; vmess default level
  + security AES/ChaCha). Sisa Unsupported builder:
  VLESS encryption/decryption non-none, VMess
  multiplex, mldsa65/limitFallback/masterKeyLog
  REALITY, acceptProxyProtocol ws/httpupgrade
  inbound, httpupgrade early data.

## Increment 206 — VLESS encryption runtime + CLI slowdns gen-key (2026-12-18)

- Runtime `mlkem768x25519plus` lengkap per Go:
  relay NFS berantai, PFS ML-KEM-768+X25519,
  ticket 0-RTT + expiry/replay, xorMode
  native/xorpub/random, padding, AEAD
  AES-256-GCM/ChaCha + framing [23 3 3].
  BLAKE3 in-tree (konteks byte arbitrer).
- Wiring JSON + builder prost (Unsupported
  inc205 tertutup); outbound tanpa
  `encryption` error seperti Go. CLI
  `vlessenc`/`mlkem768` ter-dispatch,
  `gen_mlkem768` nyata, hash32 BLAKE3.
- CLI ekstensi arahan pengguna `xray slowdns
  gen-key` mengikuti rust_proxy generate_keypair
  (hex 64 char, file eksklusif, privkey 0400);
  terverifikasi di config slowdns nyata.
- Interop Go dua arah 8/8 PASS lokal+VPS
  (4 kasus x 2 arah, echo 17.000 byte).
  Matrix 162 pasangan/324 JSON validasi VPS
  324/324. Suite VPS 1.617/0/86. Struktur
  1.067/1.097 (97,3%).
- Sisa: validateOutboundTransportSecurity,
  CLI dispatch wg/mldsa65, protobuf config
  handler inbound/outbound, go_test tersisa 6,
  other 24 (.github/workflows dll).

## Increment 207 — CLI wg/mldsa65 + ML-DSA-65 nyata (2026-12-18)

- Dispatch `wg`/`mldsa65` terpasang di entry
  termasuk help dan perilaku flag Go; ML-DSA-65
  nyata (crate ml-dsa 0.1.3, Verify 1.952 byte,
  seed sama dengan Go menghasilkan key sama —
  probe 10/10 identik lawan binary Go 26.11.9).
  Input `-i` invalid ditolak persis Go untuk
  keduanya.
- Keputusan pengguna: vless/trojan tanpa TLS
  tidak ditolak; validateOutboundTransportSecurity
  Go sengaja tidak diimplementasikan (deviasi
  sadar, bukan gap). Matrix tetap 162/324.
- Suite VPS 1.619/0/86. Struktur tetap
  1.067/1.097 (97,3%).
- Sisa: protobuf config handler
  inbound/outbound, REALITY mldsa65Verify
  runtime, go_test tersisa 6, other 24
  (.github/workflows dll).

## Increment 208 — REALITY mldsa65Verify runtime (2026-12-18)

Server sign + client verify ML-DSA-65 persis Go
(extension OID 0.0 pertama, digest HMAC-SHA512
pub||ClientHello||ServerHello), hook cert baru
di vendor rustls, validasi JSON seed/verify
persis Go, limitFallback token bucket pada
mirror fallback, masterKeyLog NSS dua sisi, dan
builder API prost mldsa65/limitFallback/
masterKeyLog tidak lagi Unsupported. Interop
JSON dua arah + verify salah ditolak +
masterKeyLog + limitFallback dan builder
`reality-mldsa65` lulus lokal+VPS; matrix
163 pasangan/326 JSON tervalidasi 326/326;
suite VPS 1.621/0/86; struktur tetap
1.067/1.097 (97,3%). Spider crawl Go tidak
direplikasi; verifikasi client sesudah handshake
sebelum data aplikasi.

## Increment 209 — Format logger 1:1 (2026-12-18)

Config `log` sekarang di-wire penuh: timestamp
lokal format Go di semua writer, file 0600,
access/DNS/general routing + level + maskAddress
persis app/log Go, caller package pada
errors log_*, dan baris runtime utama (started/
listening/route/access/dialing/deprecation)
sama seperti Go pada probe config yang sama
(`testing/interop/logger/logger_probe.py`).
Sisa: prefix session-id, sebagian call site
(freedom connection opened, CopyRawConn splice,
retry failure, http request), cakupan 643
call site Go belum penuh.

## Increment 210 — Protobuf config handler + app (2026-12-18)

Protobuf config sekarang jalan end-to-end:
loader menerima inbound/outbound prost lewat
proxyman builder, app config dikonsumsi
nilainya (log/router/dns/policy/stats/
observatory/burst/metrics/geodata/commander/
version/fakedns), dan `convert pb` menulis
settings handler+app asli sehingga
JSON->pb->run roundtrip utuh. Interop echo
dua arah lawan Go 8/8 lokal+VPS
(vless-ws/vmess/shadowsocks/trojan-ws).
Suite VPS 1.624/1/86 (1 flake find_process,
lulus diulang sendiri). Struktur tetap
1.067/1.097 (97,3%). Sisa convert pb:
finalmask/httpcustom/slowdns/ssh/reverse/
mux/fragment-noise error jujur.

## Increment 211 — Sisa convert pb (2026-12-18)

Convert pb menutup seluruh matrix: finalmask +
quicParams, kcp header/seed (dibuang persis Go
Build), tcp/ws/httpupgrade header-rawRequest,
xhttp downloadSettings, sockopt
trustedXForwardedFor, ssh, slowdns, httpcustom,
mixed, udpgw, freedom fragment/noises, mux
legacy diabaikan persis Go, reverse error
removed-feature. Sekalian HTTP outbound
transport upgrade nyata, TUN inbound pb/API
tanpa port, VLESS encryption encoding persis
Go Build. Matrix convert 326/326 + run-test
pb 326/326 VPS; probe interop 16/16 VPS
(finalmask/kcp/freedom dua arah Go, ssh +
slowdns echo Rust). Suite VPS 1.638/0/86.
Struktur tetap 1.067/1.097 (97,3%). Sisa:
ws rawRequest tanpa field proto, tcp http
header/acceptProxyProtocol inbound runtime,
logger session-id + call-site, go_test 6,
other 24 (.github/workflows dll).

## Increment 212 — Logger session-id + call-site (2026-12-18)

Session-id task-local dari worker inbound
(TCP/UDP per-source/unix/SlowDNS) + flow
MASQUE/TUN/Hysteria, prefix `[id]` di
doLog persis Go, NewID acak nonzero.
Call-site log_* 35 -> 403, tracing
non-vendor 65 -> 27 (Go 632 situs;
sisa tanpa padanan struktur/eksklusi).
Probe logger lokal+VPS: utama 39/39 dan
file 30/30 identik ternormalisasi;
http-router selisih 2 baris respons
malformed Go. Suite VPS 1.639/0/86.
Struktur tetap 1.067/1.097 (97,3%).
Sisa: go_test 6, other 24
(.github/workflows dll), call-site
sisa, ws rawRequest tanpa field proto.

## Increment 213 — Struktur 100% + tracing tuntas (2026-12-18)

6 go_test terakhir (benchmark Lua DNS/router,
common/log lua, scenarios masque, system_dialer
windows, hub_openbsd) dan 24 file other
(.github workflows/build/docker/dependabot/
templates diadaptasi cargo/Rust, root docs,
coverage scripts, dialer.html, xor_amd64.s,
fixture .dat ter-wire ke tes) selesai;
release-win7 dinonaktifkan jujur (tier-3).
Sapuan tracing non-vendor 27 -> 0 ke logger
Xray (65 situs). Suite VPS 1.656/0/90;
4 tes MASQUE ignored lulus di VPS.
Struktur 1.097/1.097 (100% jalur wajib,
go_test 254/254, other 32/32, schema 77/77),
--require-all-paths lulus. Persen struktur
bukan parity perilaku. Sisa: workflow/Docker
belum terbukti hijau di CI nyata, Windows/
OpenBSD belum di OS-nya, call-site log sisa
tanpa padanan struktur, plain-HTTP response
parse, fingerprint uTLS, REALITY spider.

## Increment 214 — Plain-HTTP response 1:1 + logger (2026-12-18)

Plain-HTTP inbound per Go server.go:
loop keep-alive errWaitAnother +
Proxy-Connection, request/response
konkuren, SOCKS->HTTP loop penuh, modul
pesan net/http (ReadRequest/ReadResponse/
Write/readTransfer) dengan header
canonical terurut, hop-by-hop removal
termasuk quirk Connection: close,
framing CL/chunked/trailer/close-delimited/
HEAD/204/304/1xx, 1xx mentah cap 1024,
error parse + 503/400 byte-persis Go,
warning failed to read response dan
rantai connection ends > failed to write
response > write tcp/readfrom persis.
3 log debug proxy/tun tanpa padanan Go
dihapus. Probe plain 15 skenario
byte-identik + 27 baris log lawan Go
lokal+VPS; probe logger utama 38/38 dan
http-router 34/34 identik ternormalisasi;
outbound CONNECT dua arah lulus.
Suite VPS 1.663/0/90. Struktur tetap
1.097/1.097 (100% jalur wajib, bukan
parity perilaku). Sisa: batas chunk
streaming bergantung packetization,
handle_connection langsung satu request,
call-site log sisa, fingerprint uTLS,
REALITY spider, GlobalID blake3.

## Increment 215 — GlobalID blake3 + single-XUDP (2026-12-18)

GlobalID blake3 keyed 8 byte atas
`udp:<src>` persis Go (KEYED_HASH di
BLAKE3 in-tree + vektor Go), show log
dan penolakan basekey invalid persis
Go. Single-XUDP tanpa multiplex untuk
UDP Vision/port !=53/443 (Mux session
0, PacketWriter/Reader, connect +
connect_packet), plain 53/443 tetap
UDP command. Probe interop VPS PASS
dua arah single/mux/Vision, GlobalID
Rust=Go, basekey invalid ditolak
keduanya. Suite VPS 1.667/0/90,
struktur tetap 1.097/1.097 (100%
jalur wajib, bukan parity perilaku).
Sisa: buffer header Mux 500ms Go,
plain UDP packet interop khusus,
call-site log sisa, fingerprint uTLS,
REALITY spider, TUN netns.

## Increment 216 — REALITY spider + dest unix/@abstract (2026-12-19)

Spider crawl client per Go: sertifikat
asli lolos x509 tapi bukan temp REALITY
-> log real certificate, crawl HTTP/2
di koneksi sama (spiderX p/c/t/i/r ->
SpiderY, concurrency x times, cookie
padding akumulasi, Referer berantai,
set path href global per serverName),
tidur SpiderY[8..9], error processed
invalid connection; tak terpercaya ->
error x509 tanpa crawl. Dest server
per Go Build: target>dest, angka ->
localhost, /@ unix, @@ abstract padding
NUL 108, type eksplisit, xver 1/2
header PROXY persis Go dengan alamat
asli. Probe reality-spider ALL PASS
lokal+VPS kedua binary (spider 5
request, untrusted, dest unix/abstract/
@@/target/numerik/xver1). Suite VPS
1.671/0/90, struktur tetap 1.097/1.097
(100% jalur wajib, bukan parity
perilaku). Sisa: fingerprint uTLS,
show localAddr, verifikasi tengah
handshake + jalur QUIC, probing dest
startup, call-site log sisa, TUN netns.

## Increment 217 — fingerprint uTLS Chrome TLS/REALITY (2026-12-19)

ClientHello HelloChrome_Auto (Chrome
155) persis Go untuk fingerprint
kosong/chrome/hellochrome_auto/155 di
TLS+REALITY via patch vendor rustls
utls_chrome_hello: GREASE cipher/
ekstensi/groups/sigalgs/versions,
cipher+groups+key shares (GREASE+
MLKEM+X25519, retry tanpa GREASE
share)+sigalgs ML-DSA Chrome, ALPN
default h2+http/1.1 (ws http/1.1),
ALPS, trust anchors, SCT, brotli cert
compression, ECH GREASE, resumption
mati per copyConfig Go. Versi browser
dinamis persis Go (FNV-1 cpuid + RNG
math/rand legacy): Chrome 152 sama
dengan Go di sandbox+VPS; header ws/
httpupgrade TryDefaultHeadersWith.
Probe tls-fingerprint 112 cek ALL PASS
lokal+VPS (hello ternormalisasi + JA3
terurut sama Go, HRR P-256, header,
trafik TLS+REALITY dua arah). Suite
VPS 1.671/0/90, struktur tetap
1.097/1.097 (100% jalur wajib, bukan
parity perilaku). Sisa: fingerprint
non-Chrome, ECH asli, verifikasi
REALITY tengah handshake + QUIC,
probing dest startup, call-site log
sisa, TUN netns.

## Increment 218 — fingerprint uTLS non-Chrome (2026-12-19)

Semua fingerprint Go (preset, modern,
semua varian versi, hellogolang,
unsafe, random, randomized*) kini
profil uTLS persis dari tabel ekstrak
uTLS baseline, via patch vendor rustls
utls_hello generik (ekstensi raw urut
profil, GREASE, shuffle bracket,
padding BoringSSL, ECH GREASE, ALPN
tetap + rewrite websocket Go, multi
key-share HRR/ServerHello, session id
32 byte), decompressor cert
zlib/brotli/zstd, validasi dan error
dial-time persis Go (empty-PSK beta,
REALITY TLS1.2-saja). Probe
all_fingerprints.py 854 cek ALL PASS
lokal/852 VPS lawan Go (struktur+JA3
semua fingerprint, trafik TLS/REALITY
dua arah); probe Chrome 112 tetap
pass. Suite VPS 1.671/0/90 (rerun;
dua run sebelumnya 1.670/1/90, satu
masque H3 diperbaiki, satu tak
teridentifikasi). Struktur tetap
1.097/1.097 (100% jalur wajib, bukan
parity perilaku). Sisa: tls-360 cipher
CBC/RC4/3DES tak bisa dinegosiasi
rustls, server REALITY Go menolak
non-Chrome (parity client), ECH asli,
verifikasi REALITY tengah handshake +
QUIC, TUN netns.

## Increment 219 — inbound SSH 3 network (2026-12-19)

Keputusan pengguna: inbound SSH 3
network — tcp/raw polos tanpa
prelude, httpcustom dengan layer
prelude full rust_proxy (klasifikasi
SSH direct/CONNECT/TLS SNI/upgrade/
WebSocket RFC 6455/rawRequest maks 4/
SOCKS5/PROXY v1-v2/other, batas
16 KiB, timeout 30 detik, grace
1 detik, respons byte persis
baseline, prefix replay, peer PROXY
dipertahankan), slowdns tetap. User
per inbound/transport, host key per
tag. JSON + builder API + convert pb
menerima network httpcustom inbound;
httpcustomSettings.response opsional
inbound (maks 16 KiB) untuk respons
custom upgrade/other, rawRequest
inbound dan response outbound
ditolak; httpcustom+tls prelude di
dalam TLS. Matrix ssh-httpcustom
server network httpcustom, tetap 163
pasangan/326 JSON. Probe
httpcustom_prelude.py 23 cek ALL PASS
lokal+VPS, tes terarah prelude 7/0
httpcustom 12/0, suite VPS
1.675/0/90, struktur tetap
1.097/1.097 (100% jalur wajib, bukan
parity perilaku). Sisa: sesi SSH
penuh via frame WebSocket belum
client asli, peer PROXY belum asersi
e2e, ECH asli, verifikasi REALITY
tengah handshake + QUIC, TUN netns.

Increment 220: ECH asli TLS persis
Go. Koreksi: tidak ada echForceQuery
di Go; DNS dipicu format URL di
echConfigList ([domain+]https/h2c/
udp), selain itu base64. Field
echServerKeys/echConfigList/echSockopt
JSON + builder API + convert pb.
Client resolve per dial (dummy config
+ log persis Go saat gagal), query
HTTPS UDP/DoH + cache TTL/stale,
hello luar persis profil uTLS inc
217-218 (SNI public_name), inner
persis Go (marker outer_extensions,
padding literal), profil tanpa slot
ECH gagal tanpa hello teks uTLS
persis, unsafe/hellogolang native.
Server terminasi ECH vendor rustls
(rekonstruksi inner, konfirmasi
SH/HRR, retry configs). HPKE in-tree
36 suite tanpa aws-lc-rs. REALITY
mengabaikan ECH sama Go. Matrix 164
pasangan/328 JSON (vless-tls-ech).
Probe tls-ech/ech.py lokal 111 + HRR,
VPS 116 ALL PASS (hello+JA3 persis
Go, trafik dua arah chrome/firefox/
unsafe/ws/HRR, penolakan, DNS UDP+DoH
+cache), matrix VPS 328/328 run-test
dan convert pb, suite VPS 1.676/0/90,
struktur tetap 1.097/1.097 (100%
jalur wajib, bukan parity perilaku).
Sisa: ECH QUIC, PSK+resumption ECH,
echSockopt non-mark, HRR server Rust
lawan Go, HPKE EC wire, verifikasi
REALITY tengah handshake + QUIC,
TUN netns.

Increment 221: verifikasi REALITY
tengah-handshake persis
VerifyPeerCertificate Go (HMAC +
ML-DSA-65 + fallthrough x509,
hostname sebelum chain teks Go
persis, abort sebelum Finished),
CertificateVerify TLS1.3/1.2 asli
untuk REALITY dan insecure/pinned
(cert temp salinan key berbeda
ditolak, sebelumnya Verified),
capture hello final HRR untuk
ML-DSA-65, baris show lengkap
localAddr asli (SessionId/AuthKey
*gcm.GCM/MLKEM/ML-DSA/Verified +
spider). allowInsecure=true JSON
sempat error removed-feature persis
Go 26.11.9, lalu koreksi pengguna
2026-12-19 "allowInsecure di
terima": diterima lagi sebagai
deviasi sadar dari Go (seperti
vless/trojan tanpa TLS), bukan gap.
Runtime InsecureSkipVerify Go:
chain/hostname dilewati,
CertificateVerify tetap asli;
kombinasi pin/nama tetap ditolak,
protobuf tidak bisa mewakilinya
(convert/API error eksplisit).
QUIC REALITY bukan gap
(Go memaksa xhttp HTTP/2, listener
TCP saja). Tanpa patch vendor,
matrix tetap 164/328. Probe
reality-verify 36 cek ALL PASS
lokal+VPS, tes terarah 10/0,
suite VPS 1.681/0/90; koreksi
allowInsecure probe 37 cek ALL
PASS lokal+VPS, suite 1.683/0/90,
struktur
tetap 1.097/1.097 (100% jalur
wajib, bukan parity perilaku).
Sisa: show localAddr stream
terbungkus kosong, teks error
CertificateVerify bentuk rustls,
spider crawl 2 vs 10 request
belum diaudit, ECH QUIC,
curvePreferences/HRR server,
TUN netns.

Increment 222-223 (2026-12-19):
FFI Android client-only xray-rs
(ffi/android, libxray_rs.so, JNI
langsung, bukan ABI mt-box) +
mtapp penyesuaian platform/android.
Whitelist inbound client-only:
tun/tproxy(dokodemo)/socks/http;
server inbound, REALITY/ECH server,
API gRPC, metrics, CLI dibuang dari
.so. Ukuran arm64: client-only
19.681.152 vs full 21.317.000 byte
(hemat 7,7%, opt s + LTO fat +
strip). Tes host FFI 3/3, suite VPS
1.683/0/90, struktur 1.097/1.097.
APK release signed key mtapp
existing (env di luar repo),
versionCode 6/0.1.5, 10.793.769
byte, cert SHA-256 sama APK lama.
Fitur mt-box khas tanpa padanan
xray-rs dimatikan jujur (daftar di
SYSTEM_STATUS). Belum terbukti di
device/emulator; ABI selain arm64
belum dibangun. Berikutnya: audit
spider crawl count + probing dest
startup REALITY.

Increment 224 (2026-12-19):
persiapan publish GitHub
MakhlukTunnel/Xray-core v26.11.9
tanpa commit/push: versi+metadata
konsisten, README EN+ID, release
notes EN+ID, .github disesuaikan,
ffi/+platform/ di-gitignore dari
repo publik, scan secret bersih
dari credential asli (hanya key
contoh/tes). Berikutnya tetap
audit spider crawl + dest startup
REALITY, atau publish atas
keputusan pengguna.

Increment 225 (2026-12-19): retry
dial parity 6 situs (trojan/ss
5,100; vless/vmess 5,200; KCP
Timed 5,100; fallback via freedom
5x100 + teks error Go). Spider
REALITY kini 10 request persis Go.
Probe retry-dial 44 cek ALL PASS
lokal+VPS, suite VPS -j 3
1.684/0/90. Berikutnya: probing
dest startup REALITY, atau publish
atas keputusan pengguna.

Increment 226 (2026-12-20): probing
dest startup REALITY parity. Audit
Go (xtls/reality DetectPostHandshake
RecordsLens): per serverName x kelas
ALPN 0/1/2, dua probe sekali per
proses (post-handshake lens + CCS
tolerance), fingerprint chrome-auto
h2,http/1.1 / hellogolang http/1.1 /
hellogolang tanpa ALPN, SNI=server
Name, verifikasi root sistem kecuali
SNI kosong, xver header PROXY, deadline
10 dtk, gagal -> lens kosong tanpa log.
Server Go dial dest tiap koneksi,
menunggu lens (poll 5 dtk), mengirim
fake post-handshake record sepanjang
lens dest (session ticket), show
len(postHandshakeRecord). Rust kini
sama: probing saat inbound start +
accept fallback, fake record via patch
vendor rustls padding TLS1.3, batas
useless CCS 32, dial dest tiap accept
(dest mati kini menolak client teraut
persis Go — pengetatan perilaku).
Probe reality-probe 20 cek ALL PASS
lokal+VPS (6 probe 2/kelas, CCS count +
lens [255,255] sama Go, dead/plain/
xver/unix). Gap jujur: flight dest
tidak divalidasi (dest bukan TLS:
Go menolak, Rust tetap handshake),
mimikri panjang record flight belum,
MaxUseless dest-spesifik dicatat tapi
efektif default 32 seperti jalur umum
Go, firefox/safari permisif tetap
gap terpisah (bukan probing).
Berikutnya: increment 227 mtapp
se-konteks xray-rs.

Increment 227 (2026-12-20): mtapp
se-konteks xray-rs: ShareLinkImporter
Kotlin menggantikan importer native
mt-box yang mati, shadowsocks masuk
(protokol/editor/link ss://), ech=
dipetakan ke echConfigList, parameter
tak dikenal dilaporkan. Unit test
725/0 gagal/78 skipped VPS, config
9 protokol run -test OK, APK release
10.801.589 byte v7/0.1.6 cert sama.
Berikutnya: publish atas keputusan
pengguna, atau gap perilaku tersisa
(ECH QUIC, flight REALITY, TUN netns).

Increment 228 (2026-12-20): ECH QUIC
selesai. Go menerapkan ECH di
GetTLSConfig untuk hysteria, masque
H3+H2, xhttp H3; Rust kini sama
(dial_client_config per-dial +
set_ech_keys inbound hysteria/masque
conf.rs yang sebelumnya hilang).
Probe tls-ech-quic 34 cek ALL PASS VPS
kedua binary, matrix 167 pasangan/334
JSON run-test + convert pb 334/334,
suite VPS -j 3 1.685/0/90, struktur
1.097/1.097. Berikutnya: publish atas
keputusan pengguna, atau gap tersisa
(flight REALITY, TUN netns, PSK+ECH).

Increment 229 (2026-12-20): validasi +
mimikri flight REALITY selesai.
ClientHello terautentikasi di-mirror ke
dest, flight 7 slot divalidasi persis
Go (cap 17 KiB, CCS 6 byte, share
X25519/MLKEM, NST ter-buffer saja),
invalid sebelum ServerHello valid
forwarding fallback, invalid sesudahnya
tutup tanpa forwarding, padding
per-record handshakeLen, coalescing
EE>512 handshakeBuf, fake NST, padding
negatif gagal tanpa byte terkirim.
Probe reality-flight 38 cek ALL PASS
lokal+VPS kedua binary, reality-probe
20 cek ALL PASS lokal+VPS, suite VPS
-j 3 1.686/0/90, struktur
1.097/1.097. Berikutnya: publish atas
keputusan pengguna, atau gap tersisa
(TUN netns, PSK+ECH, firefox/safari
REALITY).

Increment 230 (2026-12-20): TUN netns
terbukti end-to-end di VPS
(testing/interop/tun-netns 15/15,
Go pembanding lolos setup sama).
Gap wiring tertutup:
autoOutboundsInterface Linux
(bind_device controller persis Go
InterfaceUpdater + findOutbound-
Interface), freedom UDP menerapkan
dialer controller, route Linux
setSystemRoutes persis (entri exact
metric 1 + rollback + cleanup).
Field mati autoRoute/strictRoute
dihapus (tidak ada di Go).
tcp_lightweight tetap state machine
tidak ter-wire; data path ipstack.
Suite VPS -j 3 1.687/0/90, struktur
1.097/1.097. Berikutnya: publish atas
keputusan pengguna, atau gap tersisa
(PSK+ECH, firefox/safari REALITY,
HRR server Rust lawan Go).

Increment 231 (2026-12-20): PSK/
resumption+ECH persis Go. Audit:
hanya unsafe+enableSession-
Resumption resume di TCP
(hellogolang/chrome tidak pernah,
copyConfig membuang cache),
server gating ticket/PSK ikut
setting inbound, tanpa early
data, ECH unsafe PSK di inner.
Field JSON yang hilang ditambah,
cache global 128, QUIC ikut
setting, vendor binder+inner
psk_modes. Pengetatan: server
default tanpa ticket persis Go.
Bug Go hellogolang+ECH tidak
dimimikri. Probe tls-psk-ech
48 ALL PASS lokal+VPS, suite VPS
-j 3 1.688/0/90, struktur
1.097/1.097. Berikutnya: publish
atas keputusan pengguna, atau gap
tersisa (firefox/safari REALITY,
HRR server Rust lawan Go, QUIC
resumption wire probe).

Increment 232 (2026-12-20): HRR
server Rust lawan Go +
curvePreferences selesai. Audit:
field hanya tlsSettings, 7 nama
ParseCurveName, bogus di-log +
dibuang, urutan config diabaikan,
server PQ > sudah-share >
preferensi (HRR bila perlu),
client TCP hanya unsafe dibentuk
(uTLS copyConfig membuang field),
QUIC native ikut. JSON/convert/
builder/realm-xdns convert
ter-wire, grup P521 + secp-MLKEM
+ server MLKEM encapsulation,
vendor go_curve_selection default
off. Pengetatan: default server
MLKEM + HRR persis Go, tanpa grup
mutual gagal persis Go. Bug Go
Chrome ECH+HRR tidak dimimikri.
Probing dest record >4 KiB yang
macet 10 detik diperbaiki. Probe
tls-hrr 76 ALL PASS lokal+VPS,
matrix 168/336 validasi VPS
336/336, suite VPS -j 3
1.689/0/90, struktur 1.097/1.097.
Berikutnya: publish atas keputusan
pengguna, atau gap tersisa
(firefox/safari REALITY, QUIC
resumption/curve wire probe,
builder API trafik khusus).

Increment 233 (2026-12-20):
firefox/safari REALITY selesai, premis
audit berubah. Go tidak menolak hello
firefox/safari; auth menuntut share
MLKEM sebelum X25519 opsional,
kegagalan 218 bergantung flight dest.
Beda nyata: flight natural Rust lebih
panjang (EE 37 vs Go 32 karena ALPN h2
+ ack SNI disuppress sejak 229, cert
rcgen ~350 vs cert temp Go 178),
sehingga dest record pendek yang
diterima Go ditolak Rust. Fix: REALITY
server tanpa ALPN (NextProtos nil
persis Go), ack SNI upstream, cert
temp bentuk Go persis (mldsa 3.509,
offset 126). Melonggarkan ke parity,
bukan pengetatan. Probe reality-
fingerprint 52 ALL PASS lokal+VPS (18
fingerprint x 4 kombinasi, boundary EE
32/31 + Certificate 213/212 identik),
reality-flight 38 + reality-verify 37
+ tls-ech ALL PASS lokal, tes reality
21/0. Section ECH hs.rs sempat hilang
saat restore arsip vendor lalu
direkonstruksi persis Go dan
terverifikasi probe tls-ech; diff
vendor 23 file 178.594 byte
merekonstruksi vendor dari arsip.
Suite VPS -j 3 1.690/0/90, struktur
1.097/1.097. Berikutnya: publish atas
keputusan pengguna (refresh release
notes 225-233, keluarkan
md/tracked.patch), atau gap tersisa
(randomized REALITY share, QUIC
resumption/curve wire probe, builder
API trafik khusus).

Increment 234 (2026-12-20):
randomized generator persis distribusi
uTLS (share MLKEM koin 0,5 independen,
grup 0,71, preset per proses TLS 1.3
dipaksa, hellorandomized* per dial,
tanpa slot ECH di kedua binary —
koreksi gap 220) + probe wire QUIC:
Go hysteria/xhttp QUIC ChromeParrot
mengabaikan curvePreferences client
dan tidak membawa session cache (tanpa
PSK/early_data/0-RTT), Rust digating
sama; curvePreferences server QUIC
HRR+P-384 semua kombinasi, client Go
parrot gagal HRR (bug Go tidak
dimimikri). Probe tls-randomized 30
ALL PASS lokal+VPS, quic-resumption
62 ALL PASS VPS, all_fingerprints 853
PASS VPS. Suite VPS -j 3 1.691/0/90,
struktur 1.097/1.097. Berikutnya:
publish atas keputusan pengguna
(refresh release notes 225-234,
keluarkan md/tracked.patch), atau gap
tersisa (hello ChromeParrot QUIC,
quicParams xhttp, builder API trafik
khusus).

Increment 235 (2026-12-20): hello
ChromeParrot QUIC persis Go apernet
quic-go (cipher TLS1.3 saja, 12
ekstensi shuffle incl ALPS/trust_
anchors/ECH GREASE/TP, TP dipin
idle 30s window 6.291.456/15.728.640
bidi 100 uni 103 max_udp 1472
datagram 65536 version_information
GREASE google ORIG, SCID 0 DCID 8
PN 1 paket 1250 tanpa coalescing,
chaos CRYPTO + split head/tail)
untuk hysteria+xhttp default;
disableChromeParrot + masque native;
fingerprint config diabaikan saat
parrot; ECH asli jalan di bawah
parrot. Probe quic-chrome-parrot
245 ALL PASS VPS, suite VPS -j 3
1.691/0/90, struktur 1.097/1.097.
Berikutnya: publish atas keputusan
pengguna (refresh release notes
225-235, keluarkan md/tracked.patch),
atau gap tersisa (quicParams xhttp,
builder API trafik khusus).

Increment 236 (2026-12-20):
plumbing quicParams xhttp persis Go
splithttp dialer/hub: disableChromeParrot
native (TP default stream 2.097.152/
conn 3.145.728 idle 300s bidi 0 uni
100), window/idle/maxIncomingStreams/
keepalive (quicParams > xmux > 10s)
client, congestion reno/bbr/
force-brutal dua sisi ("brutal" error,
Go panic), parrot menimpa pinning,
server window/idle/streams/GSO/MTU/
disableStatelessReset (vendor
quinn-proto), downloadSettings leg,
JSON + builder API prost, semua
protokol carrier + vless. Probe
xhttp-quic-params 104 ALL PASS VPS,
regresi chrome-parrot 244 ALL PASS,
matrix 169/338 run-test + convert pb
338/338, suite VPS -j 3 1.693/0/90,
struktur 1.097/1.097. Berikutnya:
publish atas keputusan pengguna
(refresh release notes 225-236,
keluarkan md/tracked.patch), atau gap
tersisa (builder API trafik khusus,
masque quicParams, byte client
sesudah ClientHello mirror dest).

Increment 237 (2026-12-20):
plumbing quicParams masque persis Go
dialer/hub: field quic_params
Dial/ListenSettings + 4 situs wiring
(conf + builder API client/server)
yang sebelumnya membuang
finalmask.quicParams diam-diam;
masque_choice ("" /bbr/brutal -> BBR
standard, force-brutal -> Brutal,
reno -> default sender, unknown ->
error; JSON ditolak di config build
persis Go infra/conf, timing transport
client dial-dulu/server sebelum bind
untuk builder API); window default
quic-go 2.097.152/3.145.728 (bukan
8/20 MiB hysteria), idle 0->30s,
keepalive quicParams > xmux > 10s
(xmux negatif mati), client bidi 0,
server maxIncomingStreams/
disableStatelessReset, TP datagram
16383 + max_udp 1452 persis Go
(vendor quinn-proto
max_datagram_frame_size override:
buffer 16 KiB bikin CONNECT-IP macet
di bawah pacing BBR). Default
congestion Cubic -> BBR standard.
Probe masque-quic-params 93 ALL PASS
VPS (TP client go==rs, custom,
disableChromeParrot tanpa efek,
congestion 5 nilai x 2 sisi, unknown
client/server, trafik CONNECT-IP
17.000 byte 4 kombinasi). Matrix
170 pasangan/340 JSON run-test
340/340 VPS, pair baru valid binary
Go. Suite + struktur: lihat
SYSTEM_STATUS. Berikutnya: increment
238 lengkapi matrix + example
client/server lengkap (permintaan
pengguna), atau publish atas
keputusan pengguna (refresh release
notes 225-237, keluarkan
md/tracked.patch).

Increment 238 (2026-12-20): matrix
lengkap 277 pasangan/554 JSON (semua
66 fingerprint, resumption,
allowInsecure, ECH DNS-query, xhttp
mode/download/congestion, masque
h2/reno/force-brutal/warp, hysteria
native, transport/protocol settings
variants, ssh variants, fitur
top-level variants; 31 invalid
tercatat) + examples/client.json +
server.json lengkap lolos run-test
xray-rs dan Go. Validasi VPS
run-test 554/554, convert+pb-run
550/554 (allowInsecure deviasi + tcp
header http/acceptProxyProtocol pb
Unsupported jujur), Go 505/554
(sisanya ekstensi/deviasi tercatat).
Bug diperbaiki: PEM warp, convert
socks accounts list, vmess security
none/zero -> AUTO. Suite VPS -j 3
1.695/0/90, struktur 1.097/1.097.
Berikutnya: publish atas keputusan
pengguna (refresh release notes
225-238, keluarkan md/tracked.patch),
atau runtime tcp header http +
acceptProxyProtocol.

Increment 239 (2026-12-21): runtime
tcp header http + acceptProxyProtocol
tuntas. Header http JSON+builder+
convert utuh (default Go, di dalam
TLS, client/server asimetris persis
Go, Date + error response 404/400),
wiring inbound/carrier/vless/freedom.
acceptProxyProtocol 4 hub
tcp/ws/httpupgrade/grpc(sockopt) +
pisah dari receiveOriginalDestAddress,
listener REQUIRE PROXY v1/v2 paling
luar, source terbukti routing, tanpa
header ditolak, warning log persis
Go. Probe tcp-header-proxy 48 ALL
PASS lokal+VPS. Matrix run-test
554/554, convert+pb-run 553/554 (sisa
allowInsecure deviasi). Suite VPS
-j 3 1.695/0/90, struktur
1.097/1.097. Berikutnya: publish
atas keputusan pengguna (refresh
release notes 225-239, keluarkan
md/tracked.patch, recount+secret
scan), atau gap perilaku berikutnya.

Increment 240 (2026-12-21): mirror
byte client ke dest REALITY persis Go
MirrorConn selesai. Audit: mirror
hanya selama akuisisi ClientHello,
readFromUntil read-ahead needs+512
sehingga byte pipelined sesudah
ClientHello (CCS/early appdata) ikut
ter-mirror + tertahan handshake,
berhenti sesudah auth sukses,
fallback meneruskan sisanya,
ClientHello terfragmentasi diterima.
Rust kini sama (mirror per chunk,
fragmentasi, replay excess, fallback
tanpa ganda). Probe reality-mirror 26
ALL PASS lokal+VPS, regresi flight 38
+ verify 37 + spider + probe 20 ALL
PASS lokal+VPS, suite VPS -j 3
1.695/0/90, struktur 1.097/1.097.
Berikutnya: publish atas keputusan
pengguna (refresh release notes
225-240, keluarkan md/tracked.patch,
recount+secret scan), atau gap
perilaku berikutnya.

Increment 241 (2026-12-21): VLESS
fallback tuntas persis Go (seleksi
name/alpn/path + ekspansi bucket
default + substring terpanjang,
xver header PROXY 1/2, direct-dial
retry 5x100 bypass routing, field
type ter-wire JSON/builder/convert/
api, dest numerik/unix, default ALPN
server h2,http/1.1 persis
GetTLSConfig). Probe vless-fallback
26 ALL PASS lokal+VPS, matrix
554/554 + convert 553/554, suite VPS
-j 3 1.696/0/90, struktur
1.097/1.097. Koreksi: fallback-replay
decryption bukan gap (Go tidak
me-wire), logger ~508 log_*.
Berikutnya: publish atas keputusan
pengguna (refresh release notes
225-241, keluarkan md/tracked.patch,
recount+secret scan), atau
sniffing domainsExcluded +
sendThrough/viaCidr (pengetatan
sendThrough keputusan terpisah
pengguna), atau istirahat.

Increment 242 (2026-12-21): sniffing
domainsExcluded/ipsExcluded semua
prefix persis Go (bare=keyword,
domain/full/keyword/regexp/geosite,
matcher registry, destOverride
normalisasi+unknown error, builder
type benar, convert rule asli,
reverse VLESS tak lagi membuang
excluded; sniffed_domain tak lagi
bocor ke routing bila excluded) +
sendThrough/viaCidr (parse
origin/srcip/IP//prefix random,
bind source TCP+UDP semua dialer,
dialerProxy menonaktifkan persis
Go, builder via/via_cidr, convert
via/via_cidr). Pengetatan disetujui:
IP non-lokal gagal dial, domain
ditolak unable to send through.
Probe sniffing-sendthrough 40 lokal
(UDP skip EPERM) + 44 VPS ALL PASS
kedua binary. Matrix 280/560
run-test 560/560 convert 559/560
(sisa allowInsecure deviasi).
Suite VPS -j 3 1.696/0/90, struktur
1.097/1.097. Berikutnya: increment
243 dns-router SlowDNS (ekstensi,
antrean pengguna), publish atas
keputusan pengguna, atau istirahat.

Increment 243 (2026-12-21): inbound
dns-router SlowDNS EKSTENSI (bukan
parity Go) atas permintaan
pengguna: satu listener UDP
(53 langsung butuh root/
CAP_NET_BIND_SERVICE) route QNAME
suffix terpanjang batas label
case-insensitive ke backend
SlowDNS lokal per domain/protokol,
unknown REFUSED, payload utuh,
ID rewrite/restore + karantina,
tabel inflight terbatas,
fingerprint question, statistik
agregat; JSON+convert pb ekstensi
+builder API; matrix
dns-router-slowdns 281/562.
Deviasi referensi: cek RD reply
dibuang (SlowDNS RD=0 vs query
RD=1). Probe VPS 7 ALL PASS (ssh+
socks SlowDNS echo 17.000 satu
port, longest suffix, REFUSED),
lokal SKIP UDP EPERM; tes 3/0.
Matrix run-test 562/562 convert+pb 561/562 (sisa allowInsecure deviasi), suite VPS -j 3
1.699/0/90, struktur 1.097/1.097.
Gap: TCP DNS/DoH/hot reload/health
check belum ada. Berikutnya:
publish atas keputusan pengguna
(refresh release notes 225-243,
keluarkan md/tracked.patch,
recount+secret scan) atau
istirahat.

Increment 244 (2026-12-21): loopback
outbound tuntas. Sebelumnya config
loopback ditolak Unsupported, handler
nol konstruksi, sniffing tak ada di
JSON/pb/convert/builder. Kini JSON
inboundTag+sniffing, dispatch ulang
inboundTag diganti + sniffing_request
+ skipDNSResolve persis Go
proxy/loopback, TCP+UDP, prost nyata,
builder API + convert pb sniffing,
matrix loopback-outbound 282/564
(entri invalid dicabut). Probe 6/6
lokal + 6/6 VPS kedua binary (socks->
loopback sniffing routeOnly, echo
17.000, Host lain blackhole). Matrix
run-test 564/564 convert+pb 563/564
(sisa allowInsecure deviasi), suite
VPS -j 3 1.700/0/90, struktur
1.097/1.097. Gap: builder traffic +
UDP loopback tak diprobe terpisah,
dialerProxy+loopback Unsupported
belum diaudit. Berikutnya: publish
atas keputusan pengguna (refresh
release notes 225-244, keluarkan
md/tracked.patch, recount+secret scan)
atau istirahat.

Increment 245 (2026-12-21): build
Windows CI diperbaiki (commander unix
listen cfg unix/abstract linux-android,
platform lain Unsupported eksplisit,
unused/dead-code cfg dibersihkan) +
warning manifest (homepage redundant
root/vendor dihapus, profile non-root
vendor kcp-tokio/smux dihapus netral
karena tak pernah berlaku). Check
windows-gnu all-targets -D warnings
EXIT 0 di VPS, suite Linux VPS -j 3
1.700/0/90. Runtime windows/macos +
build msvc/darwin menunggu Actions.

Increment 246 (2026-12-21): merge
dependabot (rcgen 0.14.12, chacha20poly1305
0.11.0, mlua 0.12.3, base64 0.23.1, ipnet
2.12.3) API break diperbaiki + CI hijau:
fmt bersih, clippy all-targets EXIT 0
(17 lint struktur-Go di-allow spesifik),
windows-gnu check -D warnings EXIT 0,
cargo test --locked penuh VPS -j 3
1.700/0/90. Runtime windows/macos
menunggu Actions.
