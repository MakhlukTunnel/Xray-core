# SSH client and server

SSH adalah ekstensi xray-rs. Implementasi pertama membuka satu sesi SSH yang
diautentikasi untuk banyak channel `direct-tcpip`, sehingga tujuan TCP dapat
diakses melalui server SSH biasa. Referensi kontrak client adalah MT-Box;
server pembanding independen untuk increment ini adalah OpenSSH lokal.

## Konfigurasi

```json
{
  "inbounds": [{
    "tag": "local", "protocol": "socks", "listen": "127.0.0.1", "port": 1080
  }],
  "outbounds": [{
    "tag": "ssh", "protocol": "ssh",
    "settings": {
      "address": "ssh.example.com", "port": 22,
      "username": "user", "password": "replace-me",
      "connectTimeout": 15, "keepAlive": 30, "compression": false
    },
    "streamSettings": { "network": "tcp", "security": "none" }
  }]
}
```

`privateKey` menerima teks private key inline yang didukung russh. Untuk key
terenkripsi, berikan `privateKeyPassphrase`. Jika password dan key diberikan,
password dicoba dahulu, kemudian key jika password ditolak. Error parsing key
tidak menyertakan isi key atau passphrase. Tidak ada SSH agent atau metode
keyboard-interactive pada increment ini.

`hostKey` opsional berisi fingerprint `SHA256:...` server. Bila disetel, kunci
yang berbeda ditolak saat handshake. Bila tidak disetel, kunci pertama
diingat selama umur outbound; perubahan kunci pada koneksi berikutnya ditolak.
Penyimpanan ini berada di memori, bukan file known_hosts, dan direset ketika
outbound dibuat ulang.

`port` default 22. `connectTimeout` mencakup dial, TLS, handshake SSH,
autentikasi dan pembukaan channel; rentangnya 1..300 detik. `keepAlive` 0..600
detik, dengan 0 mematikan keepalive. Compression default mati.

## Carrier dan lifecycle

Outbound carrier yang tersedia adalah `tcp`/`raw`, dengan security `none` atau
`tls`, HTTP Custom khusus SSH, dan SlowDNS. TLS menggunakan `tlsSettings` yang
sama dengan konfigurasi stream lainnya; setelah TLS tersambung, handshake SSH
tetap dijalankan. HTTP Custom dijelaskan pada bagian berikut. SlowDNS memakai
DNS/KCP/Noise/smux sebagai stream sebelum handshake SSH:

```json
{
  "network": "slowdns",
  "security": "none",
  "slowdnsSettings": {
    "domain": "t.example.com",
    "publicKey": "<64 hex characters>",
    "resolver": "1.1.1.1",
    "qtype": "txt",
    "udpLimit": 1232
  }
}
```

Saat ini dial runtime hanya mendukung resolver UDP. DoT/DoH masih gap runtime;
QTYPE `auto` mencoba kandidat berurutan, tetapi fallback tersebut belum diuji
interop end-to-end terhadap mt-box/rust_proxy. Carrier yang sama sudah dirakit pada
SOCKS5, HTTP, VMess, VLESS dan Trojan outbound, tetapi hasil konfigurasi saja
belum membuktikan interoperabilitasnya.
Konfigurasi carrier SSH yang belum didukung ditolak. UDP menggunakan API paket
terpisah (`connect_packet`), dengan UDPGW atau DNS-over-TCP; pemanggilan API
byte stream untuk UDP ditolak. Settings SSH yang belum
dikenali juga ditolak agar konfigurasi MT-Box tidak diterima diam-diam dengan
perilaku berbeda.

Sesi digunakan kembali untuk channel-channel berikutnya dan dibangun ulang
jika sesi lama sudah terputus sebelum channel baru dibuka. Penolakan satu
tujuan tidak membatalkan channel lainnya. Timeout atau pembatalan handshake
menghentikan task carrier. `close()` outbound serta penutupan instance
membatalkan sesi dan channel aktif; koneksi baru ditolak setelah shutdown.

## HTTP Custom khusus SSH

Gunakan stream settings berikut pada outbound SSH:

```json
{
  "network": "httpcustom",
  "security": "none",
  "httpcustomSettings": {
    "host": "ssh.example.com",
    "path": "/tunnel",
    "readResponse": true,
    "rawRequest": {
      "template": "GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]",
      "responseTimeoutMs": 10000
    }
  }
}
```

`rawRequest` menerima string atau objek `template`/`responseTimeoutMs`.
Payload dikirim utuh tanpa menambahkan request Upgrade otomatis. Marker
`[split]` memisahkan write tanpa delay; `[split_delay=N]` memberi delay lokal
0..2000 ms. Marker host, ip, sni, path, method, protocol, port, host_port, ssh,
ua, crlf, cr, lf, lfcr, crlf*2 dan real_raw tidak membedakan kapitalisasi.
`[rotate=a;b]` berputar antar koneksi dan `[random=a;b]` memilih alternatif
acak. Marker yang tidak dikenali dipertahankan literal. `[auth]` dan
`[proxy_auth]` kosong karena integrasi upstream HTTP proxy belum tersedia.

Host default ke SNI TLS, lalu alamat dial SSH. Security `tls` membungkus socket
sebelum payload dikirim. `readResponse: false` menyerahkan stream ke SSH segera
setelah payload selesai ditulis. Default true mengonsumsi hingga empat respons
HTTP dan body Content-Length/chunked, kembali pada 101 atau byte non-HTTP.
Respons 301/403/407 dikonsumsi sesuai referensi MT-Box; tidak ada redirect
otomatis atau autentikasi SSH yang dilewati. Byte banner yang sudah terbaca
diputar ulang ke SSH tanpa framing WebSocket.

Timeout payload/respons 100..30000 ms meliputi write, delay, dan pembacaan
respons; timeout koneksi SSH tetap menjadi batas keseluruhan. Header respons
dibatasi 16 KiB, body 32 KiB dan trailer chunked total 16 KiB. Payload kosong,
NUL, parameter delay salah, dan penggunaan HTTP Custom selain pada outbound
SSH ditolak. Outbound HTTP Custom lulus interop langsung ke TCP front/SSH inbound
`rust_proxy` dengan empat channel TCP serentak dan `[split_delay=1]`; lihat
[reproduksi](../testing/interop/ssh/README.md). Server HTTP Custom xray-rs dan
integrasi dialerProxy belum tersedia.

## SSH inbound dan UDP

SSH inbound menerima private host key OpenSSH dan daftar client dengan password
atau public key. Channel `direct-tcpip` membentuk tujuan TCP dan melewati
dispatcher/routing xray-rs. Listener menerima raw TCP; TLS dapat membungkus
listener lewat `streamSettings.security: "tls"`. Contoh konfigurasi:

```json
{
  "inbounds": [{
    "tag": "ssh-in", "protocol": "ssh", "listen": "0.0.0.0", "port": 2222,
    "settings": {
      "hostKey": "-----BEGIN OPENSSH PRIVATE KEY-----\\n...\\n-----END OPENSSH PRIVATE KEY-----",
      "clients": [{"username":"alice", "password":"replace-me"}],
      "banner": "file:/etc/xray/ssh-banner.txt",
      "maxChannels": 256,
      "authenticationTimeout": 60,
      "idleTimeout": 600
    },
    "streamSettings": {"network":"tcp", "security":"none"}
  }]
}
```

`hostKey` harus stabil agar fingerprint server tidak berubah setiap start.
`banner` opsional dan hanya menerima `file:/<absolute-path>`; file dibaca saat
konfigurasi dibuat, maksimal 16 KiB UTF-8. Isi file dikirim sebagai banner SSH
sebelum autentikasi. Baris baru dan tab diperbolehkan; control character lain
ditolak.
Setiap akun perlu password, publicKey, atau keduanya. Batas `maxChannels` berlaku
bersama untuk listener ini; channel yang melewati batas ditolak. Shell, exec,
SFTP, forwarding terbalik, dan port-forward global tidak diaktifkan; server ini
menyediakan forwarding `direct-tcpip` untuk alur proxy. Server mengonfirmasi
channel sebelum dispatcher menyelesaikan dial outbound, jadi kegagalan dial
diterima sebagai penutupan channel sesudahnya. Penyempurnaan deferred channel
accept dan batas per-user masih terbuka.

Modul UDPGW client dan server tersedia di `proxy/udpgw/`, tanpa wajib
menjalankan daemon UDPGW terpisah. SSH TCP dapat dipakai tanpa modul tersebut.
Pengelolaan UDPGW cukup melalui konfigurasi startup, tanpa service/RPC khusus
atau Add/Remove listener UDPGW lewat HandlerService. Opsi gateway pada outbound
SSH tetap bagian konfigurasi SSH; API paket internal bukan RPC pengelolaan.
DNS-over-TCP berjalan tanpa UDPGW, tetapi tidak mencakup UDP umum.
Mengganti carrier SSH ke SlowDNS atau HTTP Custom tidak menghilangkan kebutuhan
framing datagram jika trafik yang dibawa adalah UDP.

Settings tambahan outbound SSH:

```json
{
  "udpEnabled": true,
  "dnsOverTcp": true,
  "udpGatewayHost": "127.0.0.1",
  "udpGatewayPorts": [7300, 7200, 7100, 7400, 7500]
}
```

Nilai di atas adalah default. `udpEnabled: false` menolak semua koneksi paket,
termasuk DNS-over-TCP. Dengan `dnsOverTcp: true`, tujuan UDP port 53 dibuka
sebagai channel TCP ke resolver yang sama dengan framing panjang DNS big-endian.
Tujuan UDP lain memakai satu channel SSH bersama ke UDPGW; daftar port dicoba
berurutan. Host gateway harus berupa IP loopback, daftar port berisi 1..64 port
nonzero. Tujuan domain UDP di-resolve secara lokal sebelum dikirim ke gateway;
integrasi resolver DNS core untuk tahap ini belum tersedia.

Konfigurasi server UDPGW pada mesin server SSH, misalnya bersama OpenSSH:

```json
{
  "inbounds": [{
    "tag": "ssh-udpgw", "protocol": "udpgw",
    "listen": "127.0.0.1", "port": 7300,
    "settings": { "maxClients": 64, "maxFlows": 128, "idleTimeout": 120 }
  }],
  "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
}
```

Server SSH harus mengizinkan channel `direct-tcpip` menuju listener tersebut.
Listener UDPGW hanya menerima raw TCP loopback; TLS, sniffing, dan bind publik
ditolak. `maxClients` 1..1024 membatasi carrier, `maxFlows` 1..4096 membatasi
flow per carrier, dan `idleTimeout` 1..3600 detik melepas socket yang idle.
Setiap tujuan UDP melewati router dan packet connector outbound; kegagalan
outbound tidak dialihkan diam-diam ke direct. Saat ini connector tersedia
untuk freedom, SSH, dan adapter pool outbound. Counter outbound menghitung
byte payload; statistik user dan kebijakan lengkap masih pekerjaan parity.

Framing menjaga paket kosong, alamat IPv4/IPv6, ID flow, serta length/ID
little-endian dan port big-endian. Client dibatasi 4096 flow aktif, antrean
baca/tulis masing-masing 2 MiB, serta antrean per flow 64 paket. Server memiliki
antrean balasan 32 frame per carrier. Balasan dibuang saat antrean penuh agar
satu flow lambat tidak memblokir yang lain. ID tidak digunakan ulang dalam
satu channel: setelah 65535 alokasi, channel ditutup dan dial berikutnya
membangun gateway baru; flow aktif pada channel lama ikut berakhir.
Cleanup mengikuti frame kosong `REBIND|DNS` MT-Box, dengan idle timeout sebagai
cadangan jika antrean cleanup penuh. Flow idle dibuat lagi ketika paket baru
datang. Tidak ada retry otomatis untuk paket yang sudah dikirim saat putus.

**Integrasi TUN:** UDP dari `TunRunner` memakai API paket untuk SSH/freedom.
Relay menjaga paket kosong, panjang datagram, serta operasi baca/tulis serentak;
error, idle timeout atau pembatalan menutup kedua endpoint. Runner melacak task
flow dan membatalkannya ketika shutdown. Handshake dan relay mengambil timeout
policy; timeout UDP ipstack juga tetap berlaku (default 30 detik tanpa trafik).
Balasan yang melebihi MTU menutup flow dengan error, tidak dipotong menjadi
datagram berbeda. Fragmentasi IP dan pesan ICMP Packet Too Big belum tersedia.
FakeDNS dapat memulihkan domain sebelum routing tanpa mengubah network UDP.
Sniffing payload QUIC/DNS pada jalur paket belum diimplementasikan. Outbound
yang belum menyediakan packet connector tetap memakai adapter stream lama
setelah error Unsupported; kegagalan koneksi lain diteruskan tanpa fallback.

Tes perangkat TUN simulasi menjalankan parser/serializer IP, pemilihan flow,
dispatcher dan echo UDP IPv4/IPv6. Tes SSH menjalankan entry point flow runner
melalui raw dan HTTP Custom, termasuk paket kosong/60 KB serta shutdown;
MTU 65535 dipakai hanya untuk skenario paket besar itu. Driver TUN sistem,
izin perangkat, dan perubahan route OS belum diuji pada increment ini. Antrean
ingress ipstack lama masih unbounded, sehingga pembatasan memorinya merupakan
pekerjaan lanjutan. Ingress SOCKS5 UDP ASSOCIATE memakai API paket baru;
mixed inbound dan sniffing UDP masih perlu integrasi.

**Batas interop:**
Flag DNS pada server xray-rs diteruskan ke nameserver dari /etc/resolv.conf
(fallback 8.8.8.8/1.1.1.1). Pemilihan outbound tetap memakai alamat DNS yang
diminta client; respons mempertahankan tujuan tersebut. Tes resolver lokal
lulus, tetapi interop UDPGW langsung dengan binary MT-Box/rust_proxy belum
diuji. Statistik, kebijakan, dan seluruh skenario upstream UDPGW masih terbuka.

## Verifikasi

```sh
cargo test --locked --lib proxy::ssh::tests -- --nocapture
cargo test --locked --lib httpcustom -- --nocapture
cargo test --locked --lib proxy::udpgw -- --nocapture
cargo test --locked --lib proxy::tun:: -- --nocapture
cargo test --locked --lib common::net::packet:: -- --nocapture
cargo test --locked --lib app::dispatcher::dispatcher_test -- --nocapture
cargo test --locked --lib proxy::ssh::tests::openssh_private_key_interop_through_config_builder -- --ignored --nocapture
cargo test --locked --lib infra::conf:: -- --nocapture
cargo test --locked --lib app::proxyman::inbound:: -- --nocapture
cargo check --all-targets --locked
```

Tes standar memakai server russh lokal dan TCP echo nyata, mencakup password,
key setelah password ditolak, host key salah/berubah, penolakan channel, TLS,
dua channel serentak, transfer 300 KB, EOF dua arah, timeout, dan shutdown
instance. Tes OpenSSH terpisah memerlukan Linux, `sshd`, `ssh-keygen` dan
direktori privilege separation `/run/sshd` yang sudah tersedia. Tes membuat
key dan konfigurasi sementara, menjalankan daemon sendiri pada loopback port
sementara, lalu menghentikannya; konfigurasi SSH sistem tidak diubah.

Pada 2026-12-09, sepuluh tes SSH termasuk OpenSSH dan reconnect lulus, 42 tes konfigurasi
lulus dan pemeriksaan seluruh target lulus. Ini membuktikan SSH TCP client
pada carrier raw/TLS untuk skenario tersebut, bukan parity seluruh fitur
MT-Box atau interop terhadap server produksi rust_proxy.

Setelah HTTP Custom ditambahkan pada tanggal yang sama, 12 tes SSH termasuk
OpenSSH raw, 7 tes carrier HTTP Custom dan 44 tes konfigurasi lulus; pemeriksaan
seluruh target juga lulus. Integrasi HTTP Custom menguji raw/TLS dan kedua mode
readResponse, dua channel per sesi serta penolakan autentikasi SSH walaupun
respons HTTP berhasil. Pengujian HTTP Custom ini memakai bridge TCP lokal ke
server SSH russh, belum endpoint HTTP Custom rust_proxy produksi.

Increment UDPGW pada tanggal yang sama: 12 tes UDPGW, 14 tes SSH termasuk
OpenSSH, 44 tes konfigurasi, dan pemeriksaan seluruh target lulus. Tes UDPGW
mencakup fixture wire, echo UDP IPv4/IPv6, paket kosong/60 KB, flow serentak,
routing blokir, counter payload, cleanup/rebind, batas flow/carrier, idle timeout,
backpressure, serta shutdown listener hasil konfigurasi. Integrasi SSH memakai
satu channel gateway bersama untuk dua flow sambil merelay TCP, melalui raw
dan HTTP Custom. DNS internal diuji dengan jawaban DNS terfragmentasi lewat
SSH TCP tanpa membuka UDPGW; pembatalan frame parsial menutup adapter agar
stream tidak dipakai kembali dalam keadaan framing rusak.
Enam tes regresi inbound juga lulus: lifecycle, VLESS WS/TLS, XHTTP/TLS,
Vision/TLS, HTTPUpgrade/TLS, dan probe REALITY.

Increment TUN pada 2026-12-09: 20 tes TUN, 14 tes SSH termasuk OpenSSH,
12 tes UDPGW, 6 tes dispatcher dan 3 tes relay paket lulus; pemeriksaan seluruh
target lulus. Pengujian mencakup perangkat simulasi IPv4/IPv6, batas MTU,
paket kosong/besar, FakeDNS mempertahankan UDP, aktivitas satu arah yang
memperpanjang idle, pembatalan relay, dan cleanup sesi ipstack setelah SSH tutup.

`russh` 0.61.1 dan komponen patched untuk SlowDNS berada di `vendor/` dan
diaktifkan lewat `[patch.crates-io]`; `primefield` dipatok ke 0.14.0-rc.9
karena dependensi elliptic-curve RC russh memakai trait field sebelum versi
final. KCP/SMUX sekarang dirakit di client SlowDNS; resolver UDP sudah dibuka,
Listener SlowDNS terhubung ke konfigurasi ingress dan dispatcher. Relay SSH melalui SlowDNS diuji lokal; interop SSH/SlowDNS dengan baseline rust_proxy/mt-box masih gap. Interop carrier UDP terhadap listener Go tersedia di `testing/interop/slowdns/README.md`. Alasan pemilihan serta cara memastikan Cargo memakai path lokal ada
di [vendor/README](../vendor/README.md). Semua build terverifikasi memakai
Cargo.lock xray-rs sendiri.

Increment SSH inbound menambahkan parser/validator, autentikasi password/public
key, server SSH russh dan alur `direct-tcpip` ke dispatcher. Tes loopback
menjalankan SSH outbound xray-rs menuju SSH inbound xray-rs, lalu echo TCP
target melalui routing. Ini belum membuktikan OpenSSH client ke inbound, TLS
inbound, multi-channel inbound, atau UDP di dalam SSH inbound.
