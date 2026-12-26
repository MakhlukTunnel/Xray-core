# Xray-install

[English](README.md) | Bahasa Indonesia

Cara termudah install & upgrade
[Xray-core (Rust)](https://github.com/MakhlukTunnel/Xray-core) di
Linux yang mendukung systemd (Debian, Ubuntu, CentOS, openSUSE,
Arch, ...). Bentuk perintah dan layout filesystem sama seperti
[XTLS/Xray-install](https://github.com/XTLS/Xray-install), jadi
install Xray yang sudah ada bisa langsung ganti binary-nya.

Arsitektur didukung: `x86_64`, `arm64`, `armv7`, `riscv64`
(target Linux yang diterbitkan repo ini; baseline glibc 2.28,
distro tua tetap jalan).

#### Filesystem Hierarchy Standard (FHS)

```
File terinstall:

- /etc/systemd/system/xray.service
- /etc/systemd/system/xray@.service
- /usr/local/bin/xray
- /usr/local/etc/xray/*.json
- /usr/local/share/xray/geoip.dat
- /usr/local/share/xray/geosite.dat
- /var/log/xray/
```

Service jalan sebagai user sistem khusus `xray`. Permission yang
diatur installer:

| Fungsi | Path | Owner:Group | Permission |
|---|---|---|---|
| Binary Xray | `/usr/local/bin/xray` | `root:root` | `0755` |
| Direktori config | `/usr/local/etc/xray/` | `root:xray` | `0750` |
| File config | `/usr/local/etc/xray/*.json` | `root:xray` | `0640` |
| Direktori asset | `/usr/local/share/xray/` | `xray:xray` | `0755` |
| Data GeoIP / GeoSite | `/usr/local/share/xray/*.dat` | `xray:xray` | `0644` |
| Direktori log | `/var/log/xray/` | `xray:xray` | `0700` |

## Pemakaian Dasar

**Install atau upgrade Xray-core**

> Kalau sesi SSH-mu lewat Xray, tambahkan
> `--manually-restart-later` saat upgrade agar disconnect tidak
> mengganggu script.

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install
```

**Update geoip.dat dan geosite.dat**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ update-geodata
```

**Hapus Xray, tapi simpan file config json dan log**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ remove
```

**Cek update Xray**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ check
```

## Install dari arsip lokal (alternatif)

Unduh [script instalasi](install-release.sh) dan zip Xray untuk
arsitekturmu dari
[Releases](https://github.com/MakhlukTunnel/Xray-core/releases)
(contoh x86_64):

```sh
bash install-release.sh install --local ./Xray-linux-64.zip
```

Kalau ada `Xray-linux-64.zip.dgst` di sebelah zip-nya, SHA256-nya
diverifikasi. `--geoip` dan `--geosite` juga bisa dipakai sendiri
untuk geodata lokal; yang tidak diisi memakai data bawaan.

## Pemakaian Lanjutan

**Install atau upgrade Xray lewat proxy**

```sh
bash -c "$(curl -x http://127.0.0.1:8118 -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --proxy http://127.0.0.1:8118
```

`--proxy` mendukung proxy HTTP dan SOCKS, berlaku juga untuk
`update-geodata` dan `check`.

**Install versi tertentu**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --version v26.12.22
```

**Install atau upgrade Xray + aktifkan `logrotate`** (`HH:MM:SS`)

> Xray tidak menulis log ke `/var/log/xray/*.log` secara default;
> atur path file log di config dulu.

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --logrotate 01:23:45
```

```
File terinstall:

- /etc/systemd/system/logrotate@.service
- /etc/systemd/system/logrotate@.timer
- /etc/logrotate.d/xray
```

**Install atau upgrade Xray tanpa geodata**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --without-geodata
```

**Hapus Xray, termasuk file config json dan log**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ remove --purge
```

## Opsi lain

`install` juga menerima:

| Opsi | Keterangan |
|---|---|
| `--beta` | Install pre-release terbaru, kalau ada |
| `--force` | Paksa instalasi |
| `--reinstall` | Install ulang versi saat ini |
| `--no-update-service` | Pertahankan file service yang ada |
| `--without-logfiles` | Lewati pembuatan direktori log |
| `--manually-restart-later` | Jangan restart service saat upgrade |

## Mode loading config dan banyak instance

Mode single-file adalah default: instance default membaca
`/usr/local/etc/xray/config.json`. Jalankan instance `a` dengan
`systemctl enable --now xray@a` untuk membaca
`/usr/local/etc/xray/a.json`.

Set `JSONS_PATH` saat install atau upgrade untuk beralih ke mode
multi-file:

```sh
JSONS_PATH=/usr/local/etc/xray bash install-release.sh install
```

Instance default lalu membaca `JSONS_PATH/`, sedangkan instance
`a` membaca `JSONS_PATH/a/`. Setiap instance menggabungkan semua
file config JSON di direktorinya sendiri.

`DAT_PATH` dan `JSON_PATH` juga bisa di-override lewat environment
untuk memindah direktori geodata dan config.

## Pemakaian Lainnya

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ help
```

## Permission file sertifikat

Saat mereferensikan sertifikat dan private key lewat path file di
config Xray, user atau grup `xray` butuh permission baca (`r`) di
file tersebut, dan permission traversal (`x`) di direktorinya dan
semua direktori induk (termasuk target symlink), tanpa permission
tulis. User dan grup lain tidak boleh bisa membaca private key.
Permission ini harus tetap berlaku sesudah renewal otomatis.
