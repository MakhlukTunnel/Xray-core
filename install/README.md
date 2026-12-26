# Xray-install

English | [Bahasa Indonesia](README.id.md)

Easiest way to install & upgrade
[Xray-core (Rust)](https://github.com/MakhlukTunnel/Xray-core) on
Linux distributions that support systemd (Debian, Ubuntu, CentOS,
openSUSE, Arch, ...). Same command shape and filesystem layout as
[XTLS/Xray-install](https://github.com/XTLS/Xray-install), so an
existing Xray installation can swap the binary in place.

Supported architectures: `x86_64`, `arm64`, `armv7`, `riscv64`
(the Linux targets this repository publishes; glibc 2.28 baseline,
so old distros work).

#### Filesystem Hierarchy Standard (FHS)

```
Installed files:

- /etc/systemd/system/xray.service
- /etc/systemd/system/xray@.service
- /usr/local/bin/xray
- /usr/local/etc/xray/*.json
- /usr/local/share/xray/geoip.dat
- /usr/local/share/xray/geosite.dat
- /var/log/xray/
```

The service runs as the dedicated `xray` system user. Permissions
set by the installer:

| Purpose | Path | Owner:Group | Permissions |
|---|---|---|---|
| Xray binary | `/usr/local/bin/xray` | `root:root` | `0755` |
| Configuration directory | `/usr/local/etc/xray/` | `root:xray` | `0750` |
| Configuration files | `/usr/local/etc/xray/*.json` | `root:xray` | `0640` |
| Asset directory | `/usr/local/share/xray/` | `xray:xray` | `0755` |
| GeoIP / GeoSite data | `/usr/local/share/xray/*.dat` | `xray:xray` | `0644` |
| Log directory | `/var/log/xray/` | `xray:xray` | `0700` |

## Basic Usage

**Install or upgrade Xray-core**

> If your SSH session goes through Xray, add
> `--manually-restart-later` when upgrading so a disconnect does
> not interrupt the script.

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install
```

**Update geoip.dat and geosite.dat**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ update-geodata
```

**Remove Xray, but keep json configuration files and logs**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ remove
```

**Check for Xray updates**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ check
```

## Install from a local archive (alternative)

Download the [installation script](install-release.sh) and the
Xray zip for your architecture from
[Releases](https://github.com/MakhlukTunnel/Xray-core/releases)
(x86_64 example):

```sh
bash install-release.sh install --local ./Xray-linux-64.zip
```

If a matching `Xray-linux-64.zip.dgst` sits next to the zip, its
SHA256 is verified. You can also use `--geoip` and `--geosite`
independently to supply local geodata; omitted options use the
bundled data.

## Advanced Usage

**Install or upgrade Xray through a proxy**

```sh
bash -c "$(curl -x http://127.0.0.1:8118 -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --proxy http://127.0.0.1:8118
```

`--proxy` supports HTTP and SOCKS proxies and also applies to
`update-geodata` and `check`.

**Install a specified version**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --version v26.12.22
```

**Install or upgrade Xray and enable `logrotate`** (`HH:MM:SS`)

> Xray does not log to `/var/log/xray/*.log` by default; set log
> file paths in your config first.

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --logrotate 01:23:45
```

```
Installed files:

- /etc/systemd/system/logrotate@.service
- /etc/systemd/system/logrotate@.timer
- /etc/logrotate.d/xray
```

**Install or upgrade Xray without geodata**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ install --without-geodata
```

**Remove Xray, including json configuration files and logs**

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ remove --purge
```

## Other options

`install` also accepts:

| Option | Description |
|---|---|
| `--beta` | Install the latest pre-release, if any |
| `--force` | Force installation |
| `--reinstall` | Reinstall the current version |
| `--no-update-service` | Keep existing service files |
| `--without-logfiles` | Skip creating the log directory |
| `--manually-restart-later` | Do not restart the service during upgrades |

## Configuration loading modes and multiple instances

Single-file mode is the default: the default instance reads
`/usr/local/etc/xray/config.json`. Start instance `a` with
`systemctl enable --now xray@a` to read
`/usr/local/etc/xray/a.json`.

Set `JSONS_PATH` when installing or upgrading to switch to
multi-file mode:

```sh
JSONS_PATH=/usr/local/etc/xray bash install-release.sh install
```

The default instance then reads `JSONS_PATH/`, while instance `a`
reads `JSONS_PATH/a/`. Each instance merges all JSON configuration
files in its own directory.

`DAT_PATH` and `JSON_PATH` can likewise be overridden in the
environment to move the geodata and config directories.

## More Usage

```sh
bash -c "$(curl -L https://github.com/MakhlukTunnel/Xray-core/raw/main/install/install-release.sh)" @ help
```

## Certificate file permissions

When referencing certificates and private keys by file path in the
Xray configuration, the `xray` user or `xray` group needs read
permission (`r`) on these files, and traversal permission (`x`) on
their directory and every parent directory (symlink targets
included), with no write permission. Unrelated users and groups
should not have read access to the private key. These permissions
must remain in place after automatic renewal.
