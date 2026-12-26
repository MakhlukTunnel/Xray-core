#!/usr/bin/env bash
#
# install-release.sh — install / upgrade / remove Xray-core (Rust)
# https://github.com/MakhlukTunnel/Xray-core
#
# Same command shape and filesystem layout as XTLS/Xray-install, so an
# existing Xray installation can swap the binary in place:
#
#   /usr/local/bin/xray                 binary
#   /usr/local/etc/xray/*.json          configuration
#   /usr/local/share/xray/geoip.dat     geodata
#   /usr/local/share/xray/geosite.dat   geodata
#   /var/log/xray/                      logs
#   /etc/systemd/system/xray.service    systemd unit
#   /etc/systemd/system/xray@.service   systemd template unit
#
# Usage:
#   bash install-release.sh install [--version vX.Y.Z] [--beta]
#   bash install-release.sh install --local ./Xray-linux-64.zip
#   bash install-release.sh update-geodata
#   bash install-release.sh remove [--purge]
#   bash install-release.sh check
#   bash install-release.sh help
#
# Environment overrides (same names as Xray-install):
#   DAT_PATH    geodata directory   (default /usr/local/share/xray)
#   JSON_PATH   config directory    (default /usr/local/etc/xray)
#   JSONS_PATH  set to enable multi-file config mode (-confdir)

set -euo pipefail

REPO='MakhlukTunnel/Xray-core'
DAT_PATH=${DAT_PATH:-/usr/local/share/xray}
JSON_PATH=${JSON_PATH:-/usr/local/etc/xray}
JSONS_PATH=${JSONS_PATH:-}
BIN_PATH='/usr/local/bin/xray'
LOG_PATH='/var/log/xray'
UNIT_PATH='/etc/systemd/system/xray.service'
UNIT_TEMPLATE_PATH='/etc/systemd/system/xray@.service'

red=$'\033[31m'
green=$'\033[32m'
reset=$'\033[0m'

COMMAND=''
VERSION=''
BETA=0
FORCE=0
REINSTALL=0
LOCAL_FILE=''
LOCAL_GEOIP=''
LOCAL_GEOSITE=''
PROXY=''
NO_GEODATA=0
NO_LOGFILES=0
NO_UPDATE_SERVICE=0
NO_RESTART=0
PURGE=0
LOGROTATE_TIME=''
TMP_DIR=''

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf -- "${TMP_DIR}"
  fi
}
trap cleanup EXIT

info() { echo "${green}$*${reset}"; }
warn() { echo "${red}warning: $*${reset}" >&2; }
die() {
  echo "${red}error: $*${reset}" >&2
  exit 1
}

# curl with optional --proxy, retries like Xray-install.
fetch() {
  local args=(-q -L --retry 5 --retry-delay 10 --retry-max-time 60)
  if [[ -n "${PROXY}" ]]; then
    args+=(--proxy "${PROXY}")
  fi
  command curl "${args[@]}" "$@"
}

usage() {
  cat <<'EOF'
Usage: bash install-release.sh <command> [options]

Commands:
  install           Install or upgrade Xray-core (Rust)
  update-geodata    Reinstall geoip.dat / geosite.dat from the latest release
  remove            Remove Xray (keeps config and logs)
  check             Check whether a newer release is available
  help              Show this help

Install options:
  --version <v>           Install a specified version, e.g. v26.12.22
  --beta                  Install the latest pre-release, if any
  -l, --local <zip>       Install from a local Xray-*.zip archive
      --geoip <file>      Use a local geoip.dat instead of the bundled one
      --geosite <file>    Use a local geosite.dat instead of the bundled one
  -p, --proxy <addr>      Download through an HTTP/SOCKS proxy
  -f, --force             Force installation even if already up to date
      --reinstall         Reinstall the currently installed version
      --without-geodata   Do not install geoip.dat / geosite.dat
      --without-logfiles  Do not create /var/log/xray
      --no-update-service Keep existing systemd unit files
      --manually-restart-later
                          Do not restart the service during an upgrade
                          (use this when your SSH session goes through Xray)
      --logrotate <HH:MM:SS>
                          Also install logrotate config + daily timer

Remove options:
      --purge             Also remove configuration files and logs

Environment:
  DAT_PATH=/usr/local/share/xray   geodata directory
  JSON_PATH=/usr/local/etc/xray    config directory
  JSONS_PATH=/usr/local/etc/xray   multi-file config mode (-confdir)
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      install | update-geodata | remove | check | help)
        [[ -z "${COMMAND}" ]] || die "only one command is allowed"
        COMMAND="$1"
        ;;
      --version)
        [[ -n "${2:-}" && "$2" != -* ]] || die "please specify a version after --version"
        VERSION="$2"
        shift
        ;;
      --beta) BETA=1 ;;
      -f | --force) FORCE=1 ;;
      --reinstall) REINSTALL=1 ;;
      -l | --local)
        [[ -n "${2:-}" && "$2" != -* ]] || die "please specify a local zip file after --local"
        LOCAL_FILE="$2"
        shift
        ;;
      --geoip)
        [[ -n "${2:-}" && "$2" != -* ]] || die "please specify a local file after --geoip"
        LOCAL_GEOIP="$2"
        shift
        ;;
      --geosite)
        [[ -n "${2:-}" && "$2" != -* ]] || die "please specify a local file after --geosite"
        LOCAL_GEOSITE="$2"
        shift
        ;;
      -p | --proxy)
        [[ -n "${2:-}" && "$2" != -* ]] || die "please specify a proxy address after --proxy"
        PROXY="$2"
        shift
        ;;
      --without-geodata) NO_GEODATA=1 ;;
      --without-logfiles) NO_LOGFILES=1 ;;
      --no-update-service) NO_UPDATE_SERVICE=1 ;;
      --manually-restart-later) NO_RESTART=1 ;;
      --purge) PURGE=1 ;;
      --logrotate)
        [[ "${2:-}" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$ ]] ||
          die "wrong time format for --logrotate, expected HH:MM:SS (e.g. 01:23:45)"
        LOGROTATE_TIME="$2"
        shift
        ;;
      -h | --help) COMMAND='help' ;;
      *) die "unknown argument: $1 (try: bash install-release.sh help)" ;;
    esac
    shift
  done
  [[ -n "${COMMAND}" ]] || COMMAND='help'
}

check_root() {
  [[ "$(id -u)" -eq 0 ]] || die "you must run this script as root"
}

# Release asset suffix for this machine; only the Linux targets this
# repository actually publishes.
detect_arch() {
  [[ "$(uname)" == 'Linux' ]] || die "this operating system is not supported"
  case "$(uname -m)" in
    amd64 | x86_64) ARCH='linux-64' ;;
    armv8 | aarch64) ARCH='linux-arm64-v8a' ;;
    armv7 | armv7l | armv8l) ARCH='linux-arm32-v7a' ;;
    riscv64) ARCH='linux-riscv64' ;;
    *) die "architecture $(uname -m) is not supported (published: x86_64, arm64, armv7, riscv64)" ;;
  esac
}

check_systemd() {
  [[ -f /etc/os-release ]] || die "don't use outdated Linux distributions"
  if [[ -d /run/systemd/system ]] || grep -qs systemd /proc/1/comm; then
    return 0
  fi
  die "only Linux distributions using systemd are supported"
}

# Install curl/unzip through the distro package manager when missing,
# same approach as Xray-install.
ensure_tools() {
  local missing=()
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v unzip >/dev/null 2>&1 || missing+=(unzip)
  [[ ${#missing[@]} -eq 0 ]] && return 0

  info "Installing missing tools: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get -y --no-install-recommends install "${missing[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y install "${missing[@]}"
  elif command -v yum >/dev/null 2>&1; then
    yum -y install "${missing[@]}"
  elif command -v zypper >/dev/null 2>&1; then
    zypper install -y --no-recommends "${missing[@]}"
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Syy --noconfirm "${missing[@]}"
  else
    die "please install ${missing[*]} manually; no supported package manager found"
  fi
}

current_version() {
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" version 2>/dev/null | awk 'NR == 1 { print $2 }'
  fi
}

# Latest release tag from the GitHub API (no jq dependency).
latest_version() {
  local url="https://api.github.com/repos/${REPO}/releases/latest"
  if [[ "${BETA}" -eq 1 ]]; then
    url="https://api.github.com/repos/${REPO}/releases?per_page=1"
  fi
  fetch -fsSL "${url}" |
    sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' |
    head -n 1
}

normalize_version() {
  local v="$1"
  [[ "${v}" == v* ]] || v="v${v}"
  echo "${v}"
}

# Download (or copy, for --local) the release zip into TMP_DIR and
# verify its sha256 against the published .dgst when available.
obtain_archive() {
  local version="$1"
  TMP_DIR="$(mktemp -d)"
  ARCHIVE="${TMP_DIR}/Xray-${ARCH}.zip"

  if [[ -n "${LOCAL_FILE}" ]]; then
    [[ -f "${LOCAL_FILE}" ]] || die "local file not found: ${LOCAL_FILE}"
    cp -- "${LOCAL_FILE}" "${ARCHIVE}"
    if [[ -f "${LOCAL_FILE}.dgst" ]]; then
      cp -- "${LOCAL_FILE}.dgst" "${ARCHIVE}.dgst"
    fi
  else
    local base="https://github.com/${REPO}/releases/download/${version}"
    info "Downloading Xray ${version} (${ARCH}) ..."
    fetch -fSL -o "${ARCHIVE}" "${base}/Xray-${ARCH}.zip" ||
      die "download failed: ${base}/Xray-${ARCH}.zip"
    fetch -fsSL -o "${ARCHIVE}.dgst" "${base}/Xray-${ARCH}.zip.dgst" ||
      warn "no .dgst file downloaded; skipping checksum verification"
  fi

  if [[ -s "${ARCHIVE}.dgst" ]] && command -v sha256sum >/dev/null 2>&1; then
    local expected actual
    expected="$(sed -n 's/^SHA256([^)]*)=[[:space:]]*//p' "${ARCHIVE}.dgst" | head -n 1)"
    actual="$(sha256sum "${ARCHIVE}" | awk '{ print $1 }')"
    if [[ -n "${expected}" && "${expected}" != "${actual}" ]]; then
      die "sha256 mismatch: expected ${expected}, got ${actual}"
    fi
    info "sha256 verified: ${actual}"
  fi

  unzip -q -o "${ARCHIVE}" -d "${TMP_DIR}/extracted" ||
    die "failed to extract ${ARCHIVE}"
  [[ -f "${TMP_DIR}/extracted/xray" ]] ||
    die "archive does not contain an xray binary"
}

ensure_user() {
  if ! id xray >/dev/null 2>&1; then
    local nologin='/usr/sbin/nologin'
    [[ -x "${nologin}" ]] || nologin='/sbin/nologin'
    [[ -x "${nologin}" ]] || nologin='/bin/false'
    useradd --system --no-create-home --shell "${nologin}" xray ||
      die "failed to create the xray system user"
  fi
}

install_geodata() {
  [[ "${NO_GEODATA}" -eq 1 ]] && return 0
  install -d -o xray -g xray -m 755 "${DAT_PATH}"
  local name src
  for name in geoip geosite; do
    src="${TMP_DIR}/extracted/${name}.dat"
    if [[ "${name}" == 'geoip' && -n "${LOCAL_GEOIP}" ]]; then
      src="${LOCAL_GEOIP}"
    elif [[ "${name}" == 'geosite' && -n "${LOCAL_GEOSITE}" ]]; then
      src="${LOCAL_GEOSITE}"
    fi
    [[ -f "${src}" ]] || die "${name}.dat not found (looked at ${src})"
    install -o xray -g xray -m 644 "${src}" "${DAT_PATH}/${name}.dat"
  done
}

install_config() {
  install -d -o root -g xray -m 750 "${JSON_PATH}"
  if [[ -n "${JSONS_PATH}" ]]; then
    install -d -o root -g xray -m 750 "${JSONS_PATH}"
  fi
  # Never overwrite an existing config; write a minimal one only on
  # a fresh install so the service has something valid to read.
  if [[ -z "${JSONS_PATH}" && ! -f "${JSON_PATH}/config.json" ]]; then
    cat >"${JSON_PATH}/config.json" <<'EOF'
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct"
    },
    {
      "protocol": "blackhole",
      "tag": "block"
    }
  ]
}
EOF
    info "Wrote a minimal ${JSON_PATH}/config.json — edit it before starting."
  fi
  # Config files: root-managed, readable by the xray group only.
  local f
  for f in "${JSON_PATH}"/*.json; do
    [[ -e "${f}" ]] || continue
    chown root:xray "${f}"
    chmod 640 "${f}"
  done
}

write_units() {
  [[ "${NO_UPDATE_SERVICE}" -eq 1 ]] && return 0

  local exec_main exec_template
  if [[ -n "${JSONS_PATH}" ]]; then
    exec_main="${BIN_PATH} run -confdir ${JSONS_PATH}"
    exec_template="${BIN_PATH} run -confdir ${JSONS_PATH}/%i"
  else
    exec_main="${BIN_PATH} run -config ${JSON_PATH}/config.json"
    exec_template="${BIN_PATH} run -config ${JSON_PATH}/%i.json"
  fi

  local unit
  for unit in "${UNIT_PATH}" "${UNIT_TEMPLATE_PATH}"; do
    local exec_start="${exec_main}"
    [[ "${unit}" == "${UNIT_TEMPLATE_PATH}" ]] && exec_start="${exec_template}"
    cat >"${unit}" <<EOF
[Unit]
Description=Xray-core (Rust)
Documentation=https://github.com/${REPO}
After=network.target nss-lookup.target

[Service]
User=xray
Environment=XRAY_LOCATION_ASSET=${DAT_PATH}
ExecStart=${exec_start}
Restart=on-failure
RestartSec=3
LimitNPROC=10000
LimitNOFILE=1000000
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "${unit}"
  done
}

write_logrotate() {
  [[ -n "${LOGROTATE_TIME}" ]] || return 0
  cat >/etc/logrotate.d/xray <<EOF
${LOG_PATH}/*.log {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    su xray xray
    create 640 xray xray
    sharedscripts
    postrotate
        systemctl kill -s SIGUSR1 xray.service >/dev/null 2>&1 || true
    endscript
}
EOF
  cat >/etc/systemd/system/logrotate@.service <<'EOF'
[Unit]
Description=Rotate %i logs

[Service]
Type=oneshot
ExecStart=/usr/sbin/logrotate /etc/logrotate.d/%i
EOF
  cat >/etc/systemd/system/logrotate@.timer <<EOF
[Unit]
Description=Daily rotation of %i logs

[Timer]
OnCalendar=*-*-* ${LOGROTATE_TIME}
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now logrotate@xray.timer
  info "logrotate enabled (daily at ${LOGROTATE_TIME})."
}

service_is_active() {
  systemctl is-active --quiet xray 2>/dev/null
}

do_install() {
  check_root
  detect_arch
  check_systemd
  ensure_tools

  local was_active=0
  service_is_active && was_active=1

  local target=''
  if [[ -n "${LOCAL_FILE}" ]]; then
    target='local archive'
  elif [[ "${REINSTALL}" -eq 1 ]]; then
    target="$(normalize_version "$(current_version)")"
    [[ "${target}" != 'v' ]] || die "--reinstall needs an existing installation"
  elif [[ -n "${VERSION}" ]]; then
    target="$(normalize_version "${VERSION}")"
  else
    target="$(latest_version)"
    [[ -n "${target}" ]] || die "could not determine the latest release version"
  fi

  local current
  current="$(current_version)"
  if [[ -n "${LOCAL_FILE}" ]]; then
    info "Installing from local archive ${LOCAL_FILE} ..."
  elif [[ -n "${current}" && "$(normalize_version "${current}")" == "${target}" &&
    "${FORCE}" -eq 0 && "${REINSTALL}" -eq 0 ]]; then
    info "Xray ${target} is already installed. Use --force or --reinstall to redo it."
    return 0
  else
    info "Installing Xray ${target} ..."
  fi

  obtain_archive "${target}"
  ensure_user

  install -o root -g root -m 755 "${TMP_DIR}/extracted/xray" "${BIN_PATH}"
  install_geodata
  install_config
  if [[ "${NO_LOGFILES}" -eq 0 ]]; then
    install -d -o xray -g xray -m 700 "${LOG_PATH}"
  fi
  write_units
  systemctl daemon-reload
  write_logrotate

  info "Installed: $("${BIN_PATH}" version 2>/dev/null | head -n 1)"
  echo "  binary:  ${BIN_PATH}"
  echo "  config:  ${JSON_PATH}/config.json"
  echo "  geodata: ${DAT_PATH}/geoip.dat, ${DAT_PATH}/geosite.dat"
  echo "  logs:    ${LOG_PATH}/"

  if [[ "${was_active}" -eq 1 && "${NO_RESTART}" -eq 0 ]]; then
    systemctl restart xray
    info "xray.service restarted."
  elif [[ "${was_active}" -eq 1 ]]; then
    warn "xray.service is still running the old binary; restart it when ready:"
    echo "  systemctl restart xray"
  else
    systemctl enable xray >/dev/null 2>&1 || true
    echo "Edit the config, then start the service:"
    echo "  systemctl start xray"
    echo "Multiple instances: systemctl enable --now xray@a  # reads ${JSON_PATH}/a.json"
  fi
}

do_update_geodata() {
  check_root
  detect_arch
  ensure_tools
  local target
  target="$(latest_version)"
  [[ -n "${target}" ]] || die "could not determine the latest release version"
  info "Updating geodata from Xray ${target} ..."
  obtain_archive "${target}"
  ensure_user
  NO_GEODATA=0
  install_geodata
  info "Geodata updated in ${DAT_PATH}."
  if service_is_active && [[ "${NO_RESTART}" -eq 0 ]]; then
    systemctl restart xray
    info "xray.service restarted."
  fi
}

do_remove() {
  check_root
  check_systemd

  systemctl disable --now xray >/dev/null 2>&1 || true
  local unit
  for unit in xray.service 'xray@*.service'; do
    systemctl stop "${unit}" >/dev/null 2>&1 || true
  done

  rm -f -- "${BIN_PATH}" "${UNIT_PATH}" "${UNIT_TEMPLATE_PATH}"
  rm -f -- "${DAT_PATH}/geoip.dat" "${DAT_PATH}/geosite.dat"
  if [[ -f /etc/logrotate.d/xray ]]; then
    systemctl disable --now logrotate@xray.timer >/dev/null 2>&1 || true
    rm -f -- /etc/logrotate.d/xray \
      /etc/systemd/system/logrotate@.service \
      /etc/systemd/system/logrotate@.timer
  fi
  systemctl daemon-reload

  if [[ "${PURGE}" -eq 1 ]]; then
    rm -rf -- "${JSON_PATH}" "${LOG_PATH}"
    info "Xray removed, including configuration and logs."
  else
    info "Xray removed. Configuration (${JSON_PATH}) and logs (${LOG_PATH}) were kept."
    echo "Remove them too with: bash install-release.sh remove --purge"
  fi
}

do_check() {
  detect_arch
  command -v curl >/dev/null 2>&1 || die "curl is required for check"
  local current latest
  current="$(current_version)"
  latest="$(latest_version)"
  [[ -n "${latest}" ]] || die "could not determine the latest release version"
  if [[ -z "${current}" ]]; then
    echo "Xray is not installed. Latest release: ${latest}"
  elif [[ "$(normalize_version "${current}")" == "${latest}" ]]; then
    info "Xray ${latest} is installed and up to date."
  else
    echo "Installed: v${current#v}"
    echo "Latest:    ${latest}"
    echo "Upgrade with: bash install-release.sh install"
  fi
}

main() {
  parse_args "$@"
  case "${COMMAND}" in
    install) do_install ;;
    update-geodata) do_update_geodata ;;
    remove) do_remove ;;
    check) do_check ;;
    help) usage ;;
  esac
}

main "$@"
