# syntax=docker/dockerfile:latest
# xray-rs (Rust port of Xray-core) — main architectures (linux/amd64, linux/arm64).
#
# The builder runs for the target platform (arm64 builds under QEMU in CI,
# which is slow but needs no cross-linker setup). For the additional
# architectures see Dockerfile.usa, which cross-compiles instead.
# The binary is dynamically linked against glibc, so the runtime image is
# Debian slim, not distroless/static as in the Go upstream.
FROM rust:1-slim AS build

# C toolchain for crates that compile C sources (ring, vendored Lua, ...).
# cmake is required by libz-ng-sys (flate2's zlib-ng backend).
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config cmake \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
# Edition 2024 requires Rust >= 1.85; the floating rust:1 tag satisfies that.
# -j 2 keeps memory use bounded on small builders (single large crate).
RUN cargo build --release --locked --bin xray -j 2 \
 && cp target/release/xray /usr/local/bin/xray

# Geodata assets, same upstream source the Go project packages.
ADD https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-full.dat /tmp/geodat/geoip.dat
ADD https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geosite-expand.dat /tmp/geodat/geosite.dat

# Split config directory, mirroring upstream layout; override by mounting
# your own directory over /usr/local/etc/xray.
RUN mkdir -p /tmp/usr/local/etc/xray /tmp/empty
RUN cat <<'EOF' > /tmp/usr/local/etc/xray/00_log.json
{
  "log": {
    "error": "/var/log/xray/error.log",
    "logLevel": "warning",
    "access": "none",
    "dnsLog": false
  }
}
EOF
RUN for f in 01_api 02_dns 03_routing 04_policy 05_inbounds 06_outbounds \
             07_stats 08_fakedns 09_metrics 10_observatory 11_geodata \
             12_env 99_version; do \
      echo '{}' > "/tmp/usr/local/etc/xray/${f}.json"; \
    done

FROM debian:stable-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 65532 nonroot \
 && useradd -u 65532 -g 65532 -s /usr/sbin/nologin nonroot

COPY --from=build --chown=0:0 --chmod=755 /usr/local/bin/xray /usr/local/bin/xray
COPY --from=build --chown=65532:65532 --chmod=755 /tmp/empty /usr/local/share/xray
COPY --from=build --chown=65532:65532 --chmod=644 /tmp/geodat/*.dat /usr/local/share/xray/
COPY --from=build --chown=0:65532 --chmod=750 /tmp/empty /usr/local/etc/xray
COPY --from=build --chown=0:65532 --chmod=640 /tmp/usr/local/etc/xray/*.json /usr/local/etc/xray/
COPY --from=build --chown=65532:65532 --chmod=700 /tmp/empty /var/log/xray

VOLUME /usr/local/etc/xray
VOLUME /var/log/xray

ARG TZ=Etc/UTC
ENV TZ=$TZ
# xray.location.asset, so geoip.dat/geosite.dat are found outside the
# executable directory.
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray/

USER nonroot
ENTRYPOINT [ "/usr/local/bin/xray" ]
CMD [ "run", "-confdir", "/usr/local/etc/xray/" ]
