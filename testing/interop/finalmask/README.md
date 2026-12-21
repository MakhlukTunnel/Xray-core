# finalmask mkcp header interop

`mkcp_header.go` runs the official Xray-core `mkcp/header` conn for
every header ID (dns incl. escaped-dot domain, dtls, srtp, utp,
wechat, wireguard), three packets each, plus invalid-ID / bad-domain
errors and `infra/conf` `MkcpLegacy.Build` cases. The Rust test
`independent_go_mkcp_header` (env `XRAY_FINALMASK_GO`) compares the
Rust serialization byte for byte (DNS transaction ID masked, it is
random on both sides).

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-finalmask-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/mkcp_header.go
XRAY_FINALMASK_GO=/tmp/xray-finalmask-go \
  cargo test -j 2 --lib -- --ignored independent_go_mkcp_header
```

# finalmask realm interop

`realm.go` is an independent Go peer: it implements the realm
signaling HTTP API (register/heartbeat/events/connect/
connects/<nonce>) and a STUN binding responder, then runs the
official Xray-core realm server conn (echo) or client conn.
The Rust test `realm_interop_go` (env `XRAY_REALM_GO`, needs UDP)
proves both directions: Rust client <-> Go server and
Go client <-> Rust server, data echo after hole punching.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-realm-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/realm.go
XRAY_REALM_GO=/tmp/xray-realm-go \
  cargo test -j 2 --lib realm_interop_go -- --ignored
```

# finalmask header/custom interop

`custom.go` runs the official Xray-core `header/custom` conns:
TCP sequence handshake, UDP prefix header, and UDP standalone
handshake, as server or client. The Rust test `custom_interop_go`
(env `XRAY_CUSTOM_GO`, needs UDP) proves both directions for all
three modes with captured-var reuse.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-custom-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/custom.go
XRAY_CUSTOM_GO=/tmp/xray-custom-go \
  cargo test -j 2 --lib custom_interop_go -- --ignored
```

# finalmask xdns interop

`xdns.go` runs the official Xray-core `xdns` conns: server mode
echoes packets received through DNS queries; client mode writes
payloads (small + 600-byte fragmented) through a Go xdns client
via a UDP resolver and verifies the echo. The Rust test
`test_xdns_interop_go` (env `XRAY_XDNS_GO`, needs UDP) proves
both directions: Rust client <-> Go server and
Go client <-> Rust server.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-xdns-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/xdns.go
XRAY_XDNS_GO=/tmp/xray-xdns-go \
  cargo test -j 2 --lib test_xdns_interop_go -- --ignored
```

# finalmask noise interop

`noise.go` runs the official Xray-core `noise` conns: server mode
records the noise datagram then echoes the payload through the
noise server conn; client mode writes payload through the noise
client conn and verifies the echo. Static item and Lua script
modes. The Rust test `noise_interop_go` (env `XRAY_NOISE_GO`,
needs UDP) proves both directions.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-noise-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/noise.go
XRAY_NOISE_GO=/tmp/xray-noise-go \
  cargo test -j 2 --lib noise_interop_go -- --ignored
```

# finalmask filter interop

`filter.go` runs the official Xray-core `filter` listener/packet
conn as an echo server with a blocked CIDR, plus plain TCP/UDP
clients. The Rust test `filter_interop_go` (env `XRAY_FILTER_GO`,
needs UDP) proves both directions for TCP and UDP: blocked
loopback (127.0.0.0/8) gets no echo, allowed sources echo.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-filter-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/filter.go
XRAY_FILTER_GO=/tmp/xray-filter-go \
  cargo test -j 1 --lib filter_interop_go -- --ignored
```

# finalmask proxyprotocol interop

`proxyprotocol.go` runs the official Xray-core `proxyprotocol`
client/server wraps: server echoes and reports the header
source/destination, client sends with an optional dialer source,
plain-client sends no header. The Rust test
`proxyprotocol_interop_go` (env `XRAY_PROXYPROTOCOL_GO`) proves
both directions for v0/1/2 with no/IPv4/IPv6 source, plus REQUIRE
rejection of a plain client on both sides.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-proxyprotocol-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/proxyprotocol.go
XRAY_PROXYPROTOCOL_GO=/tmp/xray-proxyprotocol-go \
  cargo test -j 1 --lib proxyprotocol_interop_go -- --ignored
```

# finalmask udphop interop

`udphop.go` runs a plain UDP echo on several 127.0.0.1 ports and
the official Xray-core `udphop` client (local+remote, interval 5,
remoteIPs 127.0.0.0/8). The Rust test `udphop_interop_go` (env
`XRAY_UDPHOP_GO`, needs UDP) proves both directions: Rust client
hops local+remote against the Go echo ports with echo intact and
more than one remote port used, and the Go client hops its local
socket against Rust echo servers with echo intact after the hop.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-udphop-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/udphop.go
XRAY_UDPHOP_GO=/tmp/xray-udphop-go \
  cargo test -j 1 --lib udphop_interop_go -- --ignored
```

# finalmask salamander/gecko interop

`gecko.go` runs the official Xray-core `salamander` gecko conn
(fragmenting QUIC long-header packets, short-header passthrough)
and the plain salamander header conn, as echo server or client.
The Rust test `gecko_interop_go` (env `XRAY_GECKO_GO`, needs UDP)
proves both directions for gecko and plain salamander.

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-gecko-go \
  ~/workspace/projects/xray-rs/testing/interop/finalmask/gecko.go
XRAY_GECKO_GO=/tmp/xray-gecko-go \
  cargo test -j 1 --lib gecko_interop_go -- --ignored
```

# finalmask manager config interop

`manager_config.py` runs real JSON configs on both sides:
socks inbound -> freedom outbound with
`streamSettings.finalmask` -> dokodemo inbound with
finalmask -> TCP/UDP echo, for rust-client/go-server and
go-client/rust-server. Cases: TCP [proxy-protocol,
header-custom], TCP [fragment], UDP [salamander,
mkcp-legacy] header grouping, UDP [header-custom,
salamander].

```sh
python3 testing/interop/finalmask/manager_config.py \
  target/debug/xray /tmp/xray-go
```
