# MASQUE config / CONNECT-IP interop

`config.go` runs the official Xray-core `infra/conf` `MasqueConfig.Build`
for fixed `masqueSettings` JSON cases and prints deterministic proto
bytes or errors, plus `connectip.NewRequest` / `ParseProxyRequest`
validation and `IPRoute.Prefixes`. The Rust test
`independent_go_masque_config` (env `XRAY_MASQUE_GO`) compares the Rust
build output byte for byte. Capsule wire vectors are mirrored from the
upstream `connectip` package tests in the Rust capsule tests; run those
upstream tests in the baseline checkout for the Go side:

```sh
cd ~/workspace/projects/baselines/Xray-core
go test ./transport/internet/masque/connectip/ -run 'Capsule|Address|Route|ICMP|Checksum|Request' -count=1
go build -o /tmp/xray-masque-go \
  ~/workspace/projects/xray-rs/testing/interop/masque/config.go
XRAY_MASQUE_GO=/tmp/xray-masque-go \
  cargo test -j 2 --lib -- --ignored independent_go_masque_config
```

`h3/main.go` (increment 169) is an independent Go CONNECT-IP server
(official `connectip` proxy over quic-go HTTP/3) for the vendored
h3/h3-quinn client path. It prints its UDP address and certificate,
assigns 192.0.2.2/32, and echoes one IP packet datagram:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-masque-h3-go \
  ~/workspace/projects/xray-rs/testing/interop/masque/h3/main.go
XRAY_MASQUE_H3_GO=/tmp/xray-masque-h3-go \
  cargo test -j 2 --lib -- --ignored independent_go_h3_connect_ip
```

Needs UDP: run on the VPS, not in the UDP-blocked sandbox.

`h3client/main.go` (increment 170) is the reverse direction: the
official Go connectip client against the Rust proxy. It takes the
UDP address and base64 certificate DER as arguments, expects
192.0.2.2/32 and a full-range route, and verifies one echoed IP
packet:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-masque-h3client-go \
  ~/workspace/projects/xray-rs/testing/interop/masque/h3client/main.go
XRAY_MASQUE_H3CLIENT_GO=/tmp/xray-masque-h3client-go \
  cargo test -j 2 --lib -- --ignored independent_go_h3_client
```

`transport/main.go` (increment 171) is the transport-level peer:
mode `hub` runs the official Go `masque.Listen` hub (self-signed
ECDSA cert, prints `<addr> <base64-cert-der>`, accepts CONNECT-IP,
advertises a full IPv4 route, assigns 192.0.2.2/32, echoes one IP
packet); mode `dial <addr> <base64-cert-der>` runs the official Go
`masque.Dial` against a Rust hub and verifies the assigned address
plus one echoed packet. The Rust tests
`independent_go_masque_hub` / `independent_go_masque_dialer`
(env `XRAY_MASQUE_TRANSPORT_GO`) cover both directions over HTTP/3:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-masque-transport-go \
  ~/workspace/projects/xray-rs/testing/interop/masque/transport/main.go
XRAY_MASQUE_TRANSPORT_GO=/tmp/xray-masque-transport-go \
  cargo test -j 2 --lib -- --ignored independent_go_masque_hub independent_go_masque_dialer
```

Needs UDP: run on the VPS, not in the UDP-blocked sandbox.

`proxy/main.go` (increment 172) is the full-proxy peer: mode
`server <tcpEcho> <udpEcho> <h2|h3>` runs an official Go instance
with a MASQUE inbound (a@example.com/secret, 10.14.0.1/24 +
fd14::1/64) and freedom redirect+allow outbounds to the echo
targets, printing `<port> <base64-cert-der>`; mode
`client <serverPort> <base64-cert-der> <h2|h3> <password>` runs
dokodemo TCP/UDP inbounds into a MASQUE outbound, printing
`<tcpPort> <udpPort>`. The Rust tests
`independent_go_masque_proxy_http2` (TCP both directions; UDP is
blocked in the sandbox) and `independent_go_masque_proxy_http3`
(TCP+UDP both directions, VPS) use env `XRAY_MASQUE_PROXY_GO`:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-masque-proxy-go \
  ~/workspace/projects/xray-rs/testing/interop/masque/proxy/main.go
XRAY_MASQUE_PROXY_GO=/tmp/xray-masque-proxy-go \
  cargo test -j 2 --lib -- --ignored independent_go_masque_proxy
```
