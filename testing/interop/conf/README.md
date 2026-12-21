# infra/conf interop (increment 175)

`conf175.go` is an independent Go peer built from the read-only
Xray-core baseline. It prints deterministic proto bytes / error text
for geodata, finalmask mask builds, quicParams, bandwidth, KCP,
Hysteria, WebSocket and HTTPUpgrade config builds, compared against
the Rust build layer in `infra/conf/{geodata,transport_finalmask,transport_method}.rs`.

Build and run from the baseline checkout:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-conf175-go \
  ~/workspace/projects/xray-rs/testing/interop/conf/conf175.go
/tmp/xray-conf175-go
```
