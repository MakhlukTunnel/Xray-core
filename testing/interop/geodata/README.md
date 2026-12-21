# app/geodata interop (increment 185)

`geodata.go` is an independent Go peer built from the read-only
Xray-core baseline. It prints robfig/cron next-fire times and
app/geodata construction validation errors, compared against the
Rust schedule parser and `Instance::new` in `app/geodata`.

Build and run from the baseline checkout:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-geodata185-go \
  ~/workspace/projects/xray-rs/testing/interop/geodata/geodata.go
TZ=UTC /tmp/xray-geodata185-go
TZ=Asia/Jakarta /tmp/xray-geodata185-go
TZ=America/New_York /tmp/xray-geodata185-go
```

The ignored Rust test `geodata_interop_go` runs the driver itself
under `XRAY_GEODATA185_TZ` (UTC, Asia/Jakarta, or America/New_York)
and compares every next-fire line.
