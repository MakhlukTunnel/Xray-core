# common/utils unixsocket + weak_cache interop (increment 191)

Build the Go driver from the read-only baseline checkout:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-utils191-go \
  ~/workspace/projects/xray-rs/testing/interop/utils/unixsocket.go
```

The ignored Rust test `unixsocket_interop_go` runs the driver (path in
`XRAY_UTILS191_GO`) and compares `ResolveSocketPath` and
`SplitHTTPUnixURL` over the same input matrix, including the padded
`@@` abstract name with NUL bytes escaped as `\x00`. The driver also
exercises `WeakCacheMap` store/load/replacement/range and exits
non-zero if a check fails.
