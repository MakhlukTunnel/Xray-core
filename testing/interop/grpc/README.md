# grpc encoding remoteaddr interop (increment 189)

`remoteaddr.go` is an independent Go peer built from the read-only
Xray-core baseline. `remoteAddrFromContext` is unexported, so the
driver prints family + `String()` for an input matrix through the
exported `common/net.ParseAddress` it relies on, compared against
the Rust `parse_address_go`. The three baseline
`TestRemoteAddrFromContext` cases are mirrored in
`remoteaddr_test.rs` and also run from the baseline itself:

```sh
cd ~/workspace/projects/baselines/Xray-core
go test ./transport/internet/grpc/encoding/ -run TestRemoteAddrFromContext -v
go build -o /tmp/xray-grpc189-go \
  ~/workspace/projects/xray-rs/testing/interop/grpc/remoteaddr.go
/tmp/xray-grpc189-go
```

The ignored Rust test `parse_address_interop_go` runs the driver
itself under `XRAY_GRPC189_GO` and compares every line.
