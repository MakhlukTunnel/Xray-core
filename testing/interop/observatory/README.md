# Observatory balancer interop

`balancer.go` runs the official Xray-core observatory probing and routing
balancer picks with the same JSON config used by the Rust test
`core::xray_test::tests::independent_go_observatory_balancer`
(env `XRAY_OBSERVATORY_GO`). Alive/dead statuses, the dead-delay sentinel
(99999999), and leastping/leastload/random picks must match; measured
delay values are timing-dependent and not compared.

Build it read-only from the baseline checkout (do not modify the baseline):

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-observatory-go \
  ~/workspace/projects/xray-rs/testing/interop/observatory/balancer.go
XRAY_OBSERVATORY_GO=/tmp/xray-observatory-go \
  cargo test -j 2 --lib -- --ignored independent_go_observatory_balancer
```

`burst.go` does the same for `burstObservatory` health ping plus the
ObservatoryService gRPC API, used by the Rust test
`core::xray_test::tests::independent_go_burst_observatory`
(env `XRAY_BURST_OBSERVATORY_GO`). Alive/dead, health-ping all/fail
shape, zero timestamps, empty error reason, API statuses, and
leastping/leastload picks must match; measured delays are not compared
and burst status order is sorted (Go iterates a map).

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-burst-observatory-go \
  ~/workspace/projects/xray-rs/testing/interop/observatory/burst.go
XRAY_BURST_OBSERVATORY_GO=/tmp/xray-burst-observatory-go \
  cargo test -j 2 --lib -- --ignored independent_go_burst_observatory
```
