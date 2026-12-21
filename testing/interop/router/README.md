# Routing Lua script interop

`script.go` runs the official Xray-core routing feature with the same JSON
config and Lua file used by the Rust test
`app::router::script_test::independent_go_routing_script`
(env `XRAY_ROUTER_SCRIPT_GO`).

Build it read-only from the baseline checkout (do not modify the baseline):

```sh
cd /root/Xray-core
go build -o /tmp/xray-router-script-go \
  ~/workspace/projects/xray-rs/testing/interop/router/script.go
XRAY_ROUTER_SCRIPT_GO=/tmp/xray-router-script-go \
  cargo test -j 2 --lib -- --ignored independent_go_routing_script
```
