# Lua geodata-guard interop

`guard.go` parses the geodata-guarded script
`"\x12\x01\x00function HandleRoute() end"` with gopher-lua exactly
like the baseline watchdog test
(`common/lua/geodata_security_watchdog_test.go`) and prints the
syntax error position. The Rust test
`common::lua::geodata_security_watchdog_test::geodata_lua_guard_go`
asserts Go reports line 1, column 1 and that the Rust parser
rejects on the same line (the embedded Lua parser reports no
column).

Build it read-only from the baseline checkout (do not modify the
baseline):

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-lua-guard-go \
  ~/workspace/projects/xray-rs/testing/interop/lua_guard/guard.go
XRAY_LUA_GUARD_GO=/tmp/xray-lua-guard-go \
  cargo test -j 1 --lib -- --ignored geodata_lua_guard_go
```
