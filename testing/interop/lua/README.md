# Lua privileged-sign interop

`sign.go` signs a script with the official Xray-core
`common/lua.SignPrivilegedScript`. The Rust test
`main::commands::all::lua::sign::tests::independent_go_lua_sign` compares its
stdout byte for byte with the Rust `lua sign -o -` output for plain, CRLF,
indented-header and empty scripts, and compares the invalid-seed error text.

Note: upstream does not register `xray lua` (or `xray ed25519`) in the root
command list while privileged signature authorization is disabled, and
neither does xray-rs. This driver therefore exercises the signing function
directly, which is the same code the CLI command calls.

Build it read-only from the baseline checkout (do not modify the baseline):

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-lua-sign-go \
  ~/workspace/projects/xray-rs/testing/interop/lua/sign.go
XRAY_LUA_SIGN_GO=/tmp/xray-lua-sign-go \
  cargo test -j 2 --lib -- --ignored independent_go_lua_sign
```
