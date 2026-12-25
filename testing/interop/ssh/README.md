# SSH interoperability

The baselines remain read-only. Build outputs use separate external `/tmp`
targets, and each runner creates temporary configuration and credentials.

## xray-rs SSH over HTTP Custom to rust_proxy

```sh
cargo build --locked --offline --manifest-path /root/proyek/rust_proxy/Cargo.toml \
  --bin rust_proxy --target-dir /tmp/xray-rust-proxy-httpcustom-target
cargo build --locked --offline --manifest-path /root/proyek/xray-rs/Cargo.toml \
  --bin xray --target-dir /tmp/xray-rs-httpcustom-target
XRAY_RS_BIN=/tmp/xray-rs-httpcustom-target/debug/xray \
XRAY_RUST_PROXY_BIN=/tmp/xray-rust-proxy-httpcustom-target/debug/rust_proxy \
  python3 testing/interop/ssh/httpcustom_rust_proxy_interop.py
```

The runner starts the baseline raw SSH inbound and its TCP front inbound, then
routes xray-rs SOCKS5 CONNECT requests through an SSH outbound using an inline
GET/PATCH HTTP Custom payload and `[split_delay=1]`. It reads the baseline HTTP
responses, authenticates the SSH session, opens four concurrent `direct-tcpip`
channels, and checks exact echo bytes in both directions. All four channels
passed. This covers the SSH HTTP Custom outbound against this baseline
server path (increment 72; httpcustom has since become a generic
dialer+hub transport for every stream protocol, inbound and outbound);
it does not test TLS, UDPGW, proxy authentication/redirects or full
SSH parity.

The read-only baseline source files used for this result are identified by
SHA-256 in increment 72 of `md/COMPATIBILITY_ROADMAP.md`. License enforcement
remains enabled; the fixture disables only the unused baseline API listener.
