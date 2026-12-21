# XUDP interop probe

`single_xudp.py` proves Go `singleXUDP` parity (increment 215): a
SOCKS5 UDP association to non-53/443 echo ports through a VLESS
outbound without multiplex, both directions (Rust client -> Go
server, Go client -> Rust server), repeated with `xudpConcurrency`
multiplex. With a fixed `xray.xudp.basekey` and client source port,
the `xray.xudp.show` GlobalID log line must match between clients
(blake3 keyed over `udp:<src>`), and an invalid basekey must be
rejected by both binaries.

```sh
XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
  python3 testing/interop/xudp/single_xudp.py
```

Needs UDP; run on the VPS (the Muse sandbox blocks UDP with EPERM).
