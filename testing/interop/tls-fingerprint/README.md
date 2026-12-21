# TLS/REALITY Chrome fingerprint interop probe

`client_hello.py` proves increment 217 parity against official
Go:

- ClientHello structure for TLS `chrome`, TLS empty fingerprint,
  REALITY `chrome`, and websocket TLS `chrome`: cipher list,
  extension set with GREASE first/last, supported groups and key
  shares (GREASE + X25519MLKEM768 + X25519), signature
  algorithms (incl. ML-DSA), supported versions, ALPN, ALPS,
  trust anchors, SCT, brotli certificate compression, session
  ticket, renegotiation info, and ECH GREASE shape. GREASE
  values and extension order are randomized per hello in both
  implementations and normalized away; the sorted JA3 must match.
- Websocket browser headers: dynamic Chrome `User-Agent` and
  `Sec-CH-UA` equal Go's on the same host.
- TLS and REALITY traffic (17,000-byte echo) in both directions:
  Rust client to Go server and Go client to Rust server.

```sh
XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
  python3 testing/interop/tls-fingerprint/client_hello.py
```
