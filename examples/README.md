# Examples

- [`client.json`](client.json) + [`server.json`](server.json): one
  complete client/server pair showing as much of the valid config
  surface as can live in a single file each — log/env/api/dns
  (hosts, DoH/DoQ/DoT/TCP servers, fakeDns)/routing (rules +
  balancer)/policy/stats/metrics/observatory/burstObservatory/
  geodata, SOCKS+HTTP+dokodemo+TUN inbounds (client), VLESS
  REALITY+Vision+ML-DSA-65, VLESS XHTTP+ECH+quicParams, VMess WS,
  Trojan gRPC, Shadowsocks, Hysteria2, MASQUE, SOCKS/HTTP
  outbounds, DNS/freedom/blackhole outbounds (client); VLESS
  REALITY/XHTTP, VMess WS, Trojan gRPC, Shadowsocks, Hysteria2,
  MASQUE, SOCKS, HTTP, dokodemo-door inbounds with fallbacks,
  sniffing, api listen, policy/stats/metrics/observatory
  (server). Both pass `xray run -test` with xray-rs and with
  official Go Xray-core baseline 26.12.22 (no xray-rs extensions inside).
- [`config-matrix/`](config-matrix/): the complete
  protocol x transport x security matrix plus carriers,
  finalmask layers, top-level features, settings variants and
  every TLS fingerprint name (313 client+server pairs / 626 JSON), with
  invalid/unsupported combinations recorded in its README.

Before use, replace the example values everywhere:
`203.0.113.10` (TEST-NET-3), `example.com`, the example UUID,
`example-password-change-me`, the embedded self-signed TLS
certificate/key + pinned SHA-256, the REALITY key pair/shortId
(`xray x25519`), the ML-DSA-65 seed/verify (`xray mldsa65`), and
the ECH keys. Ports in `server.json` are spread out
(443/8443-8447/8388/1080/8080/10086) so every inbound can bind
at once; in production each protocol usually gets its own
deployment. The TUN inbound needs privileges and a real TUN
device; remove it if you only want the SOCKS/HTTP inbounds.

What cannot live in these two files, and where it is instead:

- xray-rs extensions (SSH, SlowDNS, HTTP Custom, mixed, UDPGW):
  `config-matrix/ssh-*`, `*-slowdns`, `mixed-inbound*`,
  `udpgw-inbound`. Official Go has no such protocols.
- Mutually exclusive security/transport per outbound (one
  streamSettings per handler): the full cross product is the
  config matrix.
- VLESS Encryption (no TLS) vs REALITY on the same outbound:
  `config-matrix/vless-encryption-*`.
- Finalmask layers per transport/direction:
  `config-matrix/finalmask-*`.
- Lua scripts, geodata routing rules (`geosite:`/`geoip:` need
  `.dat` assets), reverse portal/bridge, WARP identity:
  `config-matrix/feature-*-lua-script`, `feature-reverse-*`,
  `masque-warp`.
- `allowInsecure` (accepted by xray-rs, removed in Go 26.11.9 and later):
  `config-matrix/vless-tls-allow-insecure`.
