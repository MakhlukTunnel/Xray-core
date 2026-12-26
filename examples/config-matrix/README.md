<div align="center">

# Configuration Matrix

### Every supported combination. One client + server pair each.

**313 pairs · 626 JSON files · all validated with `xray test`**

[Project README](../../README.md) ·
[Releases](https://github.com/MakhlukTunnel/Xray-core/releases)

</div>

Complete, ready-to-adapt examples for Xray-core (Rust) **26.12.22**:
protocol × transport × security, carriers (SOCKS/HTTP/SSH/SlowDNS/
HTTP Custom), Shadowsocks 2022, WireGuard, XDrive, finalmask
(incl. Sudoku/XICMP/XMC/TURN), top-level features, and settings
variants. Invalid combinations are listed at the end with reasons —
nothing is faked.

## Quick start

```sh
xray test -c vless-tcp-reality/server.json   # validate
xray run  -c vless-tcp-reality/server.json   # server
xray run  -c vless-tcp-reality/client.json   # client (SOCKS5 :10808)
```

Regenerate everything (pairs + this README): `python3 generate.py`.

## Before you use a pair

Replace the example values everywhere:

| Example value | Replace with |
|---|---|
| `203.0.113.10`, `example.com` | your server address / domain |
| example UUID, `example-password-change-me` | your own credentials |
| embedded self-signed TLS cert/key + pin | a real certificate; update or drop `pinnedPeerCertSha256` |
| REALITY key pair + shortId | your own (`xray x25519`) |
| SSH host key, SlowDNS key pair | your own (SlowDNS keys are optional — no key = Noise NN) |

Clients expose SOCKS5 on `127.0.0.1:10808` (except `tun-inbound`
and `mixed-inbound`). Servers listen on 443 (8388 shadowsocks,
1080 socks, 8080 http, 2222 ssh, 5353 slowdns, 10086 dokodemo)
and exit via freedom with the firewall allow rule.

## Extensions

Things upstream Xray does not have, built on the same config/API
concepts so they feel native:

### SSH — email + password, managed like any Xray account

A modular SSH client and server. Accounts are plain
`xray.common.protocol.User` entries — **email + password only**, no
public/private key fields — managed through the standard gRPC
usermanage API. Removing a user via gRPC **force-closes their live
connections across every protocol**, no restart needed. Email is a free-form label, never format-validated — same for
VLESS/VMess client `id`, which may be any password-like string
(hashed deterministically when not a UUID). Optional
`sshId` sets the RFC 4253 identification string. Transports:
TCP (incl. HTTP header), WebSocket, HTTPUpgrade, gRPC, HTTP Custom,
SlowDNS.

### HTTP Custom — rawRequest for every stream protocol

A generic transport: templated raw HTTP payloads
(`[split]`, `[split_delay=N]`, host/path markers, …) in front of
**any** stream protocol — VLESS, VMess, Trojan, Shadowsocks, SOCKS,
HTTP, SSH — inbound and outbound, with its own `config.proto`.

### Accurate client IP behind CDN / reverse proxy

Simple by design: a **global/public listen** gets the accurate
client address from the **PROXY protocol** header at the listener
layer (`acceptProxyProtocol`, e.g. HAProxy `send-proxy`) for every
stream protocol. Behind the **Cloudflare CDN**, `cf-connecting-ip`
is trusted **only** from a peer in Cloudflare's published ranges.
A **localhost listen** behind nginx recovers it on WS,
HTTPUpgrade, XHTTP, gRPC, and HTTP Custom from `x-forwarded-for`
— trusted **only** from a loopback peer, so direct clients
cannot spoof either header.

### SlowDNS — DNS tunnel carrier, key optional

Carries stream protocols over UDP DNS + KCP + Noise + smux.
No key configured means Noise **NN** (encrypted, no server
authentication); setting keys returns to authenticated **NK**.
Adaptive EDNS accepts small or missing EDNS and caps each response
to what the resolver advertised; downstream size probing starts at
the 512-byte budget and grows the KCP MTU only after larger
responses are proven to arrive, so mixed-EDNS provider resolvers
(e.g. XL TXT) do not stall. 17 qtypes are supported including
`SVCB` (64) — for provider resolvers that drop TXT answers
entirely (observed on XL, where SVCB passes); `qtype: "auto"`
tries TXT, then SVCB, then the rest. Throughput tuning:
`parallelPolls` (client, default 2) keeps several DNS polls
outstanding, `kcpWindow` sizes the KCP window on either side.

### OneRing TLS

`serverName: "onering:REAL:BUG"` puts `REAL` in the SNI and `BUG`
in a private TLS extension, for the generic TLS client across
TCP/WS/HTTPUpgrade/XHTTP.

> Three deliberate deviations from upstream, by maintainer
> decision: VLESS/Trojan without TLS are accepted,
> `allowInsecure=true` is accepted (CertificateVerify is still
> genuinely verified), and SlowDNS defaults to no key.

## Protocol x transport x security (61 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| vless / tcp / none | [`vless-tcp-none/client.json`](vless-tcp-none/client.json) | [`vless-tcp-none/server.json`](vless-tcp-none/server.json) |
| vless / tcp / tls | [`vless-tcp-tls/client.json`](vless-tcp-tls/client.json) | [`vless-tcp-tls/server.json`](vless-tcp-tls/server.json) |
| vless / tcp / reality | [`vless-tcp-reality/client.json`](vless-tcp-reality/client.json) | [`vless-tcp-reality/server.json`](vless-tcp-reality/server.json) |
| vless / ws / none | [`vless-ws-none/client.json`](vless-ws-none/client.json) | [`vless-ws-none/server.json`](vless-ws-none/server.json) |
| vless / ws / tls | [`vless-ws-tls/client.json`](vless-ws-tls/client.json) | [`vless-ws-tls/server.json`](vless-ws-tls/server.json) |
| vless / httpupgrade / none | [`vless-httpupgrade-none/client.json`](vless-httpupgrade-none/client.json) | [`vless-httpupgrade-none/server.json`](vless-httpupgrade-none/server.json) |
| vless / httpupgrade / tls | [`vless-httpupgrade-tls/client.json`](vless-httpupgrade-tls/client.json) | [`vless-httpupgrade-tls/server.json`](vless-httpupgrade-tls/server.json) |
| vless / xhttp / none | [`vless-xhttp-none/client.json`](vless-xhttp-none/client.json) | [`vless-xhttp-none/server.json`](vless-xhttp-none/server.json) |
| vless / xhttp / tls | [`vless-xhttp-tls/client.json`](vless-xhttp-tls/client.json) | [`vless-xhttp-tls/server.json`](vless-xhttp-tls/server.json) |
| vless / xhttp / reality | [`vless-xhttp-reality/client.json`](vless-xhttp-reality/client.json) | [`vless-xhttp-reality/server.json`](vless-xhttp-reality/server.json) |
| vless / grpc / none | [`vless-grpc-none/client.json`](vless-grpc-none/client.json) | [`vless-grpc-none/server.json`](vless-grpc-none/server.json) |
| vless / grpc / tls | [`vless-grpc-tls/client.json`](vless-grpc-tls/client.json) | [`vless-grpc-tls/server.json`](vless-grpc-tls/server.json) |
| vless / grpc / reality | [`vless-grpc-reality/client.json`](vless-grpc-reality/client.json) | [`vless-grpc-reality/server.json`](vless-grpc-reality/server.json) |
| vless / kcp / none | [`vless-kcp-none/client.json`](vless-kcp-none/client.json) | [`vless-kcp-none/server.json`](vless-kcp-none/server.json) |
| vless / kcp / tls | [`vless-kcp-tls/client.json`](vless-kcp-tls/client.json) | [`vless-kcp-tls/server.json`](vless-kcp-tls/server.json) |
| vmess / tcp / none | [`vmess-tcp-none/client.json`](vmess-tcp-none/client.json) | [`vmess-tcp-none/server.json`](vmess-tcp-none/server.json) |
| vmess / tcp / tls | [`vmess-tcp-tls/client.json`](vmess-tcp-tls/client.json) | [`vmess-tcp-tls/server.json`](vmess-tcp-tls/server.json) |
| vmess / tcp / reality | [`vmess-tcp-reality/client.json`](vmess-tcp-reality/client.json) | [`vmess-tcp-reality/server.json`](vmess-tcp-reality/server.json) |
| vmess / ws / none | [`vmess-ws-none/client.json`](vmess-ws-none/client.json) | [`vmess-ws-none/server.json`](vmess-ws-none/server.json) |
| vmess / ws / tls | [`vmess-ws-tls/client.json`](vmess-ws-tls/client.json) | [`vmess-ws-tls/server.json`](vmess-ws-tls/server.json) |
| vmess / httpupgrade / none | [`vmess-httpupgrade-none/client.json`](vmess-httpupgrade-none/client.json) | [`vmess-httpupgrade-none/server.json`](vmess-httpupgrade-none/server.json) |
| vmess / httpupgrade / tls | [`vmess-httpupgrade-tls/client.json`](vmess-httpupgrade-tls/client.json) | [`vmess-httpupgrade-tls/server.json`](vmess-httpupgrade-tls/server.json) |
| vmess / xhttp / none | [`vmess-xhttp-none/client.json`](vmess-xhttp-none/client.json) | [`vmess-xhttp-none/server.json`](vmess-xhttp-none/server.json) |
| vmess / xhttp / tls | [`vmess-xhttp-tls/client.json`](vmess-xhttp-tls/client.json) | [`vmess-xhttp-tls/server.json`](vmess-xhttp-tls/server.json) |
| vmess / xhttp / reality | [`vmess-xhttp-reality/client.json`](vmess-xhttp-reality/client.json) | [`vmess-xhttp-reality/server.json`](vmess-xhttp-reality/server.json) |
| vmess / grpc / none | [`vmess-grpc-none/client.json`](vmess-grpc-none/client.json) | [`vmess-grpc-none/server.json`](vmess-grpc-none/server.json) |
| vmess / grpc / tls | [`vmess-grpc-tls/client.json`](vmess-grpc-tls/client.json) | [`vmess-grpc-tls/server.json`](vmess-grpc-tls/server.json) |
| vmess / grpc / reality | [`vmess-grpc-reality/client.json`](vmess-grpc-reality/client.json) | [`vmess-grpc-reality/server.json`](vmess-grpc-reality/server.json) |
| vmess / kcp / none | [`vmess-kcp-none/client.json`](vmess-kcp-none/client.json) | [`vmess-kcp-none/server.json`](vmess-kcp-none/server.json) |
| vmess / kcp / tls | [`vmess-kcp-tls/client.json`](vmess-kcp-tls/client.json) | [`vmess-kcp-tls/server.json`](vmess-kcp-tls/server.json) |
| trojan / tcp / none | [`trojan-tcp-none/client.json`](trojan-tcp-none/client.json) | [`trojan-tcp-none/server.json`](trojan-tcp-none/server.json) |
| trojan / tcp / tls | [`trojan-tcp-tls/client.json`](trojan-tcp-tls/client.json) | [`trojan-tcp-tls/server.json`](trojan-tcp-tls/server.json) |
| trojan / tcp / reality | [`trojan-tcp-reality/client.json`](trojan-tcp-reality/client.json) | [`trojan-tcp-reality/server.json`](trojan-tcp-reality/server.json) |
| trojan / ws / none | [`trojan-ws-none/client.json`](trojan-ws-none/client.json) | [`trojan-ws-none/server.json`](trojan-ws-none/server.json) |
| trojan / ws / tls | [`trojan-ws-tls/client.json`](trojan-ws-tls/client.json) | [`trojan-ws-tls/server.json`](trojan-ws-tls/server.json) |
| trojan / httpupgrade / none | [`trojan-httpupgrade-none/client.json`](trojan-httpupgrade-none/client.json) | [`trojan-httpupgrade-none/server.json`](trojan-httpupgrade-none/server.json) |
| trojan / httpupgrade / tls | [`trojan-httpupgrade-tls/client.json`](trojan-httpupgrade-tls/client.json) | [`trojan-httpupgrade-tls/server.json`](trojan-httpupgrade-tls/server.json) |
| trojan / xhttp / none | [`trojan-xhttp-none/client.json`](trojan-xhttp-none/client.json) | [`trojan-xhttp-none/server.json`](trojan-xhttp-none/server.json) |
| trojan / xhttp / tls | [`trojan-xhttp-tls/client.json`](trojan-xhttp-tls/client.json) | [`trojan-xhttp-tls/server.json`](trojan-xhttp-tls/server.json) |
| trojan / xhttp / reality | [`trojan-xhttp-reality/client.json`](trojan-xhttp-reality/client.json) | [`trojan-xhttp-reality/server.json`](trojan-xhttp-reality/server.json) |
| trojan / grpc / none | [`trojan-grpc-none/client.json`](trojan-grpc-none/client.json) | [`trojan-grpc-none/server.json`](trojan-grpc-none/server.json) |
| trojan / grpc / tls | [`trojan-grpc-tls/client.json`](trojan-grpc-tls/client.json) | [`trojan-grpc-tls/server.json`](trojan-grpc-tls/server.json) |
| trojan / grpc / reality | [`trojan-grpc-reality/client.json`](trojan-grpc-reality/client.json) | [`trojan-grpc-reality/server.json`](trojan-grpc-reality/server.json) |
| trojan / kcp / none | [`trojan-kcp-none/client.json`](trojan-kcp-none/client.json) | [`trojan-kcp-none/server.json`](trojan-kcp-none/server.json) |
| trojan / kcp / tls | [`trojan-kcp-tls/client.json`](trojan-kcp-tls/client.json) | [`trojan-kcp-tls/server.json`](trojan-kcp-tls/server.json) |
| shadowsocks / tcp / none | [`shadowsocks-tcp-none/client.json`](shadowsocks-tcp-none/client.json) | [`shadowsocks-tcp-none/server.json`](shadowsocks-tcp-none/server.json) |
| shadowsocks / tcp / tls | [`shadowsocks-tcp-tls/client.json`](shadowsocks-tcp-tls/client.json) | [`shadowsocks-tcp-tls/server.json`](shadowsocks-tcp-tls/server.json) |
| shadowsocks / tcp / reality | [`shadowsocks-tcp-reality/client.json`](shadowsocks-tcp-reality/client.json) | [`shadowsocks-tcp-reality/server.json`](shadowsocks-tcp-reality/server.json) |
| shadowsocks / ws / none | [`shadowsocks-ws-none/client.json`](shadowsocks-ws-none/client.json) | [`shadowsocks-ws-none/server.json`](shadowsocks-ws-none/server.json) |
| shadowsocks / ws / tls | [`shadowsocks-ws-tls/client.json`](shadowsocks-ws-tls/client.json) | [`shadowsocks-ws-tls/server.json`](shadowsocks-ws-tls/server.json) |
| shadowsocks / httpupgrade / none | [`shadowsocks-httpupgrade-none/client.json`](shadowsocks-httpupgrade-none/client.json) | [`shadowsocks-httpupgrade-none/server.json`](shadowsocks-httpupgrade-none/server.json) |
| shadowsocks / httpupgrade / tls | [`shadowsocks-httpupgrade-tls/client.json`](shadowsocks-httpupgrade-tls/client.json) | [`shadowsocks-httpupgrade-tls/server.json`](shadowsocks-httpupgrade-tls/server.json) |
| shadowsocks / xhttp / none | [`shadowsocks-xhttp-none/client.json`](shadowsocks-xhttp-none/client.json) | [`shadowsocks-xhttp-none/server.json`](shadowsocks-xhttp-none/server.json) |
| shadowsocks / xhttp / tls | [`shadowsocks-xhttp-tls/client.json`](shadowsocks-xhttp-tls/client.json) | [`shadowsocks-xhttp-tls/server.json`](shadowsocks-xhttp-tls/server.json) |
| shadowsocks / xhttp / reality | [`shadowsocks-xhttp-reality/client.json`](shadowsocks-xhttp-reality/client.json) | [`shadowsocks-xhttp-reality/server.json`](shadowsocks-xhttp-reality/server.json) |
| shadowsocks / grpc / none | [`shadowsocks-grpc-none/client.json`](shadowsocks-grpc-none/client.json) | [`shadowsocks-grpc-none/server.json`](shadowsocks-grpc-none/server.json) |
| shadowsocks / grpc / tls | [`shadowsocks-grpc-tls/client.json`](shadowsocks-grpc-tls/client.json) | [`shadowsocks-grpc-tls/server.json`](shadowsocks-grpc-tls/server.json) |
| shadowsocks / grpc / reality | [`shadowsocks-grpc-reality/client.json`](shadowsocks-grpc-reality/client.json) | [`shadowsocks-grpc-reality/server.json`](shadowsocks-grpc-reality/server.json) |
| shadowsocks / kcp / none | [`shadowsocks-kcp-none/client.json`](shadowsocks-kcp-none/client.json) | [`shadowsocks-kcp-none/server.json`](shadowsocks-kcp-none/server.json) |
| shadowsocks / kcp / tls | [`shadowsocks-kcp-tls/client.json`](shadowsocks-kcp-tls/client.json) | [`shadowsocks-kcp-tls/server.json`](shadowsocks-kcp-tls/server.json) |
| VMess security none | [`vmess-security-none/client.json`](vmess-security-none/client.json) | [`vmess-security-none/server.json`](vmess-security-none/server.json) |

## SOCKS/HTTP/SSH carriers and SlowDNS (37 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| socks proxy with auth / tcp / none | [`socks-tcp-none-auth/client.json`](socks-tcp-none-auth/client.json) | [`socks-tcp-none-auth/server.json`](socks-tcp-none-auth/server.json) |
| socks proxy with auth / tcp / tls | [`socks-tcp-tls-auth/client.json`](socks-tcp-tls-auth/client.json) | [`socks-tcp-tls-auth/server.json`](socks-tcp-tls-auth/server.json) |
| socks proxy with auth / ws / none | [`socks-ws-none-auth/client.json`](socks-ws-none-auth/client.json) | [`socks-ws-none-auth/server.json`](socks-ws-none-auth/server.json) |
| socks proxy with auth / ws / tls | [`socks-ws-tls-auth/client.json`](socks-ws-tls-auth/client.json) | [`socks-ws-tls-auth/server.json`](socks-ws-tls-auth/server.json) |
| http proxy with auth / tcp / none | [`http-tcp-none-auth/client.json`](http-tcp-none-auth/client.json) | [`http-tcp-none-auth/server.json`](http-tcp-none-auth/server.json) |
| http proxy with auth / tcp / tls | [`http-tcp-tls-auth/client.json`](http-tcp-tls-auth/client.json) | [`http-tcp-tls-auth/server.json`](http-tcp-tls-auth/server.json) |
| http proxy with auth / ws / none | [`http-ws-none-auth/client.json`](http-ws-none-auth/client.json) | [`http-ws-none-auth/server.json`](http-ws-none-auth/server.json) |
| http proxy with auth / ws / tls | [`http-ws-tls-auth/client.json`](http-ws-tls-auth/client.json) | [`http-ws-tls-auth/server.json`](http-ws-tls-auth/server.json) |
| SSH / tcp / none (+UDPGW client options) | [`ssh-tcp-none/client.json`](ssh-tcp-none/client.json) | [`ssh-tcp-none/server.json`](ssh-tcp-none/server.json) |
| SSH / tcp / tls | [`ssh-tcp-tls/client.json`](ssh-tcp-tls/client.json) | [`ssh-tcp-tls/server.json`](ssh-tcp-tls/server.json) |
| SSH / HTTP Custom rawRequest (dialer+hub) | [`ssh-httpcustom/client.json`](ssh-httpcustom/client.json) | [`ssh-httpcustom/server.json`](ssh-httpcustom/server.json) |
| ssh over SlowDNS (needs DNS delegation for t.example.com) | [`ssh-slowdns/client.json`](ssh-slowdns/client.json) | [`ssh-slowdns/server.json`](ssh-slowdns/server.json) |
| socks over SlowDNS (needs DNS delegation for t.example.com) | [`socks-slowdns/client.json`](socks-slowdns/client.json) | [`socks-slowdns/server.json`](socks-slowdns/server.json) |
| http over SlowDNS (needs DNS delegation for t.example.com) | [`http-slowdns/client.json`](http-slowdns/client.json) | [`http-slowdns/server.json`](http-slowdns/server.json) |
| vmess over SlowDNS (needs DNS delegation for t.example.com) | [`vmess-slowdns/client.json`](vmess-slowdns/client.json) | [`vmess-slowdns/server.json`](vmess-slowdns/server.json) |
| vless over SlowDNS (needs DNS delegation for t.example.com) | [`vless-slowdns/client.json`](vless-slowdns/client.json) | [`vless-slowdns/server.json`](vless-slowdns/server.json) |
| trojan over SlowDNS (needs DNS delegation for t.example.com) | [`trojan-slowdns/client.json`](trojan-slowdns/client.json) | [`trojan-slowdns/server.json`](trojan-slowdns/server.json) |
| shadowsocks over SlowDNS (needs DNS delegation for t.example.com) | [`shadowsocks-slowdns/client.json`](shadowsocks-slowdns/client.json) | [`shadowsocks-slowdns/server.json`](shadowsocks-slowdns/server.json) |
| SSH / tcp header type http | [`ssh-tcp-header-http/client.json`](ssh-tcp-header-http/client.json) | [`ssh-tcp-header-http/server.json`](ssh-tcp-header-http/server.json) |
| SSH / tcp / tls + header type http (inside TLS) | [`ssh-tcp-tls-header-http/client.json`](ssh-tcp-tls-header-http/client.json) | [`ssh-tcp-tls-header-http/server.json`](ssh-tcp-tls-header-http/server.json) |
| SSH / ws / none | [`ssh-ws-none/client.json`](ssh-ws-none/client.json) | [`ssh-ws-none/server.json`](ssh-ws-none/server.json) |
| SSH / ws / tls (SSH-WSS) | [`ssh-ws-tls/client.json`](ssh-ws-tls/client.json) | [`ssh-ws-tls/server.json`](ssh-ws-tls/server.json) |
| SSH / httpupgrade / none | [`ssh-httpupgrade-none/client.json`](ssh-httpupgrade-none/client.json) | [`ssh-httpupgrade-none/server.json`](ssh-httpupgrade-none/server.json) |
| SSH / httpupgrade / tls | [`ssh-httpupgrade-tls/client.json`](ssh-httpupgrade-tls/client.json) | [`ssh-httpupgrade-tls/server.json`](ssh-httpupgrade-tls/server.json) |
| vless over HTTP Custom rawRequest (dialer+hub) | [`vless-httpcustom/client.json`](vless-httpcustom/client.json) | [`vless-httpcustom/server.json`](vless-httpcustom/server.json) |
| vmess over HTTP Custom rawRequest (dialer+hub) | [`vmess-httpcustom/client.json`](vmess-httpcustom/client.json) | [`vmess-httpcustom/server.json`](vmess-httpcustom/server.json) |
| trojan over HTTP Custom rawRequest (dialer+hub) | [`trojan-httpcustom/client.json`](trojan-httpcustom/client.json) | [`trojan-httpcustom/server.json`](trojan-httpcustom/server.json) |
| shadowsocks over HTTP Custom rawRequest (dialer+hub) | [`shadowsocks-httpcustom/client.json`](shadowsocks-httpcustom/client.json) | [`shadowsocks-httpcustom/server.json`](shadowsocks-httpcustom/server.json) |
| socks over HTTP Custom rawRequest (dialer+hub) | [`socks-httpcustom/client.json`](socks-httpcustom/client.json) | [`socks-httpcustom/server.json`](socks-httpcustom/server.json) |
| http over HTTP Custom rawRequest (dialer+hub) | [`http-httpcustom/client.json`](http-httpcustom/client.json) | [`http-httpcustom/server.json`](http-httpcustom/server.json) |
| SSH / grpc / none | [`ssh-grpc-none/client.json`](ssh-grpc-none/client.json) | [`ssh-grpc-none/server.json`](ssh-grpc-none/server.json) |
| SSH / grpc / tls | [`ssh-grpc-tls/client.json`](ssh-grpc-tls/client.json) | [`ssh-grpc-tls/server.json`](ssh-grpc-tls/server.json) |
| ssh over SlowDNS without keys (default Noise NN, no server authentication) | [`ssh-slowdns-nokey/client.json`](ssh-slowdns-nokey/client.json) | [`ssh-slowdns-nokey/server.json`](ssh-slowdns-nokey/server.json) |
| vless over SlowDNS without keys (default Noise NN, no server authentication) | [`vless-slowdns-nokey/client.json`](vless-slowdns-nokey/client.json) | [`vless-slowdns-nokey/server.json`](vless-slowdns-nokey/server.json) |
| vless over SlowDNS qtype SVCB (64) without keys (Noise NN; for resolvers that drop TXT answers) | [`vless-slowdns-svcb/client.json`](vless-slowdns-svcb/client.json) | [`vless-slowdns-svcb/server.json`](vless-slowdns-svcb/server.json) |
| SSH HTTP Custom prelude inbound with custom response (xray-rs extension) | [`ssh-httpcustom-response/client.json`](ssh-httpcustom-response/client.json) | [`ssh-httpcustom-response/server.json`](ssh-httpcustom-response/server.json) |
| SSH email + password auth + hostKey pinning (xray-rs extension) | [`ssh-password-auth/client.json`](ssh-password-auth/client.json) | [`ssh-password-auth/server.json`](ssh-password-auth/server.json) |

## Other protocols (41 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| dokodemo-door port forward (server) + freedom client | [`dokodemo-tcp-udp/client.json`](dokodemo-tcp-udp/client.json) | [`dokodemo-tcp-udp/server.json`](dokodemo-tcp-udp/server.json) |
| dokodemo-door with followRedirect + sniffing | [`dokodemo-follow-redirect/client.json`](dokodemo-follow-redirect/client.json) | [`dokodemo-follow-redirect/server.json`](dokodemo-follow-redirect/server.json) |
| mixed (SOCKS+HTTP) inbound -> freedom | [`mixed-inbound/client.json`](mixed-inbound/client.json) | [`mixed-inbound/server.json`](mixed-inbound/server.json) |
| freedom outbound (domainStrategy AsIs) + blackhole for ads routing | [`freedom-direct/client.json`](freedom-direct/client.json) | [`freedom-direct/server.json`](freedom-direct/server.json) |
| blackhole outbound, no response | [`blackhole-none/client.json`](blackhole-none/client.json) | [`blackhole-none/server.json`](blackhole-none/server.json) |
| dns outbound (hijack DNS to the built-in resolver) | [`dns-outbound/client.json`](dns-outbound/client.json) | [`dns-outbound/server.json`](dns-outbound/server.json) |
| UDPGW server inbound (loopback only, for SSH UDP) | [`udpgw-inbound/client.json`](udpgw-inbound/client.json) | [`udpgw-inbound/server.json`](udpgw-inbound/server.json) |
| Hysteria2 / QUIC / TLS, congestion reno | [`hysteria-reno/client.json`](hysteria-reno/client.json) | [`hysteria-reno/server.json`](hysteria-reno/server.json) |
| Hysteria2 / QUIC / TLS, congestion bbr-standard | [`hysteria-bbr-standard/client.json`](hysteria-bbr-standard/client.json) | [`hysteria-bbr-standard/server.json`](hysteria-bbr-standard/server.json) |
| Hysteria2 / QUIC / TLS, congestion bbr-conservative | [`hysteria-bbr-conservative/client.json`](hysteria-bbr-conservative/client.json) | [`hysteria-bbr-conservative/server.json`](hysteria-bbr-conservative/server.json) |
| Hysteria2 / QUIC / TLS, congestion bbr-aggressive | [`hysteria-bbr-aggressive/client.json`](hysteria-bbr-aggressive/client.json) | [`hysteria-bbr-aggressive/server.json`](hysteria-bbr-aggressive/server.json) |
| Hysteria2 / QUIC / TLS, congestion brutal | [`hysteria-brutal/client.json`](hysteria-brutal/client.json) | [`hysteria-brutal/server.json`](hysteria-brutal/server.json) |
| Hysteria2 / QUIC / TLS, congestion force-brutal | [`hysteria-force-brutal/client.json`](hysteria-force-brutal/client.json) | [`hysteria-force-brutal/server.json`](hysteria-force-brutal/server.json) |
| Hysteria2 clients list + masquerade + quicParams windows | [`hysteria-clients-masquerade/client.json`](hysteria-clients-masquerade/client.json) | [`hysteria-clients-masquerade/server.json`](hysteria-clients-masquerade/server.json) |
| MASQUE (CONNECT-IP) / QUIC+H2 / TLS, custom user/pass | [`masque-tls/client.json`](masque-tls/client.json) | [`masque-tls/server.json`](masque-tls/server.json) |
| Hysteria2 / QUIC / TLS + ECH (echConfigList client, echServerKeys server) | [`hysteria-ech/client.json`](hysteria-ech/client.json) | [`hysteria-ech/server.json`](hysteria-ech/server.json) |
| MASQUE (CONNECT-IP) / QUIC+H2 / TLS + ECH | [`masque-ech/client.json`](masque-ech/client.json) | [`masque-ech/server.json`](masque-ech/server.json) |
| MASQUE HTTP/3 quicParams (windows/idle/keepalive/congestion bbr client, windows/idle/streams/keepalive/disableStatelessReset server) | [`masque-quic-params/client.json`](masque-quic-params/client.json) | [`masque-quic-params/server.json`](masque-quic-params/server.json) |
| TUN inbound -> freedom (needs privileges; client-side only) | [`tun-inbound/client.json`](tun-inbound/client.json) | [`tun-inbound/server.json`](tun-inbound/server.json) |
| loopback outbound re-dispatch with inboundTag + sniffing routeOnly (sniffing after routing) | [`loopback-outbound/client.json`](loopback-outbound/client.json) | [`loopback-outbound/server.json`](loopback-outbound/server.json) |
| MASQUE HTTP/2 only (alpn h2, quicParams untouched) | [`masque-h2-only/client.json`](masque-h2-only/client.json) | [`masque-h2-only/server.json`](masque-h2-only/server.json) |
| MASQUE quicParams congestion reno | [`masque-congestion-reno/client.json`](masque-congestion-reno/client.json) | [`masque-congestion-reno/server.json`](masque-congestion-reno/server.json) |
| MASQUE quicParams congestion force-brutal | [`masque-congestion-force-brutal/client.json`](masque-congestion-force-brutal/client.json) | [`masque-congestion-force-brutal/server.json`](masque-congestion-force-brutal/server.json) |
| MASQUE WARP client identity (Cloudflare) | [`masque-warp/client.json`](masque-warp/client.json) | [`masque-warp/server.json`](masque-warp/server.json) |
| Hysteria2 disableChromeParrot native hello + quicParams windows/idle | [`hysteria-disable-chrome-parrot/client.json`](hysteria-disable-chrome-parrot/client.json) | [`hysteria-disable-chrome-parrot/server.json`](hysteria-disable-chrome-parrot/server.json) |
| Freedom fragment + noises + redirect + domainStrategy UseIP | [`freedom-fragment-noises/client.json`](freedom-fragment-noises/client.json) | [`freedom-fragment-noises/server.json`](freedom-fragment-noises/server.json) |
| SOCKS inbound password auth + udp + ip | [`socks-inbound-auth-udp/client.json`](socks-inbound-auth-udp/client.json) | [`socks-inbound-auth-udp/server.json`](socks-inbound-auth-udp/server.json) |
| HTTP inbound accounts + allowTransparent | [`http-inbound-auth/client.json`](http-inbound-auth/client.json) | [`http-inbound-auth/server.json`](http-inbound-auth/server.json) |
| Mixed inbound password auth (xray-rs extension) | [`mixed-inbound-auth/client.json`](mixed-inbound-auth/client.json) | [`mixed-inbound-auth/server.json`](mixed-inbound-auth/server.json) |
| Inbound port range + allocate strategy random | [`inbound-port-range/client.json`](inbound-port-range/client.json) | [`inbound-port-range/server.json`](inbound-port-range/server.json) |
| Outbound sendThrough viaCidr random subnet source | [`freedom-send-through-cidr/client.json`](freedom-send-through-cidr/client.json) | [`freedom-send-through-cidr/server.json`](freedom-send-through-cidr/server.json) |
| Outbound sendThrough origin (inbound local address) | [`freedom-send-through-origin/client.json`](freedom-send-through-origin/client.json) | [`freedom-send-through-origin/server.json`](freedom-send-through-origin/server.json) |
| dns-router extension inbound: one UDP listener (use port 53 with CAP_NET_BIND_SERVICE/root in production) routes SlowDNS by QNAME suffix to ssh/socks SlowDNS backends in the same process | [`dns-router-slowdns/client.json`](dns-router-slowdns/client.json) | [`dns-router-slowdns/server.json`](dns-router-slowdns/server.json) |
| shadowsocks 2022-blake3-aes-128-gcm (Shadowsocks2022) | [`shadowsocks-method-2022-blake3-aes-128-gcm/client.json`](shadowsocks-method-2022-blake3-aes-128-gcm/client.json) | [`shadowsocks-method-2022-blake3-aes-128-gcm/server.json`](shadowsocks-method-2022-blake3-aes-128-gcm/server.json) |
| shadowsocks 2022-blake3-aes-256-gcm (Shadowsocks2022) | [`shadowsocks-method-2022-blake3-aes-256-gcm/client.json`](shadowsocks-method-2022-blake3-aes-256-gcm/client.json) | [`shadowsocks-method-2022-blake3-aes-256-gcm/server.json`](shadowsocks-method-2022-blake3-aes-256-gcm/server.json) |
| shadowsocks 2022-blake3-chacha20-poly1305 (Shadowsocks2022) | [`shadowsocks-method-2022-blake3-chacha20-poly1305/client.json`](shadowsocks-method-2022-blake3-chacha20-poly1305/client.json) | [`shadowsocks-method-2022-blake3-chacha20-poly1305/server.json`](shadowsocks-method-2022-blake3-chacha20-poly1305/server.json) |
| shadowsocks 2022-blake3-aes-128-gcm multi-user (EIH identity chain) | [`shadowsocks-2022-multi-user/client.json`](shadowsocks-2022-multi-user/client.json) | [`shadowsocks-2022-multi-user/server.json`](shadowsocks-2022-multi-user/server.json) |
| wireguard / udp (netstack, no kernel TUN) | [`wireguard-udp/client.json`](wireguard-udp/client.json) | [`wireguard-udp/server.json`](wireguard-udp/server.json) |
| vless / xdrive local folder | [`vless-xdrive-local/client.json`](vless-xdrive-local/client.json) | [`vless-xdrive-local/server.json`](vless-xdrive-local/server.json) |
| vless / xdrive S3 | [`vless-xdrive-s3/client.json`](vless-xdrive-s3/client.json) | [`vless-xdrive-s3/server.json`](vless-xdrive-s3/server.json) |
| vless / xdrive Google Drive (appDataFolder) | [`vless-xdrive-google-drive/client.json`](vless-xdrive-google-drive/client.json) | [`vless-xdrive-google-drive/server.json`](vless-xdrive-google-drive/server.json) |

## Finalmask (36 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| VLESS / TCP / none + finalmask fragment | [`finalmask-tcp-fragment/client.json`](finalmask-tcp-fragment/client.json) | [`finalmask-tcp-fragment/server.json`](finalmask-tcp-fragment/server.json) |
| VLESS / TCP / none + finalmask header-custom | [`finalmask-tcp-header-custom/client.json`](finalmask-tcp-header-custom/client.json) | [`finalmask-tcp-header-custom/server.json`](finalmask-tcp-header-custom/server.json) |
| VLESS / TCP / none + finalmask proxy-protocol | [`finalmask-tcp-proxy-protocol/client.json`](finalmask-tcp-proxy-protocol/client.json) | [`finalmask-tcp-proxy-protocol/server.json`](finalmask-tcp-proxy-protocol/server.json) |
| VLESS / TCP / none + finalmask filter | [`finalmask-tcp-filter/client.json`](finalmask-tcp-filter/client.json) | [`finalmask-tcp-filter/server.json`](finalmask-tcp-filter/server.json) |
| VLESS / TCP / none + finalmask proxy-protocol v2 | [`finalmask-tcp-proxy-protocol-v2/client.json`](finalmask-tcp-proxy-protocol-v2/client.json) | [`finalmask-tcp-proxy-protocol-v2/server.json`](finalmask-tcp-proxy-protocol-v2/server.json) |
| VLESS / TCP + finalmask [proxy-protocol, fragment, header-custom] in order | [`finalmask-tcp-combo-proxy-fragment-header/client.json`](finalmask-tcp-combo-proxy-fragment-header/client.json) | [`finalmask-tcp-combo-proxy-fragment-header/server.json`](finalmask-tcp-combo-proxy-fragment-header/server.json) |
| Shadowsocks UDP + finalmask salamander | [`finalmask-udp-salamander/client.json`](finalmask-udp-salamander/client.json) | [`finalmask-udp-salamander/server.json`](finalmask-udp-salamander/server.json) |
| Shadowsocks UDP + finalmask gecko | [`finalmask-udp-gecko/client.json`](finalmask-udp-gecko/client.json) | [`finalmask-udp-gecko/server.json`](finalmask-udp-gecko/server.json) |
| Shadowsocks UDP + finalmask noise | [`finalmask-udp-noise/client.json`](finalmask-udp-noise/client.json) | [`finalmask-udp-noise/server.json`](finalmask-udp-noise/server.json) |
| Shadowsocks UDP + finalmask header-custom | [`finalmask-udp-header-custom/client.json`](finalmask-udp-header-custom/client.json) | [`finalmask-udp-header-custom/server.json`](finalmask-udp-header-custom/server.json) |
| Shadowsocks UDP + finalmask filter | [`finalmask-udp-filter/client.json`](finalmask-udp-filter/client.json) | [`finalmask-udp-filter/server.json`](finalmask-udp-filter/server.json) |
| Shadowsocks UDP + finalmask udphop (client-only layer; server listens on the hop range) | [`finalmask-udp-udphop/client.json`](finalmask-udp-udphop/client.json) | [`finalmask-udp-udphop/server.json`](finalmask-udp-udphop/server.json) |
| Shadowsocks UDP + finalmask xdns | [`finalmask-udp-xdns/client.json`](finalmask-udp-xdns/client.json) | [`finalmask-udp-xdns/server.json`](finalmask-udp-xdns/server.json) |
| Shadowsocks UDP + finalmask realm | [`finalmask-udp-realm/client.json`](finalmask-udp-realm/client.json) | [`finalmask-udp-realm/server.json`](finalmask-udp-realm/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=srtp | [`finalmask-udp-mkcp-legacy-srtp/client.json`](finalmask-udp-mkcp-legacy-srtp/client.json) | [`finalmask-udp-mkcp-legacy-srtp/server.json`](finalmask-udp-mkcp-legacy-srtp/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=utp | [`finalmask-udp-mkcp-legacy-utp/client.json`](finalmask-udp-mkcp-legacy-utp/client.json) | [`finalmask-udp-mkcp-legacy-utp/server.json`](finalmask-udp-mkcp-legacy-utp/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=wechat | [`finalmask-udp-mkcp-legacy-wechat/client.json`](finalmask-udp-mkcp-legacy-wechat/client.json) | [`finalmask-udp-mkcp-legacy-wechat/server.json`](finalmask-udp-mkcp-legacy-wechat/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=dtls | [`finalmask-udp-mkcp-legacy-dtls/client.json`](finalmask-udp-mkcp-legacy-dtls/client.json) | [`finalmask-udp-mkcp-legacy-dtls/server.json`](finalmask-udp-mkcp-legacy-dtls/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=wireguard | [`finalmask-udp-mkcp-legacy-wireguard/client.json`](finalmask-udp-mkcp-legacy-wireguard/client.json) | [`finalmask-udp-mkcp-legacy-wireguard/server.json`](finalmask-udp-mkcp-legacy-wireguard/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy header=dns | [`finalmask-udp-mkcp-legacy-dns/client.json`](finalmask-udp-mkcp-legacy-dns/client.json) | [`finalmask-udp-mkcp-legacy-dns/server.json`](finalmask-udp-mkcp-legacy-dns/server.json) |
| Shadowsocks UDP + finalmask mkcp-legacy aes128gcm | [`finalmask-udp-mkcp-legacy-aes128gcm/client.json`](finalmask-udp-mkcp-legacy-aes128gcm/client.json) | [`finalmask-udp-mkcp-legacy-aes128gcm/server.json`](finalmask-udp-mkcp-legacy-aes128gcm/server.json) |
| Shadowsocks UDP + finalmask [salamander, mkcp-legacy] in order | [`finalmask-udp-combo-salamander-mkcp/client.json`](finalmask-udp-combo-salamander-mkcp/client.json) | [`finalmask-udp-combo-salamander-mkcp/server.json`](finalmask-udp-combo-salamander-mkcp/server.json) |
| Shadowsocks UDP + finalmask [noise, salamander] in order | [`finalmask-udp-combo-noise-salamander/client.json`](finalmask-udp-combo-noise-salamander/client.json) | [`finalmask-udp-combo-noise-salamander/server.json`](finalmask-udp-combo-noise-salamander/server.json) |
| VLESS / gRPC / TLS + finalmask tcp fragment (below TLS) | [`finalmask-grpc-fragment/client.json`](finalmask-grpc-fragment/client.json) | [`finalmask-grpc-fragment/server.json`](finalmask-grpc-fragment/server.json) |
| VLESS / mKCP / none + finalmask udp mkcp-legacy header=srtp (below KCP) | [`finalmask-kcp-mkcp-legacy/client.json`](finalmask-kcp-mkcp-legacy/client.json) | [`finalmask-kcp-mkcp-legacy/server.json`](finalmask-kcp-mkcp-legacy/server.json) |
| Hysteria2 / QUIC / TLS + finalmask udp salamander (below QUIC) | [`finalmask-hysteria-salamander/client.json`](finalmask-hysteria-salamander/client.json) | [`finalmask-hysteria-salamander/server.json`](finalmask-hysteria-salamander/server.json) |
| Hysteria2 / QUIC / TLS + finalmask udp gecko (below QUIC) | [`finalmask-hysteria-gecko/client.json`](finalmask-hysteria-gecko/client.json) | [`finalmask-hysteria-gecko/server.json`](finalmask-hysteria-gecko/server.json) |
| MASQUE / HTTP3 / TLS + finalmask udp salamander (below QUIC) | [`finalmask-masque-h3-salamander/client.json`](finalmask-masque-h3-salamander/client.json) | [`finalmask-masque-h3-salamander/server.json`](finalmask-masque-h3-salamander/server.json) |
| MASQUE / HTTP2 / TLS + finalmask tcp header-custom (below TLS) | [`finalmask-masque-h2-header-custom/client.json`](finalmask-masque-h2-header-custom/client.json) | [`finalmask-masque-h2-header-custom/server.json`](finalmask-masque-h2-header-custom/server.json) |
| VLESS / XHTTP HTTP3 (alpn h3) / TLS + finalmask udp salamander (below QUIC) | [`finalmask-xhttp-h3-salamander/client.json`](finalmask-xhttp-h3-salamander/client.json) | [`finalmask-xhttp-h3-salamander/server.json`](finalmask-xhttp-h3-salamander/server.json) |
| VLESS / XHTTP HTTP2 (alpn h2) / TLS + finalmask tcp header-custom (below TLS) | [`finalmask-xhttp-h2-header-custom/client.json`](finalmask-xhttp-h2-header-custom/client.json) | [`finalmask-xhttp-h2-header-custom/server.json`](finalmask-xhttp-h2-header-custom/server.json) |
| finalmask sudoku / tcp | [`finalmask-tcp-sudoku/client.json`](finalmask-tcp-sudoku/client.json) | [`finalmask-tcp-sudoku/server.json`](finalmask-tcp-sudoku/server.json) |
| finalmask sudoku / udp | [`finalmask-udp-sudoku/client.json`](finalmask-udp-sudoku/client.json) | [`finalmask-udp-sudoku/server.json`](finalmask-udp-sudoku/server.json) |
| finalmask xicmp / udp (dgram ping socket) | [`finalmask-udp-xicmp/client.json`](finalmask-udp-xicmp/client.json) | [`finalmask-udp-xicmp/server.json`](finalmask-udp-xicmp/server.json) |
| finalmask xmc / tcp (legacy password + profile) | [`finalmask-tcp-xmc/client.json`](finalmask-tcp-xmc/client.json) | [`finalmask-tcp-xmc/server.json`](finalmask-tcp-xmc/server.json) |
| finalmask turn / udp (client-only layer) | [`finalmask-udp-turn/client.json`](finalmask-udp-turn/client.json) | [`finalmask-udp-turn/server.json`](finalmask-udp-turn/server.json) |

## Top-level features (23 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| dns servers/hosts/queryStrategy + fakeDns pool | [`feature-dns-servers-hosts/client.json`](feature-dns-servers-hosts/client.json) | [`feature-dns-servers-hosts/server.json`](feature-dns-servers-hosts/server.json) |
| dns Lua script file dns.lua (HandleDNS) | [`feature-dns-lua-script/client.json`](feature-dns-lua-script/client.json) | [`feature-dns-lua-script/server.json`](feature-dns-lua-script/server.json) |
| routing rules: domain/ip/port/inboundTag/protocol + domainStrategy | [`feature-routing-rules/client.json`](feature-routing-rules/client.json) | [`feature-routing-rules/server.json`](feature-routing-rules/server.json) |
| routing balancer strategy random | [`feature-balancer-random/client.json`](feature-balancer-random/client.json) | [`feature-balancer-random/server.json`](feature-balancer-random/server.json) |
| routing balancer strategy roundRobin | [`feature-balancer-roundrobin/client.json`](feature-balancer-roundrobin/client.json) | [`feature-balancer-roundrobin/server.json`](feature-balancer-roundrobin/server.json) |
| routing balancer strategy leastPing + observatory | [`feature-balancer-leastping/client.json`](feature-balancer-leastping/client.json) | [`feature-balancer-leastping/server.json`](feature-balancer-leastping/server.json) |
| routing balancer strategy leastLoad + observatory | [`feature-balancer-leastload/client.json`](feature-balancer-leastload/client.json) | [`feature-balancer-leastload/server.json`](feature-balancer-leastload/server.json) |
| routing Lua script file routing.lua (HandleRoute) | [`feature-routing-lua-script/client.json`](feature-routing-lua-script/client.json) | [`feature-routing-lua-script/server.json`](feature-routing-lua-script/server.json) |
| observatory probing | [`feature-observatory/client.json`](feature-observatory/client.json) | [`feature-observatory/server.json`](feature-observatory/server.json) |
| burstObservatory health ping | [`feature-burst-observatory/client.json`](feature-burst-observatory/client.json) | [`feature-burst-observatory/server.json`](feature-burst-observatory/server.json) |
| metrics listen /debug/vars | [`feature-metrics-listen/client.json`](feature-metrics-listen/client.json) | [`feature-metrics-listen/server.json`](feature-metrics-listen/server.json) |
| metrics outbound tag via routing | [`feature-metrics-tag/client.json`](feature-metrics-tag/client.json) | [`feature-metrics-tag/server.json`](feature-metrics-tag/server.json) |
| geodata auto-update (cron + assets) | [`feature-geodata/client.json`](feature-geodata/client.json) | [`feature-geodata/server.json`](feature-geodata/server.json) |
| api (Handler/Logger/Stats/Routing services) + stats + policy levels | [`feature-api-stats-policy/client.json`](feature-api-stats-policy/client.json) | [`feature-api-stats-policy/server.json`](feature-api-stats-policy/server.json) |
| api gRPC all services incl Reflection/Observatory, routed via dokodemo-door inboundTag api to api outbound; server api listen 127.0.0.1:10085 | [`feature-api-grpc/client.json`](feature-api-grpc/client.json) | [`feature-api-grpc/server.json`](feature-api-grpc/server.json) |
| sniffing http/tls/quic/fakedns on the socks inbound | [`feature-sniffing/client.json`](feature-sniffing/client.json) | [`feature-sniffing/server.json`](feature-sniffing/server.json) |
| env overrides + log access/error files | [`feature-env-log/client.json`](feature-env-log/client.json) | [`feature-env-log/server.json`](feature-env-log/server.json) |
| VLESS reverse portal (server inbound user reverse.tag) + bridge (intranet client outbound user reverse.tag) | [`feature-reverse-portal-bridge/client.json`](feature-reverse-portal-bridge/client.json) | [`feature-reverse-portal-bridge/server.json`](feature-reverse-portal-bridge/server.json) |
| dns servers DoH/DoQ/DoT + queryStrategy UseIP + disableFallbackIfMatch | [`feature-dns-doh-doq-dot/client.json`](feature-dns-doh-doq-dot/client.json) | [`feature-dns-doh-doq-dot/server.json`](feature-dns-doh-doq-dot/server.json) |
| routing balancer fallbackTag + leastLoad strategy settings | [`feature-routing-balancer-fallback/client.json`](feature-routing-balancer-fallback/client.json) | [`feature-routing-balancer-fallback/server.json`](feature-routing-balancer-fallback/server.json) |
| log maskAddress + loglevel debug | [`feature-log-mask-address/client.json`](feature-log-mask-address/client.json) | [`feature-log-mask-address/server.json`](feature-log-mask-address/server.json) |
| sniffing domainsExcluded + metadataOnly | [`feature-sniffing-domains-excluded/client.json`](feature-sniffing-domains-excluded/client.json) | [`feature-sniffing-domains-excluded/server.json`](feature-sniffing-domains-excluded/server.json) |
| sniffing ipsExcluded + routeOnly | [`feature-sniffing-ips-excluded/client.json`](feature-sniffing-ips-excluded/client.json) | [`feature-sniffing-ips-excluded/server.json`](feature-sniffing-ips-excluded/server.json) |

## Settings variants (115 pairs)

| Combination | Client | Server |
| --- | --- | --- |
| VLESS / TCP / REALITY + xtls-rprx-vision flow | [`vless-reality-vision/client.json`](vless-reality-vision/client.json) | [`vless-reality-vision/server.json`](vless-reality-vision/server.json) |
| VLESS / TCP / REALITY + ML-DSA-65 extra cert verification (mldsa65Seed/mldsa65Verify, limitFallback, masterKeyLog) | [`vless-reality-mldsa65/client.json`](vless-reality-mldsa65/client.json) | [`vless-reality-mldsa65/server.json`](vless-reality-mldsa65/server.json) |
| VLESS multiplex + XUDP (concurrency/xudpConcurrency/xudpProxyUDP443) | [`vless-multiplex-xudp/client.json`](vless-multiplex-xudp/client.json) | [`vless-multiplex-xudp/server.json`](vless-multiplex-xudp/server.json) |
| VLESS legacy mux (concurrency) | [`vless-mux-legacy/client.json`](vless-mux-legacy/client.json) | [`vless-mux-legacy/server.json`](vless-mux-legacy/server.json) |
| VMess alterId + security aes-128-gcm | [`vmess-alterid-security/client.json`](vmess-alterid-security/client.json) | [`vmess-alterid-security/server.json`](vmess-alterid-security/server.json) |
| Shadowsocks method aes-128-gcm | [`shadowsocks-method-aes-128-gcm/client.json`](shadowsocks-method-aes-128-gcm/client.json) | [`shadowsocks-method-aes-128-gcm/server.json`](shadowsocks-method-aes-128-gcm/server.json) |
| Shadowsocks method aes-256-gcm | [`shadowsocks-method-aes-256-gcm/client.json`](shadowsocks-method-aes-256-gcm/client.json) | [`shadowsocks-method-aes-256-gcm/server.json`](shadowsocks-method-aes-256-gcm/server.json) |
| Shadowsocks method chacha20-poly1305 | [`shadowsocks-method-chacha20-poly1305/client.json`](shadowsocks-method-chacha20-poly1305/client.json) | [`shadowsocks-method-chacha20-poly1305/server.json`](shadowsocks-method-chacha20-poly1305/server.json) |
| Shadowsocks method xchacha20-poly1305 | [`shadowsocks-method-xchacha20-poly1305/client.json`](shadowsocks-method-xchacha20-poly1305/client.json) | [`shadowsocks-method-xchacha20-poly1305/server.json`](shadowsocks-method-xchacha20-poly1305/server.json) |
| VLESS XHTTP xmux + mode stream-up | [`vless-xhttp-xmux/client.json`](vless-xhttp-xmux/client.json) | [`vless-xhttp-xmux/server.json`](vless-xhttp-xmux/server.json) |
| VLESS sockopt dialerProxy (chain via direct outbound) | [`vless-sockopt-dialer-proxy/client.json`](vless-sockopt-dialer-proxy/client.json) | [`vless-sockopt-dialer-proxy/server.json`](vless-sockopt-dialer-proxy/server.json) |
| VLESS gRPC multiMode + idle timeout | [`vless-grpc-multi-mode/client.json`](vless-grpc-multi-mode/client.json) | [`vless-grpc-multi-mode/server.json`](vless-grpc-multi-mode/server.json) |
| VLESS WebSocket headers + heartbeatPeriod | [`vless-ws-headers-heartbeat/client.json`](vless-ws-headers-heartbeat/client.json) | [`vless-ws-headers-heartbeat/server.json`](vless-ws-headers-heartbeat/server.json) |
| TLS fingerprint chrome + alpn h2/http1.1 + allowInsecure false | [`vless-tls-fingerprint-alpn/client.json`](vless-tls-fingerprint-alpn/client.json) | [`vless-tls-fingerprint-alpn/server.json`](vless-tls-fingerprint-alpn/server.json) |
| TLS OneRing serverName onering:REAL:BUG (real SNI, bug name in private 0xff00 ClientHello extension, forced http/1.1 ALPN, verification off) | [`vless-tls-onering/client.json`](vless-tls-onering/client.json) | [`vless-tls-onering/server.json`](vless-tls-onering/server.json) |
| VLESS TLS Encrypted Client Hello (echConfigList + echSockopt client, echServerKeys server) | [`vless-tls-ech/client.json`](vless-tls-ech/client.json) | [`vless-tls-ech/server.json`](vless-tls-ech/server.json) |
| TLS curvePreferences (unsafe client shaped, server curvep256 forces HelloRetryRequest) | [`vless-tls-curve-preferences/client.json`](vless-tls-curve-preferences/client.json) | [`vless-tls-curve-preferences/server.json`](vless-tls-curve-preferences/server.json) |
| VLESS XHTTP HTTP/3 (alpn h3) + ECH (echConfigList client, echServerKeys server) | [`vless-xhttp-ech/client.json`](vless-xhttp-ech/client.json) | [`vless-xhttp-ech/server.json`](vless-xhttp-ech/server.json) |
| VLESS XHTTP HTTP/3 quicParams (disableChromeParrot + windows/idle/keepalive/streams client, windows/idle/streams/disableStatelessReset server) | [`vless-xhttp-quic-params/client.json`](vless-xhttp-quic-params/client.json) | [`vless-xhttp-quic-params/server.json`](vless-xhttp-quic-params/server.json) |
| Trojan fallbacks (dest/xver) | [`trojan-fallbacks/client.json`](trojan-fallbacks/client.json) | [`trojan-fallbacks/server.json`](trojan-fallbacks/server.json) |
| VLESS fallbacks (path/dest/xver) | [`vless-fallbacks/client.json`](vless-fallbacks/client.json) | [`vless-fallbacks/server.json`](vless-fallbacks/server.json) |
| VLESS Encryption mlkem768x25519plus native 0-RTT, X25519 authentication (no TLS needed) | [`vless-encryption-x25519/client.json`](vless-encryption-x25519/client.json) | [`vless-encryption-x25519/server.json`](vless-encryption-x25519/server.json) |
| VLESS Encryption mlkem768x25519plus xorpub 1-RTT, ML-KEM-768 authentication, custom padding | [`vless-encryption-mlkem768/client.json`](vless-encryption-mlkem768/client.json) | [`vless-encryption-mlkem768/server.json`](vless-encryption-mlkem768/server.json) |
| VLESS Encryption mlkem768x25519plus random (header xor) 0-RTT over WebSocket | [`vless-encryption-random/client.json`](vless-encryption-random/client.json) | [`vless-encryption-random/server.json`](vless-encryption-random/server.json) |
| TLS fingerprint chrome | [`vless-tls-fingerprint-chrome/client.json`](vless-tls-fingerprint-chrome/client.json) | [`vless-tls-fingerprint-chrome/server.json`](vless-tls-fingerprint-chrome/server.json) |
| TLS fingerprint hellochrome_auto | [`vless-tls-fingerprint-hellochrome_auto/client.json`](vless-tls-fingerprint-hellochrome_auto/client.json) | [`vless-tls-fingerprint-hellochrome_auto/server.json`](vless-tls-fingerprint-hellochrome_auto/server.json) |
| TLS fingerprint hellochrome_58 | [`vless-tls-fingerprint-hellochrome_58/client.json`](vless-tls-fingerprint-hellochrome_58/client.json) | [`vless-tls-fingerprint-hellochrome_58/server.json`](vless-tls-fingerprint-hellochrome_58/server.json) |
| TLS fingerprint hellochrome_62 | [`vless-tls-fingerprint-hellochrome_62/client.json`](vless-tls-fingerprint-hellochrome_62/client.json) | [`vless-tls-fingerprint-hellochrome_62/server.json`](vless-tls-fingerprint-hellochrome_62/server.json) |
| TLS fingerprint hellochrome_70 | [`vless-tls-fingerprint-hellochrome_70/client.json`](vless-tls-fingerprint-hellochrome_70/client.json) | [`vless-tls-fingerprint-hellochrome_70/server.json`](vless-tls-fingerprint-hellochrome_70/server.json) |
| TLS fingerprint hellochrome_72 | [`vless-tls-fingerprint-hellochrome_72/client.json`](vless-tls-fingerprint-hellochrome_72/client.json) | [`vless-tls-fingerprint-hellochrome_72/server.json`](vless-tls-fingerprint-hellochrome_72/server.json) |
| TLS fingerprint hellochrome_83 | [`vless-tls-fingerprint-hellochrome_83/client.json`](vless-tls-fingerprint-hellochrome_83/client.json) | [`vless-tls-fingerprint-hellochrome_83/server.json`](vless-tls-fingerprint-hellochrome_83/server.json) |
| TLS fingerprint hellochrome_87 | [`vless-tls-fingerprint-hellochrome_87/client.json`](vless-tls-fingerprint-hellochrome_87/client.json) | [`vless-tls-fingerprint-hellochrome_87/server.json`](vless-tls-fingerprint-hellochrome_87/server.json) |
| TLS fingerprint hellochrome_96 | [`vless-tls-fingerprint-hellochrome_96/client.json`](vless-tls-fingerprint-hellochrome_96/client.json) | [`vless-tls-fingerprint-hellochrome_96/server.json`](vless-tls-fingerprint-hellochrome_96/server.json) |
| TLS fingerprint hellochrome_100 | [`vless-tls-fingerprint-hellochrome_100/client.json`](vless-tls-fingerprint-hellochrome_100/client.json) | [`vless-tls-fingerprint-hellochrome_100/server.json`](vless-tls-fingerprint-hellochrome_100/server.json) |
| TLS fingerprint hellochrome_100_psk | [`vless-tls-fingerprint-hellochrome_100_psk/client.json`](vless-tls-fingerprint-hellochrome_100_psk/client.json) | [`vless-tls-fingerprint-hellochrome_100_psk/server.json`](vless-tls-fingerprint-hellochrome_100_psk/server.json) |
| TLS fingerprint hellochrome_102 | [`vless-tls-fingerprint-hellochrome_102/client.json`](vless-tls-fingerprint-hellochrome_102/client.json) | [`vless-tls-fingerprint-hellochrome_102/server.json`](vless-tls-fingerprint-hellochrome_102/server.json) |
| TLS fingerprint hellochrome_106_shuffle | [`vless-tls-fingerprint-hellochrome_106_shuffle/client.json`](vless-tls-fingerprint-hellochrome_106_shuffle/client.json) | [`vless-tls-fingerprint-hellochrome_106_shuffle/server.json`](vless-tls-fingerprint-hellochrome_106_shuffle/server.json) |
| TLS fingerprint hellochrome_112_psk_shuf | [`vless-tls-fingerprint-hellochrome_112_psk_shuf/client.json`](vless-tls-fingerprint-hellochrome_112_psk_shuf/client.json) | [`vless-tls-fingerprint-hellochrome_112_psk_shuf/server.json`](vless-tls-fingerprint-hellochrome_112_psk_shuf/server.json) |
| TLS fingerprint hellochrome_114_padding_psk_shuf | [`vless-tls-fingerprint-hellochrome_114_padding_psk_shuf/client.json`](vless-tls-fingerprint-hellochrome_114_padding_psk_shuf/client.json) | [`vless-tls-fingerprint-hellochrome_114_padding_psk_shuf/server.json`](vless-tls-fingerprint-hellochrome_114_padding_psk_shuf/server.json) |
| TLS fingerprint hellochrome_115_pq | [`vless-tls-fingerprint-hellochrome_115_pq/client.json`](vless-tls-fingerprint-hellochrome_115_pq/client.json) | [`vless-tls-fingerprint-hellochrome_115_pq/server.json`](vless-tls-fingerprint-hellochrome_115_pq/server.json) |
| TLS fingerprint hellochrome_115_pq_psk | [`vless-tls-fingerprint-hellochrome_115_pq_psk/client.json`](vless-tls-fingerprint-hellochrome_115_pq_psk/client.json) | [`vless-tls-fingerprint-hellochrome_115_pq_psk/server.json`](vless-tls-fingerprint-hellochrome_115_pq_psk/server.json) |
| TLS fingerprint hellochrome_120 | [`vless-tls-fingerprint-hellochrome_120/client.json`](vless-tls-fingerprint-hellochrome_120/client.json) | [`vless-tls-fingerprint-hellochrome_120/server.json`](vless-tls-fingerprint-hellochrome_120/server.json) |
| TLS fingerprint hellochrome_120_pq | [`vless-tls-fingerprint-hellochrome_120_pq/client.json`](vless-tls-fingerprint-hellochrome_120_pq/client.json) | [`vless-tls-fingerprint-hellochrome_120_pq/server.json`](vless-tls-fingerprint-hellochrome_120_pq/server.json) |
| TLS fingerprint hellochrome_131 | [`vless-tls-fingerprint-hellochrome_131/client.json`](vless-tls-fingerprint-hellochrome_131/client.json) | [`vless-tls-fingerprint-hellochrome_131/server.json`](vless-tls-fingerprint-hellochrome_131/server.json) |
| TLS fingerprint hellochrome_133 | [`vless-tls-fingerprint-hellochrome_133/client.json`](vless-tls-fingerprint-hellochrome_133/client.json) | [`vless-tls-fingerprint-hellochrome_133/server.json`](vless-tls-fingerprint-hellochrome_133/server.json) |
| TLS fingerprint hellochrome_155 | [`vless-tls-fingerprint-hellochrome_155/client.json`](vless-tls-fingerprint-hellochrome_155/client.json) | [`vless-tls-fingerprint-hellochrome_155/server.json`](vless-tls-fingerprint-hellochrome_155/server.json) |
| TLS fingerprint firefox | [`vless-tls-fingerprint-firefox/client.json`](vless-tls-fingerprint-firefox/client.json) | [`vless-tls-fingerprint-firefox/server.json`](vless-tls-fingerprint-firefox/server.json) |
| TLS fingerprint hellofirefox_auto | [`vless-tls-fingerprint-hellofirefox_auto/client.json`](vless-tls-fingerprint-hellofirefox_auto/client.json) | [`vless-tls-fingerprint-hellofirefox_auto/server.json`](vless-tls-fingerprint-hellofirefox_auto/server.json) |
| TLS fingerprint hellofirefox_55 | [`vless-tls-fingerprint-hellofirefox_55/client.json`](vless-tls-fingerprint-hellofirefox_55/client.json) | [`vless-tls-fingerprint-hellofirefox_55/server.json`](vless-tls-fingerprint-hellofirefox_55/server.json) |
| TLS fingerprint hellofirefox_56 | [`vless-tls-fingerprint-hellofirefox_56/client.json`](vless-tls-fingerprint-hellofirefox_56/client.json) | [`vless-tls-fingerprint-hellofirefox_56/server.json`](vless-tls-fingerprint-hellofirefox_56/server.json) |
| TLS fingerprint hellofirefox_63 | [`vless-tls-fingerprint-hellofirefox_63/client.json`](vless-tls-fingerprint-hellofirefox_63/client.json) | [`vless-tls-fingerprint-hellofirefox_63/server.json`](vless-tls-fingerprint-hellofirefox_63/server.json) |
| TLS fingerprint hellofirefox_65 | [`vless-tls-fingerprint-hellofirefox_65/client.json`](vless-tls-fingerprint-hellofirefox_65/client.json) | [`vless-tls-fingerprint-hellofirefox_65/server.json`](vless-tls-fingerprint-hellofirefox_65/server.json) |
| TLS fingerprint hellofirefox_99 | [`vless-tls-fingerprint-hellofirefox_99/client.json`](vless-tls-fingerprint-hellofirefox_99/client.json) | [`vless-tls-fingerprint-hellofirefox_99/server.json`](vless-tls-fingerprint-hellofirefox_99/server.json) |
| TLS fingerprint hellofirefox_102 | [`vless-tls-fingerprint-hellofirefox_102/client.json`](vless-tls-fingerprint-hellofirefox_102/client.json) | [`vless-tls-fingerprint-hellofirefox_102/server.json`](vless-tls-fingerprint-hellofirefox_102/server.json) |
| TLS fingerprint hellofirefox_105 | [`vless-tls-fingerprint-hellofirefox_105/client.json`](vless-tls-fingerprint-hellofirefox_105/client.json) | [`vless-tls-fingerprint-hellofirefox_105/server.json`](vless-tls-fingerprint-hellofirefox_105/server.json) |
| TLS fingerprint hellofirefox_120 | [`vless-tls-fingerprint-hellofirefox_120/client.json`](vless-tls-fingerprint-hellofirefox_120/client.json) | [`vless-tls-fingerprint-hellofirefox_120/server.json`](vless-tls-fingerprint-hellofirefox_120/server.json) |
| TLS fingerprint hellofirefox_148 | [`vless-tls-fingerprint-hellofirefox_148/client.json`](vless-tls-fingerprint-hellofirefox_148/client.json) | [`vless-tls-fingerprint-hellofirefox_148/server.json`](vless-tls-fingerprint-hellofirefox_148/server.json) |
| TLS fingerprint safari | [`vless-tls-fingerprint-safari/client.json`](vless-tls-fingerprint-safari/client.json) | [`vless-tls-fingerprint-safari/server.json`](vless-tls-fingerprint-safari/server.json) |
| TLS fingerprint hellosafari_auto | [`vless-tls-fingerprint-hellosafari_auto/client.json`](vless-tls-fingerprint-hellosafari_auto/client.json) | [`vless-tls-fingerprint-hellosafari_auto/server.json`](vless-tls-fingerprint-hellosafari_auto/server.json) |
| TLS fingerprint hellosafari_16_0 | [`vless-tls-fingerprint-hellosafari_16_0/client.json`](vless-tls-fingerprint-hellosafari_16_0/client.json) | [`vless-tls-fingerprint-hellosafari_16_0/server.json`](vless-tls-fingerprint-hellosafari_16_0/server.json) |
| TLS fingerprint hellosafari_26_3 | [`vless-tls-fingerprint-hellosafari_26_3/client.json`](vless-tls-fingerprint-hellosafari_26_3/client.json) | [`vless-tls-fingerprint-hellosafari_26_3/server.json`](vless-tls-fingerprint-hellosafari_26_3/server.json) |
| TLS fingerprint edge | [`vless-tls-fingerprint-edge/client.json`](vless-tls-fingerprint-edge/client.json) | [`vless-tls-fingerprint-edge/server.json`](vless-tls-fingerprint-edge/server.json) |
| TLS fingerprint helloedge_auto | [`vless-tls-fingerprint-helloedge_auto/client.json`](vless-tls-fingerprint-helloedge_auto/client.json) | [`vless-tls-fingerprint-helloedge_auto/server.json`](vless-tls-fingerprint-helloedge_auto/server.json) |
| TLS fingerprint helloedge_85 | [`vless-tls-fingerprint-helloedge_85/client.json`](vless-tls-fingerprint-helloedge_85/client.json) | [`vless-tls-fingerprint-helloedge_85/server.json`](vless-tls-fingerprint-helloedge_85/server.json) |
| TLS fingerprint helloedge_106 | [`vless-tls-fingerprint-helloedge_106/client.json`](vless-tls-fingerprint-helloedge_106/client.json) | [`vless-tls-fingerprint-helloedge_106/server.json`](vless-tls-fingerprint-helloedge_106/server.json) |
| TLS fingerprint android | [`vless-tls-fingerprint-android/client.json`](vless-tls-fingerprint-android/client.json) | [`vless-tls-fingerprint-android/server.json`](vless-tls-fingerprint-android/server.json) |
| TLS fingerprint helloandroid_11_okhttp | [`vless-tls-fingerprint-helloandroid_11_okhttp/client.json`](vless-tls-fingerprint-helloandroid_11_okhttp/client.json) | [`vless-tls-fingerprint-helloandroid_11_okhttp/server.json`](vless-tls-fingerprint-helloandroid_11_okhttp/server.json) |
| TLS fingerprint ios | [`vless-tls-fingerprint-ios/client.json`](vless-tls-fingerprint-ios/client.json) | [`vless-tls-fingerprint-ios/server.json`](vless-tls-fingerprint-ios/server.json) |
| TLS fingerprint helloios_auto | [`vless-tls-fingerprint-helloios_auto/client.json`](vless-tls-fingerprint-helloios_auto/client.json) | [`vless-tls-fingerprint-helloios_auto/server.json`](vless-tls-fingerprint-helloios_auto/server.json) |
| TLS fingerprint helloios_11_1 | [`vless-tls-fingerprint-helloios_11_1/client.json`](vless-tls-fingerprint-helloios_11_1/client.json) | [`vless-tls-fingerprint-helloios_11_1/server.json`](vless-tls-fingerprint-helloios_11_1/server.json) |
| TLS fingerprint helloios_12_1 | [`vless-tls-fingerprint-helloios_12_1/client.json`](vless-tls-fingerprint-helloios_12_1/client.json) | [`vless-tls-fingerprint-helloios_12_1/server.json`](vless-tls-fingerprint-helloios_12_1/server.json) |
| TLS fingerprint helloios_13 | [`vless-tls-fingerprint-helloios_13/client.json`](vless-tls-fingerprint-helloios_13/client.json) | [`vless-tls-fingerprint-helloios_13/server.json`](vless-tls-fingerprint-helloios_13/server.json) |
| TLS fingerprint helloios_14 | [`vless-tls-fingerprint-helloios_14/client.json`](vless-tls-fingerprint-helloios_14/client.json) | [`vless-tls-fingerprint-helloios_14/server.json`](vless-tls-fingerprint-helloios_14/server.json) |
| TLS fingerprint 360 | [`vless-tls-fingerprint-360/client.json`](vless-tls-fingerprint-360/client.json) | [`vless-tls-fingerprint-360/server.json`](vless-tls-fingerprint-360/server.json) |
| TLS fingerprint hello360_auto | [`vless-tls-fingerprint-hello360_auto/client.json`](vless-tls-fingerprint-hello360_auto/client.json) | [`vless-tls-fingerprint-hello360_auto/server.json`](vless-tls-fingerprint-hello360_auto/server.json) |
| TLS fingerprint hello360_7_5 | [`vless-tls-fingerprint-hello360_7_5/client.json`](vless-tls-fingerprint-hello360_7_5/client.json) | [`vless-tls-fingerprint-hello360_7_5/server.json`](vless-tls-fingerprint-hello360_7_5/server.json) |
| TLS fingerprint hello360_11_0 | [`vless-tls-fingerprint-hello360_11_0/client.json`](vless-tls-fingerprint-hello360_11_0/client.json) | [`vless-tls-fingerprint-hello360_11_0/server.json`](vless-tls-fingerprint-hello360_11_0/server.json) |
| TLS fingerprint qq | [`vless-tls-fingerprint-qq/client.json`](vless-tls-fingerprint-qq/client.json) | [`vless-tls-fingerprint-qq/server.json`](vless-tls-fingerprint-qq/server.json) |
| TLS fingerprint helloqq_auto | [`vless-tls-fingerprint-helloqq_auto/client.json`](vless-tls-fingerprint-helloqq_auto/client.json) | [`vless-tls-fingerprint-helloqq_auto/server.json`](vless-tls-fingerprint-helloqq_auto/server.json) |
| TLS fingerprint helloqq_11_1 | [`vless-tls-fingerprint-helloqq_11_1/client.json`](vless-tls-fingerprint-helloqq_11_1/client.json) | [`vless-tls-fingerprint-helloqq_11_1/server.json`](vless-tls-fingerprint-helloqq_11_1/server.json) |
| TLS fingerprint hellogolang | [`vless-tls-fingerprint-hellogolang/client.json`](vless-tls-fingerprint-hellogolang/client.json) | [`vless-tls-fingerprint-hellogolang/server.json`](vless-tls-fingerprint-hellogolang/server.json) |
| TLS fingerprint unsafe | [`vless-tls-fingerprint-unsafe/client.json`](vless-tls-fingerprint-unsafe/client.json) | [`vless-tls-fingerprint-unsafe/server.json`](vless-tls-fingerprint-unsafe/server.json) |
| TLS fingerprint random | [`vless-tls-fingerprint-random/client.json`](vless-tls-fingerprint-random/client.json) | [`vless-tls-fingerprint-random/server.json`](vless-tls-fingerprint-random/server.json) |
| TLS fingerprint randomized | [`vless-tls-fingerprint-randomized/client.json`](vless-tls-fingerprint-randomized/client.json) | [`vless-tls-fingerprint-randomized/server.json`](vless-tls-fingerprint-randomized/server.json) |
| TLS fingerprint randomizednoalpn | [`vless-tls-fingerprint-randomizednoalpn/client.json`](vless-tls-fingerprint-randomizednoalpn/client.json) | [`vless-tls-fingerprint-randomizednoalpn/server.json`](vless-tls-fingerprint-randomizednoalpn/server.json) |
| TLS fingerprint hellorandomized | [`vless-tls-fingerprint-hellorandomized/client.json`](vless-tls-fingerprint-hellorandomized/client.json) | [`vless-tls-fingerprint-hellorandomized/server.json`](vless-tls-fingerprint-hellorandomized/server.json) |
| TLS fingerprint hellorandomizedalpn | [`vless-tls-fingerprint-hellorandomizedalpn/client.json`](vless-tls-fingerprint-hellorandomizedalpn/client.json) | [`vless-tls-fingerprint-hellorandomizedalpn/server.json`](vless-tls-fingerprint-hellorandomizedalpn/server.json) |
| TLS fingerprint hellorandomizednoalpn | [`vless-tls-fingerprint-hellorandomizednoalpn/client.json`](vless-tls-fingerprint-hellorandomizednoalpn/client.json) | [`vless-tls-fingerprint-hellorandomizednoalpn/server.json`](vless-tls-fingerprint-hellorandomizednoalpn/server.json) |
| TLS enableSessionResumption both sides (fingerprint unsafe client) | [`vless-tls-session-resumption/client.json`](vless-tls-session-resumption/client.json) | [`vless-tls-session-resumption/server.json`](vless-tls-session-resumption/server.json) |
| TLS allowInsecure true (xray-rs deviation: Go 26.11.9 rejects it; CertificateVerify still verified) | [`vless-tls-allow-insecure/client.json`](vless-tls-allow-insecure/client.json) | [`vless-tls-allow-insecure/server.json`](vless-tls-allow-insecure/server.json) |
| TLS verifyPeerCertByName + pinnedPeerCertSha256 | [`vless-tls-verify-peer-cert-by-name/client.json`](vless-tls-verify-peer-cert-by-name/client.json) | [`vless-tls-verify-peer-cert-by-name/server.json`](vless-tls-verify-peer-cert-by-name/server.json) |
| TLS ECH via DNS HTTPS query form in echConfigList (domain+https URL) | [`vless-tls-ech-dns-query/client.json`](vless-tls-ech-dns-query/client.json) | [`vless-tls-ech-dns-query/server.json`](vless-tls-ech-dns-query/server.json) |
| REALITY spiderX crawl parameters + show | [`vless-reality-spider/client.json`](vless-reality-spider/client.json) | [`vless-reality-spider/server.json`](vless-reality-spider/server.json) |
| REALITY dest unix socket + xver PROXY protocol | [`vless-reality-dest-unix/client.json`](vless-reality-dest-unix/client.json) | [`vless-reality-dest-unix/server.json`](vless-reality-dest-unix/server.json) |
| VLESS XHTTP mode packet-up | [`vless-xhttp-mode-packet-up/client.json`](vless-xhttp-mode-packet-up/client.json) | [`vless-xhttp-mode-packet-up/server.json`](vless-xhttp-mode-packet-up/server.json) |
| VLESS XHTTP mode stream-one | [`vless-xhttp-mode-stream-one/client.json`](vless-xhttp-mode-stream-one/client.json) | [`vless-xhttp-mode-stream-one/server.json`](vless-xhttp-mode-stream-one/server.json) |
| VLESS XHTTP mode stream-up | [`vless-xhttp-mode-stream-up/client.json`](vless-xhttp-mode-stream-up/client.json) | [`vless-xhttp-mode-stream-up/server.json`](vless-xhttp-mode-stream-up/server.json) |
| VLESS XHTTP downloadSettings separate leg (own address/streamSettings) | [`vless-xhttp-download-settings/client.json`](vless-xhttp-download-settings/client.json) | [`vless-xhttp-download-settings/server.json`](vless-xhttp-download-settings/server.json) |
| VLESS XHTTP HTTP/3 congestion bbr (native, disableChromeParrot) | [`vless-xhttp-congestion-bbr/client.json`](vless-xhttp-congestion-bbr/client.json) | [`vless-xhttp-congestion-bbr/server.json`](vless-xhttp-congestion-bbr/server.json) |
| VLESS XHTTP HTTP/3 congestion force-brutal (native, disableChromeParrot) | [`vless-xhttp-congestion-force-brutal/client.json`](vless-xhttp-congestion-force-brutal/client.json) | [`vless-xhttp-congestion-force-brutal/server.json`](vless-xhttp-congestion-force-brutal/server.json) |
| KCP mtu/tti/capacity/congestion/buffers + header none | [`vless-kcp-settings/client.json`](vless-kcp-settings/client.json) | [`vless-kcp-settings/server.json`](vless-kcp-settings/server.json) |
| TCP header type http (request/response camouflage) | [`vless-tcp-header-http/client.json`](vless-tcp-header-http/client.json) | [`vless-tcp-header-http/server.json`](vless-tcp-header-http/server.json) |
| TCP acceptProxyProtocol server | [`vless-tcp-accept-proxy-protocol/client.json`](vless-tcp-accept-proxy-protocol/client.json) | [`vless-tcp-accept-proxy-protocol/server.json`](vless-tcp-accept-proxy-protocol/server.json) |
| HTTPUpgrade headers + heartbeatPeriod | [`vless-httpupgrade-headers/client.json`](vless-httpupgrade-headers/client.json) | [`vless-httpupgrade-headers/server.json`](vless-httpupgrade-headers/server.json) |
| WebSocket maxEarlyData + useBrowserForwarding | [`vless-ws-early-data/client.json`](vless-ws-early-data/client.json) | [`vless-ws-early-data/server.json`](vless-ws-early-data/server.json) |
| VMess security aes-128-gcm | [`vmess-security-aes-128-gcm/client.json`](vmess-security-aes-128-gcm/client.json) | [`vmess-security-aes-128-gcm/server.json`](vmess-security-aes-128-gcm/server.json) |
| VMess security chacha20-poly1305 | [`vmess-security-chacha20-poly1305/client.json`](vmess-security-chacha20-poly1305/client.json) | [`vmess-security-chacha20-poly1305/server.json`](vmess-security-chacha20-poly1305/server.json) |
| VMess security zero | [`vmess-security-zero/client.json`](vmess-security-zero/client.json) | [`vmess-security-zero/server.json`](vmess-security-zero/server.json) |
| VMess multiplex (concurrency) | [`vmess-multiplex/client.json`](vmess-multiplex/client.json) | [`vmess-multiplex/server.json`](vmess-multiplex/server.json) |
| Shadowsocks server network tcp + ivCheck | [`shadowsocks-network-tcp-ivcheck/client.json`](shadowsocks-network-tcp-ivcheck/client.json) | [`shadowsocks-network-tcp-ivcheck/server.json`](shadowsocks-network-tcp-ivcheck/server.json) |
| VLESS testpre (preconnect test users) | [`vless-testpre/client.json`](vless-testpre/client.json) | [`vless-testpre/server.json`](vless-testpre/server.json) |
| Trojan multiplex | [`trojan-multiplex/client.json`](trojan-multiplex/client.json) | [`trojan-multiplex/server.json`](trojan-multiplex/server.json) |
| Outbound proxySettings chain via direct outbound | [`vless-proxy-settings-chain/client.json`](vless-proxy-settings-chain/client.json) | [`vless-proxy-settings-chain/server.json`](vless-proxy-settings-chain/server.json) |
| Outbound sendThrough source address | [`vless-send-through/client.json`](vless-send-through/client.json) | [`vless-send-through/server.json`](vless-send-through/server.json) |
| vless multiplex (maxInnerConns/maxReuseTimes, v26.12.22 names) | [`vless-mux/client.json`](vless-mux/client.json) | [`vless-mux/server.json`](vless-mux/server.json) |

## Invalid / not supported combinations

| Combination | Reason |
| --- | --- |
| vless / ws / reality | REALITY only supports tcp/xhttp/grpc transports |
| vless / httpupgrade / reality | REALITY only supports tcp/xhttp/grpc transports |
| vless / kcp / reality | REALITY only supports tcp/xhttp/grpc transports |
| vmess / ws / reality | REALITY only supports tcp/xhttp/grpc transports |
| vmess / httpupgrade / reality | REALITY only supports tcp/xhttp/grpc transports |
| vmess / kcp / reality | REALITY only supports tcp/xhttp/grpc transports |
| trojan / ws / reality | REALITY only supports tcp/xhttp/grpc transports |
| trojan / httpupgrade / reality | REALITY only supports tcp/xhttp/grpc transports |
| trojan / kcp / reality | REALITY only supports tcp/xhttp/grpc transports |
| shadowsocks / ws / reality | REALITY only supports tcp/xhttp/grpc transports |
| shadowsocks / httpupgrade / reality | REALITY only supports tcp/xhttp/grpc transports |
| shadowsocks / kcp / reality | REALITY only supports tcp/xhttp/grpc transports |
| ssh ws/httpupgrade + tcp header http / httpcustom / slowdns | two HTTP preludes / carriers at once; rejected clearly |
| ssh xhttp/kcp outbound | SSH outbound supports tcp/ws/httpupgrade/grpc/httpcustom/slowdns only |
| slowdns parallelPolls outside 1..32 / kcpWindow outside 32..8192 / parallelPolls on inbound | rejected clearly; parallelPolls is client-only |
| slowdns + tls/reality/ws/grpc/finalmask | SlowDNS includes Noise security and cannot combine with another transport/security layer |
| shadowsocks method none/plain | unknown cipher method in infra/conf (only AEAD methods build) |
| hysteria/masque without security tls | both require "security": "tls"; config build rejects anything else |
| finalmask fragment/noise/proxy-protocol on udp, salamander/xdns/realm/udphop on tcp | layer/direction mismatch rejected at config build |
| finalmask tcp header-custom under grpc | config builds, but handshake stalls even Go-client -> Go-server upstream (verified increment 203); use fragment/proxy-protocol under grpc |
| top-level reverse portals/bridges (legacy) | legacy reverse removed upstream; use VLESS reverse user reverse.tag (feature-reverse-portal-bridge) |
| tls-360 traffic | 360 profile offers only CBC/RC4/3DES ciphers rustls cannot negotiate; config builds, Go-Go traffic works, Rust dial fails (recorded gap) |
| REALITY fingerprint unsafe/hellogolang/TLS1.2-only profiles | REALITY Build rejects them exactly like Go; use a modern uTLS profile |
| xhttp congestion brutal | Go panics in splithttp dialer/Accept switch; xray-rs errors instead (recorded) |
| dokodemo-door tproxy inbound via JSON sockopt.tproxy | infra/conf rejects inbound sockopt.tproxy as Unsupported; tproxy is wired in the Android FFI client (dokodemo-door + sockopt) and via builder API |
| outbound sockopt mark/tcpFastOpen/tcpKeepAliveInterval/domainStrategy | infra/conf rejects sockopt fields beyond dialerProxy as Unsupported |
| routing geosite:/geoip: rules without .dat assets | config build needs geosite.dat/geoip.dat in the asset directory; examples use domain:/CIDR rules instead |
| ssh/slowdns/httpcustom/mixed/udpgw/dns-router in Go binary | xray-rs extensions; Go Xray-core has no such protocols (marked in descriptions) |

## Honest limits

- `finalmask-udp-udphop` is a client-only layer: the server
  must listen across the hop port range (align ports
  before use). `finalmask-udp-xdns` needs authoritative
  DNS delegation; `finalmask-udp-realm` needs a realm
  signaling server; SlowDNS pairs need DNS delegation
  for `t.example.com`; `tun-inbound` needs privileges
  and a real TUN device. These validate as configuration
  but cannot run as-is without that infrastructure.
- Hysteria ChromeParrot / stateless-reset disabling and
  max receive-window caps have no quinn equivalent
  (increment 198); quicParams values for them are
  accepted and validated but not applied.
- Lua script examples reference the .lua file by a path
  relative to the repository root; adjust the path when
  running from elsewhere.
- Trojan/shadowsocks/vmess with security `none` are
  plaintext on the wire; they are included for matrix
  completeness, not recommended for production.
