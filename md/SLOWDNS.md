# SlowDNS

`network: "slowdns"` carries SSH, SOCKS5, HTTP, VMess, VLESS, Trojan and ordinary
Shadowsocks TCP streams through UDP DNS, KCP, Noise NK and smux. Each inbound
binds all accepted streams to its configured protocol. The normal protocol
handler authenticates and routes the request. Use separate listeners for
different inbound protocols.

For Shadowsocks, the carrier is applied below the regular AEAD stream handshake,
so the configured method/password and destination framing remain unchanged.
The current `ByteStreamCarrier` is stream-only: Shadowsocks UDP packet mode is
not carried by SlowDNS yet and must use a separate UDP-capable transport.

A SOCKS server example:

```json
{
  "inbounds": [{
    "tag": "dns-socks",
    "listen": "0.0.0.0",
    "port": 5353,
    "protocol": "socks",
    "settings": {"auth": "noauth"},
    "streamSettings": {
      "network": "slowdns",
      "security": "none",
      "slowdnsSettings": {
        "domain": "t.example",
        "privateKeyFile": "/path/to/slowdns-private.key",
        "mtu": 1232,
        "maxSessions": 64,
        "maxStreams": 256,
        "maxStreamsPerSession": 64,
        "outboundQueueBytes": 4194304
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
```

The key file contains the 64 hexadecimal characters of the Noise X25519 private
key. Inline `privateKey` is also accepted; exactly one key source is required.
The matching client outbound uses the public key:

```json
{
  "outbounds": [{
    "tag": "dns-tunnel",
    "protocol": "socks",
    "settings": {"servers": [{"address": "t.example", "port": 443}]},
    "streamSettings": {
      "network": "slowdns",
      "slowdnsSettings": {
        "domain": "t.example",
        "publicKey": "<64 hexadecimal characters>",
        "resolver": "udp://127.0.0.1:5353",
        "qtype": "TXT",
        "udpLimit": 1232
      }
    }
  }]
}
```

Ordinary Shadowsocks uses the same carrier settings for TCP streams:

```json
{
  "outbounds": [{
    "tag": "ss-over-slowdns",
    "protocol": "shadowsocks",
    "settings": {
      "servers": [{
        "address": "ss.example",
        "port": 443,
        "method": "aes-128-gcm",
        "password": "replace-me"
      }]
    },
    "streamSettings": {
      "network": "slowdns",
      "slowdnsSettings": {
        "domain": "t.example",
        "publicKey": "<64 hexadecimal characters>",
        "resolver": "udp://127.0.0.1:5353",
        "qtype": "TXT"
      }
    }
  }]
}
```

`address`/`port` in outbound protocol settings satisfy the protocol schema;
SlowDNS opens the configured resolver instead of a TCP connection to that
endpoint. The protocol request still supplies its actual destination normally.

Server `udpLimit` is an alias in behavior for `mtu`; specifying both is rejected.
Client publicKey/resolver/qtype fields are rejected on an inbound. Server key
and resource-limit fields are rejected on an outbound. TLS, REALITY, WS,
HTTPUpgrade, XHTTP, gRPC, finalmask and HTTP Custom cannot be combined with
SlowDNS. HTTP Custom remains SSH-only and is a separate carrier.

The resolver's IP is diagnostic information, not the original client address.
The inbound adapter receives an unspecified source address. Source-IP routing
and source-based policy cannot recover the client's IP from this wire format.

VMess runtime now uses Xray-compatible AuthID/header AEAD and AES-GCM body
records; the independent Go proxy matrix passes the configured VMess case.
Only UDP resolver connections are implemented. DoT/DoH parsing
is present but their runtime dial paths are unsupported. Auto QTYPE/resolver
fallback, loss/reordering, recursive DNS deployments, exhaustive resource/race
scenarios, dynamic protobuf API transport construction and full protocol parity
remain incomplete. HTTP and SOCKS noauth examples do not demonstrate account
authentication for those protocols. SSH client pinning/settings and normal
protocol authentication remain configured in each protocol's settings.

The MT-Box client from the read-only Xray Rust baseline passed four concurrent
SOCKS TCP relays through the xray-rs SSH/SlowDNS inbound to a loopback echo
server. This is one live interoperability path, not evidence for all protocol or
carrier combinations.

See [independent interoperability tests](../testing/interop/slowdns/README.md)
and [compatibility roadmap](COMPATIBILITY_ROADMAP.md) for evidence and gaps.
