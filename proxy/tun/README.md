# TUN network layer 3 input support

TUN interface support bridges the gap between network layer 3 and
layer 7, introducing raw network input. It is intended for devices
without proxy support (routers, smart TVs) and must be configured
by network professionals: enabling it plainly will probably do
nothing, or lock the router up in an infinite network loop.

By default, enabling the feature only brings the tun interface up.
On Linux and Windows, interface addresses can be applied from
`gateway`; system routes can be applied from
`autoSystemRoutingTable`, with Xray's own connections kept out of
the TUN through `autoOutboundsInterface` (`"auto"` by default).
On Linux and FreeBSD, `autoSystemDnsToGateway` points the system
resolver at the tun interface via `resolvectl` (Linux), after
verifying that DNS through the configured rules reaches a
DNS-capable outbound; otherwise Xray does not start.

Packets are handled by the project's user-space IP stack
(`ipstack`, the counterpart of Xray-core's lightweight stack):
TCP and UDP flows are dispatched to routing with the inbound tag,
sniffing request and user level from the inbound configuration.

On Linux, as on Android, the TUN can also be a file descriptor
handed over through the environment variable `xray.tun.fd` (or
`XRAY_TUN_FD`), e.g. for lightweight or unprivileged setups. In
that case the interface is owned by the caller: no addresses,
routes or DNS settings are applied by Xray.

Example inbound:

```json
{
  "tag": "tun",
  "protocol": "tun",
  "settings": {
    "name": "xray0",
    "MTU": 1500,
    "gateway": ["172.19.0.1/30"],
    "autoSystemRoutingTable": ["0.0.0.0/0"],
    "autoOutboundsInterface": "auto"
  },
  "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
}
```

Platform notes: Linux is the primary target. Windows uses
Wintun; macOS, FreeBSD and Android have platform device code of
varying completeness — see `md/COMPATIBILITY_ROADMAP.md` for the
honest per-platform status.
