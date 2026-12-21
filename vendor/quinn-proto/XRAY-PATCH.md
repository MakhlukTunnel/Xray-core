# xray-rs local quinn-proto patch

Pinned to the crates.io `quinn-proto` **0.11.19** archive, SHA256
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`
(the checksum recorded in the root `Cargo.lock` before vendoring),
selected through `[patch.crates-io]`. This is the exact version
quinn 0.11.12 already depended on; no version change. Upstream
licenses and `Cargo.toml.orig` remain intact. `XRAY-PATCH.diff`
reconstructs this copy from the archive (`a/` = archive,
`b/` = vendored).

## Why

Increment 198 applies hysteria congestion (BBR/Brutal) following
Go. Go's Brutal sender enforces an exact pacing rate
(`bps / ackRate`) independent of RTT. Upstream quinn derives its
pacing rate solely from the congestion window
(`1.25 * window / smoothed_rtt`) and treats
`ControllerMetrics::pacing_rate` as qlog-only, so a low Brutal
rate on a low-RTT path cannot be enforced through the window
(the window floor of one datagram also deadlocks quinn's
`in_flight + segment >= window` send check).

The patch is confined to the pacer:

- `Pacer::delay` takes the controller's
  `metrics().pacing_rate` (bits/s). When set, tokens refill at
  that rate and burst capacity is the rate over one 2 ms burst
  interval, clamped to the same [10, 256] * MTU bounds as the
  window-derived capacity. When unset (cubic, NewReno), upstream
  behavior is unchanged.
- The single call site in `connection/mod.rs` passes
  `congestion.metrics().pacing_rate`.

Controllers that already reported a pacing rate (quinn's own
BBR, and xray-rs's Go-port BBR/Brutal senders) now get it
enforced, matching quic-go, which paces both senders.

## Evidence

Hysteria congestion interop
(`testing/interop/hysteria/congestion_config.py`) against
official Go 26.11.9 on the VPS: brutal/force-brutal at 1 mbps
caps take seconds for a 512/256 KiB echo in both directions
(rate enforced on loopback), bbr/reno stay loopback-fast.

## Increment 235: ChromeParrot client

`TransportConfig::chrome_parrot(true)` mimics Go apernet
quic-go ChromeParrot on client connections: transport
parameters pinned (idle 30s, windows 6,291,456/15,728,640,
bidi 100, uni 103, max_udp_payload_size 1472,
max_datagram_frame_size 65536, initial_source_connection_id
as configured, version_information with GREASE version,
google_connection_options "ORIG", large-id GREASE parameter;
ack_delay_exponent/max_ack_delay/disable_active_migration/
active_connection_id_limit/grease_quic_bit/min_ack_delay
omitted), first Initial packet number 1, no packet
coalescing, chaos-protected Initial CRYPTO framing (shredded
CRYPTO frames, 2-10 PINGs, padding runs, shuffled, ACK first)
with a 160-byte padding reserve, and head+tail split of an
oversized ClientHello balanced across packets. Evidence:
`testing/interop/quic-chrome-parrot/chrome_parrot.py` (245
checks, both binaries, hysteria/xhttp/masque).

## Increment 236: disableStatelessReset

`TransportConfig::disable_stateless_reset(true)` omits the
`stateless_reset_token` transport parameter on server
connections, and `EndpointConfig::disable_stateless_reset(true)`
suppresses stateless resets for unknown connection IDs,
matching Go quicParams `disableStatelessReset` (hub leaves
`StatelessResetKey` unset). Default off; upstream behavior
unchanged. Evidence: `testing/interop/xhttp-quic-params/`
(server traffic with the flag in all go/rs combos; the token
itself travels in EncryptedExtensions, not MITM-visible).

## Increment 237: max_datagram_frame_size override

`TransportConfig::max_datagram_frame_size(Some(n))` advertises
`n` as the `max_datagram_frame_size` transport parameter
without shrinking the datagram receive buffer. Go quic-go
advertises 16383 for MASQUE (`EnableDatagrams`) while queueing
far more; upstream quinn derives the parameter from the buffer
size, and a 16 KiB buffer drops CONNECT-IP datagrams under BBR
pacing until the tunnel stalls (probe-verified: masque rs-rs
default/BBR traffic timed out with a 16383-byte buffer, passes
with 1 MiB buffer + 16383 advertised). Default `None`;
upstream behavior unchanged. Evidence:
`testing/interop/masque-quic-params/` on the VPS.
