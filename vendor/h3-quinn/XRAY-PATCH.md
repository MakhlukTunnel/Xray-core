# xray-rs local h3-quinn patch

Pinned to the crates.io `h3-quinn` **0.0.12** archive, SHA256
`41dac2c8d40fbb0c18ba9b0293aad69b61d0de96fbdd0b6b286bd83d9392d0cf`
(verified against the crates.io API checksum before extraction), and
selected through `[patch.crates-io]`. Compatible with the project's
quinn 0.11.12 (`quinn ^0.11.7`). The root dependency keeps
`default-features = false` with no features; in particular the
upstream `datagram` feature (which pulls the separate `h3-datagram`
crate) is not enabled. Upstream license and published lockfile remain
intact. `XRAY-PATCH.diff` reconstructs this copy from the archive
(paths `a/` = archive, `b/` = vendored).

## Why

Increment 169 vendors h3 + h3-quinn as the HTTP/3 prerequisite for the
MASQUE/CONNECT-IP runtime. Upstream datagram support exists only
behind the `h3-datagram` traits and offers no maximum datagram size,
which CONNECT-IP needs to compose ICMP Packet Too Big replies
(quic-go `DatagramTooLargeError.MaxDatagramPayloadSize`). The patch
adds one cloneable handle, obtained before the connection is handed
to the h3 builder:

- `Connection::datagram_handle()` → `DatagramHandle` with
  `send_datagram(Bytes)` (quinn's error unchanged, so `TooLarge` is
  distinguishable), `recv_datagram()`, and `max_datagram_size()`.
  Quarter-stream-ID framing (RFC 9297) stays with the caller, exactly
  like quic-go's `Conn.SendDatagram`/`ReceiveDatagram`, which also
  covers the WARP datagram-draft-00 path.

No upstream behavior changes.

## Evidence

The root integration test
`h3_extended_connect_ip_capsule_and_datagram`
(`transport/internet/masque/connectip/client_test.rs`) exchanges
quarter-stream-ID datagrams both ways through this handle over a
loopback Extended CONNECT session. It needs UDP, so it is proven on
the VPS, not in the UDP-blocked sandbox.
