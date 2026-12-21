# xray-rs local h3 patch

Pinned to the crates.io `h3` **0.0.9** archive, SHA256
`1f4e2c6a913fc1792a3f22d0e4b6f48378956aec17a6dc5a59b52c2e7138944e`
(verified against the crates.io API checksum before extraction), and
selected through `[patch.crates-io]`. The root dependency keeps
`default-features = false` with no features. Upstream license and
published lockfile remain intact. `XRAY-PATCH.diff` reconstructs this
copy from the archive (paths `a/` = archive, `b/` = vendored).

## Why

Increment 169 vendors h3 + h3-quinn as the HTTP/3 prerequisite for the
MASQUE/CONNECT-IP runtime, matching Xray-core's quic-go http3 usage
(`transport/internet/masque`, `connectip/client.go`). Upstream 0.0.9
already provides Extended CONNECT settings
(`SETTINGS_ENABLE_CONNECT_PROTOCOL`, RFC 9220), HTTP Datagrams setting
(RFC 9297), `:protocol` including `connect-ip`, and raw DATA stream
I/O for capsules. The patch adds only what CONNECT-IP needs and
upstream lacks:

- **`ext::Protocol::CF_CONNECT_IP`** (`cf-connect-ip`): the closed
  upstream enum cannot express Cloudflare WARP's protocol token, which
  Xray-core sends instead of `connect-ip` for WARP.
- **Peer SETTINGS access**: `client::SendRequest::peer_settings()` and
  `wait_peer_settings()` (quic-go `Settings()`/`ReceivedSettings()`),
  plus `server::Connection::peer_settings()`. Go's CONNECT-IP client
  waits for SETTINGS and refuses servers without Extended CONNECT or
  datagrams before opening the request stream; upstream h3 exposed no
  way to observe them. `Settings` is re-exported as `h3::Settings`.
- **Additional (extension) settings**: unknown SETTINGS entries are
  retained (bounded, capacity raised 8 → 16) instead of dropped, and
  exposed via `Settings::additional_setting(id)` (quic-go
  `Settings.Other`), e.g. datagram-draft-00 `0x276` that WARP checks.
  Client/server builders gain `additional_setting(id, value)` to send
  up to eight such entries (quic-go `AdditionalSettings`); duplicates
  or reserved identifiers fail connection setup through the existing
  settings encoder errors.

Callers that use none of these keep upstream behavior, except that a
peer sending more than 16 SETTINGS entries (previously: more than 8
*supported* entries) now errors, and duplicate unknown identifiers are
rejected like duplicate known ones.

## Evidence

Unit test `ext::tests::cf_connect_ip_round_trips` in this crate. The
root integration test
`h3_extended_connect_ip_capsule_and_datagram`
(`transport/internet/masque/connectip/client_test.rs`) runs a loopback
client/server: Extended CONNECT `connect-ip`, peer-settings checks
including `0x276`, ADDRESS_REQUEST/ADDRESS_ASSIGN capsules over the
request stream, and quarter-stream-ID datagrams both ways. It needs
UDP, so it is proven on the VPS, not in the UDP-blocked sandbox. This
patch alone is not a MASQUE runtime; dialer/hub/proxy follow in later
increments.
