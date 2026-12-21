# Local dependency patches

The root manifest selects local `h2`, `russh`, `kcp-core`, `h3`,
`h3-quinn`, `quinn-proto` and `rustls` through
`[patch.crates-io]`, and `kcp-tokio`/`smux` through explicit local paths.
These are active runtime dependencies. Keep sources and licenses in-tree;
use `--locked` for CI/release builds.

| Crate | Version | Purpose and evidence |
| --- | --- | --- |
| `h2` | 0.4.20 | Opt-in Go HPACK/pseudo-header order, stream WINDOW_UPDATE threshold, remote SETTINGS and encoder-table controls. XHTTP uses primary Go opening settings/credit. See [XRAY-PATCH.md](h2/XRAY-PATCH.md) for checksum, reconstruction and tests. |
| `russh` | 0.61.1 | Server channel-open decision/defer API, absolute authentication deadline and abort handles for SSH session/background tasks. Matching support crates are inside vendor/russh. |
| `kcp-tokio` | 0.7.0 | SlowDNS KCP adapter consumed by the shared carrier. |
| `kcp-core` | 0.3.0 | Matching KCP engine for the SlowDNS adapter. |
| `smux` | 0.2.0 | Multiplexed SlowDNS streams; codec/runtime and independent peer scope are recorded in the roadmap. |
| `h3` | 0.0.9 | MASQUE HTTP/3 prerequisite: `cf-connect-ip` protocol token, peer SETTINGS access/wait, additional (extension) settings such as datagram-draft-00 `0x276`. See [XRAY-PATCH.md](h3/XRAY-PATCH.md). |
| `quinn-proto` | 0.11.19 | Pacer honors the congestion controller's `pacing_rate` (bits/s) when set, so Go-port BBR/Brutal senders enforce their exact rate independent of RTT; cubic/NewReno unchanged; ChromeParrot client pinning/chaos Initial (235); disableStatelessReset token omission + reset suppression (236). See [XRAY-PATCH.md](quinn-proto/XRAY-PATCH.md). |
| `rustls` | 0.23.46 | Opt-in REALITY session-id/cert hooks, uTLS ClientHello profiles, ECH termination, REALITY flight mimicry, PSK binder patching, and Go curve selection (`go_curve_selection` + `set_kx_groups`); all default off, other consumers unchanged. See [XRAY-PATCH.md](rustls/XRAY-PATCH.md). |
| `h3-quinn` | 0.0.12 | Cloneable raw QUIC datagram handle with max datagram size for CONNECT-IP, without the `h3-datagram` crate. See [XRAY-PATCH.md](h3-quinn/XRAY-PATCH.md). |

SlowDNS also consumes registry `snow` and `data-encoding`; no local source patch
for either is currently required. Active dependency wiring does not prove all
SlowDNS/SSH interoperability or the full parity goal. See
[COMPATIBILITY_ROADMAP.md](../md/COMPATIBILITY_ROADMAP.md) for tested scope/gaps.

For each source patch, record its baseline, reason and meaningful regression
or wire evidence. Preserve a checksum-pinned origin and reproducible local diff
where available. Keep explicit feature selections with default-features=false.
Update the root lockfile through Cargo and verify `cargo tree -i <crate>` points
to the intended local source. Baseline checkouts remain read-only.
