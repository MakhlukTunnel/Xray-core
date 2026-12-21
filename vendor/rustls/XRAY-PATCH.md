# xray-rs local rustls patch

Pinned to the crates.io `rustls` **0.23.46** archive, SHA256
`48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`
(the checksum recorded in the root `Cargo.lock` before vendoring),
selected through `[patch.crates-io]`. This is the exact version the
workspace already depended on; no version change. Upstream licenses
and `Cargo.toml.orig` remain intact; `benches/`, `examples/` and the
archive `Cargo.lock` are not vendored. `XRAY-PATCH.diff` reconstructs
this copy from the archive (`a/` = archive, `b/` = vendored).

## Why

Increment 204 wires the REALITY client. Go's reality UClient seals
the auth payload into the ClientHello legacy `session_id` before the
hello is emitted, so the sealed bytes are part of both the wire
hello and the TLS transcript. Upstream rustls offers no hook to set
the session_id, and patching the hello on the wire cannot work: the
transcript hash would cover the original hello while the server
hashes the patched one.

The patch adds one opt-in hook, default off:

- `ClientConfig::reality_session_id_hook: Option<RealitySessionIdHook>`
  (new public type in `rustls::client`, re-exported from `lib.rs`).
- In `client/hs.rs` `emit_client_hello_for_retry`, for the initial
  ClientHello only (no retry, no ECH), the hook is called with the
  ClientHello random and the encoded handshake message with the
  session_id zeroed — exactly the AAD the REALITY server
  reconstructs. A returned value replaces the session_id in the
  payload and in `input.session_id`, so wire bytes and transcript
  agree.
- `SessionId::from_bytes` (crate-private) constructs the replacement.
- The config builder defaults the hook to `None`; every other
  consumer (TLS, QUIC/HTTP3, MASQUE, pingora) is unchanged.

The xray-rs side (`transport/internet/reality/reality.rs`,
`transport/internet/tls/tls.rs`) restricts REALITY dials to
recording X25519MLKEM768 + X25519 kx groups (the Go REALITY server
rejects hellos without the hybrid share first) so the hook can
compute the auth DH from the ephemeral private matching the
emitted key share.

Server side, Go's REALITY temp certificate is Ed25519 with the
certificate signature replaced by HMAC-SHA512(AuthKey, public key),
and the server forces the Ed25519 CertificateVerify scheme even
though browser fingerprints do not offer it. The patch adds
`ServerConfig::reality_force_ed25519` (default false); when true,
TLS 1.3 CertificateVerify falls back to Ed25519 if no offered
scheme matches the signing key.

Increment 208 adds the ML-DSA-65 extra verification. Go's REALITY
server signs `HMAC-SHA512(AuthKey, pub || ClientHello ||
ServerHello)` with ML-DSA-65 into the temp cert's first extension
(OID 0.0, 3309 bytes) after both hellos are known; upstream
rustls fixes the certificate in the config before the handshake
and exposes neither raw hello. The patch adds
`ServerConfig::reality_cert_hook: Option<RealityCertHook>`
(default `None`, new public type in `rustls::server`): in
`server/tls13.rs`, `emit_server_hello` also returns the raw
ServerHello handshake bytes (only encoded when the hook is set),
and before the Certificate message is emitted the hook is called
with the raw ClientHello, raw ServerHello and the configured
end-entity DER; a returned DER replaces that certificate.
Certificate compression is skipped while the hook is set (Go's
REALITY server never compresses). Client-side verification needs
no patch: xray-rs captures the first plaintext handshake record
in each direction and verifies HMAC + ML-DSA-65 after the
handshake, before handing the stream out.

## Evidence

- `reality_tls_client_authenticates_to_reality_server` (Rust client
  against the Rust REALITY server, echo round-trip) passes locally.
- Increment 204 interop on the VPS: official Go gRPC client adds
  trojan+REALITY inbound/outbound to the Rust server and traffic
  flows both directions; JSON trojan/vless REALITY against the
  official Go server is covered by the same probe.

Increment 217 adds the uTLS Chrome ClientHello profile. Go maps
the empty fingerprint and `chrome` to uTLS `HelloChrome_Auto`
(Chrome 155 shape); upstream rustls cannot emit GREASE values,
ALPS, trust anchors, ECH GREASE, ML-DSA signature algorithms, or
the Chrome cipher/group lists. The patch adds
`ClientConfig::utls_chrome_hello: bool` (default false). When set
on a TCP (non-QUIC) connection, `emit_client_hello_for_retry`
rewrites the hello to the captured Chrome structure: GREASE
cipher first, the 15 Chrome ciphers (including legacy suites
rustls cannot negotiate; a server selecting one fails the
handshake, the same trade-off uTLS makes), GREASE extensions
bracketing the shuffled extension list (first empty, last one
zero byte, PSK still last), supported groups GREASE +
X25519MLKEM768/X25519/secp256r1/secp384r1 with GREASE +
MLKEM + X25519 key shares (GREASE share dropped in the retry
hello, matching uTLS; servers reject it there), signature
algorithms GREASE + ML-DSA-44/65/87 + Chrome list, supported
versions GREASE + TLS 1.3/1.2, SNI, status_request,
ec_point_formats, SCT (empty), EMS, brotli-only certificate
compression (only when a decompressor is configured), empty
session_ticket, psk modes, ALPN (default h2 + http/1.1), ALPS
(`44cd`, h2), trust anchors (`ca34`, captured constant),
renegotiation_info, and a manually built ECH GREASE extension
(payload 144-240 bytes in 32-byte steps, carried into the retry
hello through `prev_ech_ext`). Six distinct GREASE values are
drawn once per connection in `ClientHelloInput::new` so the
retry hello reuses them. Supporting changes: `ExtensionType`
gains ALPS/trust-anchors, `ClientExtensions` gains typed
SCT/ALPS/trust-anchors fields plus the GREASE bracket encoding,
`SupportedProtocolVersions` gains an optional GREASE value, and
`CertificateExtensions` accepts (and ignores) SCT lists so
servers answering the SCT offer do not break the handshake.
The xray-rs side enables the profile for fingerprint `""`,
`chrome`, `hellochrome_auto`, and `hellochrome_155` in TLS and
REALITY, supplies recording MLKEM/X25519 + secp256r1/secp384r1
kx groups, a brotli certificate decompressor, and disables
resumption (Go `copyConfig` drops the session cache for uTLS).
Evidence: `testing/interop/tls-fingerprint/client_hello.py`
(112 checks: normalized hello structure and sorted JA3 equal to
official Go for TLS/empty/REALITY/websocket, HRR retry shares,
browser headers, TLS+REALITY traffic both directions).

Increment 218 generalizes the Chrome-only bool into a full uTLS
profile: `ClientConfig::utls_hello: Option<Arc<UtlsHelloProfile>>`
replaces `utls_chrome_hello`. The profile carries the cipher list
(0 = GREASE), the extension list in profile order (raw bodies,
SNI, ALPN, groups/sigalgs/versions with GREASE placeholders, key
shares, ECH GREASE payload/AEAD candidates, BoringSSL padding,
session ticket), an extension-shuffle flag (GREASE bracket and
padding stay fixed, PSK stays last), and the fixed profile ALPN
(also used to validate the server selection). `ClientExtensions`
gains `utls_raw_extensions`, encoded verbatim in wire order; the
typed SCT/ALPS/trust-anchors/GREASE-bracket fields from increment
217 are removed. Multiple offered key shares are supported end to
end (`ExpectServerHello.offered_key_shares`, HRR legality checks
every offered share and hybrid component, retry keeps only the
requested share or all shares for cookie-only retries, TLS 1.3
ServerHello picks the matching share or hybrid component). A
uTLS profile always sends a 32-byte session id, even for TLS
1.2-only profiles. The xray-rs side
(`transport/internet/tls/fingerprint.rs`) holds the profile table
extracted from the baseline uTLS version for every fingerprint
name Go knows, plus the randomized-spec generator, websocket ALPN
rewrite, empty-PSK connect error, and zlib/brotli/zstd certificate
decompressors. Evidence:
`testing/interop/tls-fingerprint/all_fingerprints.py` (854 checks
against official Go: every deterministic fingerprint normalized
structure + JA3, websocket/TCP ALPN rewrite, REALITY hellos,
empty-PSK and TLS 1.2-only REALITY failures, random/randomized
structure, TLS+REALITY traffic both directions).

Increment 220 wires real Encrypted Client Hello into the uTLS
profile hello and adds server-side ECH termination. Client:
`utls_hello` profiles now compose with upstream `EchMode::Enable`
(non-QUIC); the profile extension list must contain an ECH slot
or the dial fails before sending with Go uTLS's
`extension satisfying EncryptedClientHelloExtension not present`
(profiles whose spec has no ECH extension: safari/edge/ios/
android/qq/360/randomized and TLS 1.2-only specs). The outer
hello keeps the exact profile shape (ciphers, extension set and
order/shuffle, outer ALPN, GREASE) with outer SNI = ECH
`public_name`; the inner hello follows Go uTLS
`encodeInnerClientHelloReorderOuterExts`: TLS 1.3-only ciphers,
typed extension order (SNI, SCT, ECH-inner, inner ALPN,
supported_versions `[0x0304]`), compressible extensions replaced
by an `outer_extensions` (0xfd00) marker listing the types
present in the outer profile in outer order, PSK offer last with
the binder computed over the reconstructed inner hello, and Go's
literal `max_name_length` padding (no 255 substitution when 0).
The transcript hashes the reconstructed inner hello exactly as
the server rebuilds it. `ClientConfig::ech_mode` is public so
xray-rs can resolve the config list per dial (base64 or DNS).
Server: `ServerConfig::ech_keys: Vec<EchServerKey>` (HPKE suite
+ raw private key + single ECHConfig bytes, supplied by
xray-rs). `ExpectClientHello` decrypts the outer ECH extension
(HPKE info `"tls ech\0" || config`, AAD = outer hello body with
zeroed payload), reconstructs the inner hello with Go
`decodeInnerClientHello` rules (empty encoded session id, zero
trailing padding, marker types monotonic in outer order, ECH
not in marker, inner ECH = `[1]`, TLS 1.3-only versions), and
continues the handshake with the inner hello (SNI, ALPN,
certificate selection, transcript). Acceptance confirmation is
patched into the ServerHello / HelloRetryRequest random (HRR
carries the `encrypted_client_hello` extension); the opener is
kept across HRR for the second hello (empty `enc`). Any failure
continues with the outer hello and sends retry configs (all
configured ECHConfigs) in EncryptedExtensions, matching Go.
HPKE itself lives in xray-rs (`transport/internet/tls/ech.rs`,
all X25519/P-256/P-384/P-521 x HKDF-SHA256/384/512 x
AES-128/256-GCM/ChaCha20Poly1305 suites); no aws-lc-rs.
`HandshakeHashBuffer::add_raw` is crate-visible and
`HandshakeHash::hash_given_after_hrr_rollup` supports the HRR
confirmation without mutating the transcript. Evidence:
`testing/interop/tls-ech/ech.py` (hello structure + JA3 equal
to official Go for chrome/empty/firefox/unsafe/hellogolang
with real ECH, no-hello profiles, traffic both directions
including websocket and HRR, rejection with retry configs,
UDP/DoH DNS config fetch + cache, REALITY ignores ECH).

## Increment 226: REALITY post-handshake records + useless-record limit

`OutboundPlainMessage::padding` appends zero padding after the
TLS 1.3 inner content type in both TLS 1.3 encrypters (ring and
aws-lc-rs), and `CommonState::reality_queue_post_handshake_record(total_len)`
queues one empty application-data record of exactly `total_len`
wire bytes. This mirrors Go REALITY's post-handshake mimicry:
empty records padded to the dest session-ticket record lengths
recorded by startup probing (DetectPostHandshakeRecordsLens),
which decrypt to empty application data at the client.
`ServerConfig::reality_max_useless_records` (0 = unlimited,
upstream behaviour) caps consecutive extra TLS 1.3
ChangeCipherSpec records during the handshake, mirroring Go
REALITY's MaxUselessRecords (default 32; xray-rs sets 32 for
REALITY servers). Evidence:
`testing/interop/reality-probe/reality_probe.py`.

## Increment 229: REALITY dest flight record mimicry

`ServerConfig::reality_flight_record_lens: Option<[usize; 7]>`
carries the dest flight record lengths recorded by xray-rs
(validating the mirrored dest flight like Go xtls/reality
`Server()`: ServerHello/CCS/EncryptedExtensions/Certificate/
CertificateVerify/Finished/NewSessionTicket slots). When set,
the TLS 1.3 server flight is split into one record per
handshake message, each zero-padded after the inner content
type to exactly the dest record's wire length (Go
`handshakeLen`); when the dest EncryptedExtensions record
exceeds 512 bytes the whole EE..Finished flight is coalesced
into one record padded to that length (Go `handshakeBuf`).
Padding is validated for every record before any is sent: a
dest record shorter than the natural server record fails with
Go's `payload[0]: <type>, padding: <negative>` error and the
queued ServerHello/CCS are dropped, matching Go buffering the
whole flight and flushing nothing. After the Finished, a
non-zero NewSessionTicket slot queues one empty
application-data record padded to that length (Go's fake NST
through its encrypt path), reusing
`reality_queue_post_handshake_record`. REALITY servers also
suppress the EncryptedExtensions `server_name` ack (Go's
forked crypto/tls never sends it; the 4-byte ack would make
the natural EE record longer than typical dest EE records and
break mimicry). Evidence:
`testing/interop/reality-flight/reality_flight.py` (38 checks
both binaries: real/scripted/coalesced flight lengths exact,
short-EE nothing sent, plain/garbage/TLS1.2/P-256 forwarding,
bad CCS close, unix dest).

## Increment 231: PSK resumption with uTLS hello + ECH

Go's native (`unsafe`) client resumes sessions when
`enableSessionResumption` is set, including under ECH (the PSK
extension rides inside the inner hello); every uTLS profile
never resumes because `copyConfig` drops the session cache.
Two vendor pieces make the raw-extension hello carry a real
PSK offer: `fill_in_psk_binder` also patches the binder tail
inside the `utls_raw_extensions` PSK body (previously the raw
hello kept the dummy binder), and
`UtlsHelloProfile::ech_inner_psk_modes` (threaded through
`ClientExtensions::utls_ech_inner_psk_modes`) keeps
`psk_key_exchange_modes` in the ECH inner hello's
outer_extensions compression list for the native profile, so
the server sees psk_dhe offered on the first connection and
issues a ticket. Evidence:
`testing/interop/tls-psk-ech/psk_ech.py` (48 checks, both
binaries: unsafe resume/no-resume x client/server setting,
hellogolang/chrome never resume, ECH unsafe PSK inside inner
hello, TLS 1.2 ticket resumption, no early_data).

## Increment 232: Go curve selection + kx group replacement

Go's `tlsSettings.curvePreferences` (ParseCurveName: seven
names, unsupported logged and dropped, configured order
ignored) drives server key-exchange selection in Go's internal
preference order (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, CurveP384, CurveP521, X25519, CurveP256):
the server stable-sorts mutually supported groups by
has-key-share, then by post-quantum, so a post-quantum group
wins even when a HelloRetryRequest is needed to get its share,
then a group the client already shared, then preference
order. Upstream rustls selects in client supported_groups
order and cannot replace provider kx groups after building.
The patch adds `ServerConfig::go_curve_selection: bool`
(default false; REALITY servers leave it off, matching Go's
fork) implementing exactly that selection in
`choose_suite_and_kx_group` (TLS 1.2 picks provider preference
order), plus `ServerConfig::set_kx_groups` and
`ClientConfig::set_kx_groups` to install the configured
groups after building. The kx groups themselves (P-521,
SecP256r1MLKEM768, SecP384r1MLKEM1024, server-side
X25519MLKEM768 encapsulation) live in xray-rs
(`transport/internet/tls/tls.rs`,
`transport/internet/reality/reality.rs`). Evidence:
`testing/interop/tls-hrr/hrr.py` (HRR for every Go curve,
default PQ selection, shared-group beats unshared, bogus
names dropped, no-mutual-group failure, unsafe-only client
shaping, ECH+HRR, REALITY mldsa65Verify; both binaries, all
four client/server combinations, 17,000-byte echo; the Go
uTLS Chrome client itself cannot complete ECH+HRR and is
recorded as a Go bug, not mimicked).

## Increment 233: REALITY EE shape

Go's REALITY server config has `NextProtos: nil`, so its
EncryptedExtensions carries only the server_name ack (32-byte
record) and never an ALPN selection. Increment 229 suppressed
the ack in `server/hs.rs` under `reality_force_ed25519` on the
assumption Go never acks; that is reverted to upstream
behavior, and the xray-rs REALITY server now configures no
ALPN protocols, so the natural EE record length matches Go's
exactly for dest flight-length mimicry (negative-padding
acceptance boundary identical). Evidence:
`testing/interop/reality-fingerprint/reality_fingerprint.py`
(all fingerprints x four client/server combinations, EE and
Certificate boundary dest flights, both binaries).

## Increment 235: QUIC ChromeParrot profile

`UtlsHelloProfile` gains a `quic` flag: a profile applies
only to its declared transport, so TCP fingerprint profiles
stay off QUIC and the new QUIC ChromeParrot profile (Go
apernet quic-go `chromeQUICClientHelloSpec`: TLS 1.3 ciphers
only, shuffled extensions, MLKEM+X25519 shares, ALPS,
trust_anchors, ECH GREASE, quic_transport_parameters via the
new `UtlsExtension::QuicTransportParameters`) stays off TCP.
The ECH inner hello compresses quic_transport_parameters
into the outer_extensions marker. Evidence:
`testing/interop/quic-chrome-parrot/chrome_parrot.py` (245
checks, normalized hello identical to Go, ECH under parrot
both directions).
