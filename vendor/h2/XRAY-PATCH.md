# xray-rs local h2 patch

This copy is pinned to h2 0.4.20 and selected through `[patch.crates-io]`.
The root dependency keeps `default-features = false` and only `unstable`
(for active-stream observation). Source patches are adopted from the read-only
`/root/proyek/xray-rust/vendor/h2` snapshot; its XRAY-PATCH.diff SHA256 was
`8b0d5caf23e24c1bd4d8a64d49aeaef89c639e64617040e71816dff033133083`.
Baseline source matches its archive plus that patch. Its manifest additionally
had two default-features=false edits, verified separately; our reconstruction
patch includes them and disables defaults for explicit indexmap/dev-tokio
feature selections. The vendored .gitignore also stops hiding Cargo.lock so
the published lockfile survives a clean checkout. The lockfile and license
contents remain intact.

Reproduce provenance with `python3 testing/parity/vendor_h2.py --archive PATH`.
The script verifies the archive checksum, applies the complete local patch
with zero fuzz and compares every vendored file, excluding these two patch
metadata files. It needs the cached archive, not network access.

XHTTP opts into Go's HPACK choices and pseudo-header order, a 4096-byte stream
WINDOW_UPDATE threshold, and the primary x/net/http2 v0.63.0 defaults for opening
SETTINGS/connection credit. The MT-box client uses its own throughput-oriented
threshold; the xray-rs setting follows primary Go behavior. Other h2 consumers
keep upstream defaults unless they call the new builder methods. Remote
SETTINGS and MASQUE-specific APIs are retained but are not proof of a complete
MASQUE implementation. No H3 runtime support is implied by this h2 patch.

Root differential test `independent_go_h2_opening_settings_credit_and_header_blocks`
uses an actual Go client and captures raw SETTINGS, WINDOW_UPDATE and five
request HPACK blocks across one connection. Other XHTTP tests exercise H2
flow control, delayed responses and limits 1/2/3. Remaining transport gaps are
tracked in md/COMPATIBILITY_ROADMAP.md; this patch does not establish full parity.

## xray-rs receive credit after driver shutdown

`Recv::release_capacity` still returns connection credit, updates stream credit
and rejects excessive releases. It only queues a stream WINDOW_UPDATE while
that stream's receive side is streaming. A body can outlive its connection
driver; re-enqueuing the closed stream after EOF cleanup otherwise leaves a
queue entry that no driver can drain, retaining its store slot until teardown.
The internal `unstable` Store drop assertion remains enabled and unchanged.
The existing frame writer already ignores updates for non-streaming receive
sides; the patch applies that condition when the entry would be queued.

The root regression `h2_release_capacity_after_driver_shutdown_does_not_retain_stream`
waits for driver cancellation before releasing buffered response credit. It
reproduces the Store assertion before this patch, without sleep or repetition.
Tests of live flow control and independent Go peers remain required separately.

## xray-rs upload cancellation after driver shutdown

The connection marks EOF while holding the stream lock during queue cleanup.
A user reset arriving later can no longer enqueue a reset expiration on a
closed stream. The flag is separate from connection errors so that GOAWAY
alone still permits resets for active streams. The regression
`h2_upload_reset_after_driver_shutdown_releases_stream` cancels the driver,
attempts the last upload write, then sends CANCEL and checks the store count.

The original patch notes below describe the inherited opt-in APIs.

# h2 0.4.20: Go's stream WINDOW_UPDATE policy, Xray's MASQUE client and Go's request headers

Source: the complete unchanged-version crates.io `h2` **0.4.20** archive,
SHA256 `7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.
Upstream licenses and the published lockfile remain intact. `XRAY-PATCH.diff`
reconstructs the local source from that archive with zero fuzz. Run
`python3 testing/parity/vendor_h2.py` to verify the archive and exact reconstruction. Library tests run separately from an isolated copy.

## Stream window update threshold

`client::Builder::stream_window_update_threshold(size)` makes a stream's
WINDOW_UPDATE due once `size` bytes of released capacity have accumulated, or
once the update would at least double the window the peer sees. This is the
policy of Go's `x/net/http2` (`inflow.add`, `inflowMinRefresh` = 4 KiB).

Upstream waits until released capacity reaches half of the remaining window.
With a reader that keeps up, that returns about a third of the initial window
at a time: 1.4 MB of a 4 MiB window. At an added 113 ms the sender then runs
short of credit while each update crosses the link, and XHTTP H2 downloads
measured 28% slower than Go's client (`docs/issue28-client-comparison.md`).

The XHTTP H2 client sets a sixteenth of its opening stream window, at least
4 KiB: an update for every read cost a fast download 16% of its throughput.
Connection-level updates, the server, and every caller that leaves the option
unset keep upstream behavior. Unit tests in
`proto/streams/flow_control.rs` cover the threshold, the doubling rule and the
unchanged default.

## Waiting for the server's SETTINGS

`client::SendRequest::poll_remote_settings` is ready once the server's first
SETTINGS frame has been applied, or fails once the connection did first.
Xray-core's MASQUE HTTP/2 client sends its extended CONNECT only after that
frame and refuses a server that did not enable the protocol in it; before
it, `is_extended_connect_protocol_enabled` reports `false` for any server.
A waiting task is woken by that frame, a connection error, GOAWAY or EOF.

## Xray-core's MASQUE request header block

Two `client::Builder` options let the MASQUE client write the header block
Xray-core v26.10.31's own HTTP/2 client writes:

- `send_header_table_size_limit(size)` caps the HPACK encoder's dynamic table
  below what the server allows, announcing the smaller table in the first
  header block, as Go's `hpack.Encoder.SetMaxDynamicTableSizeLimit`. Xray
  sets zero: a size update, then every field without indexing.
- `authority_after_method(true)` writes `:authority` right after `:method`,
  before `:scheme` and `:path`, the order of Chrome and of Go's writers.

Callers that leave them unset keep upstream behavior. Unit tests in
`hpack/encoder.rs` and `frame/headers.rs` cover both.

## Go's `net/http` request header block

Xray-core v26.10.31's Go `net/http` HTTP/2 client writes a request's
pseudo-headers as
`:authority`, `:method`, `:path`, `:scheme` (`internal/httpcommon`
`encodeHeaders`). `go_request_pseudo_order(true)` writes that order; it takes
precedence over `authority_after_method`. `go_hpack_choices(true)` now also
indexes as Go's `hpack.Encoder` does: a field goes into the dynamic table
whenever it fits, where upstream never indexes `:path`, `authorization`,
`content-length` and a few other names, nor a field larger than three quarters
of the table. With both, the block is the one Go's encoder writes; with a table
of size zero, as the MASQUE client sets, nothing is indexed either way. Callers
that leave them unset keep upstream behavior; unit tests in `frame/headers.rs`
and `hpack/encoder.rs` cover them.

## Fuzzing build

`lib.rs` allows `missing_docs` on the `cfg(fuzzing)` bridge module
unconditionally; upstream allows it only with the `unstable` feature. Cargo caps
the lints of registry crates, but this copy is a path dependency, so its
`deny(missing_docs)` applies, and cargo-fuzz's `--cfg fuzzing` build failed on
the undocumented bridge. Behavior is unchanged.
