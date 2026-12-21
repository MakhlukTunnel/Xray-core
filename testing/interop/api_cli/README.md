# Executable API CLI reference probes

`compare.py` runs the primary Go executable and the Rust executable against
`server.go`, an independent server using the baseline's generated protobuf and
gRPC services. It compares exit status, raw stdout/stderr, RPC method paths and
deterministically encoded protobuf requests for 155 cases. Coverage includes
help, flag errors, empty/default fields, Unicode, TypedMessage expansion, maps,
signed/unsigned limits, RPC errors, deadline expiry, a roughly 100 KiB response
and a 100 KiB request. The large messages exercise HTTP/2 flow control in both
directions. Live HandlerService mutation probes separately cover `adi`, `ado`,
and `adu` on both actual cores.

Deadline error comparison equates only two observed grpc-go DeadlineExceeded
descriptions: `context deadline exceeded` and `stream terminated by RST_STREAM
with error code: CANCEL`. Repeated primary executions emitted both depending
on the context/server cancellation race. All remaining output bytes, exit
statuses and request sequences are compared directly. This is semantic
deadline evidence, not proof of identical error-race selection.

Removal probes cover literal/multiple/empty tags, stop on first RPC error,
partial stdout on failure, shared deadline, file/stdin JSON, comments and
trailing data, empty/null config, EOF/truncation, failed-file fallback to tag,
HTTP fetch, redirects, gzip and non-200 fallback. `rmrules` intentionally
uses `stdin:` as a literal tag after printing a stdin prompt, matching Go.
An additional timing probe requires progress to arrive while a later RPC is
still blocked, then compares the final output/error and request sequence.

Balancer probes exercise default/JSON tables, Unicode rune padding, empty and
multiple balancers, partial output on RPC error, shared deadlines, override
set/remove, interleaved flag aliases and positional flag termination. Timing
probes check that balancer tables and user-removal progress reach stdout while
a later RPC is blocked. The known malformed `bo -b=pool` difference is recorded
separately: Go panics after dialing, Rust emits a missing-target diagnostic;
neither sends an RPC. This difference remains part of the parity work.

The probe also starts each real core with HandlerService, an ordinary
Shadowsocks inbound and a VLESS inbound configured with `decryption: "none"`.
Both CLIs query tags, users and count against each core.
The Rust CLI then removes the inbound and the direct outbound on each core;
Go queries verify the mutations and a TCP connection verifies listener closure.
Each real core also enables RoutingService: the Rust CLI sets/removes
overrides, Go reads the resulting state, and SOCKS TCP echo switches to a
blackhole and back when the override is applied/removed. Unknown target strings
are accepted, matching Go. A separate ListRule matrix starts both cores with
RoutingService alone and alongside HandlerService. Both CLIs must return
identical output for empty rules and ordered labels, including Unicode,
balancer targets with an empty outbound tag, unnamed rules, and outboundTag
precedence when balancerTag is also configured. ListRule and RemoveRule are
wired on the Rust RoutingService server alongside AddRule, GetBalancerInfo and
OverrideBalancerTarget. Balancer candidate queries also reflect live outbound
addition/removal through HandlerService on both cores. Removal probes
use the Rust CLI against both cores and Go reads the resulting list: matching
ruleTag is removed, an outbound tag or missing label is a successful no-op,
and an empty label fails. A separate real SOCKS forwarding test starts blocked,
removes its labeled rule through the API and requires TCP echo to resume on
both cores. The Stats, Logger and other Routing
fixture methods prove client interoperability; they do not prove those
methods exist on the Rust server. These probes do
not test Shadowsocks forwarding.

Live mutation runs each CLI against its corresponding Go or Rust core. `adi`
adds an HTTP inbound and verifies that it binds; `ado` adds a Freedom outbound;
`adu` adds users to both the ordinary Shadowsocks and VLESS inbounds. Both
CLIs query the added users and counts, then `rmi`/`rmo`/`rmu` remove the
handlers/users; the HTTP listener must close and Go must observe the state
changes. The VLESS account probe uses `decryption: "none"` and the Vision flow.
The script sorts only the map-backed handler lists before comparison, and
filters one timestamped legacy-Shadowsocks warning from the Go `adu` result.
Those normalizations are explicit differences; this is not byte-for-byte
parity for those cases.

The current `adi` builders cover HTTP, SOCKS, ordinary Shadowsocks, SSH and
Dokodemo inbound handlers; `ado` covers Freedom, ordinary Shadowsocks and SSH.
Their supported stream settings are raw TCP and SlowDNS. The builders validate
the supported handler/protocol fields and reject unknown settings; unsupported
transports, security modes, sniffing, and Shadowsocks outbound UOT also fail
explicitly. Full Go config decoder semantics remain a gap.
`adu` adds ordinary Shadowsocks users and VLESS users with modeled account
fields. VLESS server config requires `decryption: "none"`; the runtime stores
UUID and flow for authentication, and VLESS Vision rejects UDP. Reverse users
and broader VLESS account/config behavior remain unsupported. There is no
separate UDPGW management RPC: UDPGW remains an optional startup module, with SSH
gateway options carried only as ordinary SSH configuration fields.

```sh
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-cli-go-peer ./main)
(cd /root/Xray-core && go build -o /tmp/xray-rs-api-cli-server /root/proyek/xray-rs/testing/interop/api_cli/server.go)
python3 testing/parity/api_cli_schema.py --check
python3 testing/interop/api_cli/compare.py --go /tmp/xray-rs-api-cli-go-peer --rust /path/to/xray --server /tmp/xray-rs-api-cli-server
```

The checked-in schema is generated from the required primary protobuf files
and API command metadata, excluding only the six feature directories listed
in the roadmap. The generator reads the baseline without changing it and
checks 23 command definitions, 246 message descriptors and 18 enums.

`adrules` and `sib` still return an explicit not-implemented error. `adi`, `ado`
and `adu` work for the supported subset described above; they do not establish
complete Xray configuration-to-protobuf conversion or API parity.
The current client supports plaintext TCP with an optional `dns:///` prefix,
one uncompressed unary response and a shared dial/RPC deadline. Full Go
resolver/reconnect/backoff behavior, Unix sockets, compression, malformed
HTTP/2/gRPC responses and exact transport error text remain unproven. Its
4 MiB request cap is an outstanding difference from Go's default send limit;
timeout metadata unit boundaries are checked separately; every duration and
transport error path remains unproven.

The reflection JSON adapter covers the observed protobuf types. Full oneof,
duplicate-message merging, default values for non-string map keys, special
float formatting and every custom reflected type still need baseline
comparison. Flag parsing has remaining numeric range/underscore and
non-Unicode argument differences. The old public ApiClientConfig helper is not
the executable flag parser. No full CLI or API parity claim follows from the
passing cases. Temporary probe directories and child processes are cleaned
on exit; remove task build outputs only after all build/test processes finish.

The shared removal loader follows the primary JSON comment-filter state
machine, but complete conf.Config decoding/validation, case-insensitive and
duplicate JSON fields, invalid UTF-8 normalization, and arbitrary malformed
JSON error text/positions remain incomplete. Removal currently extracts tag
fields without decoding every unrelated protocol setting; this is an explicit
remaining parity gap. HTTP environment proxies, URL credentials, platform root
stores, full redirect/header behavior and HTTPS interoperability are unproven.
The string command-tree adapter cannot return partial stdout with an error;
the actual executable streams removal output before each RPC.
Malformed/nil balancer responses and all table/JSON reflection cases beyond
the observed fixtures still require comparison; the Rust client reports a
decode error where Go can panic on a nil Balancer in a successful response.
The shared unary client checks the deadline before starting another request;
the slow rmu case verifies no second RPC reaches the server after expiry.

Routing mutation CLI coverage is also available in ../routing_api/cli.py. The
capture server implements AddRule success/error/delay responses and normalizes
the nested canonical Config protobuf field order for capture comparison only.
That probe covers 41 additional exact-output/request cases, a progress timing
case, invalid-input rejection and live adrules/sib/reset on both cores. See the
routing_api README for precise gaps; 155 above remains this script's case count.
