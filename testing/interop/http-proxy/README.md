# HTTP proxy interop

The Go baseline for these probes is the read-only primary at commit
4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.

response_headers.py compares plain-HTTP inbound handling from xray-rs and
Go Xray byte-for-byte: scripted origins cover Content-Length (sorted
headers, hop-by-hop and Connection-named removal, extra bytes discarded),
chunked with declared/undeclared trailers, close-delimited, 204/HEAD
no-body, malformed status/header/Content-Length/Transfer-Encoding and
empty origins (exact synthetic 503), truncated bodies, request
normalization, keep-alive re-routing to a second origin, 503 keep-alive
looping, and 100-continue forwarding. Client bytes, origin-received
request bytes, and normalized proxy/http log lines must all match.

outbound_connect.py runs both interop directions: xray-rs HTTP outbound to a
Go HTTP inbound, then Go HTTP outbound to an xray-rs HTTP inbound. Both sides
require Basic authentication and forward a server-first greeting plus a
bidirectional payload through a real loopback TCP origin. A separate HTTP/1
case gives the nested outbound account level 7 with a one-second idle interval
and level 0 a twenty-second interval. After one greeting both senders must
keep the first interval alive and close on the next idle check.

An independent HTTP/1 proxy keeps each rejected socket open until the sender
closes it. It returns a malformed status, a nonnumeric Content-Length, unequal
duplicate lengths and an unsupported encoding. Attempt five sends 21,116
bytes of headers and the greeting together. Both senders must deliver the
greeting and the initial upload once.

The direct SOCKS-to-Freedom probe compares outbound level 7 against inbound
levels 0 and 8 with splice disabled. With Linux splice enabled, the probe
checks that the tunnel can still transfer data both ways after 2.6 s idle.

The same probe also runs xray-rs and Go Xray as senders against an independent
TLS/HTTP2 CONNECT server built with Go `net/http2`. It trusts a temporary
test CA, negotiates `h2`, validates Basic proxy authentication, returns
server-first bytes, and checks a bidirectional payload exchange. The probe
checks both senders against the same server in seven scenarios.

- Sequential tunnels share one TCP peer.
- Overlapping tunnels use two TCP peers at limit one and one peer at limit two.
- A graceful GOAWAY moves the next CONNECT to a new connection while the
  original tunnel still works.
- A 503 on a reused connection forces a redial.
- Four initial 503s permit a fifth attempt and reuse after success. Five 503s
  cause EOF after the final delay.

All 503 scenarios require the initial DATA prefix before responding to every
request, including rejected attempts. Only later payload reaches the origin,
so replaying the prefix twice on a successful stream fails the echo check.
On each new TLS connection the fixture observes the initial SETTINGS and
WINDOW_UPDATE. The probe checks their exact bytes against the primary Go
opening sequence, including on connections that only carry a rejected stream.
The check covers the four advertised settings and connection credit. It does
not compare CONNECT HPACK blocks.

Build both executables outside the source checkouts, then run the probe:

    cd /root/proyek/xray-rs
    CARGO_TARGET_DIR=/tmp/xray-rs-http-connect-target cargo build --offline --locked --bin xray

    cd /root/Xray-core
    go build -mod=readonly -o /tmp/xray-rs-http-go-reference ./main
    go build -mod=readonly -o /tmp/xray-rs-http-h2-server /root/proyek/xray-rs/testing/interop/http-proxy/h2_connect_server.go

    cd /root/proyek/xray-rs
    XRAY_RS_BIN=/tmp/xray-rs-http-connect-target/debug/xray XRAY_GO_BIN=/tmp/xray-rs-http-go-reference XRAY_H2_PROXY_BIN=/tmp/xray-rs-http-h2-server python3 testing/interop/http-proxy/outbound_connect.py

Run the existing response comparison with the same binaries and
response_headers.py.

The TCP policy probe uses the same loopback origin and SOCKS client. Run it
with the two core binaries built above.

    XRAY_RS_BIN=/tmp/xray-rs-http-connect-target/debug/xray XRAY_GO_BIN=/tmp/xray-rs-http-go-reference python3 -B testing/interop/http-proxy/protocol_policy.py

Each direction covers VMess, VLESS, Trojan, ordinary Shadowsocks and SOCKS
outbound accounts at level 7. For Trojan and Shadowsocks, four additional cases set
level 7 only on the server account or only on its Freedom outbound. The
receiver enables splice to check that direct TCP optimizations do not park
these timers. After one upload and greeting, the probe measures the first
EOF on the socket next to the expiring timer. It expects about two seconds
for that EOF, then about two seconds for each remaining upload timer before
SOCKS closes. The client, server and Freedom cases therefore expect SOCKS
EOF at roughly two, four and six seconds respectively.

For SOCKS, the server and Freedom cases keep transferring after the idle
interval with splice enabled. With splice disabled the Freedom timer closes
the origin after about two seconds and the local SOCKS socket follows about
two seconds later. A client-level timeout closes the local socket directly.

The probes do not establish parity for every GOAWAY or reset race, HTTP/2
frame sizes and flow control, SlowDNS-carried pooling, or all timeout and
cancellation paths. The response probe does not cover chunk decoding,
content-length keep-alive reuse, or multiple requests on one connection.
