# SOCKS inbound and outbound interop

Run from the Rust checkout. The primary Go checkout is read-only.

```sh
work=$(mktemp -d)
go -C /root/Xray-core build -mod=readonly -o "$work/go-core" ./main
CARGO_TARGET_DIR="$work/target" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo build --locked --offline --bin xray
python3 -B testing/interop/socks/handshake.py "$work/go-core" "$work/target/debug/xray"
python3 -B testing/interop/socks/outbound_auth.py "$work/go-core" "$work/target/debug/xray"
python3 -B testing/interop/socks/outbound_udp.py "$work/go-core" "$work/target/debug/xray"
rm -r -- "$work"
```

The client sends raw SOCKS and HTTP bytes over loopback. SOCKS cases check the
exact eight-byte SOCKS4 replies, forward payload in both directions through a
real TCP destination, and cover IPv4 CONNECT, the largest accepted user ID,
SOCKS4a with localhost and a bracketed IPv4-mapped address, BIND/password-mode
rejection, and field overflow. SOCKS5 cases compare method selection, password
authentication, IPv6 CONNECT through an IPv6 loopback listener and destination,
acceptance of the primary's ignored auth-version and request header bytes,
closure on an unknown address type, early command rejection before an address
is sent, Tor resolve/PTR command relay, and domain ATYP handling. An IP literal
sent as a domain is routed as an IP address before a `full:` domain rule can
match; an invalid domain closes before the port is read. The probe also checks
the success reply's address and port on a wildcard IPv4 listener and an IPv6
loopback listener. SOCKS5 UDP ASSOCIATE now also runs over IPv6: the client
keeps the TCP control connection open, sends an IPv6-addressed datagram through
the advertised relay to a real IPv6 UDP echo socket, and validates the returned
IPv6 source header. It then waits for the primary's 60-second UDP ray idle
expiry and sends a packet carrying a different destination that would route to
blackhole on its own. The probe verifies that route selection remains pinned to
the association's first destination while the packet's destination metadata is
still honored. HTTP cases run
CONNECT through the same SOCKS listener and verify missing, invalid, and valid
Basic credentials, plus account configuration with no-auth enabled.

`outbound_auth.py` checks primary-Go and Rust SOCKS outbounds in both
configurations and directions. It covers Xray flat and nested single-user
accounts, three concurrent streams above 64 KiB, and invalid upstream
credentials. For rejection, the test requires successful local SOCKS CONNECT,
then EOF/reset, no payload reaching the origin and the Go peer's authentication
failure diagnostic.

`outbound_udp.py` checks RFC 1928 UDP ASSOCIATE over a live TCP control
connection. It sends three SOCKS-encoded packets to two independent loopback UDP
echo sockets, including a repeat to the first target, and validates returned
payloads and SOCKS source metadata. Flat and nested account settings are tested
in both primary-Go/Rust directions. The three requests encode the loopback IP
as IPv4, domain text and IPv4-mapped IPv6. Every reply must use IPv4.
