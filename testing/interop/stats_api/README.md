# StatsService interoperability

The primary checkout is /root/Xray-core at 4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768.
Run these commands from the xray-rs root with an empty temporary directory.

```sh
stats_work=$(mktemp -d /tmp/xray-rs-stats-api.XXXXXXXX)
go -C /root/Xray-core build -mod=readonly -o "$stats_work/peer" "$PWD/testing/interop/stats_api/probe.go"
go -C /root/Xray-core build -mod=readonly -o "$stats_work/go-core" ./main
go -C /root/Xray-core build -mod=readonly -o "$stats_work/ss-peer" "$PWD/proxy/shadowsocks/testdata/peer.go"
python3 testing/interop/stats_api/compare.py --peer "$stats_work/peer"
CARGO_TARGET_DIR="$stats_work/target" XRAY_STATS_API_PEER="$stats_work/peer" cargo test --locked --offline --lib independent_go_client_queries_runtime_stats_service -- --ignored --nocapture
CARGO_TARGET_DIR="$stats_work/target" cargo build --locked --offline --bin xray
python3 testing/interop/stats_api/startup.py --go "$stats_work/go-core" --rust "$stats_work/target/debug/xray"
python3 -B testing/interop/stats_api/udp.py --go "$stats_work/go-core" --rust "$stats_work/target/debug/xray" --peer "$stats_work/ss-peer"
rm -rf -- "$stats_work"
```

The peer uses the primary Go protobuf types and grpc-go. Its server mode uses
the real Go manager and NewStatsServer. The Rust test starts an Instance on an
ephemeral loopback address and runs the same client. Both fixtures seed counters
and online maps, including empty names, signed extremes and duplicate IPs.
The probe checks both service names, six methods, reset side effects, missing
names, timestamp consistency, unknown methods and large replies. The 1,720
assertions include per-entry checks for 256 long counter names.

The startup test uses each CLI to query the other core over an explicit API
listener. It checks registration before traffic, counts during a TCP
dokodemo-door to Freedom transfer, final counts and reset. Six cases disable
splice. A seventh Linux case enables splice and checks that both download
counters remain zero until EOF while upload counters reflect live traffic.

The UDP test uses the same cross-core CLI arrangement. It queries and resets
all enabled counters while the sockets stay open. Dokodemo-door covers both
directions, each direction alone, and the disabled manager. SOCKS5 covers
the TCP handshake, first source port selection, filtering, reserved bytes,
fragment and empty body rejection, an 8,192-byte read limit, a zero-byte
datagram when the reply would overflow, and reuse of the same outbound socket
for a second destination. The independent Go Shadowsocks peer
exchanges three AES-128-GCM datagrams. The inbound counts 39 bytes of IPv4
address, salt and tag overhead per packet while Freedom counts the body.

These probes use IPv4 loopback. Timeouts, other transports, exact update timing
and GetSysStats remain open.
