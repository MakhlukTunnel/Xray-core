# TUN configuration and DNS routing on Linux

Run from the Rust project root. The last command needs iproute2, unshare,
access to /dev/net/tun and permission to create and configure network namespaces.

```sh
work=$(mktemp -d)
root=$PWD
export CARGO_TARGET_DIR="$work/target"
(cd /root/Xray-core && go build -mod=readonly -o "$work/tun-go" "$root/testing/interop/tun/config.go" && go build -mod=readonly -o "$work/xray-go" ./main)
XRAY_TUN_GO="$work/tun-go" cargo test --locked --lib -- --ignored independent_go_tun_config_and_dns_packets
cargo build --locked --bin xray
python3 -B testing/interop/tun/linux.py "$work/tun-go" "$work/xray-go" "$work/target/debug/xray"
```

The Go driver builds TUN protobuf messages and verifies A and AAAA replies.
The kernel test starts a fresh network namespace per case and substitutes a
private resolvectl command. It checks setup and rollback order, rejection of
invalid routing, UDP responses through the actual device, SIGINT and SIGTERM.
It accepts the device name or its interface index and never calls the host
resolver manager. Remove the private work directory after all children exit.
