#!/usr/bin/env python3
"""Increment 196 interop: real JSON configs, finalmask manager
consumed from streamSettings on both sides.

Topology per run:
  socks client -> [client xray: socks inbound, freedom outbound
  with finalmask] -> [server xray: dokodemo inbound with
  finalmask, freedom outbound] -> TCP/UDP echo.

Usage: manager_config.py <rust-xray> <go-xray>
Runs rust-client/go-server and go-client/rust-server for:
  TCP [proxy-protocol, header-custom] and [fragment]
  (the swapped [header-custom, proxy-protocol] order stalls even
  Go-client -> Go-server upstream, so it is not used here)
  UDP [salamander, mkcp-legacy] header grouping
  UDP [header-custom, salamander]
"""
import json
import socket
import struct
import subprocess
import sys
import threading
import time

CUSTOM = {
    "type": "header-custom",
    "settings": {
        "clients": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
        "servers": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
    },
}
PROXY = {"type": "proxy-protocol", "settings": {"version": 1}}
FRAGMENT = {
    "type": "fragment",
    "settings": {"packets": "1-3", "length": "10-30", "delay": "1-2"},
}
SALAMANDER = {"type": "salamander", "settings": {"password": "manager-interop-pw"}}
MKCP = {"type": "mkcp-legacy", "settings": {}}
CUSTOM_UDP = {
    "type": "header-custom",
    "settings": {
        "client": [{"type": "str", "packet": "UDP-HDR!"}],
        "server": [{"type": "str", "packet": "UDP-HDR!"}],
    },
}
FREEDOM = {
    "protocol": "freedom",
    "settings": {"firewall": [{"action": "allow"}]},
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def echo_tcp(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    ready.set()
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        def handle(c=conn):
            try:
                while True:
                    data = c.recv(65536)
                    if not data:
                        break
                    c.sendall(data)
            except OSError:
                pass
            c.close()
        threading.Thread(target=handle, daemon=True).start()


def echo_udp(port, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", port))
    ready.set()
    while True:
        try:
            data, addr = srv.recvfrom(65536)
        except OSError:
            return
        srv.sendto(data, addr)


def server_config(doko_port, echo_port, tcp_masks, udp_masks):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": doko_port,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1",
                "port": echo_port,
                "network": "tcp,udp",
            },
            "streamSettings": {
                "network": "tcp",
                "finalmask": {"tcp": tcp_masks, "udp": udp_masks},
            },
        }],
        "outbounds": [FREEDOM],
    }


def client_config(socks_port, tcp_masks, udp_masks):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": True},
        }],
        "outbounds": [{
            **FREEDOM,
            "streamSettings": {
                "network": "tcp",
                "finalmask": {"tcp": tcp_masks, "udp": udp_masks},
            },
        }],
    }


def run_xray(binary, config, name):
    path = f"/tmp/finalmask-manager-{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    time.sleep(1.2)
    if proc.poll() is not None:
        out = proc.stdout.read() if proc.stdout else ""
        raise RuntimeError(f"{name} exited early: {out[-2000:]}")
    return proc


def socks_tcp(socks_port, target_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                  + struct.pack("!H", target_port))
        reply = s.recv(10)
        assert reply[1] == 0, f"socks connect reply {reply!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        return got


def socks_udp(socks_port, target_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = s.recv(10)
        assert reply[1] == 0, f"socks udp reply {reply!r}"
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:10])[0])
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(10)
        packet = (b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                  + struct.pack("!H", target_port) + payload)
        udp.sendto(packet, relay)
        data, _ = udp.recvfrom(65536)
        udp.close()
        return data[10:]


def one_run(label, client_bin, server_bin, tcp_masks, udp_masks, mode):
    echo_port, doko_port, socks_port = free_port(), free_port(), free_port()
    ready = threading.Event()
    if mode == "tcp":
        threading.Thread(target=echo_tcp, args=(echo_port, ready), daemon=True).start()
    else:
        threading.Thread(target=echo_udp, args=(echo_port, ready), daemon=True).start()
    ready.wait(5)
    server = run_xray(server_bin, server_config(doko_port, echo_port, tcp_masks, udp_masks),
                      f"{label}-server")
    try:
        client = run_xray(client_bin, client_config(socks_port, tcp_masks, udp_masks),
                          f"{label}-client")
        try:
            payload = (b"finalmask-manager-" + label.encode()) * 40
            if mode == "tcp":
                got = socks_tcp(socks_port, doko_port, payload)
            else:
                got = socks_udp(socks_port, doko_port, payload[:500])
                payload = payload[:500]
            assert got == payload, f"{label}: echo mismatch len {len(got)} vs {len(payload)} {got[:60]!r} {got[-60:]!r}"
            print(f"PASS {label}")
        finally:
            client.terminate()
    finally:
        server.terminate()


def main():
    rust, go = sys.argv[1], sys.argv[2]
    cases = [
        ("tcp-proxy-custom", [PROXY, CUSTOM], [], "tcp"),
        ("tcp-fragment", [FRAGMENT], [], "tcp"),
        ("udp-salamander-mkcp", [], [SALAMANDER, MKCP], "udp"),
        ("udp-custom-salamander", [], [CUSTOM_UDP, SALAMANDER], "udp"),
    ]
    for label, tcp_masks, udp_masks, mode in cases:
        one_run(f"{label}-rust-client-go-server", rust, go, tcp_masks, udp_masks, mode)
        one_run(f"{label}-go-client-rust-server", go, rust, tcp_masks, udp_masks, mode)
    print("ALL PASS")


if __name__ == "__main__":
    main()
