#!/usr/bin/env python3
"""Increment 198 interop: hysteria congestion (reno/bbr/brutal)
from real JSON configs, both directions vs official Go.

Topology per run:
  socks client -> [client xray: socks inbound, hysteria outbound]
  -> [server xray: hysteria inbound, freedom outbound] -> TCP echo.

Usage: congestion_config.py <rust-xray> <go-xray>

Cases per direction (rust-client/go-server, go-client/rust-server):
  bbr-standard, bbr-aggressive, reno: 256 KiB echo, must be fast
    on loopback (no rate cap).
  brutal: client brutalUp/brutalDown 1/8 mbps, server 8/1 mbps,
    so both legs cap near 125000 B/s; 512 KiB echo must take
    seconds (rate actually enforced), not loopback-instant.
  force-brutal: same rates, 256 KiB echo, likewise capped.
Timing bands are order-of-magnitude on purpose (VPS jitter).
"""
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

AUTH = "congestion-interop-secret"
FREEDOM = {
    "tag": "direct",
    "protocol": "freedom",
    "settings": {"firewall": [{"action": "allow"}]},
}
TMP = "/tmp/hysteria-congestion-interop"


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


def make_cert():
    os.makedirs(TMP, exist_ok=True)
    cert = f"{TMP}/cert.pem"
    key = f"{TMP}/key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert, "-days", "2", "-nodes",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True, capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "x509", "-in", cert, "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    pin = hashlib.sha256(der).hexdigest()
    return cert, key, pin


def stream_settings(quic_params, tls):
    return {
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": tls,
        "hysteriaSettings": {"version": 2, "auth": AUTH},
        "finalmask": {"quicParams": quic_params},
    }


def server_config(port, quic_params, cert, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "users": [{"auth": AUTH, "email": "a@example.com"}],
            },
            "streamSettings": stream_settings(quic_params, {
                "certificates": [{"certificateFile": cert, "keyFile": key}],
            }),
        }],
        "outbounds": [FREEDOM],
    }


def client_config(socks_port, server_port, quic_params, pin):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": True},
        }],
        "outbounds": [{
            "tag": "hysteria-out",
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": server_port},
            "streamSettings": stream_settings(quic_params, {
                "serverName": "127.0.0.1",
                "pinnedPeerCertSha256": pin,
            }),
        }],
    }


def run_xray(binary, config, name):
    path = f"{TMP}/{name}.json"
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


def socks_echo_timed(socks_port, target_port, payload):
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", socks_port), timeout=60) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
            + struct.pack("!H", target_port)
        )
        reply = s.recv(10)
        assert len(reply) == 10 and reply[1] == 0, f"socks reply {reply!r}"

        def sender():
            try:
                s.sendall(payload)
            except OSError:
                pass

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        t.join(timeout=5)
    elapsed = time.monotonic() - start
    assert got == payload, f"echo mismatch {len(got)} != {len(payload)}"
    return elapsed


CASES = [
    # name, client quicParams, server quicParams, bytes, min_s, max_s
    ("bbr-standard",
     {"congestion": "bbr", "bbrProfile": "standard"},
     {"congestion": "bbr", "bbrProfile": "standard"},
     256 * 1024, 0.0, 10.0),
    ("bbr-aggressive",
     {"congestion": "bbr", "bbrProfile": "aggressive"},
     {"congestion": "bbr", "bbrProfile": "aggressive"},
     256 * 1024, 0.0, 10.0),
    ("reno",
     {"congestion": "reno"},
     {"congestion": "reno"},
     256 * 1024, 0.0, 10.0),
    ("brutal",
     {"congestion": "brutal", "brutalUp": "1 mbps", "brutalDown": "8 mbps"},
     {"congestion": "brutal", "brutalUp": "8 mbps", "brutalDown": "1 mbps"},
     512 * 1024, 2.0, 40.0),
    ("force-brutal",
     {"congestion": "force-brutal", "brutalUp": "1 mbps", "brutalDown": "8 mbps"},
     {"congestion": "force-brutal", "brutalUp": "8 mbps", "brutalDown": "1 mbps"},
     256 * 1024, 1.0, 40.0),
]


def run_direction(label, client_bin, server_bin, cert, key, pin, echo_port):
    for name, client_qp, server_qp, size, min_s, max_s in CASES:
        server_port, socks_port = free_port(), free_port()
        server = run_xray(
            server_bin, server_config(server_port, server_qp, cert, key),
            f"{label.replace(chr(47),chr(45))}-{name}-server",
        )
        try:
            client = run_xray(
                client_bin,
                client_config(socks_port, server_port, client_qp, pin),
                f"{label.replace(chr(47),chr(45))}-{name}-client",
            )
            try:
                payload = bytes((i * 31 + 7) % 256 for i in range(size))
                elapsed = socks_echo_timed(socks_port, echo_port, payload)
            finally:
                client.terminate()
                client.wait(timeout=10)
        finally:
            server.terminate()
            server.wait(timeout=10)
        rate = size / elapsed if elapsed > 0 else float("inf")
        print(f"{label} {name}: {size} B echo in {elapsed:.2f}s "
              f"({rate:.0f} B/s payload rate)")
        assert min_s <= elapsed <= max_s, (
            f"{label} {name}: elapsed {elapsed:.2f}s outside "
            f"[{min_s}, {max_s}]"
        )


def main():
    rust_bin, go_bin = sys.argv[1], sys.argv[2]
    cert, key, pin = make_cert()
    echo_port = free_port()
    ready = threading.Event()
    threading.Thread(target=echo_tcp, args=(echo_port, ready), daemon=True).start()
    ready.wait(5)
    run_direction("rust-client/go-server", rust_bin, go_bin, cert, key, pin, echo_port)
    run_direction("go-client/rust-server", go_bin, rust_bin, cert, key, pin, echo_port)
    print("hysteria congestion interop: PASS 10/10")


if __name__ == "__main__":
    main()
