#!/usr/bin/env python3
"""Single-XUDP + GlobalID interop probe: Go Xray vs xray-rs.

A SOCKS5 UDP association sends datagrams to two UDP echo ports
(neither 53 nor 443) through a VLESS outbound with NO multiplex
configured, so Go's `singleXUDP` path (Mux command, session 0,
xudp.PacketWriter/Reader, GlobalID) must carry them. Both directions
run: Rust client -> Go server and Go client -> Rust server. A second
pair repeats with `xudpConcurrency` multiplex. With a fixed
`xray.xudp.basekey`, `xray.xudp.show=true`, and a fixed client UDP
source port, the logged GlobalID must be byte-identical between the
Go and Rust clients (blake3 keyed over "udp:<src>"). An invalid
basekey config must be rejected by both binaries.

Env: XRAY_GO_BIN, XRAY_RS_BIN. Needs UDP (run on the VPS; the Muse
sandbox blocks UDP with EPERM).
"""

from __future__ import annotations

import base64
import hashlib
import ssl
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
BASEKEY = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class UdpEcho:
    def __init__(self, tag):
        self.tag = tag
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(65535)
            except (socket.timeout, OSError):
                continue
            self.sock.sendto(self.tag + b":" + data, addr)

    def close(self):
        self.stop = True
        self.sock.close()


def server_cfg(port, vision_cert=None):
    client = {"id": UUID}
    inbound = {
        "tag": "vless-in", "listen": "127.0.0.1", "port": port,
        "protocol": "vless",
        "settings": {"clients": [client], "decryption": "none"},
    }
    if vision_cert:
        client["flow"] = "xtls-rprx-vision"
        inbound["streamSettings"] = {
            "network": "tcp", "security": "tls",
            "tlsSettings": {"certificates": [{
                "certificateFile": vision_cert[0],
                "keyFile": vision_cert[1],
            }]},
        }
    return {
        "log": {"loglevel": "info"},
        "inbounds": [inbound],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow",
                                        "ip": ["127.0.0.0/8", "::1/128"]}]},
        }],
    }


def client_cfg(socks_port, server_port, mux, vision=False):
    user = {"id": UUID, "encryption": "none"}
    outbound = {
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{
            "address": "127.0.0.1", "port": server_port,
            "users": [user],
        }]},
    }
    if vision:
        user["flow"] = "xtls-rprx-vision"
        outbound["streamSettings"] = {
            "network": "tcp", "security": "tls",
            "tlsSettings": {"pinnedPeerCertSha256": vision, "serverName": "localhost"},
        }
    if mux:
        outbound["mux"] = {"enabled": True, "xudpConcurrency": 4,
                           "xudpProxyUDP443": "allow"}
    return {
        "log": {"loglevel": "info"},
        "env": {"xray.xudp.basekey": BASEKEY, "xray.xudp.show": "true"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": True},
        }],
        "outbounds": [outbound],
    }


def start(binary, cfg, tmp, label):
    path = os.path.join(tmp, f"{label}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    port = cfg["inbounds"][0]["port"]
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited early:\n{proc.stdout.read()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return proc
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"{label} did not start")


def socks_udp_exchange(socks_port, src_port, dests):
    """UDP-associate and round-trip one datagram per destination."""
    tcp = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
    tcp.sendall(b"\x05\x01\x00")
    assert tcp.recv(2) == b"\x05\x00"
    tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = tcp.recv(10)
    assert reply[1] == 0, reply
    relay = ("127.0.0.1", struct.unpack("!H", reply[8:10])[0])
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", src_port))
    udp.settimeout(5)
    results = []
    try:
        for i, dest_port in enumerate(dests):
            payload = f"ping-{i}".encode()
            packet = (b"\x00\x00\x00\x01\x7f\x00\x00\x01"
                      + struct.pack("!H", dest_port) + payload)
            udp.sendto(packet, relay)
            data, _ = udp.recvfrom(65535)
            assert data[3] == 1
            src = struct.unpack("!H", data[8:10])[0]
            results.append((src, data[10:]))
    finally:
        udp.close()
        tcp.close()
    return results


def run_direction(client_bin, server_bin, tmp, label, mux, echo_a, echo_b, src_port, vision_cert=None):
    server_port, socks_port = free_port(), free_port()
    server = start(server_bin, server_cfg(server_port, vision_cert), tmp, f"{label}-server")
    client = start(client_bin, client_cfg(socks_port, server_port, mux, vision_cert[2] if vision_cert else False),
                   tmp, f"{label}-client")
    try:
        results = socks_udp_exchange(socks_port, src_port,
                                     [echo_a.port, echo_b.port, echo_a.port])
        want = [(echo_a.port, b"A:ping-0"), (echo_b.port, b"B:ping-1"),
                (echo_a.port, b"A:ping-2")]
        assert results == want, f"{label}: {results} != {want}"
        time.sleep(0.3)
    finally:
        client.terminate()
        server.terminate()
        client_log = client.communicate(timeout=10)[0]
        server.communicate(timeout=10)
    match = re.search(r"XUDP inbound\.Source\.String\(\): (\S+)\tglobalID: \[([0-9 ]+)\]",
                      client_log)
    assert match, f"{label}: no GlobalID log line:\n{client_log}"
    return match.group(2)


def run_invalid_basekey(binary, tmp, label):
    cfg = client_cfg(free_port(), free_port(), mux=False)
    cfg["env"]["xray.xudp.basekey"] = "QQ"  # 1 byte
    path = os.path.join(tmp, f"{label}-badkey.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.run([binary, "run", "-c", path], capture_output=True,
                          text=True, timeout=15)
    assert proc.returncode != 0, f"{label}: invalid basekey accepted"
    assert "invalid value (BaseKey must be 32 bytes): QQ len 1" in (
        proc.stdout + proc.stderr), f"{label}: {proc.stdout}{proc.stderr}"


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    echo_a, echo_b = UdpEcho(b"A"), UdpEcho(b"B")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            ids = {}
            for mux in (False, True):
                tag = "mux" if mux else "single"
                # Fixed source port + basekey: GlobalID must match Go.
                src_port = free_port()
                ids[f"{tag}-rs-client"] = run_direction(
                    rs_bin, go_bin, tmp, f"{tag}-rs-go", mux, echo_a, echo_b,
                    src_port)
                ids[f"{tag}-go-client"] = run_direction(
                    go_bin, rs_bin, tmp, f"{tag}-go-rs", mux, echo_a, echo_b,
                    src_port)
                assert ids[f"{tag}-rs-client"] == ids[f"{tag}-go-client"], ids
                print(f"{tag}-xudp: both directions OK, "
                      f"globalIDs rs=[{ids[f'{tag}-rs-client']}] "
                      f"go=[{ids[f'{tag}-go-client']}]")
            # Vision flow over TLS, still no multiplex: single-XUDP.
            cert = os.path.join(tmp, "cert.pem")
            key = os.path.join(tmp, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", key, "-out", cert, "-days", "2", "-nodes",
                 "-subj", "/CN=localhost"],
                check=True, capture_output=True)
            with open(cert) as f:
                pin = hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
            src_port = free_port()
            rs_id = run_direction(rs_bin, go_bin, tmp, "vision-rs-go", False,
                                  echo_a, echo_b, src_port, (cert, key, pin))
            go_id = run_direction(go_bin, rs_bin, tmp, "vision-go-rs", False,
                                  echo_a, echo_b, src_port, (cert, key, pin))
            assert rs_id == go_id, (rs_id, go_id)
            print(f"vision-single-xudp: both directions OK, globalID=[{rs_id}]")
            run_invalid_basekey(go_bin, tmp, "go")
            run_invalid_basekey(rs_bin, tmp, "rs")
            print("invalid basekey: rejected by both")
    finally:
        echo_a.close()
        echo_b.close()
    print("PASS")


if __name__ == "__main__":
    main()
