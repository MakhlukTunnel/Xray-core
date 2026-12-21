#!/usr/bin/env python3
"""Increment 203 interop: finalmask consumed by QUIC/gRPC transports.

Real JSON configs, both directions (rust-client/go-server and
go-client/rust-server), socks -> protocol outbound -> protocol
inbound -> freedom -> TCP echo:

  vless/grpc/none   + tcp fragment
  vless/grpc/tls    + tcp fragment
  vless/kcp/none    + udp mkcp-legacy header=srtp
  hysteria/hysteria/tls + udp salamander
  hysteria/hysteria/tls + udp gecko
  masque/masque/tls (h3) + udp salamander
  masque/masque/tls (h2) + tcp header-custom
  vless/xhttp/tls alpn h3 + udp salamander
  vless/xhttp/tls alpn h2 + tcp header-custom

Usage: quic_grpc_config.py <rust-xray> <go-xray> [case-substring]
"""
import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "203-interop-password"
CUSTOM_TCP = {
    "type": "header-custom",
    "settings": {
        "clients": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
        "servers": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
    },
}
FRAGMENT = {"type": "fragment",
            "settings": {"packets": "tlshello", "length": "10-20", "delay": "1-2"}}
SALAMANDER = {"type": "salamander", "settings": {"password": PASSWORD}}
GECKO = {"type": "salamander", "settings": {"password": PASSWORD, "packetSize": "512-1200"}}
MKCP_SRTP = {"type": "mkcp-legacy", "settings": {"header": "srtp"}}
FREEDOM = {"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}


def make_cert():
    """Self-signed example.com cert via openssl; returns (cert, key, pin)."""
    d = "/tmp/finalmask-203-cert"
    os.makedirs(d, exist_ok=True)
    cert_path, key_path = f"{d}/cert.pem", f"{d}/key.pem"
    if not os.path.exists(cert_path):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key_path, "-out", cert_path, "-days", "2",
             "-subj", "/CN=example.com",
             "-addext", "subjectAltName=DNS:example.com,DNS:localhost,IP:127.0.0.1"],
            check=True, capture_output=True)
    cert = open(cert_path).read()
    key = open(key_path).read()
    der = base64.b64decode("".join(cert.splitlines()[1:-1]))
    pin = hashlib.sha256(der).hexdigest()
    return cert, key, pin


CERT, KEY, PIN = make_cert()


def tls_client(alpn=None):
    cfg = {"serverName": "example.com", "pinnedPeerCertSha256": PIN}
    if alpn:
        cfg["alpn"] = alpn
    return cfg


def tls_server(alpn=None):
    cfg = {"certificates": [{"certificate": CERT.splitlines(),
                             "key": KEY.splitlines()}]}
    if alpn:
        cfg["alpn"] = alpn
    return cfg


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


def vless_stream(network, security, side, masks, alpn=None):
    ss = {"network": network, "finalmask": masks}
    if security == "tls":
        ss["security"] = "tls"
        ss["tlsSettings"] = tls_client(alpn) if side == "client" else tls_server(alpn)
    if network == "grpc":
        ss["grpcSettings"] = {"serviceName": "grpc-service"}
    elif network == "kcp":
        ss["kcpSettings"] = {"mtu": 1350, "tti": 50, "uplinkCapacity": 5,
                             "downlinkCapacity": 20}
    elif network == "xhttp":
        ss["xhttpSettings"] = {"path": "/xh", "host": "example.com",
                               "mode": "stream-up"}
    return ss


def case_configs(case, server_port, echo_port, socks_port):
    """Return (client_config, server_config) for one case."""
    kind = case["kind"]
    masks = case["masks"]
    if kind == "vless":
        ss_client = vless_stream(case["network"], case["security"], "client",
                                 masks, case.get("alpn"))
        ss_server = vless_stream(case["network"], case["security"], "server",
                                 masks, case.get("alpn"))
        outbound = {
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": server_port,
                                    "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": ss_client,
        }
        inbound = {
            "tag": "in", "listen": "127.0.0.1", "port": server_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": ss_server,
        }
    elif kind == "hysteria":
        ss = lambda side: {
            "network": "hysteria", "security": "tls",
            "tlsSettings": tls_client() if side == "client" else tls_server(),
            "hysteriaSettings": {"version": 2, "auth": PASSWORD},
            "finalmask": masks,
        }
        outbound = {
            "tag": "proxy", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": server_port},
            "streamSettings": ss("client"),
        }
        inbound = {
            "tag": "in", "listen": "127.0.0.1", "port": server_port,
            "protocol": "hysteria",
            "settings": {"version": 2,
                         "users": [{"auth": PASSWORD, "email": "user@example.com"}]},
            "streamSettings": ss("server"),
        }
    elif kind == "masque":
        alpn = case.get("alpn")
        def ss(side):
            cfg = {
                "network": "masque", "security": "tls",
                "tlsSettings": tls_client(alpn) if side == "client" else tls_server(alpn),
                "finalmask": masks,
            }
            if side == "client":
                cfg["masqueSettings"] = {
                    "host": "example.com",
                    "path": "/.well-known/masque/ip/*/*/",
                    "user": "user@example.com", "pass": PASSWORD}
            else:
                cfg["masqueSettings"] = {}
            return cfg
        outbound = {
            "tag": "proxy", "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": server_port,
                         "remoteDNS": ["1.1.1.1"]},
            "streamSettings": ss("client"),
        }
        inbound = {
            "tag": "in", "listen": "127.0.0.1", "port": server_port,
            "protocol": "masque",
            "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}],
                         "address": ["10.14.0.1/24", "fd14::1/64"]},
            "streamSettings": ss("server"),
        }
    else:
        raise ValueError(kind)
    client = {
        "log": {"loglevel": os.environ.get("XRAY_LOG", "warning")},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port,
                      "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [outbound, FREEDOM],
    }
    server_out = FREEDOM
    if kind == "masque":
        # CONNECT-IP: packets target 192.0.2.1:443 (see one_run);
        # freedom redirect lands them on the echo server, like
        # testing/interop/masque/proxy/main.go.
        server_out = {"protocol": "freedom",
                      "settings": {"redirect": f"127.0.0.1:{echo_port}",
                                   "firewall": [{"action": "allow"}]}}
    server = {
        "log": {"loglevel": os.environ.get("XRAY_LOG", "warning")},
        "inbounds": [inbound],
        "outbounds": [server_out],
    }
    return client, server


CASES = [
    # header-custom under grpc stalls even Go->Go upstream
    # (verified increment 203), so fragment is the grpc mask.
    {"name": "grpc-none-fragment", "kind": "vless", "network": "grpc",
     "security": "none", "masks": {"tcp": [FRAGMENT]}},
    {"name": "grpc-tls-fragment", "kind": "vless", "network": "grpc",
     "security": "tls", "masks": {"tcp": [FRAGMENT]}},
    {"name": "kcp-mkcp-srtp", "kind": "vless", "network": "kcp",
     "security": "none", "masks": {"udp": [MKCP_SRTP]}},
    {"name": "hysteria-salamander", "kind": "hysteria",
     "masks": {"udp": [SALAMANDER]}},
    {"name": "hysteria-gecko", "kind": "hysteria",
     "masks": {"udp": [GECKO]}},
    {"name": "masque-h3-salamander", "kind": "masque", "alpn": ["h3"],
     "masks": {"udp": [SALAMANDER]}},
    {"name": "masque-h2-custom", "kind": "masque", "alpn": ["h2"],
     "masks": {"tcp": [CUSTOM_TCP]}},
    {"name": "xhttp-h3-salamander", "kind": "vless", "network": "xhttp",
     "security": "tls", "alpn": ["h3"], "masks": {"udp": [SALAMANDER]}},
    {"name": "xhttp-h2-custom", "kind": "vless", "network": "xhttp",
     "security": "tls", "alpn": ["h2"], "masks": {"tcp": [CUSTOM_TCP]}},
]


def run_xray(binary, config, name):
    path = f"/tmp/finalmask-203-{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    log = open(f"/tmp/finalmask-203-{name}.log", "w")
    proc = subprocess.Popen([binary, "run", "-c", path],
                            stdout=log, stderr=subprocess.STDOUT)
    time.sleep(1.2)
    if proc.poll() is not None:
        raise RuntimeError(f"{name} exited early: {log_tail(name)}")
    return proc


def log_tail(name):
    try:
        return open(f"/tmp/finalmask-203-{name}.log").read()[-2000:]
    except OSError:
        return "(no log)"


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def socks_tcp(socks_port, target_port, payload, target_ip="127.0.0.1"):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=15) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target_ip)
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


def one_run(label, case, client_bin, server_bin):
    echo_port, server_port, socks_port = free_port(), free_port(), free_port()
    ready = threading.Event()
    threading.Thread(target=echo_tcp, args=(echo_port, ready), daemon=True).start()
    ready.wait(5)
    client_cfg, server_cfg = case_configs(case, server_port, echo_port, socks_port)
    server = run_xray(server_bin, server_cfg, f"{label}-server")
    try:
        client = run_xray(client_bin, client_cfg, f"{label}-client")
        try:
            payload = (b"finalmask-203-" + label.encode()) * 300
            if case["kind"] == "masque":
                got = socks_tcp(socks_port, 443, payload, "192.0.2.1")
            else:
                got = socks_tcp(socks_port, echo_port, payload)
            assert got == payload, (
                f"{label}: echo mismatch len {len(got)} vs {len(payload)}")
            print(f"PASS {label} ({len(payload)} bytes)")
        except Exception:
            print(f"FAIL {label}\n-- client log --\n{log_tail(label + '-client')}"
                  f"\n-- server log --\n{log_tail(label + '-server')}")
            raise
        finally:
            stop(client)
    finally:
        stop(server)


def main():
    rust, go = sys.argv[1], sys.argv[2]
    only = sys.argv[3] if len(sys.argv) > 3 else ""
    for case in CASES:
        if only and only not in case["name"]:
            continue
        one_run(f"{case['name']}-rust-client-go-server", case, rust, go)
        one_run(f"{case['name']}-go-client-rust-server", case, go, rust)
    print("ALL PASS")


if __name__ == "__main__":
    main()
