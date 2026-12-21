#!/usr/bin/env python3
"""ECH over QUIC interop probe (increment 228).

Go applies ECH in tls.GetTLSConfig, so every transport that
builds its TLS config from tlsSettings carries it: hysteria
(QUIC), masque (H3 and H2) and xhttp HTTP/3, client
echConfigList and server echServerKeys alike. This probe proves
traffic in both directions for each, rejection when the server
key does not match or is absent (which also proves ECH is really
offered: without ECH the same configs would connect), and that
an invalid echConfigList fails the dial on both binaries.

Usage (needs UDP; run on the VPS):
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
    python3 testing/interop/tls-ech-quic/ech_quic.py
"""

import os
import socket
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    check,
    echo_server,
    free_port,
    run_binary,
    socks_connect,
    stop,
    wait_port,
)
from ech import (  # noqa: E402
    CERT_PEM,
    CERT_PIN,
    ECH_KEYS,
    ECH_KEYS_B,
    ECH_LIST,
    INNER,
    KEY_PEM,
    UUID,
)

PASSWORD = "ech-quic-password"


def tls_client(ech_list=ECH_LIST, **extra):
    settings = {"serverName": INNER, "pinnedPeerCertSha256": CERT_PIN}
    if ech_list is not None:
        settings["echConfigList"] = ech_list
    settings.update(extra)
    return settings


def tls_server(ech_keys=ECH_KEYS, **extra):
    settings = {
        "certificates": [
            {"certificate": CERT_PEM.splitlines(), "key": KEY_PEM.splitlines()}
        ]
    }
    if ech_keys is not None:
        settings["echServerKeys"] = ech_keys
    settings.update(extra)
    return settings


def socks_inbound(port):
    return {
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": {"udp": False},
    }


def hysteria_pair(server_port, ech_list=ECH_LIST, ech_keys=ECH_KEYS):
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "users": [{"auth": PASSWORD, "email": "user@example.com"}],
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": tls_server(ech_keys),
                    "hysteriaSettings": {"version": 2},
                },
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            }
        ],
    }
    outbound = {
        "tag": "proxy",
        "protocol": "hysteria",
        "settings": {"version": 2, "address": "127.0.0.1", "port": server_port},
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls_client(ech_list),
            "hysteriaSettings": {"version": 2, "auth": PASSWORD},
        },
    }
    return server, outbound


def xhttp_pair(server_port, ech_list=ECH_LIST, ech_keys=ECH_KEYS):
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": tls_server(ech_keys, alpn=["h3"]),
                    "xhttpSettings": {"path": "/xhttp"},
                },
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            }
        ],
    }
    outbound = {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": "127.0.0.1",
                    "port": server_port,
                    "users": [{"id": UUID, "encryption": "none"}],
                }
            ]
        },
        "streamSettings": {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": tls_client(ech_list, alpn=["h3"]),
            "xhttpSettings": {"path": "/xhttp"},
        },
    }
    return server, outbound


def masque_pair(server_port, alpn, ech_list=ECH_LIST, ech_keys=ECH_KEYS):
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "masque",
                "settings": {
                    "users": [{"pass": PASSWORD, "email": "user@example.com"}],
                    "address": ["10.14.0.1/24"],
                },
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": tls_server(ech_keys, alpn=["h3", "h2"]),
                    "masqueSettings": {},
                },
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            }
        ],
    }
    outbound = {
        "tag": "proxy",
        "protocol": "masque",
        "settings": {"address": "127.0.0.1", "port": server_port},
        "streamSettings": {
            "network": "masque",
            "security": "tls",
            "tlsSettings": tls_client(ech_list, alpn=alpn),
            "masqueSettings": {
                "host": INNER,
                "path": "/.well-known/masque/ip/*/*/",
                "user": "user@example.com",
                "pass": PASSWORD,
            },
        },
    }
    return server, outbound


def primary_ip():
    # MASQUE is an IP tunnel: a loopback destination stays
    # inside the tunnel netstack, so echo via the host's
    # primary address instead.
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("8.8.8.8", 80))
        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


def echo_server_all():
    import threading

    port = free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(8)

    def echo(conn):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=echo, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return port


def traffic(client_bin, server_bin, pair, echo_port, echo_host="127.0.0.1"):
    server_cfg, outbound = pair
    socks_port = free_port()
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [socks_inbound(socks_port)],
        "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
    }
    server = run_binary(server_bin, server_cfg)
    client = run_binary(client_bin, client_cfg)
    try:
        # QUIC servers listen on UDP; only the socks inbound is
        # TCP-waitable. Give the server a moment to bind UDP.
        if not wait_port(socks_port):
            return False
        time.sleep(1.0)
        payload = os.urandom(17000)
        try:
            s = socks_connect(socks_port, echo_host, echo_port)
            s.settimeout(15)
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += chunk
            s.close()
            return got == payload
        except (OSError, AssertionError):
            return False
    finally:
        stop(client)
        stop(server)


COMBOS = [(RS, GO, "rs->go"), (GO, RS, "go->rs"), (RS, RS, "rs->rs"), (GO, GO, "go->go")]
CROSS = COMBOS[:2]


def main():
    echo_port = echo_server_all()
    masque_host = primary_ip()
    for name, make in [
        ("hysteria", lambda **kw: hysteria_pair(free_port(), **kw)),
        ("xhttp-h3", lambda **kw: xhttp_pair(free_port(), **kw)),
        ("masque-h3", lambda **kw: masque_pair(free_port(), ["h3"], **kw)),
        ("masque-h2", lambda **kw: masque_pair(free_port(), ["h2"], **kw)),
    ]:
        host = masque_host if name.startswith("masque") else "127.0.0.1"
        for client_bin, server_bin, label in COMBOS:
            ok = traffic(client_bin, server_bin, make(), echo_port, host)
            check(f"traffic ech {name} {label}", ok)
        # Rejection: wrong server key and no server keys must
        # fail the handshake in both directions.
        for client_bin, server_bin, label in CROSS:
            ok = traffic(
                client_bin, server_bin, make(ech_keys=ECH_KEYS_B), echo_port, host
            )
            check(f"rejected ech {name} wrong key {label}", not ok)
            ok = traffic(client_bin, server_bin, make(ech_keys=None), echo_port, host)
            check(f"rejected ech {name} no keys {label}", not ok)
    # Invalid echConfigList fails the dial on both binaries.
    for client_bin, server_bin, label in CROSS:
        ok = traffic(
            client_bin,
            server_bin,
            hysteria_pair(free_port(), ech_list="!!!not-base64!!!"),
            echo_port,
        )
        check(f"invalid echConfigList hysteria {label}", not ok)
    print(f"{'ALL PASS' if not FAILURES else 'FAILURES: ' + ', '.join(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
