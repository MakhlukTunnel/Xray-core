#!/usr/bin/env python3
"""Real ECH (Encrypted Client Hello) interop probe (increment 220).

Captures ClientHellos with a valid echConfigList for both
binaries (official Go and xray-rs) and compares the normalized
outer hello (ciphers, extension set, outer SNI = public_name,
ALPN, ECH config_id/enc/payload lengths, sorted JA3); checks
profiles without an ECH extension and invalid config lists send
no hello on both sides; proves ECH traffic in both directions
(client ECH -> server echServerKeys), rejection with retry
configs (wrong key / no keys), DNS config query over fake UDP
and fake h2c DoH servers with cache behavior, websocket TLS +
ECH, and that REALITY ignores echConfigList (GREASE only, inner
SNI) like Go.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
    python3 testing/interop/tls-ech/ech.py

The UDP DNS checks need working UDP (the Muse sandbox blocks
it; run on the VPS there).
"""

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    check,
    client_config,
    echo_server,
    free_port,
    is_grease,
    norm_values,
    parse_hello,
    run_binary,
    socks_connect,
    stop,
    u16s,
    wait_port,
)

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
INNER = "inner.example"
PUBLIC = "public.example"
CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDOzCCAiOgAwIBAgIURfkgbl8OKk8s2cVEhUYuPo23JxAwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNaW5uZXIuZXhhbXBsZTAeFw0yNjEyMTkwNzQ0MjFaFw0z
NjEyMTYwNzQ0MjFaMBgxFjAUBgNVBAMMDWlubmVyLmV4YW1wbGUwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQCYJcS7ZFXOwsBSdRACrl0w3KjTVWmA+sG+
TVTfq9gPm5XNfExPNtthaUtCj2h3PFVv+DUZrnyvJ/zm+nqu7rcf6aKe7cruBBai
FME05sag/P4Ic9gz404lhQ/ZBHIL7k4fYj0Q27VdmUJfJ0KlZsT3NgD5mK6koeKA
zmsN3UxHlCUOdm2025/UcRUoov1pYiYDMWhrDrIpcGLGcPcZvYQBLPlz/Wz6MeW2
ueQxxjGwa4tRGZMoSflIJTTgTY1PE+HZOquOnrDiGjZ0RagZozeLrwn4h5sAcqqP
mSdcihEGRwbYMKgc9/BuKS21U03I7BJSHjv3tTb2AgT9x9p8NIbfAgMBAAGjfTB7
MB0GA1UdDgQWBBSJUUesfxWFAFNNoXeeX0a895cT9TAfBgNVHSMEGDAWgBSJUUes
fxWFAFNNoXeeX0a895cT9TAPBgNVHRMBAf8EBTADAQH/MCgGA1UdEQQhMB+CDWlu
bmVyLmV4YW1wbGWCDnB1YmxpYy5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQAs
jxthNG/0YvgeTglmHL9IQBM1i1hF/JTDElVedb5D4FFd8hK92RhuH9Lv6ELiyi3P
p8ujHcM0z6/DWzAaESFrotata5NVd+T91ERtTttUGV//ui83ti5pDaxeC4ebQHTO
M0foa2JCdWJN285nccPNDoW5NlpjWlMVupphXe7YVlI26GpvMw5VQ3OZCYYY6yC0
VttF8EdssphNhFOkuJlVycjxzfVL0x6+dghgh+PCde4BQT6UjQF1BSH7uuY/wBTI
YVAG/0RZ4tBebx13ywwBwcsi2R6Kke5T/QjUpqsXzdbXeO+8sCuvwfmIyo7dp71Q
85N5zX9M5FBfwKN5P/wA
-----END CERTIFICATE-----
"""
KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCYJcS7ZFXOwsBS
dRACrl0w3KjTVWmA+sG+TVTfq9gPm5XNfExPNtthaUtCj2h3PFVv+DUZrnyvJ/zm
+nqu7rcf6aKe7cruBBaiFME05sag/P4Ic9gz404lhQ/ZBHIL7k4fYj0Q27VdmUJf
J0KlZsT3NgD5mK6koeKAzmsN3UxHlCUOdm2025/UcRUoov1pYiYDMWhrDrIpcGLG
cPcZvYQBLPlz/Wz6MeW2ueQxxjGwa4tRGZMoSflIJTTgTY1PE+HZOquOnrDiGjZ0
RagZozeLrwn4h5sAcqqPmSdcihEGRwbYMKgc9/BuKS21U03I7BJSHjv3tTb2AgT9
x9p8NIbfAgMBAAECggEAJRVTiY8PgQkjwhVJNTYVfbLSrUvMnsS/kygbDzc9vrQf
w4lPuiD3QJte3hbBEgrREizvmFZYioKXGB8l5txFIxCZc94mj3PMpm2jl8bF0/hF
3H6LzD3TTr7LWYxFVdYcEXcqxiCe6HTR4gpaKqFNUanGfA90Rak1YUqueh8dl/ZJ
/77gyLSqV5sZvX3I+18oo0ZXEVqBV0ZJfHqSACQVxpMWzbXXPeGucewIVat3rSdF
+aFLlmHETlWMSo5lEspb7Myk4v7TWBbk5S3gL+Kz1aapSqnZ56oSMwQ9ukMtBMg5
z8Ot4QFENF5i3uvXEdUDZfdxO+yhSqmL24ptry7G2QKBgQDLdCfUQHyI6BM+ZzM8
AePXX9Lcu0R33iex7ScytqaG34Ba2dRIMQ2cnltoIORkC9+JTTWI51RH+C76LST/
QZzb7GGLsjSM/X3C7Xh694ZIBkEw/N+e2Y8AZ6jDYyzzCOiwnQC9zdFY+Vj41Gb2
tcJFazhPPxJOJ34kvqqLkQgLGQKBgQC/cWCQkQcYVEyzcpoAe3PC9brmsLfj5gSn
abPSuCxgp2C+awhIM2gvTH7rEhArqRloc02QN3+XCxDpVuP/0GWZTYDMl8T/TDoY
vCpfb7cfnHeh+YfHTdu1rX06VkmFK1YzrZnO8N9NXQlWXHPSF4Neeri16Z+pGsGJ
q3UVAURYtwKBgQC5D2LbMf0VGuPGM2DrCF0SntrSZJSW47//m9O30WQP8mRyPwlU
0SmseG50fNbCGfqujUhQyvpirGEutrmcZTYk5RKlWudqB3nJQPACCfxerzHFOX6+
ou3sVF2xvBg6yLO/UlBGVVxDLiu7ypgNeK7JLgn+K0SfSlT3X2cJpFZIoQKBgHy2
WiazI4EY4YKA5Ivt4CKgO6oucwzWei+pL0jVS6uHPgGt7g5C1tsBJSjzcm9O0Et3
2Y5aaRa3UcQAI7UxSA5PK9mcAOwi9zHH2n6jYxMHtfNhf685LCi1JQAM2AYVjilK
LQlfZsiaFAwbXCP/x0eUAKIY2DasRGnvtO0DD0gPAoGAFsIghXlCZ0e25JXqC4P9
pF06OCqCsqDzKA5b6U4WU9uV/OhjUQnvQvoj9Byq2JD1zGLP/hfNtpmgFznXMmJv
BVenR9N+k2iPjmVv7lOT2htiBccbDY1t99ZLX2oH+rmq7qfEOHyQoiON27Fuq+rJ
AH8V1G2QikpS7Jp6rIV70XY=
-----END PRIVATE KEY-----
"""
CERT_PIN = "5032f2791f2c0a3ab6e6fca781042623107c8c9d8de4a003f101735aaff9baf1"

# Pure-python X25519 for ECH key material.
_P = 2**255 - 19


def x25519(scalar_bytes, u=9):
    k = bytearray(scalar_bytes)
    k[0] &= 248
    k[31] &= 63
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    a24 = 121665
    for t in range(254, -1, -1):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + a24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def ech_material(config_id=0x42, public_name=PUBLIC):
    """(echConfigList b64, echServerKeys b64, raw config list)."""
    priv = os.urandom(32)
    pub = x25519(priv)
    suites = struct.pack(">HHHH", 1, 1, 1, 3)
    key_config = (
        bytes([config_id])
        + struct.pack(">H", 0x0020)
        + struct.pack(">H", len(pub))
        + pub
        + struct.pack(">H", len(suites))
        + suites
    )
    name = public_name.encode()
    contents = key_config + bytes([0, len(name)]) + name + struct.pack(">H", 0)
    config = struct.pack(">HH", 0xFE0D, len(contents)) + contents
    config_list = struct.pack(">H", len(config)) + config
    server_keys = (
        struct.pack(">H", len(priv))
        + priv
        + struct.pack(">H", len(config))
        + config
    )
    return (
        base64.b64encode(config_list).decode(),
        base64.b64encode(server_keys).decode(),
        config_list,
    )


ECH_LIST, ECH_KEYS, ECH_LIST_RAW = ech_material()
ECH_LIST_B, ECH_KEYS_B, _ = ech_material()


def tls_client_stream(fingerprint="chrome", ech_list=ECH_LIST, network="tcp", **extra):
    settings = {
        "serverName": INNER,
        "fingerprint": fingerprint,
        "pinnedPeerCertSha256": CERT_PIN,
    }
    if ech_list is not None:
        settings["echConfigList"] = ech_list
    settings.update(extra)
    stream = {"network": network, "security": "tls", "tlsSettings": settings}
    if network == "ws":
        stream["wsSettings"] = {"path": "/ws"}
    return stream


def server_config(port, ech_keys=ECH_KEYS, network="tcp", **tls_extra):
    settings = {
        "certificates": [
            {"certificate": CERT_PEM.splitlines(), "key": KEY_PEM.splitlines()}
        ],
    }
    if ech_keys is not None:
        settings["echServerKeys"] = ech_keys
    settings.update(tls_extra)
    stream = {"network": network, "security": "tls", "tlsSettings": settings}
    if network == "ws":
        stream["wsSettings"] = {"path": "/ws"}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID}],
                    "decryption": "none",
                },
                "streamSettings": stream,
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


def capture_timeout(binary, stream, timeout=4):
    """Dial through the binary at a capture listener; raw bytes or b''."""
    cap_port, socks_port = free_port(), free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", cap_port))
    listener.listen(1)
    listener.settimeout(timeout)
    proc = run_binary(binary, client_config(socks_port, cap_port, stream))
    try:
        if not wait_port(socks_port):
            return b""

        def trigger():
            try:
                s = socks_connect(socks_port, "127.0.0.1", 9)
                s.sendall(b"hello")
                time.sleep(2)
                s.close()
            except (OSError, AssertionError):
                pass

        threading.Thread(target=trigger, daemon=True).start()
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            return b""
        conn.settimeout(5)
        data = b""
        try:
            while len(data) < 65536:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 5 and data[0] == 0x16:
                    if len(data) >= 5 + struct.unpack(">H", data[3:5])[0]:
                        break
        except socket.timeout:
            pass
        conn.close()
        return data
    finally:
        listener.close()
        stop(proc)


def normalize_ech(hello):
    ext = {}
    for etype, value in hello["exts"]:
        key = "G" if is_grease(etype) else etype
        ext.setdefault(key, []).append(value)
    out = {
        "legacy": hello["legacy"],
        "sid_len": hello["sid_len"],
        "ciphers": norm_values(hello["ciphers"]),
        "ext_set": sorted(str(k) for k in ext),
        "groups": norm_values(u16s(ext[0x000A][0], 2)),
        "sigalgs": norm_values(u16s(ext[0x000D][0], 2)),
        "versions": norm_values(u16s(ext[0x002B][0], 1)),
    }
    shares = []
    raw = ext[0x0033][0]
    pos = 2
    while pos < len(raw):
        group, slen = struct.unpack(">HH", raw[pos : pos + 4])
        shares.append(("G" if is_grease(group) else group, slen))
        pos += 4 + slen
    out["key_shares"] = shares
    alpn = []
    raw = ext[0x0010][0]
    pos = 2
    while pos < len(raw):
        alpn.append(raw[pos + 1 : pos + 1 + raw[pos]].decode())
        pos += 1 + raw[pos]
    out["alpn"] = alpn
    sni = ext[0x0000][0]
    out["sni"] = sni[5:].decode()
    ech = ext[0xFE0D][0]
    enc_len = struct.unpack(">H", ech[6:8])[0]
    payload_len = struct.unpack(">H", ech[8 + enc_len : 10 + enc_len])[0]
    out["ech"] = {
        "type": ech[0],
        "kdf": struct.unpack(">H", ech[1:3])[0],
        "aead": struct.unpack(">H", ech[3:5])[0],
        "config_id": ech[5],
        "enc_len": enc_len,
        "payload_len": payload_len,
    }
    ec_points = ext.get(0x000B, [b"\x00"])[0]
    ja3 = ",".join(
        [
            str(hello["legacy"]),
            "-".join(str(c) for c in hello["ciphers"] if not is_grease(c)),
            "-".join(str(e) for e in sorted(k for k in ext if k != "G")),
            "-".join(
                str(g) for g in u16s(ext[0x000A][0], 2) if not is_grease(g)
            ),
            "-".join(str(b) for b in ec_points[1:]),
        ]
    )
    out["ja3_sorted_md5"] = hashlib.md5(ja3.encode()).hexdigest()
    return out


def hello_checks():
    for fingerprint in ["chrome", "", "firefox", "unsafe", "hellogolang"]:
        stream = tls_client_stream(fingerprint)
        go = normalize_ech(parse_hello(capture_timeout(GO, stream)))
        rs = normalize_ech(parse_hello(capture_timeout(RS, stream)))
        label = f"hello fp={fingerprint or 'empty'}"
        for key in go:
            check(f"{label} {key}", go[key] == rs[key], f"go={go[key]} rs={rs[key]}")
        check(f"{label} outer sni public", rs["sni"] == PUBLIC, rs["sni"])
        check(
            f"{label} ech real",
            rs["ech"]["config_id"] == 0x42 and rs["ech"]["payload_len"] == 144,
            str(rs["ech"]),
        )
    # Websocket: outer ALPN stays h2,http/1.1 under ECH.
    stream = tls_client_stream("chrome", network="ws")
    for binary, name in [(GO, "go"), (RS, "rs")]:
        hello = normalize_ech(parse_hello(capture_timeout(binary, stream)))
        check(f"ws ech outer alpn {name}", hello["alpn"] == ["h2", "http/1.1"], str(hello["alpn"]))


def no_hello_checks():
    cases = [
        ("safari no ech slot", tls_client_stream("safari")),
        ("edge no ech slot", tls_client_stream("edge")),
        ("randomized no ech slot", tls_client_stream("randomized")),
        ("invalid base64", tls_client_stream("chrome", ech_list="!!!not-base64!!!")),
        ("invalid config list", tls_client_stream("chrome", ech_list="AAAA")),
        (
            "no valid config",
            tls_client_stream(
                "chrome",
                ech_list=base64.b64encode(
                    struct.pack(">H", 4) + struct.pack(">HH", 0xFE0D, 0)
                ).decode(),
            ),
        ),
    ]
    for name, stream in cases:
        for binary, label in [(GO, "go"), (RS, "rs")]:
            data = capture_timeout(binary, stream, timeout=3)
            check(f"no hello {name} {label}", data == b"", f"got {len(data)} bytes")


def traffic(client_bin, server_bin, client_stream, server_cfg, echo_port):
    socks_port = free_port()
    server_port = server_cfg["inbounds"][0]["port"]
    client_cfg = client_config(socks_port, server_port, client_stream)
    server = run_binary(server_bin, server_cfg)
    client = run_binary(client_bin, client_cfg)
    try:
        if not (wait_port(server_port) and wait_port(socks_port)):
            return False
        payload = os.urandom(17000)
        try:
            s = socks_connect(socks_port, "127.0.0.1", echo_port)
            s.settimeout(10)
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


def traffic_checks(echo_port):
    combos = [(RS, GO, "rs->go"), (GO, RS, "go->rs"), (RS, RS, "rs->rs"), (GO, GO, "go->go")]
    for fingerprint in ["chrome", "firefox", "unsafe"]:
        for client_bin, server_bin, label in combos:
            ok = traffic(
                client_bin,
                server_bin,
                tls_client_stream(fingerprint),
                server_config(free_port()),
                echo_port,
            )
            check(f"traffic ech {fingerprint} {label}", ok)
    # Websocket TLS + ECH.
    for client_bin, server_bin, label in [(RS, GO, "rs->go"), (GO, RS, "go->rs")]:
        ok = traffic(
            client_bin,
            server_bin,
            tls_client_stream("chrome", network="ws"),
            server_config(free_port(), network="ws"),
            echo_port,
        )
        check(f"traffic ech ws {label}", ok)
    # HelloRetryRequest: Go server restricted to P-256 forces
    # HRR; ECH confirmation must survive the retry hello.
    ok = traffic(
        RS,
        GO,
        tls_client_stream("chrome"),
        server_config(free_port(), curvePreferences=["curvep256"]),
        echo_port,
    )
    check("traffic ech hrr rs->go", ok)
    # Rejection: client config A, server key B (retry configs),
    # and server without keys. Handshake must fail.
    for client_bin, server_bin, label in [(RS, GO, "rs->go"), (GO, RS, "go->rs")]:
        ok = traffic(
            client_bin,
            server_bin,
            tls_client_stream("chrome"),
            server_config(free_port(), ech_keys=ECH_KEYS_B),
            echo_port,
        )
        check(f"rejected ech wrong key {label}", not ok)
        ok = traffic(
            client_bin,
            server_bin,
            tls_client_stream("chrome"),
            server_config(free_port(), ech_keys=None),
            echo_port,
        )
        check(f"rejected ech no keys {label}", not ok)


def dns_response(query, ech_list_raw, ttl=300):
    qid = query[0:2]
    # Question ends after qname + qtype + qclass.
    pos = 12
    while query[pos] != 0:
        pos += 1 + query[pos]
    question = query[12 : pos + 5]
    params = struct.pack(">HH", 5, len(ech_list_raw)) + ech_list_raw
    rdata = struct.pack(">H", 1) + b"\x00" + params
    answer = (
        b"\xc0\x0c"
        + struct.pack(">HHIH", 65, 1, ttl, len(rdata))
        + rdata
    )
    header = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    return header + question + answer


class FakeUdpDns:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.queries = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            self.queries.append(data)
            self.sock.sendto(dns_response(data, ECH_LIST_RAW), addr)


class FakeH2cDoh:
    """Minimal HTTP/2 server answering DoH POSTs."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.queries = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _read_exact(conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise OSError("eof")
            data += chunk
        return data

    def _serve(self, conn):
        try:
            preface = self._read_exact(conn, 24)
            assert preface.startswith(b"PRI * HTTP/2.0")
            # Our SETTINGS (empty).
            conn.sendall(struct.pack(">I", 0)[1:] + bytes([4, 0]) + struct.pack(">I", 0))
            body = b""
            stream_id = None
            while True:
                header = self._read_exact(conn, 9)
                length = int.from_bytes(header[0:3], "big")
                ftype, flags = header[3], header[4]
                sid = struct.unpack(">I", header[5:9])[0] & 0x7FFFFFFF
                payload = self._read_exact(conn, length) if length else b""
                if ftype == 4 and not flags & 0x1:  # SETTINGS -> ACK
                    conn.sendall(
                        struct.pack(">I", 0)[1:] + bytes([4, 1]) + struct.pack(">I", 0)
                    )
                elif ftype == 1:  # HEADERS
                    stream_id = sid
                elif ftype == 0:  # DATA
                    body += payload
                    if flags & 0x1:  # END_STREAM
                        self.queries.append(body)
                        response = dns_response(body, ECH_LIST_RAW)
                        # HEADERS :status 200 (indexed field 8).
                        headers = b"\x88"
                        conn.sendall(
                            len(headers).to_bytes(3, "big")
                            + bytes([1, 0x4])
                            + struct.pack(">I", stream_id)
                            + headers
                        )
                        conn.sendall(
                            len(response).to_bytes(3, "big")
                            + bytes([0, 0x1])
                            + struct.pack(">I", stream_id)
                            + response
                        )
                        body = b""
                elif ftype == 6 and not flags & 0x1:  # PING -> ACK
                    conn.sendall(
                        len(payload).to_bytes(3, "big")
                        + bytes([6, 1])
                        + struct.pack(">I", 0)
                        + payload
                    )
        except (OSError, AssertionError):
            pass
        finally:
            conn.close()


def udp_loopback_ok():
    """Sandbox blocks UDP with EPERM; VPS runs the real checks."""
    try:
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        a.bind(("127.0.0.1", 0))
        a.settimeout(2)
        a.sendto(b"x", a.getsockname())
        a.recvfrom(10)
        a.close()
        return True
    except OSError:
        return False


def dns_checks(echo_port):
    # UDP DNS query + cache (second dial reuses the cache).
    if not udp_loopback_ok():
        print("SKIP dns udp checks (UDP loopback blocked)")
    else:
        dns_udp_checks(echo_port)
    dns_doh_checks(echo_port)


def dns_udp_checks(echo_port):
    fake = FakeUdpDns()
    fake.start()
    for client_bin, server_bin, label in [(RS, GO, "rs->go"), (GO, RS, "go->rs")]:
        before = len(fake.queries)
        stream = tls_client_stream(
            "chrome", ech_list=f"{INNER}+udp://127.0.0.1:{fake.port}"
        )
        ok = traffic(client_bin, server_bin, stream, server_config(free_port()), echo_port)
        check(f"dns udp ech {label}", ok)
        first_queries = len(fake.queries) - before
        # A fresh client process has an empty cache; cache reuse
        # is proven inside one process by a second connection in
        # the h2c check below. Here just require >= 1 query.
        check(f"dns udp queried {label}", first_queries >= 1, str(first_queries))


def dns_doh_checks(echo_port):
    # h2c DoH query.
    doh = FakeH2cDoh()
    for client_bin, server_bin, label in [(RS, GO, "rs->go"), (GO, RS, "go->rs")]:
        before = len(doh.queries)
        stream = tls_client_stream(
            "chrome", ech_list=f"{INNER}+h2c://127.0.0.1:{doh.port}/dns-query"
        )
        ok = traffic(client_bin, server_bin, stream, server_config(free_port()), echo_port)
        check(f"dns h2c doh ech {label}", ok)
        check(
            f"dns h2c queried {label}",
            len(doh.queries) - before >= 1,
            str(len(doh.queries) - before),
        )
    # Cache: one client process, two connections, one DNS query.
    socks_port, server_port = free_port(), free_port()
    stream = tls_client_stream(
        "chrome", ech_list=f"{INNER}+h2c://127.0.0.1:{doh.port}/dns-query"
    )
    server = run_binary(GO, server_config(server_port))
    client = run_binary(RS, client_config(socks_port, server_port, stream))
    try:
        wait_port(server_port)
        wait_port(socks_port)
        before = len(doh.queries)
        for _ in range(2):
            s = socks_connect(socks_port, "127.0.0.1", echo_port)
            s.settimeout(10)
            s.sendall(b"ping")
            assert s.recv(4) == b"ping"
            s.close()
        check("dns cache single query", len(doh.queries) - before == 1,
              str(len(doh.queries) - before))
    except (OSError, AssertionError) as err:
        check("dns cache single query", False, str(err))
    finally:
        stop(client)
        stop(server)


def reality_checks():
    stream = {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "serverName": INNER,
            "fingerprint": "chrome",
            "publicKey": "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0",
            "shortId": "0123456789abcdef",
            "echConfigList": ECH_LIST,
        },
    }
    for binary, label in [(GO, "go"), (RS, "rs")]:
        hello = normalize_ech(parse_hello(capture_timeout(binary, stream)))
        check(f"reality ech ignored sni {label}", hello["sni"] == INNER, hello["sni"])
        check(
            f"reality ech grease {label}",
            not (
                hello["ech"]["config_id"] == 0x42
                and hello["ech"]["payload_len"] == 144
            ),
            str(hello["ech"]),
        )


def main():
    echo_port, listener = echo_server()
    try:
        hello_checks()
        no_hello_checks()
        traffic_checks(echo_port)
        dns_checks(echo_port)
        reality_checks()
    finally:
        listener.close()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES: {FAILURES}")
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
