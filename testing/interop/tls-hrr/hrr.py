#!/usr/bin/env python3
"""HelloRetryRequest + curvePreferences interop probe (increment 232).

Go behaviour audited against the official binary and crypto/tls
source: tlsSettings.curvePreferences is a StringList parsed by
ParseCurveName (curvep256/curvep384/curvep521/x25519/
x25519mlkem768/secp256r1mlkem768/secp384r1mlkem1024,
case-insensitive; unsupported names are logged and dropped).
The configured order is ignored: selection uses Go's internal
preference order X25519MLKEM768 > SecP256r1MLKEM768 >
SecP384r1MLKEM1024 > CurveP384 > CurveP521 > X25519 >
CurveP256. The server prefers a post-quantum group first
(sending HelloRetryRequest to get its share), then a group the
client already shared, then preference order. On the client,
copyConfig drops CurvePreferences for uTLS fingerprints, so
only the native "unsafe" client is shaped by it (supported
groups in preference order, one share for the first group plus
the standalone ECDH component of a hybrid when configured).
realitySettings has no curvePreferences field. One Go bug is
recorded, not mimicked: the Go uTLS Chrome client cannot
complete ECH + HelloRetryRequest (go->go and go->rs fail, the
retry hello keeps the original outer key shares), while the
Rust Chrome client completes it against both servers; the
native unsafe ECH client works in both binaries.

Each scenario runs go->go, rs->rs, go->rs and rs->go through a
MITM that captures both ClientHellos and the ServerHello /
HelloRetryRequest key_share group, and echoes 17,000 bytes.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \\
    python3 testing/interop/tls-hrr/hrr.py
"""

import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "reality-mldsa65"))
import ech as E  # noqa: E402
from client_hello import (  # noqa: E402
    FAILURES,
    GO,
    RS,
    check,
    client_config,
    echo_server,
    free_port,
    parse_hello,
    run_binary,
    socks_connect,
    stop,
    wait_port,
)
from reality_mldsa65 import MLDSA65_VERIFY  # noqa: E402

COMBOS = [(GO, GO, "go->go"), (RS, RS, "rs->rs"), (GO, RS, "go->rs"), (RS, GO, "rs->go")]
HRR_MAGIC = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
MLKEM = 0x11EC
P256 = 0x0017
P384 = 0x0018
P521 = 0x0019
X25519 = 0x001D
SECP256_MLKEM = 0x11EB
SECP384_MLKEM = 0x11ED


class Mitm:
    """Forward to the real server, capturing plaintext records."""

    def __init__(self, server_port):
        self.server_port = server_port
        self.port = free_port()
        self.client_records = []
        self.server_records = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", self.port))
        self.listener.listen(8)
        self.alive = True
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self.alive:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            srv = socket.create_connection(("127.0.0.1", self.server_port))
        except OSError:
            conn.close()
            return

        def pump(src, dst, recs):
            buf = b""
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    buf += data
                    while len(buf) >= 5:
                        ln = struct.unpack(">H", buf[3:5])[0]
                        if len(buf) < 5 + ln:
                            break
                        rec, buf = buf[: 5 + ln], buf[5 + ln :]
                        recs.append(rec)
                    dst.sendall(data)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(
            target=pump, args=(srv, conn, self.server_records), daemon=True
        ).start()
        pump(conn, srv, self.client_records)

    def close(self):
        self.alive = False
        self.listener.close()


def u16s(raw, skip):
    return [
        struct.unpack(">H", raw[i : i + 2])[0] for i in range(skip, len(raw) - 1, 2)
    ]


def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def hello_groups_shares(raw):
    hello = parse_hello(raw)
    groups, shares = [], []
    for etype, body in hello["exts"]:
        if etype == 0x000A:
            groups = [g for g in u16s(body, 2) if not is_grease(g)]
        elif etype == 0x0033:
            pos = 2
            while pos + 4 <= len(body):
                group, ln = struct.unpack(">HH", body[pos : pos + 4])
                if not is_grease(group):
                    shares.append((group, ln))
                pos += 4 + ln
    return groups, shares


def server_hellos(records):
    """[(is_hrr, key_share_group, share_len)] for plaintext SH/HRR."""
    out = []
    for rec in records:
        if rec[0] != 0x16 or len(rec) < 10 or rec[5] != 0x02:
            continue
        hs_len = int.from_bytes(rec[6:9], "big")
        body = rec[9 : 9 + hs_len]
        if len(body) < 38:
            continue
        is_hrr = body[2:34] == HRR_MAGIC
        pos = 34
        pos += 1 + body[pos]  # session id
        pos += 2 + 1  # cipher + compression
        if pos + 2 > len(body):
            continue
        ext_len = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(body))
        group, share_len = None, None
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", body[pos : pos + 4])
            ext = body[pos + 4 : pos + 4 + elen]
            if etype == 0x0033 and len(ext) >= 2:
                group = struct.unpack(">H", ext[:2])[0]
                share_len = struct.unpack(">H", ext[2:4])[0] if len(ext) >= 4 else 0
            pos += 4 + elen
        out.append((is_hrr, group, share_len))
    return out


def scenario(client_bin, server_bin, echo_port, fp, client_prefs, server_prefs, use_ech):
    server_port = free_port()
    srv_tls = {}
    if server_prefs is not None:
        srv_tls["curvePreferences"] = server_prefs
    server = run_binary(
        server_bin,
        E.server_config(
            server_port, ech_keys=E.ECH_KEYS if use_ech else None, **srv_tls
        ),
    )
    mitm = Mitm(server_port)
    extra = {}
    if client_prefs is not None:
        extra["curvePreferences"] = client_prefs
    stream = E.tls_client_stream(
        fingerprint=fp, ech_list=E.ECH_LIST if use_ech else None, **extra
    )
    socks_port = free_port()
    client = run_binary(client_bin, client_config(socks_port, mitm.port, stream))
    echo_ok = False
    try:
        wait_port(socks_port)
        wait_port(server_port)
        try:
            s = socks_connect(socks_port, "127.0.0.1", echo_port)
            payload = b"A" * 17000
            s.sendall(payload)
            got = b""
            s.settimeout(10)
            while len(got) < len(payload):
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += chunk
            echo_ok = got == payload
            s.close()
        except (OSError, AssertionError):
            echo_ok = False
        time.sleep(0.3)
    finally:
        stop(client)
        stop(server)
        mitm.close()
    hellos = []
    for raw in mitm.client_records:
        if raw[0] == 0x16 and len(raw) > 5 and raw[5] == 0x01:
            try:
                hellos.append(hello_groups_shares(raw))
            except (AssertionError, struct.error, IndexError):
                pass
    return echo_ok, hellos, server_hellos(mitm.server_records)


def run_case(echo_port, label, fp, client_prefs, server_prefs, use_ech, expect):
    for client_bin, server_bin, combo in COMBOS:
        echo_ok, hellos, shs = scenario(
            client_bin, server_bin, echo_port, fp, client_prefs, server_prefs, use_ech
        )
        name = f"{label} {combo}"
        if expect.get("go_client_fail") and combo.startswith("go->"):
            # Go uTLS Chrome ECH + HRR bug (see module docstring):
            # HRR is sent, echo never completes.
            check(
                name,
                not echo_ok and [g for is_hrr, g, _ in shs if is_hrr],
                f"echo={echo_ok} hellos={hellos} shs={shs}",
            )
            continue
        if expect.get("fail"):
            check(name, not echo_ok, f"echo={echo_ok} hellos={hellos} shs={shs}")
            continue
        ok = echo_ok and len(hellos) >= 1 and len(shs) >= 1
        if ok:
            hrrs = [g for is_hrr, g, _ in shs if is_hrr]
            selected = [g for is_hrr, g, _ in shs if not is_hrr]
            ok = hrrs == expect.get("hrr", []) and selected == [expect["selected"]]
            if "groups1" in expect:
                ok = ok and hellos[0][0] == expect["groups1"]
            if "shares1" in expect:
                ok = ok and hellos[0][1] == expect["shares1"]
            if "shares2" in expect:
                ok = ok and len(hellos) >= 2 and hellos[1][1] == expect["shares2"]
            if "share_len" in expect:
                ok = ok and shs[-1][2] == expect["share_len"]
        check(name, ok, f"echo={echo_ok} hellos={hellos} shs={shs}")


# REALITY material (same test keys as reality-verify probe).
REALITY_PRIVATE = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
REALITY_PUBLIC = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
REALITY_SHORT = "0123456789abcdef"
REALITY_SEED = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
REALITY_NAME = "example.com"
REALITY_PASSWORD = "reality-password"


def reality_dest(tmp):
    cert = os.path.join(tmp, "dest-cert.pem")
    key = os.path.join(tmp, "dest-key.pem")
    # Many SANs make the dest Certificate record longer than
    # the ML-DSA-65 temp certificate, so REALITY flight
    # mimicry padding stays non-negative (same trick as the
    # reality-verify probe).
    san = ",".join(f"DNS:host{i:03d}.example.com" for i in range(220))
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1",
            "-subj", f"/CN={REALITY_NAME}",
            "-addext", f"subjectAltName={san}",
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["h2", "http/1.1"])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def handle(conn):
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                while tls.recv(65536):
                    pass
        except (ssl.SSLError, OSError):
            pass

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener, listener.getsockname()[1]


def reality_case(echo_port, dest_port):
    for client_bin, server_bin, combo in COMBOS:
        server_port = free_port()
        server = run_binary(
            server_bin,
            {
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {
                        "tag": "in",
                        "listen": "127.0.0.1",
                        "port": server_port,
                        "protocol": "trojan",
                        "settings": {"clients": [{"password": REALITY_PASSWORD}]},
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "dest": f"127.0.0.1:{dest_port}",
                                "serverNames": [REALITY_NAME],
                                "privateKey": REALITY_PRIVATE,
                                "shortIds": [REALITY_SHORT],
                                "mldsa65Seed": REALITY_SEED,
                            },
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
            },
        )
        mitm = Mitm(server_port)
        socks_port = free_port()
        client = run_binary(
            client_bin,
            {
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {
                        "tag": "socks-in",
                        "listen": "127.0.0.1",
                        "port": socks_port,
                        "protocol": "socks",
                        "settings": {"udp": False},
                    }
                ],
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "trojan",
                        "settings": {
                            "servers": [
                                {
                                    "address": "127.0.0.1",
                                    "port": mitm.port,
                                    "password": REALITY_PASSWORD,
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": REALITY_NAME,
                                "fingerprint": "chrome",
                                "publicKey": REALITY_PUBLIC,
                                "shortId": REALITY_SHORT,
                                "spiderX": "/",
                                "mldsa65Verify": MLDSA65_VERIFY,
                            },
                        },
                    }
                ],
            },
        )
        echo_ok = False
        try:
            wait_port(socks_port)
            wait_port(server_port)
            try:
                s = socks_connect(socks_port, "127.0.0.1", echo_port)
                payload = b"B" * 17000
                s.sendall(payload)
                got = b""
                s.settimeout(10)
                while len(got) < len(payload):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                echo_ok = got == payload
                s.close()
            except (OSError, AssertionError):
                echo_ok = False
            time.sleep(0.3)
        finally:
            stop(client)
            stop(server)
            mitm.close()
        shs = server_hellos(mitm.server_records)
        selected = [g for is_hrr, g, _ in shs if not is_hrr]
        hrrs = [g for is_hrr, g, _ in shs if is_hrr]
        # Chrome shares MLKEM+X25519; the REALITY server must
        # not need a retry for either binary.
        check(
            f"reality chrome mldsa {combo}",
            echo_ok and hrrs == [] and selected in ([MLKEM], [X25519]),
            f"echo={echo_ok} shs={shs}",
        )


def main():
    echo_port, _listener = echo_server()
    # Server curvePreferences forces HRR for a chrome client
    # (shares MLKEM+X25519, groups include p256/p384).
    run_case(
        echo_port, "srv p256 chrome", "chrome", None, ["curvep256"], False,
        {"hrr": [P256], "selected": P256, "shares2": [(P256, 65)]},
    )
    run_case(
        echo_port, "srv p384 chrome", "chrome", None, ["curvep384"], False,
        {"hrr": [P384], "selected": P384, "shares2": [(P384, 97)]},
    )
    # Unsafe client groups include p521 and both secp hybrids.
    run_case(
        echo_port, "srv p521 unsafe", "unsafe", None, ["curvep521"], False,
        {"hrr": [P521], "selected": P521, "shares2": [(P521, 133)]},
    )
    run_case(
        echo_port, "srv secp256mlkem unsafe", "unsafe", None,
        ["secp256r1mlkem768"], False,
        {
            "hrr": [SECP256_MLKEM],
            "selected": SECP256_MLKEM,
            "shares2": [(SECP256_MLKEM, 65 + 1184)],
            "share_len": 65 + 1088,
        },
    )
    run_case(
        echo_port, "srv secp384mlkem unsafe", "unsafe", None,
        ["secp384r1mlkem1024"], False,
        {
            "hrr": [SECP384_MLKEM],
            "selected": SECP384_MLKEM,
            "shares2": [(SECP384_MLKEM, 97 + 1568)],
            "share_len": 97 + 1568,
        },
    )
    # Default server: PQ share selected, no retry.
    run_case(
        echo_port, "srv default chrome", "chrome", None, None, False,
        {"selected": MLKEM},
    )
    run_case(
        echo_port, "srv default unsafe", "unsafe", None, None, False,
        {"selected": MLKEM},
    )
    # Server preference list order is ignored; a shared
    # classical group beats an unshared preferred one.
    run_case(
        echo_port, "srv p256+x25519 chrome", "chrome", None,
        ["curvep256", "x25519"], False, {"selected": X25519},
    )
    # Unsupported names are dropped, not an error.
    run_case(
        echo_port, "srv bogus+p256 chrome", "chrome", None,
        ["bogus", "curvep256"], False,
        {"hrr": [P256], "selected": P256},
    )
    run_case(
        echo_port, "srv bogus-only chrome", "chrome", None, ["bogus"], False,
        {"selected": MLKEM},
    )
    # No mutual group: chrome offers no p521.
    run_case(
        echo_port, "srv p521 chrome nomutual", "chrome", None, ["curvep521"],
        False, {"fail": True},
    )
    # Client curvePreferences: only unsafe is shaped.
    run_case(
        echo_port, "cli unsafe p256", "unsafe", ["curvep256"], None, False,
        {
            "selected": P256,
            "groups1": [P256],
            "shares1": [(P256, 65)],
        },
    )
    run_case(
        echo_port, "cli unsafe p256+secp256mlkem", "unsafe",
        ["curvep256", "secp256r1mlkem768"], None, False,
        {
            "selected": SECP256_MLKEM,
            "groups1": [SECP256_MLKEM, P256],
            "shares1": [(SECP256_MLKEM, 65 + 1184), (P256, 65)],
        },
    )
    run_case(
        echo_port, "cli chrome p256 ignored", "chrome", ["curvep256"], None,
        False, {"selected": MLKEM},
    )
    run_case(
        echo_port, "cli hellogolang p256 ignored", "hellogolang",
        ["curvep256"], None, False, {"selected": MLKEM},
    )
    # ECH + HRR: inner hello groups drive the retry, ECH
    # confirmation is carried in the HRR random.
    run_case(
        echo_port, "ech srv p256 chrome", "chrome", None, ["curvep256"], True,
        {"hrr": [P256], "selected": P256, "go_client_fail": True},
    )
    run_case(
        echo_port, "ech srv p256 unsafe", "unsafe", None, ["curvep256"], True,
        {"hrr": [P256], "selected": P256},
    )
    run_case(
        echo_port, "ech cli unsafe p256", "unsafe", ["curvep256"], None, True,
        {"selected": P256},
    )
    # REALITY with mldsa65Verify, dest flight lens active.
    with tempfile.TemporaryDirectory() as tmp:
        dest_listener, dest_port = reality_dest(tmp)
        try:
            reality_case(echo_port, dest_port)
        finally:
            dest_listener.close()
    if FAILURES:
        print(f"FAILURES: {len(FAILURES)}: {FAILURES}")
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
