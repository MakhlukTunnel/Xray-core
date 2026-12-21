#!/usr/bin/env python3
"""TLS/REALITY Chrome fingerprint interop probe (increment 217).

Captures the ClientHello of both binaries (official Go and
xray-rs) for TLS chrome, TLS empty fingerprint, REALITY chrome,
and websocket TLS chrome; compares the normalized structure
(GREASE values and extension order are randomized by uTLS and by
the Rust profile, so they are normalized away); compares the
websocket browser headers; and proves TLS + REALITY traffic in
both directions against a local echo server.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
    python3 testing/interop/tls-fingerprint/client_hello.py
"""

import hashlib
import json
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
GO = os.environ.get("XRAY_GO_BIN", "/tmp/xray-go")
RS = os.environ.get("XRAY_RS_BIN", os.path.join(ROOT, "target/debug/xray"))
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" {detail}" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_binary(binary, config):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc._cfg_path = path
    return proc


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    os.unlink(proc._cfg_path)


def wait_port(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def client_config(socks_port, dest_port, stream):
    return {
        "log": {"loglevel": "none"},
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
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": dest_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
    }


def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    ip = socket.inet_aton(host)
    s.sendall(b"\x05\x01\x00\x01" + ip + struct.pack(">H", port))
    resp = s.recv(10)
    assert resp[1] == 0, resp
    return s


def capture(binary, stream):
    """Dial through the binary at a capture listener; return raw bytes."""
    cap_port = free_port()
    socks_port = free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", cap_port))
    listener.listen(1)
    listener.settimeout(15)
    proc = run_binary(binary, client_config(socks_port, cap_port, stream))
    try:
        assert wait_port(socks_port), "socks inbound did not start"
        trigger = threading.Thread(
            target=lambda: _trigger(socks_port), daemon=True
        )
        trigger.start()
        conn, _ = listener.accept()
        conn.settimeout(5)
        data = b""
        try:
            while len(data) < 65536:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 5 and data[0] == 0x16:
                    record_len = struct.unpack(">H", data[3:5])[0]
                    if len(data) >= 5 + record_len:
                        break
                if b"\r\n\r\n" in data:
                    break
        except socket.timeout:
            pass
        conn.close()
        return data
    finally:
        listener.close()
        stop(proc)


def _trigger(socks_port):
    try:
        s = socks_connect(socks_port, "127.0.0.1", 9)
        s.sendall(b"hello")
        time.sleep(2)
        s.close()
    except OSError:
        pass


def parse_hello(data):
    assert data[0] == 0x16, data[:16]
    record_len = struct.unpack(">H", data[3:5])[0]
    body = data[5 : 5 + record_len]
    assert body[0] == 0x01
    hs_len = int.from_bytes(body[1:4], "big")
    ch = body[4 : 4 + hs_len]
    legacy = struct.unpack(">H", ch[0:2])[0]
    pos = 2 + 32
    sid_len = ch[pos]
    pos += 1 + sid_len
    cipher_len = struct.unpack(">H", ch[pos : pos + 2])[0]
    pos += 2
    ciphers = [
        struct.unpack(">H", ch[pos + i : pos + i + 2])[0]
        for i in range(0, cipher_len, 2)
    ]
    pos += cipher_len
    comp_len = ch[pos]
    pos += 1 + comp_len
    ext_len = struct.unpack(">H", ch[pos : pos + 2])[0]
    pos += 2
    exts = []
    end = pos + ext_len
    while pos < end:
        etype, elen = struct.unpack(">HH", ch[pos : pos + 4])
        exts.append((etype, ch[pos + 4 : pos + 4 + elen]))
        pos += 4 + elen
    return {
        "record_len": record_len,
        "legacy": legacy,
        "sid_len": sid_len,
        "ciphers": ciphers,
        "exts": exts,
    }


def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def norm_values(values):
    return ["G" if is_grease(v) else v for v in values]


def u16s(raw, skip):
    return [
        struct.unpack(">H", raw[i : i + 2])[0]
        for i in range(skip, len(raw) - 1, 2)
    ]


def normalize(hello):
    ext = {}
    order = []
    for etype, value in hello["exts"]:
        key = "G" if is_grease(etype) else etype
        order.append(key)
        ext.setdefault(key, []).append(value)
    out = {
        "legacy": hello["legacy"],
        "sid_len": hello["sid_len"],
        "ciphers": norm_values(hello["ciphers"]),
        "ext_order_shape": [order[0], order[-1]],
        "ext_set": sorted(str(k) for k in ext),
        "grease_ext_bodies": sorted(len(v) for v in ext.get("G", [])),
    }
    out["groups"] = norm_values(u16s(ext[0x000A][0], 2))
    out["sigalgs"] = norm_values(u16s(ext[0x000D][0], 2))
    out["versions"] = norm_values(u16s(ext[0x002B][0], 1))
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
    for etype, name in [
        (0x0000, "sni"),
        (0x0005, "status_request"),
        (0x000B, "ec_point_formats"),
        (0x0012, "sct"),
        (0x0017, "ems"),
        (0x001B, "cert_compression"),
        (0x0023, "session_ticket"),
        (0x002D, "psk_modes"),
        (0x44CD, "alps"),
        (0xCA34, "trust_anchors"),
        (0xFF01, "renegotiation_info"),
    ]:
        out[name] = ext[etype][0].hex()
    ech = ext[0xFE0D][0]
    # outer(1) kdf(2) aead(2) config_id(1) enc_len(2)=32 enc payload_len(2)
    out["ech"] = {
        "type": ech[0],
        "kdf": struct.unpack(">H", ech[1:3])[0],
        "aead": struct.unpack(">H", ech[3:5])[0],
        "enc_len": struct.unpack(">H", ech[6:8])[0],
        "payload_len_mod32": (len(ech) - 42) % 32,
        "payload_len_range": 144 <= len(ech) - 42 <= 240,
    }
    # JA3 with GREASE removed and extension order sorted (uTLS and
    # the Rust profile both shuffle extension order per hello).
    ja3 = ",".join(
        [
            str(hello["legacy"]),
            "-".join(str(c) for c in hello["ciphers"] if not is_grease(c)),
            "-".join(
                str(e) for e in sorted(k for k in ext if k != "G")
            ),
            "-".join(
                str(g)
                for g in u16s(ext[0x000A][0], 2)
                if not is_grease(g)
            ),
            "-".join(str(b) for b in ext[0x000B][0][1:]),
        ]
    )
    out["ja3_sorted"] = ja3
    out["ja3_sorted_md5"] = hashlib.md5(ja3.encode()).hexdigest()
    return out


def tls_stream(fingerprint, network="tcp", alpn=None):
    settings = {"serverName": "example.com", "fingerprint": fingerprint}
    if alpn is not None:
        settings["alpn"] = alpn
    stream = {"network": network, "security": "tls", "tlsSettings": settings}
    if network == "ws":
        stream["wsSettings"] = {"path": "/ws"}
    return stream


def reality_stream():
    return {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "serverName": "example.com",
            "fingerprint": "chrome",
            "publicKey": "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0",
            "shortId": "0123456789abcdef",
        },
    }


def compare_hello(name, stream):
    go = normalize(parse_hello(capture(GO, stream)))
    rs = normalize(parse_hello(capture(RS, stream)))
    for key in go:
        check(f"{name} {key}", go[key] == rs[key], f"go={go[key]} rs={rs[key]}")
    print(f"  {name} ja3_sorted_md5={rs['ja3_sorted_md5']}")


def ws_headers(binary):
    stream = {"network": "ws", "wsSettings": {"path": "/ws"}}
    data = capture(binary, stream)
    headers = {}
    for line in data.decode("latin1").split("\r\n")[1:]:
        if ": " in line:
            key, value = line.split(": ", 1)
            headers[key.lower()] = value
    return headers


def echo_server():
    port = free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_echo, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return port, listener


def _echo(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    conn.close()


def matrix_pair(name):
    base = os.path.join(ROOT, "examples/config-matrix", name)
    with open(os.path.join(base, "client.json")) as f:
        client = json.load(f)
    with open(os.path.join(base, "server.json")) as f:
        server = json.load(f)
    return client, server


def interop(name, client, server, echo_port):
    socks_port = free_port()
    server_port = free_port()
    server["inbounds"][0]["listen"] = "127.0.0.1"
    server["inbounds"][0]["port"] = server_port
    client["inbounds"][0]["port"] = socks_port
    vnext = client["outbounds"][0]["settings"]["vnext"][0]
    vnext["address"] = "127.0.0.1"
    vnext["port"] = server_port
    return socks_port, server, client


def run_interop(name, client_bin, server_bin, client_cfg, server_cfg, echo_port):
    socks_port, server_cfg, client_cfg = interop(
        name, client_cfg, server_cfg, echo_port
    )
    server = run_binary(server_bin, server_cfg)
    client = run_binary(client_bin, client_cfg)
    try:
        ok = wait_port(server_cfg["inbounds"][0]["port"]) and wait_port(socks_port)
        payload = os.urandom(17000)
        try:
            ok = _interop_echo(ok, socks_port, echo_port, payload)
        except OSError:
            ok = False
        check(name, ok)
    finally:
        stop(client)
        stop(server)


def _interop_echo(ok, socks_port, echo_port, payload):
    if not ok:
        return False
    s = socks_connect(socks_port, "127.0.0.1", echo_port)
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


def hrr_check(binary):
    """TLS 1.3 server restricted to P-256 forces HelloRetryRequest;
    the retry hello must carry only the P-256 share (no GREASE
    key share, which servers reject) and complete the handshake."""
    _, server_cfg = matrix_pair("vless-tcp-tls")
    cert = server_cfg["inbounds"][0]["streamSettings"]["tlsSettings"][
        "certificates"
    ][0]
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write("\n".join(cert["certificate"]))
        cert_path = f.name
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write("\n".join(cert["key"]))
        key_path = f.name
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_ecdh_curve("prime256v1")
    ctx.set_alpn_protocols(["http/1.1"])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    tls_port = listener.getsockname()[1]
    negotiated = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return

            def handle(conn):
                try:
                    tls = ctx.wrap_socket(conn, server_side=True)
                    negotiated.append(tls.version())
                    tls.recv(4096)
                except (ssl.SSLError, OSError):
                    pass

            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    hellos = []
    proxy = socket.socket()
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy.bind(("127.0.0.1", 0))
    proxy.listen(1)
    proxy_port = proxy.getsockname()[1]

    def pump(src, dst, record):
        buf = b""
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if record:
                    buf += data
                    while len(buf) >= 5:
                        length = struct.unpack(">H", buf[3:5])[0]
                        if len(buf) < 5 + length:
                            break
                        rec, buf = buf[: 5 + length], buf[5 + length :]
                        if rec[0] == 22 and rec[5] == 1:
                            hellos.append(normalize(parse_hello(rec)))
                dst.sendall(data)
        except OSError:
            pass

    def accept_proxy():
        conn, _ = proxy.accept()
        upstream = socket.create_connection(("127.0.0.1", tls_port))
        threading.Thread(
            target=pump, args=(upstream, conn, False), daemon=True
        ).start()
        pump(conn, upstream, True)

    threading.Thread(target=accept_proxy, daemon=True).start()
    socks_port = free_port()
    stream = tls_stream("chrome", alpn=["http/1.1"])
    stream["tlsSettings"]["pinnedPeerCertSha256"] = (
        "af722d7e9b34d07ea4c4426e37ae6797266834478b66819a1b2d342d494812b6"
    )
    proc = run_binary(binary, client_config(socks_port, proxy_port, stream))
    try:
        assert wait_port(socks_port)
        trigger = threading.Thread(
            target=lambda: _trigger(socks_port), daemon=True
        )
        trigger.start()
        deadline = time.time() + 10
        while time.time() < deadline and not negotiated:
            time.sleep(0.1)
    finally:
        stop(proc)
        listener.close()
        proxy.close()
        os.unlink(cert_path)
        os.unlink(key_path)
    return hellos, negotiated


def main():
    compare_hello("tls-chrome", tls_stream("chrome"))
    compare_hello("tls-empty", tls_stream(""))
    compare_hello("reality-chrome", reality_stream())
    compare_hello("ws-tls-chrome", tls_stream("chrome", network="ws"))

    for label, binary in [("go", GO), ("rs", RS)]:
        hellos, negotiated = hrr_check(binary)
        check(f"hrr {label} two hellos", len(hellos) == 2, f"hellos={len(hellos)}")
        if len(hellos) == 2:
            check(
                f"hrr {label} retry shares",
                hellos[1]["key_shares"] == [(23, 65)],
                f"shares={hellos[1]['key_shares']}",
            )
        check(f"hrr {label} negotiated", negotiated == ["TLSv1.3"],
              f"negotiated={negotiated}")

    go_h = ws_headers(GO)
    rs_h = ws_headers(RS)
    for key in ["user-agent", "sec-ch-ua"]:
        check(f"ws header {key}", go_h.get(key) == rs_h.get(key),
              f"go={go_h.get(key)} rs={rs_h.get(key)}")
    print(f"  ua={rs_h.get('user-agent')}")

    echo_port, listener = echo_server()
    # REALITY server mirrors the dest flight; give it a local TLS
    # dest (the matrix TLS server) instead of example.com:443.
    _, dest_cfg = matrix_pair("vless-tcp-tls")
    dest_port = free_port()
    dest_cfg["inbounds"][0]["listen"] = "127.0.0.1"
    dest_cfg["inbounds"][0]["port"] = dest_port
    dest = run_binary(GO, dest_cfg)
    try:
        wait_port(dest_port)
        for name in ["vless-tcp-tls", "vless-tcp-reality"]:
            client, server = matrix_pair(name)
            if name.endswith("reality"):
                server["inbounds"][0]["streamSettings"]["realitySettings"][
                    "dest"
                ] = f"127.0.0.1:{dest_port}"
            run_interop(f"{name} rs-client go-server", RS, GO,
                        json.loads(json.dumps(client)),
                        json.loads(json.dumps(server)), echo_port)
            run_interop(f"{name} go-client rs-server", GO, RS,
                        json.loads(json.dumps(client)),
                        json.loads(json.dumps(server)), echo_port)
    finally:
        stop(dest)
        listener.close()

    if FAILURES:
        print(f"FAILED: {len(FAILURES)} checks: {FAILURES}")
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
