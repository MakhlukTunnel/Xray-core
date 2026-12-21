#!/usr/bin/env python3
"""Logger format probe: same config on Go and Rust, normalized diff.

Runs a socks inbound + freedom outbound with loglevel debug and
dnsLog on, drives echo traffic (IP and domain), a refused target
and a non-socks greeting, then prints both logs with timestamps,
ports, session ids and temp paths normalized so the remaining
diff is format/content only.

Env: XRAY_GO_BIN, XRAY_RS_BIN. TZ is inherited by both.
"""

import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def echo_server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def relay(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=relay, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener, listener.getsockname()[1]


def socks(port, host_bytes, target_port, payload=b"hello-logger"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00" + host_bytes + target_port.to_bytes(2, "big"))
        reply = s.recv(10)
        if len(reply) == 10 and reply[1] == 0:
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += chunk
            return got
        return reply


def normalize(text, tmp):
    text = text.replace(tmp, "/TMP")
    text = re.sub(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+", "TS", text)
    text = re.sub(r"(\[(?:Debug|Info|Warning|Error)\]) \[\d+\]", r"\1 [SESSION]", text)
    text = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", text)
    text = re.sub(r"127\.0\.\*\.\*:\d+", "127.0.*.*:PORT", text)
    text = re.sub(r"localhost:\d+", "localhost:PORT", text)
    text = re.sub(r"on 127\.0\.0\.1:PORT", "on 127.0.0.1:PORT", text)
    return text


def run(name, binary, tmp, echo_port, extra_log=None, traffic=True):
    socks_port = free_port()
    log = {"loglevel": "debug", "dnsLog": True}
    if extra_log:
        log.update(extra_log)
    cfg = {
        "log": log,
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path = os.path.join(tmp, f"{name}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", socks_port), timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        if traffic:
            socks(socks_port, b"\x01\x7f\x00\x00\x01", echo_port)
            socks(socks_port, b"\x03\x09localhost", echo_port)
            try:
                socks(socks_port, b"\x01\x7f\x00\x00\x01", free_port())
            except OSError:
                pass
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                time.sleep(0.3)
            time.sleep(0.5)
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    print(f"===== {name} =====")
    print(normalize(out, tmp))


def run_http_router(name, binary, tmp, echo_port):
    """HTTP inbound (CONNECT + plain) and a routing-rule detour."""
    http_port = free_port()
    socks_port = free_port()
    cfg = {
        "log": {"loglevel": "debug", "dnsLog": True},
        "inbounds": [
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port,
             "protocol": "http", "settings": {"allowTransparent": True}},
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
             "protocol": "socks", "settings": {"udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http"]}},
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [
            {"type": "field", "domain": ["localhost"],
             "outboundTag": "direct", "ruleTag": "local-rule"},
        ]},
    }
    path = os.path.join(tmp, f"{name}-http.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for port in (http_port, socks_port):
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
        # CONNECT to echo
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            s.recv(4096)
            s.sendall(b"hello-logger")
            s.recv(4096)
        # plain absolute-URI GET to echo (echo replies with the request)
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(f"GET http://127.0.0.1:{echo_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nConnection: close\r\n\r\n".encode())
            try:
                s.recv(4096)
            except OSError:
                pass
        # socks to localhost: routing rule detour + sniffing
        socks(socks_port, b"\x03\x09localhost", echo_port,
              payload=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        time.sleep(0.5)
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    print(f"===== {name}-http-router =====")
    print(normalize(out, tmp))


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    listener, echo_port = echo_server()
    with tempfile.TemporaryDirectory() as tmp:
        run("go", go_bin, tmp, echo_port)
        run("rust", rs_bin, tmp, echo_port)
        # access/error to files + maskAddress + level none cases
        for name, binary in (("go", go_bin), ("rust", rs_bin)):
            access = os.path.join(tmp, f"{name}-access.log")
            error = os.path.join(tmp, f"{name}-error.log")
            run(f"{name}-files", binary, tmp, echo_port, extra_log={
                "access": access, "error": error, "loglevel": "info",
                "maskAddress": "half",
            })
            for label, path in (("access", access), ("error", error)):
                print(f"----- {name} {label} file -----")
                if os.path.exists(path):
                    print(normalize(open(path).read(), tmp))
                    print("mode", oct(os.stat(path).st_mode & 0o777))
                else:
                    print("(missing)")
        run_http_router("go", go_bin, tmp, echo_port)
        run_http_router("rust", rs_bin, tmp, echo_port)
    listener.close()


if __name__ == "__main__":
    main()
