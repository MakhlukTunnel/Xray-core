#!/usr/bin/env python3
"""Plain-HTTP inbound parity probe: Go Xray vs xray-rs byte-for-byte.

For each scenario a scripted origin returns fixed response bytes;
the same client request goes through each proxy and the client
bytes, the request bytes the origin received, and the filtered
proxy/http + connection-ends log lines (normalized) must match.

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

SCENARIOS = [
    (
        "cl-sorted-extra-discarded",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Req: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-B: 2\r\nContent-Type: text/plain\r\n"
        b"Connection: keep-alive, Foo\r\nFoo: bar\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhelloEXTRA",
    ),
    (
        "chunked-trailer",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n"
        b"Content-Type: text/plain\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n"
        b"0\r\nX-Checksum: abc\r\nX-Undeclared: nope\r\n\r\n",
    ),
    (
        "close-delimited",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello world",
    ),
    (
        "204-cl",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhello",
    ),
    (
        "head-cl",
        "HEAD http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
    ),
    (
        "malformed-status",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"GARBAGE\r\n\r\n",
    ),
    (
        "malformed-header",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBadHeaderLine\r\n\r\n",
    ),
    (
        "bad-content-length",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
    ),
    (
        "unsupported-te",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
    ),
    (
        "empty-origin",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        b"",
    ),
    (
        "truncated-cl",
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
    ),
    (
        "post-normalized",
        "POST http://127.0.0.1:{port}/submit HTTP/1.1\r\nHost: wrong.example\r\n"
        "User-Agent: MyUA/1.0\r\nContent-Type: text/plain\r\n"
        "Connection: keep-alive, X-Foo\r\nX-Foo: drop\r\nContent-Length: 4\r\n"
        "X-Custom: v\r\n\r\nbody",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ),
]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Origin:
    """Scripted origin: records each request, replies per script."""

    def __init__(self, responses):
        self.responses = list(responses) if responses is not None else []
        self.requests = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        if responses is not None:
            self.thread = threading.Thread(target=self._serve, daemon=True)
            self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(5)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, body = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1].strip())
                while len(body) < length:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    body += chunk
                self.requests.append(head + b"\r\n\r\n" + body[:length])
                response = self.responses.pop(0) if self.responses else b""
                if response:
                    conn.sendall(response)
            except OSError:
                pass

    def close(self):
        self.listener.close()


def normalize_log(text):
    lines = []
    for line in text.splitlines():
        if "proxy/http" not in line and "connection ends" not in line:
            continue
        line = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ", "TS ", line)
        line = re.sub(r"(\[(?:Debug|Info|Warning|Error)\]) \[\d+\]", r"\1 [SESSION]", line)
        line = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", line)
        lines.append(line)
    return lines


def run_peer(binary, tmp, label):
    proxy_port = free_port()
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": proxy_port,
            "protocol": "http", "settings": {"allowTransparent": True},
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.0/8", "::1/128"]}]},
        }],
    }
    path = os.path.join(tmp, f"{label}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    results = {}
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        for name, template, response in SCENARIOS:
            origin = Origin([response])
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
                    s.settimeout(5)
                    s.sendall(template.format(port=origin.port).encode())
                    got = b""
                    while True:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        got += chunk
                time.sleep(0.1)
                request = origin.requests[0] if origin.requests else b""
                request = request.replace(
                    f"127.0.0.1:{origin.port}".encode(), b"127.0.0.1:PORT")
                results[name] = (got, request)
            finally:
                origin.close()

        # Keep-alive: second request on the same conn, other origin.
        origin_a = Origin([b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst"])
        origin_b = Origin([b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nsecond!"])
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(
                    f"GET http://127.0.0.1:{origin_a.port}/a HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_a.port}\r\n"
                    "Proxy-Connection: keep-alive\r\n\r\n".encode())
                first = b""
                while not first.endswith(b"first"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    first += chunk
                s.sendall(
                    f"GET http://127.0.0.1:{origin_b.port}/b HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_b.port}\r\n\r\n".encode())
                second = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    second += chunk
            results["keep-alive-reroute"] = (first + b"|" + second, b"")
        finally:
            origin_a.close()
            origin_b.close()

        # 503 then keep-alive second request (Go errWaitAnother).
        origin = Origin([b"GARBAGE\r\n\r\n", b"GARBAGE\r\n\r\n"])
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
                s.settimeout(5)
                request = (
                    f"GET http://127.0.0.1:{origin.port}/x HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin.port}\r\n"
                    "Proxy-Connection: keep-alive\r\n\r\n").encode()
                s.sendall(request)
                first = b""
                while not first.endswith(b"\r\n\r\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    first += chunk
                s.sendall(request)
                second = b""
                while not second.endswith(b"\r\n\r\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    second += chunk
            results["503-keep-alive"] = (first + b"|" + second, b"")
        finally:
            origin.close()

        # 100-continue: interim forwarded raw, then final.
        origin = Origin(None)
        try:
            def handle_100():
                conn, _ = origin.listener.accept()
                with conn:
                    conn.settimeout(5)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        data += conn.recv(65536)
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = conn.recv(65536)
                    origin.requests.append(data + body)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                        b"Connection: close, X-Internal\r\nX-Internal: secret\r\n\r\nhello")
            threading.Thread(target=handle_100, daemon=True).start()
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(
                    f"POST http://127.0.0.1:{origin.port}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin.port}\r\nContent-Length: 4\r\n"
                    "Expect: 100-continue\r\n\r\n".encode())
                interim = b""
                while not interim.endswith(b"\r\n\r\n"):
                    interim += s.recv(65536)
                s.sendall(b"data")
                final = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    final += chunk
            results["100-continue"] = (interim + b"|" + final, b"")
        finally:
            origin.close()
        time.sleep(0.5)
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    return results, normalize_log(out)


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    with tempfile.TemporaryDirectory() as tmp:
        go_results, go_log = run_peer(go_bin, tmp, "go")
        rs_results, rs_log = run_peer(rs_bin, tmp, "rust")
    failures = []
    for name in go_results:
        if go_results[name] != rs_results.get(name):
            failures.append(
                f"{name}:\n  go   client={go_results[name][0]!r} origin={go_results[name][1]!r}\n"
                f"  rust client={rs_results.get(name, (b'', b''))[0]!r} "
                f"origin={rs_results.get(name, (b'', b''))[1]!r}")
    if go_log != rs_log:
        failures.append("log lines differ:\n  go:\n    " + "\n    ".join(go_log)
                        + "\n  rust:\n    " + "\n    ".join(rs_log))
    if failures:
        raise SystemExit("plain-HTTP parity probe failed:\n" + "\n".join(failures))
    print(f"plain-HTTP parity: {len(go_results)} scenarios byte-identical "
          f"(client + origin request), {len(go_log)} log lines identical normalized")


if __name__ == "__main__":
    main()
