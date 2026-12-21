#!/usr/bin/env python3
"""REALITY spider crawl + dest unix/@abstract interop probe (216).

Spider: a REALITY client dials a plain TLS dest whose real
certificate is x509-valid for the serverName (test CA via
SSL_CERT_FILE, which Go crypto/x509 and the Rust system-root
loader both honor). Both binaries must spider-crawl the dest
over HTTP/2 on that connection: first GET spiderX, then
concurrency x times GETs following href paths, padding cookie,
Referer chaining; then refuse the connection. With an
untrusted dest certificate there must be no crawl and the
handshake must fail x509 verification instead.

Dest: a REALITY server mirrors unauthenticated TLS clients to
dest over a unix filesystem socket, an @abstract socket, an
@@abstract (NUL-padded) socket, and a numeric/target dest;
xver=1 prepends a PROXY protocol header to a TCP dest.

Env: XRAY_GO_BIN, XRAY_RS_BIN. Needs the `h2` python package
(toolchain env PYTHONPATH).
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived

PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"
BODY = (b'<html><a href="/alpha">a</a>'
        b'<a href="https://example.com/beta">b</a>'
        b'<a href="/style.css">c</a></html>')


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_certs(tmp):
    def sh(*args):
        subprocess.run(args, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", f"{tmp}/ca-key.pem", "-out", f"{tmp}/ca.pem",
       "-days", "1", "-subj", "/CN=TestCA",
       "-addext", "basicConstraints=critical,CA:TRUE")
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes",
       "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/csr.pem",
       "-subj", f"/CN={SERVER_NAME}")
    with open(f"{tmp}/ext.cnf", "w") as f:
        f.write(f"subjectAltName=DNS:{SERVER_NAME}\n")
    sh("openssl", "x509", "-req", "-in", f"{tmp}/csr.pem",
       "-CA", f"{tmp}/ca.pem", "-CAkey", f"{tmp}/ca-key.pem",
       "-CAcreateserial", "-out", f"{tmp}/cert.pem", "-days", "1",
       "-extfile", f"{tmp}/ext.cnf")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", f"{tmp}/self-key.pem", "-out", f"{tmp}/self-cert.pem",
       "-days", "1", "-subj", f"/CN={SERVER_NAME}",
       "-addext", f"subjectAltName=DNS:{SERVER_NAME}")


class H2Dest:
    """TLS dest recording HTTP/2 requests per connection."""

    def __init__(self, tmp, cert="cert.pem", key="key.pem"):
        self.connections = []
        self.lock = threading.Lock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{tmp}/{cert}", f"{tmp}/{key}")
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.ctx = ctx
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, raw):
        requests = []
        with self.lock:
            self.connections.append(requests)
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as tls:
                conn = H2Connection(
                    config=H2Configuration(client_side=False))
                conn.initiate_connection()
                tls.sendall(conn.data_to_send())
                while True:
                    data = tls.recv(65536)
                    if not data:
                        return
                    for event in conn.receive_data(data):
                        if isinstance(event, RequestReceived):
                            headers = {k.decode(): v.decode()
                                       for k, v in event.headers}
                            with self.lock:
                                requests.append(headers)
                            conn.send_headers(event.stream_id, [
                                (b":status", b"200"),
                                (b"content-type", b"text/html"),
                                (b"content-length",
                                 str(len(BODY)).encode()),
                            ])
                            conn.send_data(event.stream_id, BODY,
                                           end_stream=True)
                    out = conn.data_to_send()
                    if out:
                        tls.sendall(out)
        except (ssl.SSLError, OSError):
            pass

    def first_connection_requests(self):
        with self.lock:
            for requests in self.connections:
                if requests:
                    return list(requests)
            return []

    def total_requests(self):
        with self.lock:
            return sum(len(r) for r in self.connections)

    def close(self):
        self.listener.close()


def run_client(binary, tmp, dest_port, spider_x, ca_file):
    socks_port = free_port()
    config = {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{
                "address": "127.0.0.1", "port": dest_port,
                "password": "pw"}]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "show": True, "serverName": SERVER_NAME,
                    "fingerprint": "chrome", "publicKey": PUBLIC_KEY,
                    "shortId": SHORT_ID, "spiderX": spider_x,
                },
            },
        }],
    }
    path = f"{tmp}/client-{socks_port}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    env = dict(os.environ)
    if ca_file:
        env["SSL_CERT_FILE"] = ca_file
        env.pop("SSL_CERT_DIR", None)
    proc = subprocess.Popen([binary, "run", "-c", path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"client exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", socks_port),
                                          timeout=1):
                break
        except OSError:
            time.sleep(0.1)
    # Trigger the outbound dial.
    sock = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    sock.settimeout(10)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2) == b"\x05\x00"
    sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + (80).to_bytes(2, "big"))
    sock.recv(10)
    sock.sendall(b"hello")
    return proc, sock


def stop(proc, sock=None):
    if sock is not None:
        sock.close()
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    return out


def spider_scenario(binary, label, tmp):
    dest = H2Dest(tmp)
    proc, sock = run_client(
        binary, tmp, dest.port, "/start?p=5&c=2&t=2&i=10&r=800",
        f"{tmp}/ca.pem")
    deadline = time.time() + 10
    requests = []
    while time.time() < deadline:
        requests = dest.first_connection_requests()
        if len(requests) >= 5:
            break
        time.sleep(0.1)
    time.sleep(0.3)
    requests = dest.first_connection_requests()
    log = stop(proc, sock)
    dest.close()
    assert len(requests) == 5, \
        f"{label} spider: expected 5 requests on first conn, got {len(requests)}: {requests}\n{log}"
    assert requests[0][":path"] == "/start", requests[0]
    assert requests[0][":method"] == "GET"
    assert requests[0][":authority"] == SERVER_NAME
    assert requests[0].get("cookie") == "padding=00000", requests[0]
    assert "Mozilla" in requests[0].get("user-agent", ""), requests[0]
    for request in requests:
        assert request[":path"] in ("/start", "/alpha", "/beta"), request
        assert "padding=00000" in request.get("cookie", ""), request
    assert any("referer" in r for r in requests[1:]), requests
    assert "received real certificate" in log, log
    print(f"PASS spider {label}: 5 requests "
          f"{[r[':path'] for r in requests]}")


def untrusted_scenario(binary, label, tmp):
    dest = H2Dest(tmp, cert="self-cert.pem", key="self-key.pem")
    proc, sock = run_client(binary, tmp, dest.port, "/start?r=0",
                            f"{tmp}/ca.pem")
    time.sleep(2.5)
    total = dest.total_requests()
    log = stop(proc, sock)
    dest.close()
    assert total == 0, f"{label} untrusted: spider crawled {total} requests"
    assert "x509: certificate signed by unknown authority" in log, log
    print(f"PASS untrusted {label}: no crawl, x509 handshake failure")


class TlsDestListener:
    """TLS dest on an arbitrary listener socket; replies hello."""

    def __init__(self, tmp, listener):
        self.listener = listener
        self.received = []
        self.lock = threading.Lock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{tmp}/cert.pem", f"{tmp}/key.pem")
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.ctx = ctx
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, raw):
        try:
            raw.settimeout(3)
            peek = raw.recv(4096, socket.MSG_PEEK)
            with self.lock:
                self.received.append(peek)
            if peek.startswith(b"PROXY"):
                # Consume the PROXY header line byte-wise so the
                # ClientHello behind it is not over-read, then TLS.
                data = b""
                while not data.endswith(b"\r\n"):
                    chunk = raw.recv(1)
                    if not chunk:
                        return
                    data += chunk
                print(f"  dest PROXY header: {data[:-2]!r}")
            with self.ctx.wrap_socket(raw, server_side=True) as tls:
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                            b"\r\nhello")
                time.sleep(0.3)
        except (ssl.SSLError, OSError):
            pass

    def close(self):
        self.listener.close()


def dest_scenario(binary, label, tmp, mode):
    settings = {
        "show": True, "serverNames": [SERVER_NAME],
        "privateKey": PRIVATE_KEY, "shortIds": [SHORT_ID],
    }
    if mode == "unix":
        path = f"{tmp}/dest-{label}.sock"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        settings["dest"] = path
    elif mode == "abstract":
        name = f"xray216-{label}-{os.getpid()}"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind("\0" + name)
        settings["dest"] = "@" + name
    elif mode == "abstract2":
        name = f"xray216pad-{label}-{os.getpid()}"
        # Go @@name: abstract name is "name" NUL-padded to 107.
        padded = name.encode().ljust(107, b"\0")
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(b"\0" + padded)
        settings["dest"] = "@@" + name
    elif mode == "target":
        path = f"{tmp}/target-{label}.sock"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        settings["target"] = path
    elif mode == "numeric":
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        settings["dest"] = listener.getsockname()[1]
    elif mode == "xver1":
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        settings["dest"] = f"127.0.0.1:{listener.getsockname()[1]}"
        settings["xver"] = 1
    else:
        raise ValueError(mode)
    listener.listen(16)
    dest = TlsDestListener(tmp, listener)
    port = free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": "pw"}]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": settings,
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path = f"{tmp}/server-{label}-{mode}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen([binary, "run", "-c", path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1.0)
    assert proc.poll() is None, f"{label} {mode} server exited early"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    got = b""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=SERVER_NAME) as tls:
                tls.settimeout(5)
                tls.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                while b"hello" not in got:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    got += chunk
    except (ssl.SSLError, OSError) as error:
        raise AssertionError(f"{label} dest {mode}: client error {error!r}")
    log = stop(proc)
    dest.close()
    assert b"hello" in got, f"{label} dest {mode}: got {got!r}\n{log}"
    if mode == "xver1":
        assert any(r.startswith(b"PROXY TCP4 127.0.0.1 127.0.0.1")
                   for r in dest.received), dest.received
    print(f"PASS dest {label} {mode}: mirrored TLS hello")


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    with tempfile.TemporaryDirectory() as tmp:
        make_certs(tmp)
        for binary, label in [(go_bin, "go"), (rs_bin, "rust")]:
            spider_scenario(binary, label, tmp)
            untrusted_scenario(binary, label, tmp)
            for mode in ["unix", "abstract", "abstract2", "target",
                         "numeric", "xver1"]:
                dest_scenario(binary, label, tmp, mode)
    print("ALL PASS")


if __name__ == "__main__":
    main()
