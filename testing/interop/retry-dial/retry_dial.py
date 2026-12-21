#!/usr/bin/env python3
"""Retry dial parity probe (increment 225).

Both binaries (Go official vs Rust):
  trojan+REALITY real cert spiderX p=5 c=1 t=1: 5 dial attempts
    x 2 spider requests = 10 requests (was Rust 2 before 225)
  trojan/vless/vmess/shadowsocks + TLS to a counting listener
    that closes immediately: exactly 5 dial attempts, elapsed
    ~1.0s (5,100) / ~2.0s (5,200), error chain contains
    "failed to find an available destination" and
    "all retry attempts failed"
  trojan+TLS success on a later attempt: server starts 450ms
    after the client dial begins, echo still works
  vless inbound fallback to a dead dest: client connection
    closes after ~1.0s, log "failed to dial to <dest>"

KCP RetryableWriter Timed(5,100) is covered by the Rust unit
test send_packet_retries_timed_five (no wire-level failure can
be forced deterministically from outside).

Env: XRAY_GO_BIN, XRAY_RS_BIN. Needs the `h2` python package.
"""

import hashlib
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

PASSWORD = "retry-dial-probe-password"
PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
CHECKS = 0


def check(cond, label, detail=""):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(f"FAIL {label}: {detail}")
    print(f"PASS {label}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{name} port {port} never opened")


def start(binary, tmp, name, config, env_extra=None):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.Popen([binary, "run", "-c", path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)


def stop(proc):
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    return out


def socks_attempt(socks_port, target_port, payload=b"x" * 64, timeout=15):
    """(ok, elapsed) for one socks5 connect+echo attempt."""
    started = time.time()
    try:
        with socket.create_connection(("127.0.0.1", socks_port),
                                      timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"
                      + target_port.to_bytes(2, "big"))
            reply = s.recv(10)
            assert len(reply) == 10 and reply[1] == 0, f"reply {reply!r}"
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(65536)
                assert chunk, "closed early"
                got += chunk
            assert got == payload
        return True, time.time() - started
    except (OSError, AssertionError):
        return False, time.time() - started


def echo_server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def relay(conn):
        with conn:
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                pass

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=relay, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener, listener.getsockname()[1]


class CountingCloser:
    """Accepts and immediately closes; counts dial attempts."""

    def __init__(self, port=0):
        self.count = 0
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.count += 1
            conn.close()

    def close(self):
        self.listener.close()


def make_ca(tmp):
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


class H2Dest:
    def __init__(self, tmp):
        self.requests = []
        self.lock = threading.Lock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{tmp}/cert.pem", f"{tmp}/key.pem")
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
        body = b"<html>ok</html>"
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as tls:
                conn = H2Connection(config=H2Configuration(client_side=False))
                conn.initiate_connection()
                tls.sendall(conn.data_to_send())
                while True:
                    data = tls.recv(65536)
                    if not data:
                        return
                    for event in conn.receive_data(data):
                        if isinstance(event, RequestReceived):
                            with self.lock:
                                self.requests.append(event.headers)
                            conn.send_headers(event.stream_id, [
                                (b":status", b"200"),
                                (b"content-length", str(len(body)).encode()),
                            ])
                            conn.send_data(event.stream_id, body,
                                           end_stream=True)
                    out = conn.data_to_send()
                    if out:
                        tls.sendall(out)
        except (ssl.SSLError, OSError):
            pass

    def close(self):
        self.listener.close()


def client_config(socks_port, outbound):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [outbound],
    }


def tls_stream():
    return {"network": "tcp", "security": "tls",
            "tlsSettings": {"serverName": SERVER_NAME}}


def outbound_for(proto, port):
    if proto == "trojan":
        return {"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "127.0.0.1",
                                          "port": port,
                                          "password": PASSWORD}]},
                "streamSettings": tls_stream()}
    if proto == "vless":
        return {"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1",
                                        "port": port,
                                        "users": [{"id": UUID,
                                                   "encryption": "none"}]}]},
                "streamSettings": tls_stream()}
    if proto == "vmess":
        return {"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "127.0.0.1",
                                        "port": port,
                                        "users": [{"id": UUID,
                                                   "security": "auto"}]}]},
                "streamSettings": tls_stream()}
    if proto == "shadowsocks":
        return {"tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "127.0.0.1",
                                          "port": port,
                                          "method": "aes-128-gcm",
                                          "password": PASSWORD}]},
                "streamSettings": tls_stream()}
    raise ValueError(proto)


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    with tempfile.TemporaryDirectory() as tmp:
        echo_listener, echo_port = echo_server()
        make_ca(tmp)

        for binary, label in [(go_bin, "go"), (rs_bin, "rust")]:
            # 1. Trojan+REALITY spider: 5 dials x 2 requests = 10.
            dest = H2Dest(tmp)
            socks_port = free_port()
            outbound = {
                "tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "127.0.0.1",
                                          "port": dest.port,
                                          "password": PASSWORD}]},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "show": False, "serverName": SERVER_NAME,
                        "fingerprint": "chrome", "publicKey": PUBLIC_KEY,
                        "shortId": SHORT_ID,
                        "spiderX": "/start?p=5&c=1&t=1&i=10&r=800",
                    },
                },
            }
            client = start(binary, tmp, f"spider-{label}",
                           client_config(socks_port, outbound),
                           env_extra={"SSL_CERT_FILE": f"{tmp}/ca.pem"})
            try:
                wait_port(socks_port, client, f"spider client {label}")
                ok, elapsed = socks_attempt(socks_port, echo_port)
                deadline = time.time() + 10
                while time.time() < deadline and len(dest.requests) < 10:
                    time.sleep(0.1)
                time.sleep(0.5)
            finally:
                log = stop(client)
                dest.close()
            check(not ok, f"spider real cert refused {label}")
            check(len(dest.requests) == 10,
                  f"spider requests {label} == 10 (5 dials x 2)",
                  f"got {len(dest.requests)}")
            check("failed to find an available destination" in log,
                  f"spider error chain {label}", log[-1500:])

            # 2. Counting closer: exactly 5 attempts per outbound.
            for proto, min_elapsed in [("trojan", 0.9), ("shadowsocks", 0.9),
                                       ("vless", 1.9), ("vmess", 1.9)]:
                closer = CountingCloser()
                socks_port = free_port()
                client = start(binary, tmp, f"count-{proto}-{label}",
                               client_config(socks_port,
                                             outbound_for(proto, closer.port)))
                try:
                    wait_port(socks_port, client, f"{proto} client {label}")
                    ok, elapsed = socks_attempt(socks_port, echo_port)
                    time.sleep(0.3)
                finally:
                    log = stop(client)
                    closer.close()
                check(not ok, f"{proto} closer refused {label}")
                check(closer.count == 5,
                      f"{proto} dial attempts {label} == 5",
                      f"got {closer.count}")
                check(elapsed >= min_elapsed,
                      f"{proto} retry elapsed {label} {elapsed:.2f}s "
                      f">= {min_elapsed}s")
                check("failed to find an available destination" in log
                      and "all retry attempts failed" in log,
                      f"{proto} error chain {label}", log[-1500:])

            # 3. Trojan+TLS success on a later attempt: the real
            # server only starts listening 450ms into the dial.
            cert_der = subprocess.run(
                ["openssl", "x509", "-in", f"{tmp}/cert.pem",
                 "-outform", "DER"], check=True, capture_output=True).stdout
            pin = hashlib.sha256(cert_der).hexdigest()
            server_port = free_port()
            socks_port = free_port()
            outbound = outbound_for("trojan", server_port)
            outbound["streamSettings"]["tlsSettings"][
                "pinnedPeerCertSha256"] = pin
            client = start(binary, tmp, f"late-{label}",
                           client_config(socks_port, outbound))
            server = None
            try:
                wait_port(socks_port, client, f"late client {label}")
                result = {}

                def attempt():
                    result["r"] = socks_attempt(socks_port, echo_port)

                thread = threading.Thread(target=attempt)
                thread.start()
                time.sleep(0.45)
                server = start(binary, tmp, f"late-server-{label}", {
                    "log": {"loglevel": "debug"},
                    "inbounds": [{
                        "tag": "in", "listen": "127.0.0.1",
                        "port": server_port, "protocol": "trojan",
                        "settings": {"clients": [{"password": PASSWORD}]},
                        "streamSettings": {
                            "network": "tcp", "security": "tls",
                            "tlsSettings": {
                                "certificates": [{
                                    "certificateFile": f"{tmp}/cert.pem",
                                    "keyFile": f"{tmp}/key.pem",
                                }],
                            },
                        },
                    }],
                    "outbounds": [{"tag": "direct", "protocol": "freedom",
                               "settings": {"firewall": [{"action": "allow"}]}}],
                })
                thread.join(timeout=20)
                ok, elapsed = result["r"]
            finally:
                log = stop(client)
                if server is not None:
                    stop(server)
            check(ok, f"trojan late server success {label} "
                      f"({elapsed:.2f}s)", log[-1500:])

            # 4. VLESS inbound fallback to a dead dest.
            dead_port = free_port()
            in_port = free_port()
            server = start(binary, tmp, f"fallback-{label}", {
                "log": {"loglevel": "debug"},
                "inbounds": [{
                    "tag": "in", "listen": "127.0.0.1", "port": in_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": UUID}],
                        "decryption": "none",
                        "fallbacks": [{"dest": f"127.0.0.1:{dead_port}"}],
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                               "settings": {"firewall": [{"action": "allow"}]}}],
            })
            try:
                wait_port(in_port, server, f"fallback server {label}")
                started = time.time()
                with socket.create_connection(("127.0.0.1", in_port),
                                              timeout=15) as s:
                    s.settimeout(15)
                    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                    try:
                        while s.recv(4096):
                            pass
                    except OSError:
                        pass
                elapsed = time.time() - started
                time.sleep(0.3)
            finally:
                log = stop(server)
            check(elapsed >= 0.9,
                  f"fallback retry elapsed {label} {elapsed:.2f}s >= 0.9s")
            check(f"failed to dial to 127.0.0.1:{dead_port}" in log,
                  f"fallback error text {label}", log[-1500:])

        echo_listener.close()
    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    main()
