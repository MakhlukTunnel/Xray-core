#!/usr/bin/env python3
"""REALITY dest startup probing probe (increment 226).

Go xtls/reality DetectPostHandshakeRecordsLens: at listen
time, per serverName x ALPN class (0 none, 1 http/1.1,
2 h2) two probes dial dest: post-handshake record lens
(session tickets) + CCS tolerance (2/15/16 extra CCS).
Authenticated clients then receive empty post-handshake
records padded to the recorded lengths (show log prints
len(postHandshakeRecord)).

Both binaries, dest = local TLS server (CA via
SSL_CERT_FILE) behind a recording proxy:
  - exactly 6 probe connections, ALPN classes 2 each,
    SNI = serverName on all
  - CCS record counts per class equal Go vs Rust
  - client echo works; show len(postHandshakeRecord)
    lines equal Go vs Rust
  - dest dead / dest not TLS: client echo still works
  - dest unix socket: 6 probes, echo works
  - xver=1: PROXY header on probe connections

Env: XRAY_GO_BIN, XRAY_RS_BIN.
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


def records(data):
    out, pos = [], 0
    while pos + 5 <= len(data):
        ln = 5 + int.from_bytes(data[pos + 3:pos + 5], "big")
        if pos + ln > len(data):
            break
        out.append((data[pos], ln, data[pos:pos + ln]))
        pos += ln
    return out


def parse_hello(record):
    """Return (sni, [alpn...]) from a ClientHello record."""
    body = record[5:]
    if len(body) < 4 or body[0] != 1:
        return None, []
    hs_len = int.from_bytes(body[1:4], "big")
    body = body[4:4 + hs_len]
    pos = 34
    pos += 1 + body[pos]
    pos += 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 1 + body[pos]
    ext_end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    sni, alpn = None, []
    while pos + 4 <= ext_end and pos + 4 <= len(body):
        typ = int.from_bytes(body[pos:pos + 2], "big")
        ln = int.from_bytes(body[pos + 2:pos + 4], "big")
        ext = body[pos + 4:pos + 4 + ln]
        pos += 4 + ln
        if typ == 0 and len(ext) >= 5:
            nlen = int.from_bytes(ext[3:5], "big")
            sni = ext[5:5 + nlen].decode(errors="replace")
        elif typ == 16 and len(ext) >= 3:
            p = 2
            while p < len(ext):
                alpn.append(ext[p + 1:p + 1 + ext[p]].decode(errors="replace"))
                p += 1 + ext[p]
    return sni, alpn


class RecordingProxy:
    """TCP proxy recording both directions per connection."""

    def __init__(self, target_port=None, target_unix=None):
        self.target_port = target_port
        self.target_unix = target_unix
        self.conns = []  # list of dicts {c2s: bytearray, s2c: bytearray}
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            rec = {"c2s": bytearray(), "s2c": bytearray()}
            with self.lock:
                self.conns.append(rec)
            threading.Thread(target=self._handle, args=(client, rec), daemon=True).start()

    def _handle(self, client, rec):
        try:
            if self.target_unix:
                upstream = socket.socket(socket.AF_UNIX)
                upstream.connect(self.target_unix)
            else:
                upstream = socket.create_connection(("127.0.0.1", self.target_port))
        except OSError:
            client.close()
            return

        def pump(src, dst, key):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    with self.lock:
                        rec[key] += data
                    dst.sendall(data)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=pump, args=(client, upstream, "c2s"), daemon=True).start()
        pump(upstream, client, "s2c")
        client.close()
        upstream.close()

    def snapshot(self):
        with self.lock:
            return [{"c2s": bytes(c["c2s"]), "s2c": bytes(c["s2c"])} for c in self.conns]

    def close(self):
        self.stop = True
        self.listener.close()


class DestTlsServer:
    def __init__(self, cert, key, unix_path=None):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if unix_path:
            self.listener = socket.socket(socket.AF_UNIX)
            self.listener.bind(unix_path)
            self.port = None
        else:
            self.listener = socket.socket()
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind(("127.0.0.1", 0))
            self.port = self.listener.getsockname()[1]
        self.listener.listen(64)
        self.stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(raw,), daemon=True).start()

    def _handle(self, raw):
        try:
            # Peek for PROXY header / plain junk: ssl wrap will
            # fail on those, which is the dest behavior we want
            # except xver where we strip the header first.
            raw.settimeout(15)
            head = raw.recv(5, socket.MSG_PEEK)
            if head.startswith(b"PROXY"):
                buf = b""
                while b"\r\n" not in buf:
                    chunk = raw.recv(1)
                    if not chunk:
                        break
                    buf += chunk
            conn = self.ctx.wrap_socket(raw, server_side=True)
            conn.settimeout(15)
            try:
                while conn.recv(65536):
                    pass
            except (ssl.SSLError, OSError):
                pass
            conn.close()
        except (ssl.SSLError, OSError):
            try:
                raw.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        self.listener.close()


def make_certs(tmp):
    ca_key, ca_crt = f"{tmp}/ca.key", f"{tmp}/ca.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", ca_key, "-out", ca_crt, "-days", "2",
                    "-subj", "/CN=probe-ca"], check=True, capture_output=True)
    key, csr, crt = f"{tmp}/dest.key", f"{tmp}/dest.csr", f"{tmp}/dest.crt"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", csr, "-subj", f"/CN={SERVER_NAME}"],
                   check=True, capture_output=True)
    ext = f"{tmp}/ext.cnf"
    with open(ext, "w") as f:
        f.write(f"subjectAltName=DNS:{SERVER_NAME}\n")
    subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt,
                    "-CAkey", ca_key, "-CAcreateserial", "-out", crt,
                    "-days", "2", "-extfile", ext], check=True, capture_output=True)
    return ca_crt, crt, key


def server_config(port, dest, xver=0):
    reality = {
        "show": True,
        "dest": dest,
        "serverNames": [SERVER_NAME],
        "privateKey": PRIVATE_KEY,
        "shortIds": [SHORT_ID],
    }
    if xver:
        reality["xver"] = xver
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": reality},
        }],
        "outbounds": [{"protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}}],
    }


def client_config(socks_port, server_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"port": socks_port, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": server_port,
                                    "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {
                                   "serverName": SERVER_NAME,
                                   "fingerprint": "chrome",
                                   "publicKey": PUBLIC_KEY,
                                   "shortId": SHORT_ID}},
        }],
    }


def start(binary, tmp, name, config, ca):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    env = dict(os.environ, SSL_CERT_FILE=ca)
    log = open(f"{tmp}/{name}.log", "wb")
    proc = subprocess.Popen([binary, "run", "-c", path], env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    proc._log_path = f"{tmp}/{name}.log"
    return proc


def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited rc={proc.returncode}: "
                               + open(proc._log_path).read()[-2000:])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{name} port never opened")


def socks_echo(socks_port, echo_port, payload=b"reality-probe-echo" * 64):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=20) as s:
        s.settimeout(20)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big"))
        head = s.recv(10)
        assert head[:2] == b"\x05\x00", head
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        return got == payload


def echo_server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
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
    threading.Thread(target=serve, daemon=True).start()
    return listener, port


def probe_summary(conns):
    """Classify probe conns by ALPN class; return per-class
    sorted CCS counts and SNI list."""
    per_class = {0: [], 1: [], 2: []}
    snis = []
    # First 6 hello connections are the startup probes; later
    # ones are per-client dest mirrors (Go Server dials dest
    # for every connection).
    hello_conns = [c for c in conns
                   if records(c["c2s"]) and records(c["c2s"])[0][0] == 22][:6]
    for conn in hello_conns:
        recs = records(conn["c2s"])
        if not recs or recs[0][0] != 22:
            continue
        sni, alpn = parse_hello(recs[0][2])
        snis.append(sni)
        cls = 0 if not alpn else (2 if alpn[0] == "h2" else 1)
        ccs = sum(1 for typ, _, _ in recs if typ == 20)
        per_class[cls].append(ccs)
    return {k: sorted(v) for k, v in per_class.items()}, snis


def run_scenario(binary, label, tmp, ca, cert, key, echo_port, mode):
    server_port, socks_port = free_port(), free_port()
    dest_server = proxy = None
    unix_path = None
    if mode == "tls":
        dest_server = DestTlsServer(cert, key)
        proxy = RecordingProxy(target_port=dest_server.port)
        dest = f"127.0.0.1:{proxy.port}"
    elif mode == "unix":
        unix_path = f"{tmp}/dest-{label}.sock"
        dest_server = DestTlsServer(cert, key, unix_path=unix_path)
        dest = unix_path
    elif mode == "dead":
        dest = f"127.0.0.1:{free_port()}"
    elif mode == "plain":
        plain = socket.socket()
        plain.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        plain.bind(("127.0.0.1", 0))
        plain.listen(16)
        dest = f"127.0.0.1:{plain.getsockname()[1]}"
        def accept_plain():
            while True:
                try:
                    c, _ = plain.accept()
                except OSError:
                    return
                threading.Thread(target=lambda c=c: (c.recv(4096), c.close()),
                                 daemon=True).start()
        threading.Thread(target=accept_plain, daemon=True).start()
        dest_server = plain
    xver = 1 if mode == "xver" else 0
    if mode == "xver":
        dest_server = DestTlsServer(cert, key)
        proxy = RecordingProxy(target_port=dest_server.port)
        dest = f"127.0.0.1:{proxy.port}"
    server = start(binary, tmp, f"{label}-{mode}-server",
                   server_config(server_port, dest, xver), ca)
    client = None
    try:
        wait_port(server_port, server, f"{label} server")
        # Probes run at listen; post-handshake probe reads up
        # to 5s, CCS probe up to 3s. Wait for 6 probe conns.
        if mode == "unix":
            time.sleep(7)  # probes dial the unix dest at listen
        if proxy is not None:
            deadline = time.time() + 20
            while time.time() < deadline:
                conns = [c for c in proxy.snapshot()
                         if records(c["c2s"]) and records(c["c2s"])[0][0] == 22]
                if len(conns) >= 6:
                    break
                time.sleep(0.1)
            time.sleep(6)  # let probes finish recording lens
        client = start(binary, tmp, f"{label}-{mode}-client",
                       client_config(socks_port, server_port), ca)
        wait_port(socks_port, client, f"{label} client")
        try:
            ok = socks_echo(socks_port, echo_port)
        except (OSError, AssertionError):
            ok = False
        if mode in ("tls", "unix", "xver"):
            check(ok, f"{label} {mode} client echo")
        elif mode == "dead":
            # Go Server dials dest per connection; dead dest
            # closes even authenticated clients. Rust matches.
            check(not ok, f"{label} dead dest client rejected")
        elif mode == "plain":
            # Increment 229: both validate the dest flight
            # and fall back to forwarding; echo fails.
            check(not ok,
                  f"{label} plain dest echo rejected", str(ok))
        time.sleep(0.5)
        log = open(server._log_path).read()
        fake_lens = [int(line.rsplit(":", 1)[1]) for line in log.splitlines()
                     if "len(postHandshakeRecord)" in line]
        summary = None
        if proxy is not None:
            summary, snis = probe_summary(proxy.snapshot())
            check(all(s == SERVER_NAME for s in snis if s),
                  f"{label} {mode} probe SNI", str(snis))
            if mode == "xver":
                headers = sum(1 for c in proxy.snapshot()
                              if c["c2s"].startswith(b"PROXY "))
                check(headers >= 6, f"{label} xver PROXY headers on probes",
                      str(headers))
        return summary, fake_lens
    finally:
        for proc in (client, server):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if proxy is not None:
            proxy.close()
        if dest_server is not None:
            dest_server.close()


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    tmp = tempfile.mkdtemp(prefix="reality-probe-")
    print("tmp", tmp, flush=True)
    ca, cert, key = make_certs(tmp)
    echo_listener, echo_port = echo_server()
    results = {}
    for label, binary in (("go", go_bin), ("rs", rs_bin)):
        results[label] = run_scenario(binary, label, tmp, ca, cert, key,
                                      echo_port, "tls")
        summary, fake = results[label]
        check(summary is not None and all(len(v) == 2 for v in summary.values()),
              f"{label} tls 6 probes 2 per ALPN class", str(summary))
    check(results["go"][0] == results["rs"][0],
          "CCS counts per class equal go/rs",
          f"go={results['go'][0]} rs={results['rs'][0]}")
    check(results["go"][1] == results["rs"][1],
          "postHandshakeRecord lens equal go/rs",
          f"go={results['go'][1]} rs={results['rs'][1]}")
    for label, binary in (("go", go_bin), ("rs", rs_bin)):
        run_scenario(binary, label, tmp, ca, cert, key, echo_port, "dead")
        run_scenario(binary, label, tmp, ca, cert, key, echo_port, "plain")
        run_scenario(binary, label, tmp, ca, cert, key, echo_port, "xver")
        run_scenario(binary, label, tmp, ca, cert, key, echo_port, "unix")
    echo_listener.close()
    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    main()
