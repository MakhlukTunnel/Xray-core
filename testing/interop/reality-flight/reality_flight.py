#!/usr/bin/env python3
"""REALITY dest flight validation + mimicry probe (increment 229).

Go xtls/reality Server(): the authenticated ClientHello is
mirrored to the dest, the dest flight is validated as 7
record slots (ServerHello TLS1.3 + X25519/MLKEM share, CCS
exactly 6 bytes, EE/Certificate/CertificateVerify/Finished/
NewSessionTicket app-data records, 17 KiB cap). Invalid
before a valid ServerHello falls back to bidirectional
forwarding; invalid after it closes the connection. The
server flight records are padded to the dest record lengths
(handshakeLen), coalesced into one record when the dest EE
record exceeds 512 bytes (handshakeBuf), with a fake
NewSessionTicket record when the dest sent one; a dest
record shorter than the natural server record fails the
handshake (negative padding).

Both binaries, controlled fake/real dests, recording proxy
between client and server observing flight record lengths:
  - real TLS1.3 dest: echo works, server EE/Cert/CV/Finished
    record lengths equal the dest flight's
  - scripted flight EE100/Cert600/CV120/Fin80/NST300:
    server flight lengths exactly those, echo works
  - scripted EE2000: one coalesced 2000-byte record, echo
  - scripted EE30 (too short): nothing sent, echo fails
  - plain HTTP dest: response forwarded, echo fails
  - garbage dest: bytes forwarded, echo fails
  - TLS1.2 dest: forwarded, echo fails
  - P-256 share dest: flight forwarded verbatim, echo fails
  - CCS wrong length: nothing forwarded, echo fails
  - dest unix socket: echo works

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
        out.append((data[pos], ln))
        pos += ln
    return out


class RecordingProxy:
    def __init__(self, target_port=None, target_unix=None):
        self.target_port = target_port
        self.target_unix = target_unix
        self.conns = []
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
            threading.Thread(target=self._handle, args=(client, rec),
                             daemon=True).start()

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

        threading.Thread(target=pump, args=(client, upstream, "c2s"),
                         daemon=True).start()
        pump(upstream, client, "s2c")
        client.close()
        upstream.close()

    def snapshot(self):
        with self.lock:
            return [{"c2s": bytes(c["c2s"]), "s2c": bytes(c["s2c"])}
                    for c in self.conns]

    def close(self):
        self.stop = True
        self.listener.close()


def record(typ, total, fill=0):
    out = bytearray([typ, 3, 3])
    out += (total - 5).to_bytes(2, "big")
    out += bytes([fill]) * (total - 5)
    return bytes(out)


def server_hello(group=0x001d, share_len=32, session_id=None):
    body = bytearray([3, 3])
    body += bytes([7]) * 32
    body.append(32)
    # A real dest echoes the ClientHello legacy session_id;
    # Go's REALITY server copies it into its own ServerHello,
    # so the scripted dest must echo the mirrored hello's.
    body += session_id if session_id is not None else bytes([9]) * 32
    body += bytes([0x13, 0x01, 0])
    exts = bytearray([0, 43, 0, 2, 3, 4])
    exts += (51).to_bytes(2, "big")
    exts += (4 + share_len).to_bytes(2, "big")
    exts += group.to_bytes(2, "big")
    exts += share_len.to_bytes(2, "big")
    exts += bytes([5]) * share_len
    body += len(exts).to_bytes(2, "big") + exts
    hs = bytes([2]) + len(body).to_bytes(3, "big") + bytes(body)
    return bytes([22, 3, 3]) + len(hs).to_bytes(2, "big") + hs


class FakeDest:
    """Raw dest answering every connection with fixed bytes
    after reading the first record, then holding it open."""

    def __init__(self, response):
        self.response = response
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
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(20)
            head = conn.recv(5)
            hello = b""
            if len(head) == 5 and head[0] == 22:
                ln = int.from_bytes(head[3:5], "big")
                while len(hello) < ln:
                    chunk = conn.recv(ln - len(hello))
                    if not chunk:
                        break
                    hello += chunk
            # ClientHello: hs header 4 + version 2 + random 32
            # + session_id len 1 + session_id.
            session_id = None
            if len(hello) > 39 and hello[38] == 32 and len(hello) >= 71:
                session_id = hello[39:71]
            response = self.response
            if callable(response):
                response = response(session_id)
            conn.sendall(response)
            while conn.recv(65536):
                pass
        except OSError:
            pass
        conn.close()

    def close(self):
        self.stop = True
        self.listener.close()


class DestTlsServer:
    def __init__(self, cert, key, unix_path=None, tls12=False):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        if tls12:
            self.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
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
            threading.Thread(target=self._handle, args=(raw,),
                             daemon=True).start()

    def _handle(self, raw):
        try:
            raw.settimeout(20)
            conn = self.ctx.wrap_socket(raw, server_side=True)
            conn.settimeout(20)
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
                    "-days", "2", "-extfile", ext], check=True,
                   capture_output=True)
    return ca_crt, crt, key


def server_config(port, dest):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {
                                   "show": False, "dest": dest,
                                   "serverNames": [SERVER_NAME],
                                   "privateKey": PRIVATE_KEY,
                                   "shortIds": [SHORT_ID]}},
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
                                    "users": [{"id": UUID,
                                               "encryption": "none"}]}]},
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


def socks_echo(socks_port, echo_port, payload=b"reality-flight-echo" * 64):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=25) as s:
        s.settimeout(25)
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


CCS = bytes([20, 3, 3, 0, 1, 1])


def scripted_flight(lens, group=0x001d, share_len=32, ccs=CCS):
    def build(session_id):
        out = server_hello(group, share_len, session_id) + ccs
        for ln in lens:
            out += record(23, ln)
        return out
    return build


def run_scenario(binary, label, tmp, ca, cert, key, echo_port, mode):
    server_port, socks_port = free_port(), free_port()
    dest_obj = dest_proxy = None
    if mode == "real":
        dest_obj = DestTlsServer(cert, key)
        dest_proxy = RecordingProxy(target_port=dest_obj.port)
        dest = f"127.0.0.1:{dest_proxy.port}"
    elif mode == "unix":
        unix_path = f"{tmp}/dest-{label}.sock"
        dest_obj = DestTlsServer(cert, key, unix_path=unix_path)
        dest = unix_path
    elif mode == "tls12":
        dest_obj = DestTlsServer(cert, key, tls12=True)
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "scripted":
        dest_obj = FakeDest(scripted_flight([100, 600, 120, 80, 300]))
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "coalesce":
        dest_obj = FakeDest(scripted_flight([2000]))
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "short-ee":
        dest_obj = FakeDest(scripted_flight([30, 600, 120, 80]))
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "plain":
        dest_obj = FakeDest(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "garbage":
        dest_obj = FakeDest(b"\x99\x88\x77garbagegarbagegarbage")
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "p256":
        dest_obj = FakeDest(scripted_flight([100, 600, 120, 80],
                                            group=0x0017, share_len=65))
        dest = f"127.0.0.1:{dest_obj.port}"
    elif mode == "bad-ccs":
        dest_obj = FakeDest(scripted_flight(
            [100, 600, 120, 80], ccs=bytes([20, 3, 3, 0, 2, 1, 0])))
        dest = f"127.0.0.1:{dest_obj.port}"
    else:
        raise ValueError(mode)

    server = start(binary, tmp, f"{label}-{mode}-server",
                   server_config(server_port, dest), ca)
    client = None
    wire = RecordingProxy(target_port=server_port)
    try:
        wait_port(server_port, server, f"{label} server")
        if mode == "real":
            # Let startup probes finish so the mirror conn is
            # identifiable and post-handshake lens are recorded.
            deadline = time.time() + 25
            while time.time() < deadline:
                conns = [c for c in dest_proxy.snapshot()
                         if records(c["c2s"]) and records(c["c2s"])[0][0] == 22]
                if len(conns) >= 6:
                    break
                time.sleep(0.1)
            time.sleep(6)
        client = start(binary, tmp, f"{label}-{mode}-client",
                       client_config(socks_port, wire.port), ca)
        wait_port(socks_port, client, f"{label} client")
        try:
            ok = socks_echo(socks_port, echo_port)
        except (OSError, AssertionError):
            ok = False
        time.sleep(0.7)
        wire_conns = [c for c in wire.snapshot() if c["s2c"]]
        s2c = wire_conns[0]["s2c"] if wire_conns else b""
        s2c_recs = records(s2c)
        app_lens = [ln for typ, ln in s2c_recs if typ == 23]

        if mode in ("real", "unix", "scripted", "coalesce"):
            check(ok, f"{label} {mode} client echo")
        else:
            check(not ok, f"{label} {mode} client echo rejected")
        if mode == "real":
            # Mirror conn = last hello conn at the dest proxy.
            hello_conns = [c for c in dest_proxy.snapshot()
                           if records(c["c2s"]) and records(c["c2s"])[0][0] == 22]
            dest_recs = records(hello_conns[-1]["s2c"])
            dest_app = [ln for typ, ln in dest_recs if typ == 23][:4]
            check(len(dest_app) == 4, f"{label} real dest flight 4 app records",
                  str(dest_recs))
            check(app_lens[:4] == dest_app,
                  f"{label} real flight lens mimic dest",
                  f"server={app_lens[:4]} dest={dest_app}")
        elif mode == "scripted":
            check(app_lens[:5] == [100, 600, 120, 80, 300],
                  f"{label} scripted flight lens exact", str(app_lens[:6]))
        elif mode == "coalesce":
            check(app_lens[:1] == [2000],
                  f"{label} coalesced flight one 2000 record", str(app_lens[:3]))
        elif mode == "short-ee":
            # Go buffers the whole flight and flushes nothing
            # when padding goes negative.
            check(s2c == b"", f"{label} short-ee nothing sent",
                  str(s2c_recs))
        elif mode == "plain":
            check(s2c.startswith(b"HTTP/1.1 200"),
                  f"{label} plain response forwarded", repr(s2c[:40]))
        elif mode == "garbage":
            check(s2c.startswith(b"\x99\x88\x77garbage"),
                  f"{label} garbage forwarded", repr(s2c[:40]))
        elif mode == "p256":
            check(s2c_recs[:2] == [(22, len(server_hello(0x0017, 65))), (20, 6)]
                  and app_lens[:4] == [100, 600, 120, 80],
                  f"{label} p256 flight forwarded verbatim", str(s2c_recs[:6]))
        elif mode == "bad-ccs":
            check(s2c == b"", f"{label} bad-ccs nothing forwarded",
                  repr(s2c[:40]))
        return app_lens
    finally:
        for proc in (client, server):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        wire.close()
        if dest_proxy is not None:
            dest_proxy.close()
        if dest_obj is not None:
            dest_obj.close()


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    tmp = tempfile.mkdtemp(prefix="reality-flight-")
    print("tmp", tmp, flush=True)
    ca, cert, key = make_certs(tmp)
    echo_listener, echo_port = echo_server()
    modes = ["real", "scripted", "coalesce", "short-ee", "plain",
             "garbage", "tls12", "p256", "bad-ccs", "unix"]
    for mode in modes:
        for label, binary in (("go", go_bin), ("rs", rs_bin)):
            run_scenario(binary, label, tmp, ca, cert, key, echo_port, mode)
    echo_listener.close()
    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    main()
