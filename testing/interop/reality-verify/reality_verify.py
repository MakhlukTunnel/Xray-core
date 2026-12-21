#!/usr/bin/env python3
"""REALITY mid-handshake verification probe (increment 221).

Both binaries, trojan/vless over REALITY:
  valid + mldsa65Verify correct, tcp, rs->go and go->rs (echo)
  publicKey wrong: both clients reject (x509 fallthrough)
  mldsa65Verify wrong: both clients reject
  copied temp cert signed CertificateVerify with a different
    key (fake_server.go): both clients reject — the main 221
    fix; before it the Rust client accepted as Verified
  real cert + spider: both clients crawl then refuse
  xhttp REALITY rs->go / go->rs, gRPC REALITY rs->go / go->rs
  pinned leaf with bad CertificateVerify: both reject
  allowInsecure=true: Rust accepts (user decision 2026-12-19,
    deliberate deviation) and connects to a self-signed
    server; Go rejects it as a removed feature
  show lines: SessionId/AuthKey/MLKEM/ML-DSA/Verified with a
    real localAddr, both binaries

HRR + mldsa65Verify is covered by the Rust integration test
reality_hrr_mldsa65_verify_uses_final_hellos (no JSON config
can force HRR on a REALITY server).

Env: XRAY_GO_BIN, XRAY_RS_BIN, GO_BIN (default `go`).
Needs the `h2` python package (toolchain env PYTHONPATH).
"""

import base64
import json
import os
import re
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

PASSWORD = "pw-221"
PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
PUBLIC_KEY_WRONG = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
MLDSA65_SEED = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
# Same seed/verify pair as reality-mldsa65 probe (inc 208).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "reality-mldsa65"))
from reality_mldsa65 import MLDSA65_VERIFY, MLDSA65_VERIFY_WRONG  # noqa: E402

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


def tls_dest_server(tmp):
    cert = os.path.join(tmp, "dest-cert.pem")
    key = os.path.join(tmp, "dest-key.pem")
    san = ",".join(f"DNS:host{i:03d}.example.com" for i in range(220))
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", f"/CN={SERVER_NAME}",
         "-addext", f"subjectAltName={san}"],
        check=True, capture_output=True)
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


def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"{name} port {port} never opened")


def start(binary, tmp, name, config, env_extra=None):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.Popen([binary, "run", "-c", path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    return proc


def stop(proc):
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    return out


def socks_echo(socks_port, target_port, payload, timeout=10):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "socks greeting"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"
                  + target_port.to_bytes(2, "big"))
        reply = s.recv(10)
        assert len(reply) == 10 and reply[1] == 0, f"socks reply {reply!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            assert chunk, "echo closed early"
            got += chunk
        assert got == payload, "echo payload mismatch"


def socks_attempt(socks_port, target_port, timeout=8):
    """True if echo works, False if the dial is refused/closed."""
    try:
        socks_echo(socks_port, target_port, b"x" * 64, timeout=timeout)
        return True
    except (OSError, AssertionError):
        return False


def reality_server_config(port, dest_port, network="tcp", extra_stream=None):
    settings = {
        "show": True,
        "dest": f"127.0.0.1:{dest_port}",
        "serverNames": [SERVER_NAME],
        "privateKey": PRIVATE_KEY,
        "shortIds": [SHORT_ID],
        "mldsa65Seed": MLDSA65_SEED,
    }
    stream = {"network": network, "security": "reality",
              "realitySettings": settings}
    if extra_stream:
        stream.update(extra_stream)
    if network == "tcp":
        inbound = {
            "tag": "in", "listen": "127.0.0.1", "port": port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": PASSWORD}]},
            "streamSettings": stream,
        }
    else:
        inbound = {
            "tag": "in", "listen": "127.0.0.1", "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": stream,
        }
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [inbound],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}}],
    }


def reality_client_config(socks_port, server_port, network="tcp",
                          public_key=PUBLIC_KEY, verify=MLDSA65_VERIFY,
                          extra_stream=None, show=True,
                          fingerprint="chrome"):
    settings = {
        "show": show, "serverName": SERVER_NAME,
        "fingerprint": fingerprint,
        "publicKey": public_key, "shortId": SHORT_ID, "spiderX": "/",
    }
    if verify:
        settings["mldsa65Verify"] = verify
    stream = {"network": network, "security": "reality",
              "realitySettings": settings}
    if extra_stream:
        stream.update(extra_stream)
    if network == "tcp":
        outbound = {
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{
                "address": "127.0.0.1", "port": server_port,
                "password": PASSWORD}]},
            "streamSettings": stream,
        }
    else:
        outbound = {
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": server_port,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": stream,
        }
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [outbound],
    }


def run_pair(client_bin, server_bin, tmp, label, echo_port, dest_port,
             network="tcp", extra_stream=None, client_kw=None,
             expect_ok=True, payload_len=17000):
    server_port = free_port()
    socks_port = free_port()
    server = start(server_bin, tmp, f"srv-{label}",
                   reality_server_config(server_port, dest_port, network,
                                         extra_stream))
    try:
        wait_port(server_port, server, f"server {label}")
        client = start(client_bin, tmp, f"cli-{label}",
                       reality_client_config(socks_port, server_port, network,
                                             extra_stream=extra_stream,
                                             **(client_kw or {})))
        try:
            wait_port(socks_port, client, f"client {label}")
            if expect_ok:
                socks_echo(socks_port, echo_port, b"y" * payload_len)
                ok = True
            else:
                ok = not socks_attempt(socks_port, echo_port)
            time.sleep(0.3)
        finally:
            client_log = stop(client)
    finally:
        server_log = stop(server)
    return ok, client_log, server_log


def fake_server(tmp, mode):
    port = free_port()
    go_bin = os.environ.get("GO_BIN", "go")
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "fake_server.go")
    binary = os.path.join(tmp, "fake_server")
    if not os.path.exists(binary):
        subprocess.run([go_bin, "build", "-o", binary, src],
                       check=True, capture_output=True)
    args = [binary, mode, str(port)]
    if mode == "reality":
        args.append(PRIVATE_KEY)
    proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    pin = None
    if mode == "insecure":
        line = proc.stdout.readline()
        assert line.startswith("pin "), line
        pin = line.split()[1]
    wait_port(port, proc, f"fake {mode}")
    return proc, port, pin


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


SHOW_PATTERNS = [
    r"REALITY localAddr: 127\.0\.0\.1:\d+\thello\.SessionId\[:16\]: \[\d+( \d+){15}\]",
    r"REALITY localAddr: 127\.0\.0\.1:\d+\tuConn\.AuthKey\[:16\]: \[\d+( \d+){15}\]\tAEAD: \*gcm\.GCM",
    r"REALITY localAddr: 127\.0\.0\.1:\d+\tis using X25519MLKEM768 for TLS' communication: (true|false)",
    r"REALITY localAddr: 127\.0\.0\.1:\d+\tis using ML-DSA-65 for cert's extra verification: true",
    r"REALITY localAddr: 127\.0\.0\.1:\d+\tuConn\.Verified: true",
]


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    with tempfile.TemporaryDirectory() as tmp:
        echo_listener, echo_port = echo_server()
        dest_listener, dest_port = tls_dest_server(tmp)
        make_ca(tmp)

        # Valid + mldsa65Verify correct, both directions; the
        # client logs double as the show-lines check.
        for client_bin, server_bin, label in [
                (rs_bin, go_bin, "rs->go"), (go_bin, rs_bin, "go->rs")]:
            ok, client_log, _ = run_pair(client_bin, server_bin, tmp,
                                         f"valid-{label}", echo_port,
                                         dest_port)
            check(ok, f"valid reality+mldsa {label} echo 17000")
            for pattern in SHOW_PATTERNS:
                check(re.search(pattern, client_log) is not None,
                      f"show line {label}: {pattern[24:60]}",
                      client_log[-2000:])

        # publicKey wrong / mldsa65Verify wrong: both clients
        # reject against a Go server.
        for client_bin, label in [(rs_bin, "rust"), (go_bin, "go")]:
            ok, client_log, _ = run_pair(
                client_bin, go_bin, tmp, f"wrongpub-{label}", echo_port,
                dest_port, client_kw={"public_key": PUBLIC_KEY_WRONG},
                expect_ok=False)
            check(ok, f"publicKey wrong rejected {label}", client_log[-1500:])
            check("x509: certificate is valid for 220 names, but none matched example.com" in client_log,
                  f"publicKey wrong x509 error {label}", client_log[-1500:])
            ok, client_log, _ = run_pair(
                client_bin, go_bin, tmp, f"wrongmldsa-{label}", echo_port,
                dest_port, client_kw={"verify": MLDSA65_VERIFY_WRONG},
                expect_ok=False)
            check(ok, f"mldsa65Verify wrong rejected {label}",
                  client_log[-1500:])

        # Copied temp cert, CertificateVerify with a different
        # key: both clients must reject.
        fake, fake_port, _ = fake_server(tmp, "reality")
        try:
            for client_bin, label in [(rs_bin, "rust"), (go_bin, "go")]:
                socks_port = free_port()
                client = start(client_bin, tmp, f"copy-{label}",
                               reality_client_config(socks_port, fake_port,
                                                     verify=None))
                try:
                    wait_port(socks_port, client, f"copy client {label}")
                    ok = not socks_attempt(socks_port, echo_port)
                    time.sleep(0.3)
                finally:
                    client_log = stop(client)
                check(ok, f"copied temp cert wrong key rejected {label}",
                      client_log[-1500:])
                check("uConn.Verified: true" not in client_log,
                      f"copied temp cert not Verified {label}",
                      client_log[-1500:])
        finally:
            fake_log = stop(fake)
        print("fake reality server log:", fake_log.strip().splitlines()[-2:])

        # Real cert + spider: both clients crawl then refuse.
        for client_bin, label in [(rs_bin, "rust"), (go_bin, "go")]:
            dest = H2Dest(tmp)
            socks_port = free_port()
            config = reality_client_config(socks_port, dest.port, verify=None)
            config["outbounds"][0]["streamSettings"]["realitySettings"][
                "spiderX"] = "/start?p=5&c=1&t=1&i=10&r=800"
            client = start(client_bin, tmp, f"spider-{label}", config,
                           env_extra={"SSL_CERT_FILE": f"{tmp}/ca.pem"})
            try:
                wait_port(socks_port, client, f"spider client {label}")
                ok = not socks_attempt(socks_port, echo_port)
                deadline = time.time() + 10
                while time.time() < deadline and len(dest.requests) < 2:
                    time.sleep(0.1)
                time.sleep(0.3)
            finally:
                client_log = stop(client)
                dest.close()
            check(ok, f"real cert refused {label}", client_log[-1500:])
            check(len(dest.requests) >= 2,
                  f"spider crawled {label} ({len(dest.requests)} requests)")
            check("received real certificate" in client_log,
                  f"real cert log {label}", client_log[-1500:])

        # xhttp + gRPC REALITY both directions.
        for network, extra in [
                ("xhttp", {"xhttpSettings": {"path": "/xh",
                                             "host": SERVER_NAME,
                                             "mode": "auto"}}),
                ("grpc", {"grpcSettings": {"serviceName": "grpc-service"}})]:
            for client_bin, server_bin, label in [
                    (rs_bin, go_bin, "rs->go"), (go_bin, rs_bin, "go->rs")]:
                ok, client_log, server_log = run_pair(
                    client_bin, server_bin, tmp, f"{network}-{label}",
                    echo_port, dest_port, network=network, extra_stream=extra)
                check(ok, f"{network} reality {label} echo 17000",
                      client_log[-1500:] + server_log[-1500:])

        # Pinned leaf with bad CertificateVerify: both reject
        # (allowInsecure's replacement still verifies the
        # handshake signature, like Go InsecureSkipVerify).
        fake, fake_port, pin = fake_server(tmp, "insecure")
        try:
            for client_bin, label in [(rs_bin, "rust"), (go_bin, "go")]:
                socks_port = free_port()
                config = {
                    "log": {"loglevel": "debug"},
                    "inbounds": [{
                        "tag": "socks-in", "listen": "127.0.0.1",
                        "port": socks_port, "protocol": "socks",
                        "settings": {"udp": False},
                    }],
                    "outbounds": [{
                        "tag": "proxy", "protocol": "trojan",
                        "settings": {"servers": [{
                            "address": "127.0.0.1", "port": fake_port,
                            "password": PASSWORD}]},
                        "streamSettings": {
                            "network": "tcp", "security": "tls",
                            "tlsSettings": {
                                "serverName": SERVER_NAME,
                                "pinnedPeerCertSha256": pin,
                                "fingerprint": "hellogolang",
                            },
                        },
                    }],
                }
                client = start(client_bin, tmp, f"insecure-{label}", config)
                try:
                    wait_port(socks_port, client, f"insecure client {label}")
                    ok = not socks_attempt(socks_port, echo_port)
                    time.sleep(0.3)
                finally:
                    client_log = stop(client)
                check(ok, f"pinnedPeerCertSha256 bad CertificateVerify rejected {label}",
                      client_log[-1500:])
        finally:
            fake_log = stop(fake)
        print("fake insecure server log:", fake_log.strip().splitlines()[-2:])

        # allowInsecure=true: user decision 2026-12-19 keeps it
        # accepted in Rust as a deliberate deviation; Go
        # 26.11.9 rejects it as a removed feature. Rust must
        # also connect to a self-signed server with it (chain
        # and hostname skipped, CertificateVerify still real —
        # the bad-signature case is covered by the pinned-leaf
        # scenario above and the Rust unit test).
        allow_cfg = {
            "outbounds": [{
                "tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{
                    "address": "127.0.0.1", "port": echo_port,
                    "password": PASSWORD}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": SERVER_NAME,
                                    "allowInsecure": True},
                },
            }],
        }
        cfg_path = os.path.join(tmp, "allowinsecure.json")
        with open(cfg_path, "w") as f:
            json.dump(allow_cfg, f)
        proc = subprocess.run([rs_bin, "run", "-test", "-c", cfg_path],
                              capture_output=True, text=True, timeout=20)
        check(proc.returncode == 0,
              "allowInsecure accepted rust (user decision)",
              proc.stdout + proc.stderr)
        proc = subprocess.run([go_bin, "run", "-test", "-c", cfg_path],
                              capture_output=True, text=True, timeout=20)
        check(proc.returncode != 0
              and 'The feature "allowInsecure" has been removed'
              in proc.stdout + proc.stderr,
              "allowInsecure removed-feature error go (deviation)",
              proc.stdout + proc.stderr)

        server_port = free_port()
        server = start(rs_bin, tmp, "allowinsecure-server", {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": server_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PASSWORD}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "certificateFile": os.path.join(tmp, "dest-cert.pem"),
                        "keyFile": os.path.join(tmp, "dest-key.pem"),
                    }]},
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                           "settings": {"firewall": [{"action": "allow"}]}}],
        })
        socks_port = free_port()
        client = start(rs_bin, tmp, "allowinsecure-client", {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in", "listen": "127.0.0.1",
                "port": socks_port, "protocol": "socks",
                "settings": {"udp": False},
            }],
            "outbounds": [{
                "tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{
                    "address": "127.0.0.1", "port": server_port,
                    "password": PASSWORD}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": SERVER_NAME,
                                    "allowInsecure": True},
                },
            }],
        })
        try:
            wait_port(server_port, server, "allowinsecure server")
            wait_port(socks_port, client, "allowinsecure client")
            ok = socks_attempt(socks_port, echo_port)
        finally:
            client_log = stop(client)
            server_log = stop(server)
        check(ok, "allowInsecure self-signed echo rust",
              client_log[-1500:] + server_log[-1500:])

        echo_listener.close()
        dest_listener.close()
    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    main()
