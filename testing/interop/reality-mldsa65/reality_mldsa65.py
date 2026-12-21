#!/usr/bin/env python3
"""REALITY ML-DSA-65 interop probe (increment 208).

Real JSON configs, trojan over REALITY with mldsa65Seed on the
server and mldsa65Verify on the client, traffic both directions
against official Go, plus wrong-verify rejection both ways and
masterKeyLog / limitFallback checks on the Rust side:

  Rust client -> Go server   (correct verify, echo 17000 bytes)
  Go client   -> Rust server (correct verify, echo 17000 bytes)
  Rust client -> Go server   (wrong verify, must fail)
  Go client   -> Rust server (wrong verify, must fail)

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

PASSWORD = "trojan-password"
PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"
MLDSA65_SEED = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
MLDSA65_VERIFY = "SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrHIp_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzqi6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j994UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQsn0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIvs28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJXhZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHACggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVfNmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7uvFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5kFH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4Cz1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStNnvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5VkT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHqKcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rSCVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1ZoFLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qGo2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdYWl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okcd0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvIT0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLoRE8"
_wrong = bytearray(base64.urlsafe_b64decode(MLDSA65_VERIFY + "=="))
_wrong[100] ^= 1
MLDSA65_VERIFY_WRONG = base64.urlsafe_b64encode(bytes(_wrong)).rstrip(b"=").decode()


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
    import ssl
    cert = os.path.join(tmp, "dest-cert.pem")
    key = os.path.join(tmp, "dest-key.pem")
    # The dest certificate must be larger than the ML-DSA-65 temp
    # certificate (~3.7 KiB): Go's REALITY server mimics the dest
    # handshake record lengths and cannot fit the extra signature
    # into a small dest flight. Pad with SAN entries.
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


def socks_echo(socks_port, target_port, payload, timeout=10):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "socks greeting"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"
                  + target_port.to_bytes(2, "big"))
        reply = s.recv(10)
        assert len(reply) == 10 and reply[1] == 0, f"socks connect reply {reply!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            assert chunk, "echo closed early"
            got += chunk
        assert got == payload, "echo payload mismatch"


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


def server_config(port, dest_port, key_log=None, limit=False):
    settings = {
        "show": True,
        "dest": f"127.0.0.1:{dest_port}",
        "serverNames": [SERVER_NAME],
        "privateKey": PRIVATE_KEY,
        "shortIds": [SHORT_ID],
        "mldsa65Seed": MLDSA65_SEED,
    }
    if key_log:
        settings["masterKeyLog"] = key_log
    if limit:
        settings["limitFallbackUpload"] = {
            "afterBytes": 0, "bytesPerSec": 5000, "burstBytesPerSec": 5000}
        settings["limitFallbackDownload"] = {
            "afterBytes": 0, "bytesPerSec": 5000, "burstBytesPerSec": 5000}
    return {
        "log": {"loglevel": os.environ.get("PROBE_LOG", "warning")},
        "inbounds": [{
            "tag": "trojan-in", "listen": "127.0.0.1", "port": port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": PASSWORD}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": settings},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}}],
    }


def client_config(socks_port, server_port, verify, key_log=None):
    settings = {
        "serverName": SERVER_NAME,
        "fingerprint": "chrome",
        "publicKey": PUBLIC_KEY,
        "shortId": SHORT_ID,
        "spiderX": "/",
        "mldsa65Verify": verify,
    }
    if key_log:
        settings["masterKeyLog"] = key_log
    return {
        "log": {"loglevel": os.environ.get("PROBE_LOG", "warning")},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{
                "address": "127.0.0.1", "port": server_port,
                "password": PASSWORD}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": settings},
        }],
    }


def run_case(name, client_bin, server_bin, verify, expect_ok, tmp,
             dest_port, echo_port, key_logs=False, limit=False):
    socks_port, server_port = free_port(), free_port()
    server_key_log = os.path.join(tmp, f"{name}-server-keys.log") if key_logs else None
    client_key_log = os.path.join(tmp, f"{name}-client-keys.log") if key_logs else None
    configs = {
        "server": server_config(server_port, dest_port, server_key_log, limit),
        "client": client_config(socks_port, server_port, verify, client_key_log),
    }
    procs = []
    try:
        for role, binary in (("server", server_bin), ("client", client_bin)):
            path = os.path.join(tmp, f"{name}-{role}.json")
            with open(path, "w") as f:
                json.dump(configs[role], f)
            proc = subprocess.Popen(
                [binary, "run", "-c", path],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            procs.append(proc)
            wait_port(server_port if role == "server" else socks_port, proc, role)
        payload = (f"reality-mldsa65-{name}-".encode() * 2000)[:17000]
        if expect_ok:
            socks_echo(socks_port, echo_port, payload)
            print(f"{name}: echo ok ({len(payload)} bytes)")
        else:
            try:
                socks_echo(socks_port, echo_port, payload, timeout=8)
            except (AssertionError, OSError):
                print(f"{name}: wrong mldsa65Verify rejected ok")
            else:
                raise AssertionError(f"{name}: wrong mldsa65Verify was accepted")
        if key_logs:
            time.sleep(0.3)
            for path, label in ((server_key_log, "SERVER_TRAFFIC_SECRET_0"),
                                (client_key_log, "CLIENT_TRAFFIC_SECRET_0")):
                with open(path) as f:
                    content = f.read()
                assert label in content, f"{path} missing {label}: {content!r}"
            print(f"{name}: masterKeyLog ok")
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                out, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
            if out.strip():
                print(out[-1500:])


def run_limit_case(rs_bin, tmp, echo_port):
    """limitFallback: unauthenticated bytes mirror to dest (plain
    echo here) rate-limited in both directions."""
    server_port = free_port()
    config = server_config(server_port, echo_port, limit=True)
    path = os.path.join(tmp, "limit-server.json")
    with open(path, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen([rs_bin, "run", "-c", path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        wait_port(server_port, proc, "limit server")
        data = b"X" * 15000
        start = time.time()
        with socket.create_connection(("127.0.0.1", server_port), timeout=20) as s:
            s.settimeout(20)
            s.sendall(data)
            got = b""
            while len(got) < len(data):
                chunk = s.recv(65536)
                assert chunk, "limit echo closed early"
                got += chunk
            assert got == data
        elapsed = time.time() - start
        assert elapsed >= 1.5, f"limitFallback not applied: {elapsed:.2f}s"
        print(f"limit-fallback: mirrored echo throttled ({elapsed:.2f}s)")
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
        if out.strip():
            print(out[-800:])



def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    echo_listener, echo_port = echo_server()
    with tempfile.TemporaryDirectory() as tmp:
        dest_listener, dest_port = tls_dest_server(tmp)
        try:
            run_case("rust-client-go-server", rs_bin, go_bin,
                     MLDSA65_VERIFY, True, tmp, dest_port, echo_port,
                     key_logs=True)
            run_case("go-client-rust-server", go_bin, rs_bin,
                     MLDSA65_VERIFY, True, tmp, dest_port, echo_port,
                     key_logs=True)
            run_case("rust-client-wrong-verify", rs_bin, go_bin,
                     MLDSA65_VERIFY_WRONG, False, tmp, dest_port, echo_port)
            run_case("go-client-wrong-verify", go_bin, rs_bin,
                     MLDSA65_VERIFY_WRONG, False, tmp, dest_port, echo_port)
            run_limit_case(rs_bin, tmp, echo_port)
        finally:
            dest_listener.close()
            echo_listener.close()
    print("reality mldsa65 interop: PASS")


if __name__ == "__main__":
    sys.exit(main())
