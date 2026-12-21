#!/usr/bin/env python3
"""Builder API ws/reality interop probe (increment 204).

Official Go gRPC client adds trojan inbound+outbound over websocket
or REALITY to the Rust server; traffic then flows both directions
between the Go and Rust cores through a SOCKS entry on each side:

  Rust socks -> api-out (added) -> Go trojan inbound (JSON) -> echo
  Go socks   -> Go trojan outbound (JSON) -> api-in (added) -> echo

Env: XRAY_GO_BIN, XRAY_RS_BIN, WS_REALITY_CLIENT (built from
ws_reality_client.go inside an Xray-core checkout).
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

PASSWORD = "example-password-change-me"
PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
MLDSA65_SEED = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
MLDSA65_VERIFY = "SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrHIp_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzqi6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j994UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQsn0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIvs28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJXhZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHACggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVfNmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7uvFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5kFH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4Cz1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStNnvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5VkT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHqKcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rSCVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1ZoFLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qGo2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdYWl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okcd0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvIT0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLoRE8"
SERVER_NAME = "example.com"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


DEST_PORT = None


def stream_settings(mode, inbound):
    if mode == "ws":
        return {
            "network": "ws",
            "wsSettings": {"path": "/ws", "host": SERVER_NAME, "heartbeatPeriod": 15},
        }
    settings = (
        {
            "show": True,
            "dest": f"127.0.0.1:{DEST_PORT}",
            "serverNames": [SERVER_NAME],
            "privateKey": PRIVATE_KEY,
            "shortIds": [SHORT_ID],
        }
        if inbound
        else {
            "serverName": SERVER_NAME,
            "fingerprint": "chrome",
            "publicKey": PUBLIC_KEY,
            "shortId": SHORT_ID,
            "spiderX": "/",
        }
    )
    if mode == "reality-mldsa65":
        if inbound:
            settings["mldsa65Seed"] = MLDSA65_SEED
            settings["limitFallbackUpload"] = {
                "afterBytes": 1024, "bytesPerSec": 1048576,
                "burstBytesPerSec": 2097152}
            settings["limitFallbackDownload"] = {
                "afterBytes": 1024, "bytesPerSec": 1048576,
                "burstBytesPerSec": 2097152}
            settings["masterKeyLog"] = "none"
        else:
            settings["mldsa65Verify"] = MLDSA65_VERIFY
            settings["masterKeyLog"] = "none"
    return {"network": "tcp", "security": "reality", "realitySettings": settings}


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
            threading.Thread(target=relay, args=(conn,), daemon=True).start()

    def relay(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)

    threading.Thread(target=serve, daemon=True).start()
    return listener, port


def socks_echo(socks_port, target_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "socks greeting"
        s.sendall(
            b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big")
        )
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
    port = listener.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    def handle(conn):
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                while tls.recv(65536):
                    pass
        except (ssl.SSLError, OSError):
            pass

    threading.Thread(target=serve, daemon=True).start()
    return listener, port


def run_mode(mode, go_bin, rs_bin, client_bin):
    ports = {name: free_port() for name in (
        "api", "rs_socks", "go_socks", "api_in", "go_in")}
    echo_listener, echo_port = echo_server()
    rust_config = {
        "log": {"loglevel": os.environ.get("PROBE_LOG", "warning")},
        "api": {
            "tag": "api",
            "listen": f"127.0.0.1:{ports['api']}",
            "services": ["HandlerService"],
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": ports["rs_socks"],
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["socks-in"],
                    "outboundTag": "api-out",
                }
            ]
        },
    }
    go_config = {
        "log": {"loglevel": os.environ.get("PROBE_LOG", "warning")},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": ports["go_socks"],
                "protocol": "socks",
                "settings": {"udp": False},
            },
            {
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "port": ports["go_in"],
                "protocol": "trojan",
                "settings": {"clients": [{"password": PASSWORD}]},
                "streamSettings": stream_settings(mode, inbound=True),
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
            {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [
                        {
                            "address": "127.0.0.1",
                            "port": ports["api_in"],
                            "password": PASSWORD,
                        }
                    ]
                },
                "streamSettings": stream_settings(mode, inbound=False),
            },
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["socks-in"],
                    "outboundTag": "proxy",
                }
            ]
        },
    }
    procs = []
    with tempfile.TemporaryDirectory() as tmp:
        global DEST_PORT
        dest_listener, DEST_PORT = tls_dest_server(tmp)
        go_config["inbounds"][1]["streamSettings"] = stream_settings(
            mode, inbound=True)
        paths = {}
        for name, config in (("rust", rust_config), ("go", go_config)):
            paths[name] = os.path.join(tmp, f"{name}.json")
            with open(paths[name], "w") as f:
                json.dump(config, f)
        try:
            rust = subprocess.Popen(
                [rs_bin, "run", "-c", paths["rust"]],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            procs.append(rust)
            go = subprocess.Popen(
                [go_bin, "run", "-c", paths["go"]],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            procs.append(go)
            wait_port(ports["api"], rust, "rust api")
            wait_port(ports["go_in"], go, "go trojan inbound")
            result = subprocess.run(
                [client_bin, f"127.0.0.1:{ports['api']}", mode,
                 str(ports["api_in"]), str(ports["go_in"]), str(DEST_PORT)],
                capture_output=True, text=True, timeout=30)
            print(result.stdout, end="")
            assert result.returncode == 0, result.stderr
            wait_port(ports["api_in"], rust, "rust api-in")
            payload = (f"builder-{mode}-".encode() * 2000)[:17000]
            socks_echo(ports["rs_socks"], echo_port, payload)
            print(f"{mode}: Rust socks -> api-out -> Go inbound -> echo ok "
                  f"({len(payload)} bytes)")
            socks_echo(ports["go_socks"], echo_port, payload)
            print(f"{mode}: Go socks -> Go outbound -> api-in -> echo ok "
                  f"({len(payload)} bytes)")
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
                    print(out[-2000:])
            echo_listener.close()
            dest_listener.close()


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    client_bin = os.environ["WS_REALITY_CLIENT"]
    for mode in ("ws", "reality", "reality-mldsa65"):
        run_mode(mode, go_bin, rs_bin, client_bin)
    print("builder ws/reality/mldsa65 interop: PASS")


if __name__ == "__main__":
    sys.exit(main())
