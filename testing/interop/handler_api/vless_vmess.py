#!/usr/bin/env python3
"""Builder API vless/vmess interop probe (increment 205).

Official Go gRPC client adds vless/vmess inbound+outbound over ws/reality/tcp to the Rust server; traffic then flows both directions
between the Go and Rust cores through a SOCKS entry on each side:

  Rust socks -> api-out (added) -> Go vless/vmess inbound (JSON) -> echo
  Go socks   -> Go outbound (JSON) -> api-in (added) -> echo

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

UUID = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64"
PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


DEST_PORT = None


def stream_settings(mode, inbound):
    if mode.endswith("-tcp"):
        return {"network": "tcp"}
    if mode.endswith("-ws"):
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
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", f"/CN={SERVER_NAME}"],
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
                "tag": "proto-in",
                "listen": "127.0.0.1",
                "port": ports["go_in"],
                "protocol": mode.split("-")[0],
                "settings": (
                    {"clients": [{"id": UUID, **({"flow": "xtls-rprx-vision"} if mode == "vless-reality" else {})}], "decryption": "none"}
                    if mode.startswith("vless")
                    else {"clients": [{"id": UUID}]}
                ),
                "streamSettings": stream_settings(mode, inbound=True),
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
            {
                "tag": "proxy",
                "protocol": mode.split("-")[0],
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": ports["api_in"],
                            "users": [
                                {"id": UUID, "encryption": "none", **({"flow": "xtls-rprx-vision"} if mode == "vless-reality" else {})}
                                if mode.startswith("vless")
                                else {"id": UUID, "security": "chacha20-poly1305"}
                            ],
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
            wait_port(ports["go_in"], go, "go inbound")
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
    client_bin = os.environ["VLESS_VMESS_CLIENT"]
    for mode in ("vless-ws", "vless-reality", "vmess-ws", "vmess-tcp"):
        run_mode(mode, go_bin, rs_bin, client_bin)
    print("builder vless/vmess interop: PASS")


if __name__ == "__main__":
    sys.exit(main())
