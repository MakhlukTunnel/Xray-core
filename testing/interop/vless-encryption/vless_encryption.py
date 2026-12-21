#!/usr/bin/env python3
"""VLESS Encryption interop probe (increment 206).

Real JSON configs, traffic both directions against official Go:
  Rust client (socks -> vless encryption outbound) -> Go server -> echo
  Go client   (socks -> vless encryption outbound) -> Rust server -> echo

Cases: X25519 native 0-RTT (two connections, second reuses the
ticket), ML-KEM-768 xorpub 1-RTT with custom padding, X25519 random
(header xor) 0-RTT over WebSocket, and a two-key relay chain
(X25519 + ML-KEM-768). Echo payload is 17,000 bytes per connection.

Env: XRAY_GO_BIN, XRAY_RS_BIN.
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
X25519_PRIV = "AAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A"
X25519_PUB = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
MLKEM_SEED = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
MLKEM_CLIENT = (
    "ZZcX3rK4Z_wjl9whLPCrNeV0d_eVAlc_bPa0G1iQSrx81Vd8YdiipxF1FLmQUMKrxvoVvwajS5iwxCpARGsUNIAweDN_"
    "C5ciFbyyMwWtpZjO2HOmCmAsT1t1PcUqGVF0njZMLOextZc_riGIVykedsawv0kMlrkhwyG5P2h6bVzASDo6wHE7LgyoEnezoUgEwwGe3DGM8jezKdWmYKUI_UZm--UsgcuEbZnHb4xVKVRvDCQhwDUXN7ePYgcE8hA0spRJpOuX6OLM3Wi0DXGubcBQx0u6MswKZHADTNot91aa-cOPtVRTiYRVXUxV05MHVMGgOgdedvZU1snNDiF-ChdV7YlUtxvDCSGSawqkTRe71ciRhIck3exl7YWEvUVobbp0NOXFlokFO6ddKWRl1NicmXV6YxunCFlnX5rPGZmOcgEOWWppOcZXpVk51uu_tvjDFVQl9CufNOQuhRRn95A_ivI9N5cfChfALeaNUCEU8uhaMIhbr5CwHpmsZslpCJAlcxAqMLeVOwAfRxoOzswn3_cBIoRWVaworkydO0qx30LG6Ch7ehYMcQdDwyaSrthSwhLIj_g36yQweQelhcNrdAAjFxF8NdYQpniRN5aZAMoiI7lIU5p0Z_MvHLogh8RMX0y1Kgu_z5mO3JZCKucZGlo0ZBdZxkHBhBtYYvh8kksl0xclkIA1lMK0KNFDFRSJhEpJOQZg_AK9NfwH_CsX9hxwNxuWmOi-vvN_oCKc5uU5wgEY4aWPB3mpxHyOrUF_oLqXKggjk5NpLIBO88l5nFsoUogShBNPrAMcJiDHPMZvnbrLs6mcaOa7I6JfwmbHr_EIAyQiDZdhTPkTACqRUcBkHNmm6mGQUlMYOmmGoVSOqhNmPCLHZswsuLF0moGEgna-3Ph9CZER9WDMUukLCRcE1dUKL0lUmPRpLcAnKCCkXWiUanufOXMNHgizt5OLMQdH7tLBFsAFZBxRz7tDr8eZwbWviiUa-sKPRSCeU4RAggVcURYl-6PC19SssnpfWEFouHhhDnCEpGJl-8iZM1RfAmaoPNwlAhMgYhcD7ExyueuO3GZJyGi9iDQs9OA9--AcKjNyIZpygPfG8Zq7wPBEw9Ut9SZWolEq1wd1-itqeQYgxJUVe_hU0aO8JBtglUwVZMO0Takeu-HNRLJnO3wjureMhPdB2qoXaAZ5WacPaDtmliFJeGlA4bQ517SPbRpJ7NV2amCVFGuyokkOwodGQ9mux5gZUTXBolMwH5yQADTC8FQSOqbGVpizbexrA7IOkhizb2opoaKYI_XDQ5JeEMsVOxGDZRgsvNzOYCm7hukzecB2kUvA-OwwLTBGGvcL1BoK9CuLAkldPKMHhXzB64xYbAI6ipMBt8u9ERNKaMJreeUIF6GV0CaALuMfmAag8FIrxpsHecNg4tkf1ydz92w2REOqacJGQPupvfJb_ZlvGyBR_YtCfpoVioaIpsNwJ7hpBXWpqMgptRjLBbVfg2O3RFZxuFGfdxRH6yW8oDN0UWRMh7ADqGtmarEV6O-PhBZVrqjVLFZAtzxjarvrHPzzoYwSgZTqZJ4"
)

CASES = [
    ("x25519-native-0rtt", "tcp",
     f"mlkem768x25519plus.native.0rtt.{X25519_PUB}",
     f"mlkem768x25519plus.native.600s.{X25519_PRIV}", 2),
    ("mlkem768-xorpub-1rtt-padding", "tcp",
     f"mlkem768x25519plus.xorpub.1rtt.100-35-1000.50-0-111.{MLKEM_CLIENT}",
     f"mlkem768x25519plus.xorpub.600-900s.100-35-1000.50-0-111.{MLKEM_SEED}", 1),
    ("x25519-random-0rtt-ws", "ws",
     f"mlkem768x25519plus.random.0rtt.{X25519_PUB}",
     f"mlkem768x25519plus.random.600s.{X25519_PRIV}", 2),
    ("relay-x25519-mlkem768-native-1rtt", "tcp",
     f"mlkem768x25519plus.native.1rtt.{X25519_PUB}.{MLKEM_CLIENT}",
     f"mlkem768x25519plus.native.0s.{X25519_PRIV}.{MLKEM_SEED}", 1),
]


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
    return listener.getsockname()[1]


def stream(network):
    if network == "ws":
        return {"network": "ws", "wsSettings": {"path": "/ws", "host": "example.com"}}
    return {"network": "tcp"}


def server_config(port, network, decryption):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": decryption},
            "streamSettings": stream(network),
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}}],
    }


def client_config(socks_port, server_port, network, encryption):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": True},
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": server_port,
                "users": [{"id": UUID, "encryption": encryption}],
            }]},
            "streamSettings": stream(network),
        }],
    }


def wait_port(port, proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never opened")


def socks_echo(socks_port, dest_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=15) as conn:
        conn.settimeout(15)
        conn.sendall(b"\x05\x01\x00")
        assert conn.recv(2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big"))
        resp = conn.recv(10)
        assert len(resp) == 10 and resp[1] == 0, resp
        conn.sendall(payload)
        received = b""
        while len(received) < len(payload):
            chunk = conn.recv(65536)
            if not chunk:
                break
            received += chunk
        assert received == payload, f"echo mismatch {len(received)} != {len(payload)}"


def run_case(name, network, encryption, decryption, connections, client_bin, server_bin, echo_port):
    server_port, socks_port = free_port(), free_port()
    with tempfile.TemporaryDirectory() as tmp:
        server_path = os.path.join(tmp, "server.json")
        client_path = os.path.join(tmp, "client.json")
        with open(server_path, "w") as f:
            json.dump(server_config(server_port, network, decryption), f)
        with open(client_path, "w") as f:
            json.dump(client_config(socks_port, server_port, network, encryption), f)
        server = subprocess.Popen([server_bin, "run", "-c", server_path],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(server_port, server)
            client = subprocess.Popen([client_bin, "run", "-c", client_path],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                wait_port(socks_port, client)
                payload = bytes(i % 251 for i in range(17_000))
                for _ in range(connections):
                    socks_echo(socks_port, echo_port, payload)
            finally:
                client.terminate()
                client.wait(timeout=10)
        finally:
            server.terminate()
            server.wait(timeout=10)
    print(f"PASS {name} ({connections} connection(s), 17000 byte echo)")


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    echo_port = echo_server()
    failures = 0
    for name, network, encryption, decryption, connections in CASES:
        for label, client_bin, server_bin in [
            ("rust-client->go-server", rs_bin, go_bin),
            ("go-client->rust-server", go_bin, rs_bin),
        ]:
            try:
                run_case(f"{name} {label}", network, encryption, decryption,
                         connections, client_bin, server_bin, echo_port)
            except Exception as error:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name} {label}: {error}")
    total = len(CASES) * 2
    print(f"{total - failures}/{total} PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
