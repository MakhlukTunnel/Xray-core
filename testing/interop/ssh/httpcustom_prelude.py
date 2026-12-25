#!/usr/bin/env python3
"""SSH httpcustom prelude probe (increment 219).

Starts xray-rs with SSH inbounds (tcp, httpcustom,
httpcustom with custom response, httpcustom behind PROXY
protocol) and checks every prelude connection type against
the rust_proxy baseline bytes: SSH direct (real OpenSSH),
HTTP CONNECT, rawRequest single and chained (limit 4),
legacy upgrade, WebSocket RFC 6455 framed SSH, SOCKS5,
invalid data -> 400, custom response, xray-rs httpcustom
client with readResponse end-to-end, and tcp port unchanged
(no HTTP response, OpenSSH direct). PROXY protocol is the
listener layer (sockopt acceptProxyProtocol, official Xray
design), not part of the httpcustom hub.

Usage: XRAY_RS_BIN=/path/to/xray python3 httpcustom_prelude.py
"""

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
RS = os.environ.get("XRAY_RS_BIN", os.path.join(ROOT, "target/debug/xray"))
FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" {detail}" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=180):  # RSA host-key generation per inbound is slow
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def echo_server():
    port = free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_echo, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return port


def _echo(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    conn.close()


def run_binary(config):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [RS, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    proc._cfg_path = path
    return proc


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    os.unlink(proc._cfg_path)


SSH_SETTINGS = {
    "clients": [{"email": "alice@example.com", "password": "example-password"}],
    "maxChannels": 256,
    "authenticationTimeout": 60,
    "idleTimeout": 600,
}


def server_config(tcp_port, custom_port, custom_resp_port, proxy_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "ssh-tcp",
                "listen": "127.0.0.1",
                "port": tcp_port,
                "protocol": "ssh",
                "settings": SSH_SETTINGS,
                "streamSettings": {"network": "tcp", "security": "none"},
            },
            {
                "tag": "ssh-httpcustom",
                "listen": "127.0.0.1",
                "port": custom_port,
                "protocol": "ssh",
                "settings": SSH_SETTINGS,
                "streamSettings": {"network": "httpcustom", "security": "none"},
            },
            {
                "tag": "ssh-httpcustom-proxy",
                "listen": "127.0.0.1",
                "port": proxy_port,
                "protocol": "ssh",
                "settings": SSH_SETTINGS,
                "streamSettings": {
                    "network": "httpcustom",
                    "security": "none",
                    "sockopt": {"acceptProxyProtocol": True},
                },
            },
            {
                "tag": "ssh-httpcustom-resp",
                "listen": "127.0.0.1",
                "port": custom_resp_port,
                "protocol": "ssh",
                "settings": SSH_SETTINGS,
                "streamSettings": {
                    "network": "httpcustom",
                    "security": "none",
                    "httpcustomSettings": {
                        "response": "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Custom: yes\r\n\r\n"
                    },
                },
            },
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }


def recv_until(sock, marker, timeout=5):
    sock.settimeout(timeout)
    data = b""
    try:
        while marker not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data


def openssh(port, echo_port, extra=None):
    """Real OpenSSH through the port, forwarding to echo."""
    local = free_port()
    cmd = [
        "ssh", "-N", "-p", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=password",
        "-o", "PubkeyAuthentication=no",
        "-o", "ConnectTimeout=10",
        "-L", f"{local}:127.0.0.1:{echo_port}",
    ]
    if extra:
        cmd += extra
    # SSH login username is the client email (free-form label).
    cmd += ["-l", "alice@example.com", "127.0.0.1"]
    # password via SSH_ASKPASS
    fd, askpass = tempfile.mkstemp()
    with os.fdopen(fd, "w") as f:
        f.write("#!/bin/sh\necho example-password\n")
    os.chmod(askpass, 0o700)
    env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force", DISPLAY=":0")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    try:
        if not wait_port(local, timeout=15):
            return False
        payload = os.urandom(5000)
        with socket.create_connection(("127.0.0.1", local), timeout=10) as s:
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += chunk
        return got == payload
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.unlink(askpass)


def ws_frame(payload, opcode=2, mask=b"\x01\x02\x03\x04"):
    header = bytes([0x80 | opcode])
    if len(payload) < 126:
        header += bytes([0x80 | len(payload)])
    elif len(payload) < 65536:
        header += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
    else:
        header += bytes([0x80 | 127]) + struct.pack(">Q", len(payload))
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return header + mask + masked


def main():
    tcp_port, custom_port, resp_port, proxy_port = (free_port() for _ in range(4))
    echo_port = echo_server()
    server = run_binary(server_config(tcp_port, custom_port, resp_port, proxy_port))
    try:
        for port in (tcp_port, custom_port, resp_port, proxy_port):
            assert wait_port(port), port

        # tcp/raw unchanged: banner immediately, no HTTP.
        with socket.create_connection(("127.0.0.1", tcp_port), timeout=5) as s:
            data = recv_until(s, b"\r\n")
            check("tcp banner direct", data.startswith(b"SSH-"), repr(data[:40]))
        check("tcp openssh", openssh(tcp_port, echo_port))

        # SSH direct on httpcustom: server-first grace, then banner.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            data = recv_until(s, b"\r\n", timeout=5)
            check("httpcustom ssh-direct banner", data.startswith(b"SSH-"),
                  repr(data[:40]))
        check("httpcustom openssh direct", openssh(custom_port, echo_port))

        # HTTP CONNECT -> 200 Connection Established, then SSH banner.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            data = recv_until(s, b"SSH-")
            check("connect response",
                  data.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-"),
                  repr(data[:80]))

        # rawRequest single -> 200 OK CL0, then SSH banner (grace).
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            data = recv_until(s, b"SSH-")
            check("rawrequest response",
                  data.startswith(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nSSH-"),
                  repr(data[:80]))

        # rawRequest chained x4 then SSH banner line.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            for _ in range(4):
                s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                data = recv_until(s, b"\r\n\r\n")
                check("rawrequest chain 200",
                      data == b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                      repr(data[:80]))
            s.sendall(b"SSH-2.0-probe\r\n")
            data = recv_until(s, b"\r\n")
            check("rawrequest chain then ssh", data.startswith(b"SSH-"),
                  repr(data[:40]))

        # 5th rawRequest prelude -> 400.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            for _ in range(4):
                s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                recv_until(s, b"\r\n\r\n")
            s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            data = recv_until(s, b"\r\n\r\n")
            check("rawrequest 5th 400",
                  data.startswith(b"HTTP/1.1 400 Bad Request\r\n"),
                  repr(data[:80]))

        # Legacy upgrade -> default 101, then SSH banner.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n"
                      b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            data = recv_until(s, b"SSH-")
            check("legacy upgrade 101",
                  data.startswith(b"HTTP/1.1 101 Switching Protocols\r\n"
                                  b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\nSSH-"),
                  repr(data[:120]))

        # Custom response on upgrade.
        with socket.create_connection(("127.0.0.1", resp_port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n"
                      b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            data = recv_until(s, b"SSH-")
            check("custom response",
                  b"X-Custom: yes\r\n\r\nSSH-" in data, repr(data[:160]))

        # WebSocket RFC6455: 101 + accept, SSH banner in binary frame.
        key = base64.b64encode(b"0123456789abcdef").decode()
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(
                f"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n".encode())
            data = recv_until(s, b"\r\n\r\n")
            head, _, leftover = data.partition(b"\r\n\r\n")
            check("websocket 101 accept",
                  head + b"\r\n\r\n" == (f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode(),
                  repr(data[:160]))
            # server banner arrives as unmasked binary frame
            frame = leftover + (recv_until(s, b"\n", timeout=5) if b"\n" not in leftover else b"")
            check("websocket framed banner",
                  len(frame) > 2 and frame[0] == 0x82 and b"SSH-" in frame,
                  repr(frame[:60]))
            # ping -> pong (skip any SSH frames already in flight)
            s.sendall(ws_frame(b"p", opcode=9))
            pong = b""
            buf = b""
            deadline = time.time() + 5
            while time.time() < deadline and not pong:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= 2:
                    ln = buf[1] & 0x7F
                    hdr = 2
                    if ln == 126:
                        if len(buf) < 4: break
                        ln = struct.unpack(">H", buf[2:4])[0]; hdr = 4
                    elif ln == 127:
                        if len(buf) < 10: break
                        ln = struct.unpack(">Q", buf[2:10])[0]; hdr = 10
                    if len(buf) < hdr + ln:
                        break
                    frame_bytes, buf = buf[:hdr + ln], buf[hdr + ln:]
                    if frame_bytes[0] == 0x8A:
                        pong = frame_bytes
                        break
            check("websocket ping pong", pong[:3] == b"\x8a\x01p", repr(pong[:10]))

        # SOCKS5 greeting: classified, no HTTP response, SSH banner
        # after grace (prefix replayed into russh, which will fail
        # the handshake; banner still comes first).
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(b"\x05\x01\x00")
            data = recv_until(s, b"\r\n", timeout=5)
            check("socks5 no http response", data.startswith(b"SSH-"),
                  repr(data[:40]))

        # PROXY protocol v1 at the listener (acceptProxyProtocol):
        # peer identity preserved, then httpcustom SSH banner.
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(b"PROXY TCP4 203.0.113.7 127.0.0.1 12345 2222\r\n"
                      b"SSH-2.0-probe\r\n")
            data = recv_until(s, b"\r\n")
            check("proxy v1 banner", data.startswith(b"SSH-"), repr(data[:40]))

        # PROXY v2 + CONNECT.
        v2 = (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack(">H", 12)
              + socket.inet_aton("203.0.113.8") + socket.inet_aton("127.0.0.1")
              + struct.pack(">HH", 12346, 2222))
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(v2 + b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            data = recv_until(s, b"SSH-")
            check("proxy v2 connect",
                  data.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-"),
                  repr(data[:80]))

        # Invalid data (bad websocket key) -> 400.
        with socket.create_connection(("127.0.0.1", custom_port), timeout=5) as s:
            s.sendall(b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
                      b"Connection: Upgrade\r\nSec-WebSocket-Key: aGVsbG8=\r\n"
                      b"Sec-WebSocket-Version: 13\r\n\r\n")
            data = recv_until(s, b"\r\n\r\n")
            check("invalid websocket 400",
                  data == b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n"
                          b"Connection: close\r\n\r\n",
                  repr(data[:100]))

        # xray-rs httpcustom client readResponse end-to-end.
        socks_port = free_port()
        client = run_binary({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
                "protocol": "socks", "settings": {"udp": False},
            }],
            "outbounds": [{
                "tag": "proxy", "protocol": "ssh",
                "settings": {
                    "address": "127.0.0.1", "port": custom_port,
                    "username": "alice@example.com", "password": "example-password",
                },
                "streamSettings": {
                    "network": "httpcustom", "security": "none",
                    "httpcustomSettings": {
                        "host": "example.com", "path": "/tunnel",
                        "readResponse": True,
                        "rawRequest": {
                            "template": "GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]",
                            "responseTimeoutMs": 10000,
                        },
                    },
                },
            }],
        })
        try:
            assert wait_port(socks_port)
            payload = os.urandom(17000)
            with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as s:
                s.sendall(b"\x05\x01\x00")
                assert s.recv(2) == b"\x05\x00"
                s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                          + struct.pack(">H", echo_port))
                resp = s.recv(10)
                check("httpcustom client socks", resp[1] == 0, repr(resp))
                s.sendall(payload)
                got = b""
                s.settimeout(15)
                while len(got) < len(payload):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                check("httpcustom client echo 17000", got == payload,
                      f"{len(got)}/{len(payload)}")
        finally:
            stop(client)
    finally:
        stop(server)

    print(f"\n{len(FAILURES)} failures")
    if FAILURES:
        print("FAILED:", FAILURES)
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
