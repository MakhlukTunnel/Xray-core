#!/usr/bin/env python3
"""Loopback outbound probe (increment 244).

Both binaries: socks inbound -> routing inboundTag socks-in ->
loopback outbound (inboundTag loop-in, sniffing http routeOnly)
-> routing inboundTag loop-in + domain example.com -> freedom
echo; other Host -> blackhole. Echo of 17000 bytes proves the
re-dispatch, the replaced inboundTag, and sniffing-after-routing;
the blackhole case proves the sniffed domain drives routing.

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""
import json, os, socket, subprocess, sys, tempfile, threading, time

CHECKS = 0
FAIL = 0


def check(cond, label, detail=""):
    global CHECKS, FAIL
    CHECKS += 1
    if cond:
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    ready.set()
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        def relay(c=conn):
            try:
                while True:
                    data = c.recv(65536)
                    if not data:
                        break
                    c.sendall(data)
            except OSError:
                pass
            finally:
                c.close()
        threading.Thread(target=relay, daemon=True).start()


def config(socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1",
                      "port": socks_port, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [
            {"tag": "loop", "protocol": "loopback",
             "settings": {"inboundTag": "loop-in",
                          "sniffing": {"enabled": True,
                                       "destOverride": ["http", "tls"],
                                       "routeOnly": True}}},
            {"tag": "direct", "protocol": "freedom",
             "settings": {"firewall": [{"action": "allow"}]}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["socks-in"],
             "outboundTag": "loop"},
            {"type": "field", "inboundTag": ["loop-in"],
             "domain": ["domain:example.com"], "outboundTag": "direct"},
            {"type": "field", "inboundTag": ["loop-in"],
             "outboundTag": "block"},
        ]},
    }


def socks_connect(port, dest_port):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big"))
    resp = s.recv(10)
    assert resp[:2] == b"\x05\x00", resp
    return s


def recv_exact(s, n, timeout=10):
    s.settimeout(timeout)
    out = b""
    while len(out) < n:
        chunk = s.recv(min(65536, n - len(out)))
        if not chunk:
            break
        out += chunk
    return out


def run_binary(name, binary, echo_port):
    socks_port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "config.json")
        with open(path, "w") as f:
            json.dump(config(socks_port), f)
        test = subprocess.run([binary, "run", "-test", "-c", path],
                              capture_output=True, text=True, timeout=30)
        check(test.returncode == 0, f"{name} run-test loopback config",
              test.stdout + test.stderr)
        proc = subprocess.Popen([binary, "run", "-c", path],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 10
            while True:
                try:
                    probe = socket.create_connection(("127.0.0.1", socks_port), timeout=1)
                    probe.close()
                    break
                except OSError:
                    if time.time() > deadline:
                        raise
                    time.sleep(0.1)
            header = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
            payload = header + b"x" * (17000 - len(header))
            s = socks_connect(socks_port, echo_port)
            s.sendall(payload)
            got = recv_exact(s, 17000)
            check(got == payload, f"{name} loopback sniff routeOnly echo 17000",
                  f"got {len(got)} bytes")
            s.close()
            header = b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"
            s = socks_connect(socks_port, echo_port)
            s.sendall(header)
            s.settimeout(3)
            try:
                got = s.recv(4096)
            except (socket.timeout, TimeoutError):
                got = b""
            check(got == b"", f"{name} loopback other host blackholed",
                  f"got {len(got)} bytes")
            s.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    echo_port = free_port()
    ready = threading.Event()
    threading.Thread(target=echo_server, args=(echo_port, ready),
                     daemon=True).start()
    ready.wait(5)
    for name, env in [("go", "XRAY_GO_BIN"), ("rs", "XRAY_RS_BIN")]:
        binary = os.environ.get(env)
        if not binary:
            print(f"SKIP {name}: {env} unset")
            continue
        run_binary(name, binary, echo_port)
    print(f"{CHECKS - FAIL}/{CHECKS} checks passed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
