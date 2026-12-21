#!/usr/bin/env python3
"""Increment 197 interop: app/metrics runtime from real JSON configs,
same config on the Rust and official Go binaries.

Usage: metrics_config.py <rust-xray> <go-xray>

Cases per binary:
  listen  metrics {"listen": ...} (JSON path defaults tag "Metrics"),
          stats + policy counters + observatory; traffic through a
          socks inbound first, then /debug/vars shape, pprof surface.
  tag     metrics {"tag": "metrics_out"} reached through a dokodemo
          inbound routed to the metrics outbound (Go scenario shape).

Compared across binaries: /debug/vars key set and stats nesting,
observatory presence, pprof status codes and the goroutine header.
Memstats/cmdline values and profile bodies are runtime-specific and
only shape-checked (Go pprof has no exact Rust equivalent).
"""
import json
import socket
import struct
import subprocess
import sys
import threading
import time

FREEDOM = {
    "tag": "direct",
    "protocol": "freedom",
    "settings": {"firewall": [{"action": "allow"}]},
}
POLICY = {
    "system": {
        "statsInboundUplink": True,
        "statsInboundDownlink": True,
        "statsOutboundUplink": True,
        "statsOutboundDownlink": True,
    }
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def echo_tcp(port, ready):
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


def run_xray(binary, config, name):
    path = f"/tmp/metrics-interop-{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    time.sleep(1.5)
    if proc.poll() is not None:
        out = proc.stdout.read() if proc.stdout else ""
        raise RuntimeError(f"{name} exited early: {out[-2000:]}")
    return proc


def http_get(port, path):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
        raw = b""
        while b"\r\n\r\n" not in raw:
            data = s.recv(65536)
            if not data:
                break
            raw += data
        head, _, body = raw.partition(b"\r\n\r\n")
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                name, value = line.split(b":", 1)
                headers[name.strip().lower()] = value.strip()
        if headers.get(b"transfer-encoding") == b"chunked":
            decoded = b""
            rest = body
            while True:
                while b"\r\n" not in rest:
                    rest += s.recv(65536)
                line, _, rest = rest.partition(b"\r\n")
                size = int(line.strip() or b"0", 16)
                if size == 0:
                    break
                while len(rest) < size + 2:
                    rest += s.recv(65536)
                decoded += rest[:size]
                rest = rest[size + 2:]
            body = decoded
        else:
            length = int(headers.get(b"content-length", b"0"))
            while len(body) < length:
                data = s.recv(65536)
                if not data:
                    break
                body += data
            body = body[:length]
    status = int(head.split()[1])
    return status, head.decode(errors="replace"), body


def socks_echo(socks_port, target_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port)
        )
        reply = s.recv(10)
        assert reply[1] == 0, f"socks connect reply {reply!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        assert got == payload


def check_vars(port, expect_observatory):
    status, head, body = http_get(port, "/debug/vars")
    assert status == 200, (status, body[:200])
    assert "application/json" in head.lower(), head
    payload = json.loads(body)
    for key in ("cmdline", "memstats", "stats", "observatory"):
        assert key in payload, f"missing {key}: {sorted(payload)}"
    assert isinstance(payload["cmdline"], list)
    assert isinstance(payload["memstats"], dict) and payload["memstats"].get("Sys", 0) > 0
    stats = payload["stats"]
    for seed in ("inbound", "outbound", "user"):
        assert seed in stats, f"stats missing {seed}: {stats}"
    if expect_observatory:
        assert isinstance(payload["observatory"], dict), payload["observatory"]
    else:
        assert payload["observatory"] is None, payload["observatory"]
    return payload


def check_pprof(port):
    status, _, body = http_get(port, "/debug/pprof/goroutine?debug=1")
    assert status == 200 and body.startswith(b"goroutine profile: total"), (status, body[:120])
    for path, want in [
        ("/debug/pprof/", 200),
        ("/debug/pprof/cmdline", 200),
        ("/debug/pprof/symbol", 200),
        ("/debug/pprof/nope", 404),
        ("/other", 404),
    ]:
        status, _, _ = http_get(port, path)
        assert status == want, (path, status, want)


def listen_case(label, binary):
    echo_port, socks_port, metrics_port = free_port(), free_port(), free_port()
    ready = threading.Event()
    threading.Thread(target=echo_tcp, args=(echo_port, ready), daemon=True).start()
    ready.wait(5)
    config = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "policy": POLICY,
        "metrics": {"listen": f"127.0.0.1:{metrics_port}"},
        "observatory": {
            "subjectSelector": ["direct"],
            "probeURL": f"http://127.0.0.1:{echo_port}/",
            "probeInterval": "10s",
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [FREEDOM],
    }
    proc = run_xray(binary, config, f"{label}-listen")
    try:
        socks_echo(socks_port, echo_port, b"metrics-interop-payload" * 10)
        time.sleep(0.3)
        payload = check_vars(metrics_port, expect_observatory=True)
        inbound = payload["stats"]["inbound"].get("socks-in", {})
        assert inbound.get("uplink", 0) > 0, f"{label} inbound counters {payload['stats']}"
        assert inbound.get("downlink", 0) > 0, f"{label} inbound counters {payload['stats']}"
        check_pprof(metrics_port)
        print(f"PASS {label}-listen")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def tag_case(label, binary):
    doko_port, echo_port = free_port(), free_port()
    config = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "metrics": {"tag": "metrics_out"},
        "inbounds": [
            {
                "tag": "metrics_in",
                "listen": "127.0.0.1",
                "port": doko_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": echo_port, "network": "tcp"},
            }
        ],
        "outbounds": [FREEDOM],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["metrics_in"], "outboundTag": "metrics_out"}
            ]
        },
    }
    proc = run_xray(binary, config, f"{label}-tag")
    try:
        check_vars(doko_port, expect_observatory=False)
        check_pprof(doko_port)
        print(f"PASS {label}-tag")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def main():
    rust, go = sys.argv[1], sys.argv[2]
    for label, binary in [("rust", rust), ("go", go)]:
        listen_case(label, binary)
        tag_case(label, binary)
    print("PASS metrics interop 4/4")


if __name__ == "__main__":
    main()
