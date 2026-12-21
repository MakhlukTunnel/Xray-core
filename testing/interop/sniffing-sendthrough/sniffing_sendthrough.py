#!/usr/bin/env python3
"""Sniffing domainsExcluded/ipsExcluded + sendThrough probe (242).

Both binaries (Go official vs Rust), same JSON configs:

Sniffing: socks inbound, destOverride http, routeOnly, routing
domain:probe.example -> marked freedom (redirect backend B),
default freedom -> backend A. Excluded sniffed domains keep the
IP destination for routing (backend A); the rest route by the
sniffed domain (backend B). Prefixes: domain:/full:/keyword:/
bare(keyword)/regexp:/geosite: (crafted geosite.dat in the asset
dir), plus ipsExcluded.

sendThrough: freedom source bind, viaCidr random subnet source,
origin (inbound local), srcip (inbound source), socks outbound
carrier source, UDP source, non-local source fails, invalid
domain sendThrough rejected at config build, 17000-byte echo.

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""
import json, os, socket, struct, subprocess, sys, tempfile, threading, time

CHECKS = 0
PROCS = []
SOURCES = []
LOCK = threading.Lock()


def check(cond, label, detail=""):
    global CHECKS
    CHECKS += 1
    print(("PASS " if cond else "FAIL ") + label + (f" {detail}" if detail and not cond else ""))
    if not cond:
        raise SystemExit(f"FAILED: {label} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def backend(marker):
    """TCP echo backend prefixing replies with marker, recording sources."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 0))
    srv.listen(64)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            with LOCK:
                SOURCES.append((marker, addr[0]))
            threading.Thread(target=echo, args=(conn,), daemon=True).start()

    def echo(conn):
        try:
            conn.sendall(marker)
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def udp_backend():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("0.0.0.0", 0))
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                data, addr = srv.recvfrom(65536)
            except OSError:
                return
            with LOCK:
                SOURCES.append((b"UDP", addr[0]))
            srv.sendto(b"UDP:" + data, addr)

    threading.Thread(target=serve, daemon=True).start()
    return port


def socks_server():
    """Minimal SOCKS5 server recording the connecting source."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 0))
    srv.listen(64)
    port = srv.getsockname()[1]

    def handle(conn, addr):
        try:
            with LOCK:
                SOURCES.append((b"SOCKS", addr[0]))
            head = conn.recv(262)
            conn.sendall(b"\x05\x00")
            req = conn.recv(262)
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(req[4:8])
                dport = struct.unpack(">H", req[8:10])[0]
            elif atyp == 3:
                ln = req[4]
                host = req[5:5 + ln].decode()
                dport = struct.unpack(">H", req[5 + ln:7 + ln])[0]
            else:
                return
            upstream = socket.create_connection((host, dport), timeout=5)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            def pump(a, b):
                try:
                    while True:
                        data = a.recv(65536)
                        if not data:
                            return
                        b.sendall(data)
                except OSError:
                    pass

            threading.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            pump(upstream, conn)
        except OSError:
            pass
        finally:
            conn.close()

    def serve():
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return port


def geosite_dat():
    def field(num, payload):
        return bytes([(num << 3) | 2, len(payload)]) + payload

    def varint_field(num, value):
        return bytes([(num << 3) | 0, value])

    domain = varint_field(1, 2) + field(2, b"geo.probe.example")  # Domain type
    site = field(1, b"TEST") + field(2, domain)
    return field(1, site)


def run(binary, config, asset_dir, test_only=False):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    env = dict(os.environ, **{"xray.location.asset": asset_dir})
    if test_only:
        proc = subprocess.run([binary, "run", "-test", "-c", path],
                              capture_output=True, text=True, env=env, timeout=30)
        return proc
    proc = subprocess.Popen([binary, "run", "-c", path], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    PROCS.append(proc)
    return proc


def wait_port(port, proc, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise SystemExit(f"binary exited early: {out[-2000:]}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit(f"port {port} never opened")


def socks_connect(socks_port, dest_host, dest_port, bind=None, timeout=8):
    conn = socket.socket()
    conn.settimeout(timeout)
    if bind:
        conn.bind((bind, 0))
    conn.connect(("127.0.0.1", socks_port))
    conn.sendall(b"\x05\x01\x00")
    assert conn.recv(2) == b"\x05\x00"
    try:
        ip = socket.inet_aton(dest_host)
        req = b"\x05\x01\x00\x01" + ip + struct.pack(">H", dest_port)
    except OSError:
        host = dest_host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", dest_port)
    conn.sendall(req)
    reply = conn.recv(262)
    if len(reply) < 2 or reply[1] != 0:
        conn.close()
        raise ConnectionError(f"socks reply {reply!r}")
    return conn


def recv_exactly(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(min(65536, count - len(data)))
        if not chunk:
            break
        data += chunk
    return data


def http_via_socks(socks_port, dest_ip, dest_port, host):
    conn = socks_connect(socks_port, dest_ip, dest_port)
    conn.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = recv_exactly(conn, 2)
    conn.close()
    return data


def sniffing_config(socks_port, backend_b, excluded, ips_excluded=None):
    sniffing = {
        "enabled": True,
        "destOverride": ["http"],
        "routeOnly": True,
        "domainsExcluded": excluded,
    }
    if ips_excluded:
        sniffing["ipsExcluded"] = ips_excluded
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": True},
            "sniffing": sniffing,
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "marked", "protocol": "freedom",
             "settings": {"redirect": f"127.0.0.1:{backend_b}"}},
        ],
        "routing": {"rules": [{
            "type": "field", "domain": ["domain:probe.example"],
            "outboundTag": "marked",
        }]},
    }


def main():
    go = os.environ["XRAY_GO_BIN"]
    rs = os.environ["XRAY_RS_BIN"]
    asset_dir = tempfile.mkdtemp()
    with open(os.path.join(asset_dir, "geosite.dat"), "wb") as f:
        f.write(geosite_dat())

    port_a = backend(b"A:")
    port_b = backend(b"B:")
    port_udp = udp_backend()
    port_socks_srv = socks_server()

    excluded = [
        "domain:suffix.probe.example",
        "full:exact.probe.example",
        "keyword:kwprobe",
        "bareprobe",
        "regexp:^re[0-9]\\.probe\\.example$",
        "geosite:test",
    ]
    hosts = [
        ("a.suffix.probe.example", b"A:"),
        ("suffix.probe.example", b"A:"),
        ("exact.probe.example", b"A:"),
        ("a.exact.probe.example", b"B:"),
        ("xkwprobe.probe.example", b"A:"),
        ("xbareprobe.probe.example", b"A:"),
        ("re7.probe.example", b"A:"),
        ("reX.probe.example", b"B:"),
        ("a.geo.probe.example", b"A:"),
        ("plain.probe.example", b"B:"),
    ]
    for name, binary in [("go", go), ("rs", rs)]:
        socks_port = free_port()
        proc = run(binary, sniffing_config(socks_port, port_b, excluded), asset_dir)
        wait_port(socks_port, proc)
        for host, want in hosts:
            got = http_via_socks(socks_port, "127.0.0.1", port_a, host)
            check(got == want, f"{name} domainsExcluded {host} -> {want!r}", f"got {got!r}")
        proc.terminate()
        proc.wait(timeout=10)

        # ipsExcluded: destination IP excluded keeps IP routing.
        socks_port = free_port()
        proc = run(binary, sniffing_config(socks_port, port_b, [], ["127.0.0.2/32"]),
                   asset_dir)
        wait_port(socks_port, proc)
        got = http_via_socks(socks_port, "127.0.0.1", port_a, "plain.probe.example")
        check(got == b"B:", f"{name} ipsExcluded other IP still sniffed", f"got {got!r}")
        got = http_via_socks(socks_port, "127.0.0.2", port_a, "plain.probe.example")
        check(got == b"A:", f"{name} ipsExcluded dest IP not overridden", f"got {got!r}")
        proc.terminate()
        proc.wait(timeout=10)

    def sendthrough_config(socks_port, outbound, listen="127.0.0.1"):
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "in", "listen": listen, "port": socks_port,
                "protocol": "socks", "settings": {"udp": True},
            }],
            "outbounds": [outbound],
        }

    for name, binary in [("go", go), ("rs", rs)]:
        # Plain source bind + 17000-byte echo.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.2",
        }), asset_dir)
        wait_port(socks_port, proc)
        with LOCK:
            SOURCES.clear()
        conn = socks_connect(socks_port, "127.0.0.1", port_a)
        payload = bytes(i % 251 for i in range(17000))
        conn.sendall(payload)
        got = recv_exactly(conn, 2 + len(payload))
        conn.close()
        check(got == b"A:" + payload, f"{name} sendThrough echo 17000")
        with LOCK:
            srcs = [ip for marker, ip in SOURCES if marker == b"A:"]
        check(srcs and srcs[-1] == "127.0.0.2", f"{name} sendThrough source 127.0.0.2",
              f"sources {srcs}")
        proc.terminate(); proc.wait(timeout=10)

        # viaCidr: random source inside 127.0.0.0/30.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.0/30",
        }), asset_dir)
        wait_port(socks_port, proc)
        with LOCK:
            SOURCES.clear()
        conn = socks_connect(socks_port, "127.0.0.1", port_a)
        conn.sendall(b"cidr")
        recv_exactly(conn, 6)
        conn.close()
        with LOCK:
            srcs = [ip for marker, ip in SOURCES if marker == b"A:"]
        check(srcs and srcs[-1] in {"127.0.0.0", "127.0.0.1", "127.0.0.2", "127.0.0.3"},
              f"{name} viaCidr source in subnet", f"sources {srcs}")
        proc.terminate(); proc.wait(timeout=10)

        # origin: inbound local address is the source.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "origin",
        }, listen="127.0.0.3"), asset_dir)
        # wait_port dials 127.0.0.1; connect via the listen address.
        deadline = time.time() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.3", socks_port), timeout=1).close()
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.1)
        with LOCK:
            SOURCES.clear()
        conn = socket.socket(); conn.settimeout(8)
        conn.connect(("127.0.0.3", socks_port))
        conn.sendall(b"\x05\x01\x00"); assert conn.recv(2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", port_a))
        assert conn.recv(262)[1] == 0
        conn.sendall(b"origin")
        recv_exactly(conn, 8)
        conn.close()
        with LOCK:
            srcs = [ip for marker, ip in SOURCES if marker == b"A:"]
        check(srcs and srcs[-1] == "127.0.0.3", f"{name} sendThrough origin source",
              f"sources {srcs}")
        proc.terminate(); proc.wait(timeout=10)

        # srcip: inbound source address is the source.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "srcip",
        }), asset_dir)
        wait_port(socks_port, proc)
        with LOCK:
            SOURCES.clear()
        conn = socks_connect(socks_port, "127.0.0.1", port_a, bind="127.0.0.4")
        conn.sendall(b"srcip")
        recv_exactly(conn, 7)
        conn.close()
        with LOCK:
            srcs = [ip for marker, ip in SOURCES if marker == b"A:"]
        check(srcs and srcs[-1] == "127.0.0.4", f"{name} sendThrough srcip source",
              f"sources {srcs}")
        proc.terminate(); proc.wait(timeout=10)

        # Socks outbound carrier binds the gateway toward its server.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "proxy", "protocol": "socks", "sendThrough": "127.0.0.2",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port_socks_srv}]},
        }), asset_dir)
        wait_port(socks_port, proc)
        with LOCK:
            SOURCES.clear()
        conn = socks_connect(socks_port, "127.0.0.1", port_a)
        conn.sendall(b"carrier")
        recv_exactly(conn, 9)
        conn.close()
        with LOCK:
            srcs = [ip for marker, ip in SOURCES if marker == b"SOCKS"]
        check(srcs and srcs[-1] == "127.0.0.2", f"{name} socks outbound sendThrough source",
              f"sources {srcs}")
        proc.terminate(); proc.wait(timeout=10)

        # UDP freedom source.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.2",
        }), asset_dir)
        wait_port(socks_port, proc)
        with LOCK:
            SOURCES.clear()
        ctrl = socket.socket(); ctrl.settimeout(8)
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00"); assert ctrl.recv(2) == b"\x05\x00"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = ctrl.recv(262)
        assert reply[1] == 0, reply
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack(">H", reply[8:10])[0])
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(8)
        try:
            udp.sendto(b"\x00\x00\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", port_udp) + b"ping",
                       relay)
        except PermissionError:
            # Sandbox blocks UDP (EPERM); the VPS run proves this part.
            print(f"SKIP {name} sendThrough UDP (sandbox EPERM)")
            udp.close(); ctrl.close()
            proc.terminate(); proc.wait(timeout=10)
            continue_after_udp = True
        else:
            continue_after_udp = False
            data, _ = udp.recvfrom(65536)
            check(data[10:] == b"UDP:ping", f"{name} sendThrough UDP echo", f"got {data!r}")
            with LOCK:
                srcs = [ip for marker, ip in SOURCES if marker == b"UDP"]
            check(srcs and srcs[-1] == "127.0.0.2", f"{name} sendThrough UDP source",
                  f"sources {srcs}")
            udp.close(); ctrl.close()
            proc.terminate(); proc.wait(timeout=10)
        proc.terminate(); proc.wait(timeout=10)

        # Non-local source: dial fails in both binaries.
        socks_port = free_port()
        proc = run(binary, sendthrough_config(socks_port, {
            "tag": "direct", "protocol": "freedom", "sendThrough": "192.0.2.1",
        }), asset_dir)
        wait_port(socks_port, proc)
        failed = False
        try:
            conn = socks_connect(socks_port, "127.0.0.1", port_a, timeout=5)
            conn.sendall(b"nope")
            got = recv_exactly(conn, 6)
            failed = got != b"A:nope"
            conn.close()
        except (OSError, ConnectionError, AssertionError):
            failed = True
        check(failed, f"{name} sendThrough non-local IP fails dial")
        proc.terminate(); proc.wait(timeout=10)

        # Invalid domain sendThrough rejected at config build.
        proc = run(binary, sendthrough_config(free_port(), {
            "tag": "direct", "protocol": "freedom", "sendThrough": "example.com",
        }), asset_dir, test_only=True)
        check(proc.returncode != 0 and "unable to send through" in
              (proc.stdout + proc.stderr),
              f"{name} sendThrough domain rejected",
              f"rc={proc.returncode} out={proc.stdout[-300:]} {proc.stderr[-300:]}")

    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    try:
        main()
    finally:
        for proc in PROCS:
            if proc.poll() is None:
                proc.terminate()
