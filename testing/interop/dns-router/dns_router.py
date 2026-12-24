#!/usr/bin/env python3
"""dns-router extension probe: one UDP port routes SlowDNS by QNAME
suffix to ssh + socks SlowDNS backends in the same xray-rs process.
Longest suffix wins (probe.example points at the socks backend, so
ssh.probe.example traffic only works via the longer route).
Env: XRAY_RS_BIN. Sandbox UDP is EPERM: prints SKIP there."""
import json, os, socket, struct, subprocess, sys, tempfile, threading, time

RS = os.environ["XRAY_RS_BIN"]
PRIV = "b8e1373f5b7de4249090f75acb53a462be9cd862b447387ac027db572882396f"
PUB = "a37cbb3c8e1dd213c75be7a2ec269fcb690a1c5a32c993a92a89a05afb33ca6a"
CHECKS = 0
PROCS = []

def check(cond, name, extra=""):
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {extra}")
        raise SystemExit(f"FAILED: {name} {extra}")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def run(cfg, tmp, name):
    path = os.path.join(tmp, name)
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([RS, "run", "-c", path],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    PROCS.append(proc)
    return proc

def wait_port(port, proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"process exited: {proc.stdout.read().decode()[-2000:]}")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise SystemExit(f"port {port} never opened")

def echo_server(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(16)
    def serve():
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
    threading.Thread(target=serve, daemon=True).start()
    return srv

def socks_echo(socks_port, dest_port, payload):
    conn = socket.create_connection(("127.0.0.1", socks_port), 10)
    conn.settimeout(30)
    conn.sendall(b"\x05\x01\x00"); assert conn.recv(2) == b"\x05\x00"
    conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", dest_port))
    reply = conn.recv(10)
    assert len(reply) == 10 and reply[1] == 0, reply
    conn.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = conn.recv(65536)
        if not chunk:
            break
        got += chunk
    conn.close()
    return got

def dns_query(name, qid):
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode()
    return packet + b"\x00\x00\x10\x00\x01"

def main():
    # Sandbox blocks UDP entirely.
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.sendto(b"x", ("127.0.0.1", 9))
    except PermissionError:
        print("SKIP dns-router probe (sandbox UDP EPERM)")
        return
    probe.close()

    router, ssh_backend, socks_backend = free_port(), free_port(), free_port()
    echo_port = free_port()
    echo_server(echo_port)
    tmp = tempfile.mkdtemp(prefix="dns-router-probe-")
    slow = lambda domain: {"network": "slowdns", "security": "none",
                           "slowdnsSettings": {"domain": domain,
                                               "privateKey": PRIV, "mtu": 1232}}
    server = {"log": {"loglevel": "warning"}, "inbounds": [
        {"tag": "dns-router", "listen": "127.0.0.1", "port": router,
         "protocol": "dns-router",
         "settings": {"routes": [
             {"domain": "probe.example", "address": "127.0.0.1", "port": socks_backend},
             {"domain": "ssh.probe.example", "address": "127.0.0.1", "port": ssh_backend},
             {"domain": "socks.probe.example", "address": "127.0.0.1", "port": socks_backend}],
             "timeoutMs": 5000, "maxInflight": 8192, "statsSeconds": 0}},
        {"tag": "ssh-slowdns", "listen": "127.0.0.1", "port": ssh_backend,
         "protocol": "ssh",
         "settings": {"clients": [{"email": "alice@example.com", "password": "probe-pass"}]},
         "streamSettings": slow("ssh.probe.example")},
        {"tag": "socks-slowdns", "listen": "127.0.0.1", "port": socks_backend,
         "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
         "streamSettings": slow("socks.probe.example")},
    ], "outbounds": [{"tag": "direct", "protocol": "freedom",
                      "settings": {"firewall": [{"action": "allow"}]}}]}
    proc = run(server, tmp, "server.json")
    # SSH host-key generation can take seconds; wait until the
    # router answers REFUSED instead of sleeping a fixed time.
    deadline = time.time() + 60
    while True:
        if proc.poll() is not None:
            raise SystemExit(proc.stdout.read().decode()[-2000:])
        udp0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp0.settimeout(1)
        try:
            udp0.sendto(dns_query("unknown.example", 0x1111), ("127.0.0.1", router))
            udp0.recvfrom(65536)
            udp0.close()
            break
        except socket.timeout:
            udp0.close()
            if time.time() > deadline:
                raise SystemExit("dns-router never answered")

    # REFUSED for unknown domain, ID restored, question preserved.
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.settimeout(5)
    query = dns_query("unknown.example", 0x4242)
    udp.sendto(query, ("127.0.0.1", router))
    reply, _ = udp.recvfrom(65536)
    check(reply[:2] == b"\x42\x42", "REFUSED restores DNS ID", reply[:2].hex())
    check(reply[3] & 0x0f == 5, "unknown domain REFUSED", reply[2:4].hex())
    check(reply[12:] == query[12:], "REFUSED preserves question")
    # Case-insensitive unknown still REFUSED (not forwarded).
    udp.sendto(dns_query("UNKNOWN.EXAMPLE", 0x4243), ("127.0.0.1", router))
    reply, _ = udp.recvfrom(65536)
    check(reply[:2] == b"\x42\x43" and reply[3] & 0x0f == 5,
          "uppercase unknown REFUSED")
    # Malformed packet dropped silently.
    udp.settimeout(1.5)
    udp.sendto(b"\x00\x01\x02", ("127.0.0.1", router))
    try:
        udp.recvfrom(65536)
        check(False, "malformed dropped")
    except socket.timeout:
        check(True, "malformed dropped")
    udp.close()

    payload = bytes(range(256)) * 67  # 17152 bytes
    payload = payload[:17000]

    def client(name, outbound):
        port = free_port()
        cfg = {"log": {"loglevel": "warning"},
               "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1",
                             "port": port, "protocol": "socks",
                             "settings": {"udp": True}}],
               "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}]}
        proc = run(cfg, tmp, name)
        wait_port(port, proc)
        return port

    def slow_client(domain):
        return {"network": "slowdns", "security": "none",
                "slowdnsSettings": {"domain": domain, "publicKey": PUB,
                                    "resolver": f"udp://127.0.0.1:{router}",
                                    "qtype": "TXT", "udpLimit": 1232}}

    ssh_port = client("ssh-client.json", {
        "tag": "proxy", "protocol": "ssh",
        "settings": {"address": "127.0.0.1", "port": 2222,
                     "username": "alice@example.com", "password": "probe-pass",
                     "connectTimeout": 15, "udpEnabled": True},
        "streamSettings": slow_client("ssh.probe.example")})
    got = socks_echo(ssh_port, echo_port, payload)
    check(got == payload, "ssh SlowDNS via dns-router echo 17000 (longest suffix)",
          f"got {len(got)}")

    socks_port = client("socks-client.json", {
        "tag": "proxy", "protocol": "socks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]},
        "streamSettings": slow_client("socks.probe.example")})
    got = socks_echo(socks_port, echo_port, payload)
    check(got == payload, "socks SlowDNS via dns-router echo 17000",
          f"got {len(got)}")

    print(f"ALL PASS ({CHECKS} checks)")

if __name__ == "__main__":
    try:
        main()
    finally:
        for proc in PROCS:
            if proc.poll() is None:
                proc.terminate()
