#!/usr/bin/env python3
"""TUN inbound end-to-end proof inside a throwaway network namespace.

Topology (all names carry the pid, everything is removed on exit):

  main ns                         netns xt230<pid>
  vh230a 10.230.1.1/30  <---veth--->  vh230b 10.230.1.2/30
         10.230.2.1/32 (echo)         default via 10.230.1.1 dev vh230b
                                      xtun230 10.230.0.1/30 (xray TUN)
                                      route 10.230.2.0/24 dev xtun230 metric 1

A client inside the netns talks to 10.230.2.1, which only routes via
the TUN. xray dispatches to freedom (or vless); its own outbound
socket must escape via vh230b (autoOutboundsInterface), otherwise it
loops back into the TUN. The echo server lives in the main namespace.

Usage: tun_netns.py --xray /path/to/xray [--go /path/to/xray-go]
Must run as root on Linux. Never touches routes/interfaces of the
main namespace except the temporary veth pair and its addresses.
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

PID = os.getpid()
NS = f"xt230{PID % 100000}"
TUN = "xtun230"
VH, VP = "vh230a", "vh230b"
ECHO_IP = "10.230.2.1"
TCP_PORT, UDP_PORT, VLESS_PORT = 23081, 23082, 23083
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

checks = 0
failures = []


def check(name, ok, detail=""):
    global checks
    checks += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
    if not ok:
        failures.append(name)


def run(cmd, ns=False, check_rc=True):
    full = (["ip", "netns", "exec", NS] if ns else []) + cmd
    r = subprocess.run(full, capture_output=True, text=True)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{' '.join(full)}: {r.stderr.strip()}")
    return r


def cleanup():
    run(["ip", "netns", "del", NS], check_rc=False)
    run(["ip", "link", "del", VH], check_rc=False)


def echo_servers():
    def tcp():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ECHO_IP, TCP_PORT))
        s.listen(8)
        s.settimeout(120)
        try:
            while True:
                c, _ = s.accept()
                threading.Thread(target=echo_conn, args=(c,), daemon=True).start()
        except OSError:
            pass

    def echo_conn(c):
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        c.close()

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ECHO_IP, UDP_PORT))
        s.settimeout(120)
        try:
            while True:
                data, addr = s.recvfrom(65536)
                s.sendto(data, addr)
        except OSError:
            pass

    threading.Thread(target=tcp, daemon=True).start()
    threading.Thread(target=udp, daemon=True).start()


CLIENT = r"""
import socket, sys
mode, size = sys.argv[1], int(sys.argv[2])
payload = bytes((i * 7 + 13) % 256 for i in range(size))
if mode == "tcp":
    s = socket.create_connection(("10.230.2.1", 23081), timeout=10)
    s.sendall(payload)
    got = b""
    while len(got) < size:
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    print("OK" if got == payload else f"BAD {len(got)}")
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(10)
    s.sendto(payload, ("10.230.2.1", 23082))
    got, _ = s.recvfrom(65536)
    print("OK" if got == payload else f"BAD {len(got)}")
"""


def client(mode, size):
    r = run(["python3", "-c", CLIENT, mode, str(size)], ns=True, check_rc=False)
    return r.stdout.strip() == "OK", (r.stdout + r.stderr).strip()[:200]


def tun_config(outbound):
    return {
        "log": {"loglevel": os.environ.get("TUN230_LOGLEVEL", "warning")},
        "inbounds": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": TUN,
                "mtu": 1500,
                "gateway": ["10.230.0.1/30"],
                "autoSystemRoutingTable": ["10.230.2.0/24"],
                "autoOutboundsInterface": VP,
            },
        }],
        "outbounds": [outbound],
    }


def wait_tun(proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        r = run(["ip", "route", "show", "10.230.2.0/24"], ns=True, check_rc=False)
        if TUN in r.stdout:
            return True
        time.sleep(0.2)
    return False


def scenario(label, binary, outbound, tmp, extra_checks):
    cfg = os.path.join(tmp, f"{label}.json")
    with open(cfg, "w") as f:
        json.dump(tun_config(outbound), f)
    log = open(os.path.join(tmp, f"{label}.log"), "wb")
    proc = subprocess.Popen(
        ["ip", "netns", "exec", NS, binary, "run", "-c", cfg],
        stdout=log, stderr=subprocess.STDOUT)
    try:
        up = wait_tun(proc)
        check(f"{label} tun up + route", up)
        if not up:
            log.flush()
            print(open(os.path.join(tmp, f"{label}.log")).read()[-2000:])
            return
        for mode, size in extra_checks:
            ok, detail = client(mode, size)
            check(f"{label} {mode} echo {size}B via tun", ok, detail)
            if not ok:
                log.flush()
                print(open(os.path.join(tmp, f"{label}.log")).read()[-3000:])
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()
        # route/interface must be gone with the process (Go removes
        # its routes; the device dies with the fd)
        time.sleep(0.5)
        r = run(["ip", "link", "show", TUN], ns=True, check_rc=False)
        check(f"{label} tun device removed after exit", r.returncode != 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--xray", required=True)
    ap.add_argument("--go")
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root")
        return 2
    cleanup()
    tmp = tempfile.mkdtemp(prefix="tun230-")
    try:
        run(["ip", "netns", "add", NS])
        run(["ip", "link", "add", VH, "type", "veth", "peer", "name", VP])
        run(["ip", "link", "set", VP, "netns", NS])
        run(["ip", "addr", "add", "10.230.1.1/30", "dev", VH])
        run(["ip", "addr", "add", f"{ECHO_IP}/32", "dev", VH])
        run(["ip", "link", "set", VH, "up"])
        run(["ip", "link", "set", "lo", "up"], ns=True)
        run(["ip", "addr", "add", "10.230.1.2/30", "dev", VP], ns=True)
        run(["ip", "link", "set", VP, "up"], ns=True)
        run(["ip", "route", "add", "default", "via", "10.230.1.1", "dev", VP], ns=True)
        echo_servers()
        time.sleep(0.3)

        freedom = {"tag": "direct", "protocol": "freedom"}
        scenario("rust-freedom", args.xray, freedom, tmp,
                 [("tcp", 17000), ("tcp", 200000), ("udp", 1200)])

        # vless server in the main namespace, client outbound via veth
        server_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "vless-in", "listen": "10.230.1.1", "port": VLESS_PORT,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            }],
            # freedom's default firewall blackholes private
            # destinations from vless inbounds (Go parity); the echo
            # target is private, so allow explicitly.
            "outbounds": [{
                "tag": "direct", "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            }],
        }
        scfg = os.path.join(tmp, "vless-server.json")
        with open(scfg, "w") as f:
            json.dump(server_cfg, f)
        slog = open(os.path.join(tmp, "vless-server.log"), "wb")
        server = subprocess.Popen([args.xray, "run", "-c", scfg],
                                  stdout=slog, stderr=subprocess.STDOUT)
        try:
            time.sleep(1.0)
            vless = {
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "10.230.1.1", "port": VLESS_PORT,
                    "users": [{"id": UUID, "encryption": "none"}],
                }]},
            }
            scenario("rust-vless", args.xray, vless, tmp,
                     [("tcp", 100), ("tcp", 17000)])
        finally:
            server.send_signal(signal.SIGTERM)
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
            slog.close()

        if args.go:
            scenario("go-freedom", args.go, freedom, tmp,
                     [("tcp", 17000), ("udp", 1200)])
    finally:
        cleanup()
        r = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        check("netns cleaned", NS not in r.stdout)
        r = subprocess.run(["ip", "link", "show", VH], capture_output=True, text=True)
        check("veth cleaned", r.returncode != 0)
    print(f"{checks - len(failures)}/{checks} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
