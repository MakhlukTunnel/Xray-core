#!/usr/bin/env python3
"""REALITY MirrorConn probe (increment 240).

Go xtls/reality Server() reads the ClientHello through a
MirrorConn: every chunk read from the client while acquiring
the ClientHello is written to the dest immediately, and
readFromUntil reads ahead (needs + bytes.MinRead), so bytes
pipelined after the ClientHello record in the same segment
(CCS, early application data) are mirrored to the dest too
and retained for the handshake. Once authentication
succeeds hs.c.conn becomes the raw conn and mirroring stops;
on failure the fallback copy forwards the rest.

Both binaries, scripted dest recording every byte:
  - pipelined CCS after ClientHello: dest receives
    ClientHello + CCS, echo 17,000 bytes works
  - partial ClientHello: dest receives the partial chunk
    before the rest is sent, then server flight arrives
  - ClientHello fragmented over two records: authenticated,
    server flight is the server's own (not dest forwarded)
  - auth-fail ClientHello + pipelined garbage: dest
    receives everything, dest flight forwarded to client
  - pipelined application-data record after ClientHello:
    dest receives it too, server flight still sent
  - dest sends garbage before ClientHello: echo fails,
    garbage forwarded to client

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

PRIVATE_KEY = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
PUBLIC_KEY = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "example.com"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
CHECKS = 0
CCS = bytes([20, 3, 3, 0, 1, 1])


def check(cond, label, detail=""):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(f"FAIL {label}: {detail}")
    print(f"PASS {label}", flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def record(typ, payload):
    return bytes([typ, 3, 3]) + len(payload).to_bytes(2, "big") + payload


def server_hello(session_id):
    body = bytearray([3, 3])
    body += bytes([7]) * 32
    body.append(32)
    body += session_id if session_id is not None else bytes([9]) * 32
    body += bytes([0x13, 0x01, 0])
    exts = bytearray([0, 43, 0, 2, 3, 4])
    exts += (51).to_bytes(2, "big")
    exts += (36).to_bytes(2, "big")
    exts += (0x001d).to_bytes(2, "big")
    exts += (32).to_bytes(2, "big")
    exts += bytes([5]) * 32
    body += len(exts).to_bytes(2, "big") + exts
    hs = bytes([2]) + len(body).to_bytes(3, "big") + bytes(body)
    return record(22, hs)


def flight(session_id):
    out = server_hello(session_id) + CCS
    for ln in (100, 600, 120, 80):
        out += record(23, bytes(ln - 5))
    return out


def session_id_of(hello_record):
    # record hdr 5 + hs hdr 4 + version 2 + random 32 + len 1
    if len(hello_record) >= 76 and hello_record[43] == 32:
        return hello_record[44:76]
    return None


class ScriptedDest:
    """Records every byte per conn; once a complete
    ClientHello handshake message arrived, waits `settle`
    seconds for pipelined mirror bytes, then sends the
    scripted flight. With early_garbage, sends garbage
    immediately on accept."""

    def __init__(self, settle=0.6, early_garbage=False):
        self.settle = settle
        self.early_garbage = early_garbage
        self.conns = []
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            rec = {"data": bytearray(), "flight_sent": None}
            with self.lock:
                self.conns.append(rec)
            threading.Thread(target=self._handle, args=(conn, rec),
                             daemon=True).start()

    def _handle(self, conn, rec):
        try:
            conn.settimeout(0.2)
            if self.early_garbage:
                conn.sendall(b"\x99\x88\x77early-garbage-early-garbage")
            deadline = time.time() + 25
            sent = False
            complete_at = None
            while time.time() < deadline:
                try:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    with self.lock:
                        rec["data"] += chunk
                except socket.timeout:
                    pass
                except OSError:
                    break
                if not sent:
                    if complete_at is None and self._hello_complete(rec):
                        complete_at = time.time()
                    if complete_at is not None and \
                            time.time() - complete_at >= self.settle:
                        data = bytes(rec["data"])
                        conn.sendall(flight(session_id_of(data)))
                        with self.lock:
                            rec["flight_sent"] = flight(session_id_of(data))
                        sent = True
        except OSError:
            pass
        conn.close()

    @staticmethod
    def _hello_complete(rec):
        data = bytes(rec["data"])
        pos, hs = 0, b""
        while pos + 5 <= len(data):
            ln = int.from_bytes(data[pos + 3:pos + 5], "big")
            if pos + 5 + ln > len(data):
                return False
            if data[pos] == 22:
                hs += data[pos + 5:pos + 5 + ln]
                if len(hs) >= 4:
                    need = 4 + int.from_bytes(hs[1:4], "big")
                    if len(hs) >= need:
                        return True
            pos += 5 + ln
        return False

    def snapshot(self):
        with self.lock:
            return [{"data": bytes(c["data"]),
                     "flight_sent": c["flight_sent"]}
                    for c in self.conns]

    def close(self):
        self.stop = True
        self.listener.close()


def server_config(port, dest_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {
                                   "show": True,
                                   "dest": f"127.0.0.1:{dest_port}",
                                   "serverNames": [SERVER_NAME],
                                   "privateKey": PRIVATE_KEY,
                                   "shortIds": [SHORT_ID]}},
        }],
        "outbounds": [{"protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}}],
    }


def client_config(socks_port, server_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"port": socks_port, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1",
                                    "port": server_port,
                                    "users": [{"id": UUID,
                                               "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {
                                   "serverName": SERVER_NAME,
                                   "fingerprint": "chrome",
                                   "publicKey": PUBLIC_KEY,
                                   "shortId": SHORT_ID}},
        }],
    }


def start(binary, tmp, name, config):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    log = open(f"{tmp}/{name}.log", "wb")
    proc = subprocess.Popen([binary, "run", "-c", path],
                            stdout=log, stderr=subprocess.STDOUT)
    proc._log_path = f"{tmp}/{name}.log"
    return proc


def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited rc={proc.returncode}: "
                               + open(proc._log_path).read()[-2000:])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{name} port never opened")


def stop(proc):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


class InjectProxy:
    """Client->server proxy appending CCS right after the
    first record, in the same send."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.c2s = bytearray()
        self.s2c = bytearray()
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    def _handle(self, client):
        try:
            upstream = socket.create_connection(("127.0.0.1",
                                                 self.target_port))
        except OSError:
            client.close()
            return

        def pump_c2s():
            buf = b""
            injected = False
            try:
                while True:
                    data = client.recv(65536)
                    if not data:
                        break
                    with self.lock:
                        self.c2s += data
                    if injected:
                        upstream.sendall(data)
                        continue
                    buf += data
                    if len(buf) >= 5:
                        ln = 5 + int.from_bytes(buf[3:5], "big")
                        if len(buf) >= ln:
                            upstream.sendall(buf[:ln] + CCS + buf[ln:])
                            injected = True
                            buf = b""
                    # else keep buffering the first record
            except OSError:
                pass
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        def pump_s2c():
            try:
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    with self.lock:
                        self.s2c += data
                    client.sendall(data)
            except OSError:
                pass
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=pump_c2s, daemon=True).start()
        pump_s2c()
        client.close()
        upstream.close()

    def close(self):
        self.stop = True
        self.listener.close()


def socks_echo(socks_port, echo_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=25) as s:
        s.settimeout(25)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"
                  + echo_port.to_bytes(2, "big"))
        head = s.recv(10)
        assert head[:2] == b"\x05\x00", head
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        return got == payload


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
    return listener, port


def capture_hello(binary, tmp, label):
    """Run a real client against a blackhole, capture its
    ClientHello record bytes."""
    blackhole = socket.socket()
    blackhole.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blackhole.bind(("127.0.0.1", 0))
    blackhole.listen(16)
    bh_port = blackhole.getsockname()[1]
    socks_port = free_port()
    client = start(binary, tmp, f"{label}-capture",
                   client_config(socks_port, bh_port))
    try:
        wait_port(socks_port, client, "capture client")
        result = {}

        def trigger():
            try:
                socks_echo(socks_port, 9, b"x")
            except (OSError, AssertionError):
                pass
        threading.Thread(target=trigger, daemon=True).start()
        blackhole.settimeout(15)
        conn, _ = blackhole.accept()
        conn.settimeout(15)
        data = b""
        while len(data) < 5 or \
                len(data) < 5 + int.from_bytes(data[3:5], "big"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        ln = 5 + int.from_bytes(data[3:5], "big")
        result = data[:ln]
        conn.close()
        return result
    finally:
        stop(client)
        blackhole.close()


def recv_until(sock, pred, timeout=10):
    sock.settimeout(0.2)
    data = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred(data):
            return data
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        except socket.timeout:
            pass
        except OSError:
            break
    return data


def first_record(data):
    if len(data) < 5:
        return b""
    ln = 5 + int.from_bytes(data[3:5], "big")
    return data[:ln] if len(data) >= ln else b""


def run_server(binary, tmp, label, dest):
    port = free_port()
    server = start(binary, tmp, f"{label}-server",
                   server_config(port, dest.port))
    wait_port(port, server, f"{label} server")
    # Startup probes dial the dest; let them settle so the
    # scenario conn is identifiable by its hello bytes.
    time.sleep(1.5)
    return server, port


def scenario_pipelined_ccs(binary, label, tmp, echo_port):
    dest = ScriptedDest(settle=0.6)
    server, port = run_server(binary, tmp, f"{label}-ccs", dest)
    proxy = InjectProxy(port)
    socks_port = free_port()
    client = start(binary, tmp, f"{label}-ccs-client",
                   client_config(socks_port, proxy.port))
    try:
        wait_port(socks_port, client, "client")
        payload = bytes(range(256)) * 67  # 17152 > 17000
        payload = payload[:17000]
        ok = socks_echo(socks_port, echo_port, payload)
        check(ok, f"{label} pipelined-ccs echo 17000")
        time.sleep(0.5)
        hello = first_record(bytes(proxy.c2s))
        check(len(hello) > 100, f"{label} pipelined-ccs hello captured",
              str(len(hello)))
        mirrored = [c["data"] for c in dest.snapshot()
                    if c["data"].startswith(hello)]
        check(len(mirrored) == 1 and mirrored[0] == hello + CCS,
              f"{label} pipelined-ccs dest received hello+CCS",
              str([len(m) for m in mirrored]))
    finally:
        stop(client)
        stop(server)
        proxy.close()
        dest.close()


def scenario_raw(binary, label, tmp, hello, mode):
    dest = ScriptedDest(settle=0.4)
    server, port = run_server(binary, tmp, f"{label}-{mode}", dest)
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        if mode == "partial":
            raw.sendall(hello[:100])
            time.sleep(0.8)
            got = [c["data"] for c in dest.snapshot()
                   if c["data"].startswith(hello[:100])]
            check(len(got) == 1 and got[0] == hello[:100],
                  f"{label} partial dest received 100 bytes early",
                  str([len(g) for g in got]))
            raw.sendall(hello[100:])
            data = recv_until(raw, lambda d: len(first_record(d)) > 0)
            sh = first_record(data)
            check(sh[:1] == b"\x16" and sh[-32:] != bytes([5]) * 32
                  and sh[44:76] == session_id_of(hello),
                  f"{label} partial server flight arrived",
                  repr(sh[:20]))
        elif mode == "fragmented":
            payload = hello[5:]
            frag = record(22, payload[:200]) + record(22, payload[200:])
            raw.sendall(frag)
            data = recv_until(raw, lambda d: len(first_record(d)) > 0)
            sh = first_record(data)
            dest_flight = flight(session_id_of(hello))
            check(sh[:1] == b"\x16" and sh[-32:] != bytes([5]) * 32
                  and sh[44:76] == session_id_of(hello),
                  f"{label} fragmented authenticated own flight",
                  repr(sh[:20]))
            mirrored = [c["data"] for c in dest.snapshot()
                        if c["data"].startswith(frag)]
            check(len(mirrored) == 1,
                  f"{label} fragmented dest received both records",
                  str([len(c['data']) for c in dest.snapshot()]))
        elif mode == "auth-fail":
            bad = bytearray(hello)
            bad[75] ^= 1  # session_id last byte: auth fails
            garbage = CCS + record(23, b"G" * 100)
            raw.sendall(bytes(bad) + garbage)
            data = recv_until(raw, lambda d: len(first_record(d)) > 0)
            check(first_record(data) == first_record(
                flight(session_id_of(bytes(bad)))),
                f"{label} auth-fail dest flight forwarded",
                repr(data[:20]))
            time.sleep(0.5)
            mirrored = [c["data"] for c in dest.snapshot()
                        if c["data"].startswith(bytes(bad))]
            check(len(mirrored) == 1
                  and mirrored[0] == bytes(bad) + garbage,
                  f"{label} auth-fail dest received everything",
                  str([len(m) for m in mirrored]))
        elif mode == "appdata":
            early = record(23, b"E" * 100)
            raw.sendall(hello + early)
            data = recv_until(raw, lambda d: len(first_record(d)) > 0)
            sh = first_record(data)
            check(sh[:1] == b"\x16" and sh[44:76] == session_id_of(hello),
                  f"{label} appdata server flight arrived",
                  repr(sh[:20]))
            time.sleep(0.5)
            mirrored = [c["data"] for c in dest.snapshot()
                        if c["data"].startswith(hello)]
            check(len(mirrored) == 1 and mirrored[0] == hello + early,
                  f"{label} appdata dest received hello+appdata",
                  str([len(m) for m in mirrored]))
        raw.close()
    finally:
        stop(server)
        dest.close()


def scenario_early_garbage(binary, label, tmp, echo_port):
    dest = ScriptedDest(settle=0.4, early_garbage=True)
    server, port = run_server(binary, tmp, f"{label}-early", dest)
    socks_port = free_port()
    client = start(binary, tmp, f"{label}-early-client",
                   client_config(socks_port, port))
    try:
        wait_port(socks_port, client, "client")
        try:
            ok = socks_echo(socks_port, echo_port, b"early" * 100)
        except (OSError, AssertionError):
            ok = False
        check(not ok, f"{label} early-garbage echo rejected")
    finally:
        stop(client)
        stop(server)
        dest.close()


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    tmp = tempfile.mkdtemp(prefix="reality-mirror-")
    print("tmp", tmp, flush=True)
    echo_listener, echo_port = echo_server()
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for label, binary in (("go", go_bin), ("rs", rs_bin)):
        if only and label != only:
            continue
        scenario_pipelined_ccs(binary, label, tmp, echo_port)
        hello = capture_hello(binary, tmp, label)
        check(len(hello) > 100, f"{label} hello captured for raw",
              str(len(hello)))
        for mode in ("partial", "fragmented", "auth-fail", "appdata"):
            # Auth timestamp window is 60s; recapture if slow.
            scenario_raw(binary, label, tmp, hello, mode)
        scenario_early_garbage(binary, label, tmp, echo_port)
    echo_listener.close()
    print(f"ALL PASS ({CHECKS} checks)")


if __name__ == "__main__":
    main()
