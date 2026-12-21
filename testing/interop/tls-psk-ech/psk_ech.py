#!/usr/bin/env python3
"""PSK session resumption + ECH interop probe (increment 231).

Go behaviour audited against the official binary: GetTLSConfig
installs a process-wide session cache but sets
SessionTicketsDisabled = !enableSessionResumption, and
copyConfig drops the cache for uTLS clients. So on TCP only
fingerprint "unsafe" with enableSessionResumption resumes
(session_ticket + psk_key_exchange_modes in hello 1, PSK offer
last in hello 2, inside the inner hello under ECH); every
other fingerprint, hellogolang included, never sends a PSK.
The server issues one NewSessionTicket and accepts PSK only
with enableSessionResumption on its side. No early data
(0-RTT) is offered in any combination.

Each scenario dials twice through one client process via a
MITM that captures both ClientHellos and the server flight
record sizes (a resumed flight has no Certificate record),
and echoes 17,000 bytes per connection.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \\
    python3 testing/interop/tls-psk-ech/psk_ech.py
"""

import os
import socket
import struct
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
import ech as E  # noqa: E402
from client_hello import (  # noqa: E402
    FAILURES,
    GO,
    RS,
    check,
    client_config,
    echo_server,
    free_port,
    parse_hello,
    run_binary,
    socks_connect,
    stop,
    wait_port,
)

COMBOS = [(GO, GO, "go->go"), (RS, RS, "rs->rs"), (GO, RS, "go->rs"), (RS, GO, "rs->go")]


class Mitm:
    """Forward to the real server, capturing hello + record sizes."""

    def __init__(self, server_port):
        self.server_port = server_port
        self.port = free_port()
        self.hellos = []
        self.server_records = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", self.port))
        self.listener.listen(8)
        self.alive = True
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self.alive:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            srv = socket.create_connection(("127.0.0.1", self.server_port))
        except OSError:
            conn.close()
            return
        srec = []
        self.server_records.append(srec)

        def pump(src, dst, recs, capture_hello):
            buf = b""
            seen = 0
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    buf += data
                    while len(buf) >= 5:
                        ln = struct.unpack(">H", buf[3:5])[0]
                        if len(buf) < 5 + ln:
                            break
                        rec, buf = buf[: 5 + ln], buf[5 + ln :]
                        seen += 1
                        if recs is not None:
                            recs.append((rec[0], ln))
                        if capture_hello and seen == 1:
                            self.hellos.append(rec)
                    dst.sendall(data)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=pump, args=(srv, conn, srec, False), daemon=True).start()
        pump(conn, srv, None, True)

    def close(self):
        self.alive = False
        self.listener.close()


def hello_info(raw):
    hello = parse_hello(raw)
    exts = hello["exts"]
    types = [t for t, _ in exts]

    def body(etype):
        values = [v for t, v in exts if t == etype]
        return values[0] if values else None

    ech = body(0xFE0D)
    return {
        "types": types,
        "psk_len": len(body(0x0029) or b""),
        "psk_last": bool(types) and types[-1] == 0x0029,
        "ticket_len": None if body(0x0023) is None else len(body(0x0023)),
        "psk_modes": 0x002D in types,
        "early_data": 0x002A in types,
        "ech_len": len(ech) if ech else 0,
    }


def scenario(client_bin, server_bin, echo_port, fp, cres, sres, use_ech, tls12=False):
    server_port = free_port()
    srv_tls = {}
    if sres:
        srv_tls["enableSessionResumption"] = True
    if tls12:
        srv_tls["maxVersion"] = "1.2"
    server = run_binary(
        server_bin,
        E.server_config(
            server_port, ech_keys=E.ECH_KEYS if use_ech else None, **srv_tls
        ),
    )
    mitm = Mitm(server_port)
    stream = E.tls_client_stream(
        fingerprint=fp, ech_list=E.ECH_LIST if use_ech else None
    )
    if cres:
        stream["tlsSettings"]["enableSessionResumption"] = True
    if tls12:
        stream["tlsSettings"]["maxVersion"] = "1.2"
    socks_port = free_port()
    client = run_binary(client_bin, client_config(socks_port, mitm.port, stream))
    echoes = []
    try:
        wait_port(socks_port)
        wait_port(server_port)
        for _ in range(2):
            try:
                s = socks_connect(socks_port, "127.0.0.1", echo_port)
                payload = b"A" * 17000
                s.sendall(payload)
                got = b""
                s.settimeout(10)
                while len(got) < len(payload):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                echoes.append(got == payload)
                s.close()
            except (OSError, AssertionError):
                echoes.append(False)
            time.sleep(0.4)
    finally:
        stop(client)
        stop(server)
        mitm.close()
    hellos = []
    for raw in mitm.hellos[:2]:
        try:
            hellos.append(hello_info(raw))
        except (AssertionError, struct.error, IndexError):
            hellos.append(None)
    return echoes, hellos, mitm.server_records


def resumed_flight(server_records):
    """Second server flight much smaller: no Certificate record."""
    if len(server_records) < 2:
        return False
    first = sum(ln for _, ln in server_records[0][:4])
    second = sum(ln for _, ln in server_records[1][:4])
    return second < first - 300


def run_case(echo_port, label, fp, cres, sres, use_ech, expect, tls12=False):
    for client_bin, server_bin, combo in COMBOS:
        echoes, hellos, records = scenario(
            client_bin, server_bin, echo_port, fp, cres, sres, use_ech, tls12
        )
        name = f"{label} {combo}"
        ok = echoes == [True, True] and len(hellos) == 2 and all(hellos)
        if ok:
            h1, h2 = hellos
            ok = not h1["early_data"] and not h2["early_data"]
            if expect == "resume":
                ok = (
                    ok
                    and h1["ticket_len"] is not None
                    and h1["psk_modes"]
                    and h1["psk_len"] == 0
                    and h2["psk_len"] > 0
                    and h2["psk_last"]
                    and resumed_flight(records)
                )
            elif expect == "offer-no-ticket":
                ok = (
                    ok
                    and h1["ticket_len"] is not None
                    and h1["psk_modes"]
                    and h2["psk_len"] == 0
                    and not resumed_flight(records)
                )
            elif expect == "no-resume-native":
                ok = (
                    ok
                    and h1["ticket_len"] is None
                    and not h1["psk_modes"]
                    and h2["psk_len"] == 0
                    and not resumed_flight(records)
                )
            elif expect == "no-resume-profile":
                # uTLS profile carries ticket/psk_modes extensions
                # but copyConfig drops the cache: never a PSK.
                ok = ok and h2["psk_len"] == 0 and not resumed_flight(records)
            elif expect == "ech-resume":
                ok = (
                    ok
                    and h1["ticket_len"] is None
                    and h1["psk_modes"]
                    and h1["psk_len"] == 0
                    and h2["psk_len"] == 0
                    and h2["ech_len"] > h1["ech_len"] + 40
                    and resumed_flight(records)
                )
            elif expect == "ech-no-resume":
                ok = (
                    ok
                    and h2["psk_len"] == 0
                    and h2["ech_len"] == h1["ech_len"]
                    and not resumed_flight(records)
                )
            elif expect == "tls12-resume":
                ok = (
                    ok
                    and h1["ticket_len"] == 0
                    and not h1["psk_modes"]
                    and (h2["ticket_len"] or 0) > 0
                    and resumed_flight(records)
                )
            elif expect == "tls12-no-resume":
                ok = ok and h1["ticket_len"] is None and h2["ticket_len"] is None
        check(name, ok, f"echoes={echoes} hellos={hellos} records={records}")


def main():
    echo_port, _listener = echo_server()
    # TLS 1.3, no ECH.
    run_case(echo_port, "unsafe cres1 sres1", "unsafe", True, True, False, "resume")
    run_case(
        echo_port, "unsafe cres1 sres0", "unsafe", True, False, False, "offer-no-ticket"
    )
    run_case(
        echo_port, "unsafe cres0 sres1", "unsafe", False, True, False, "no-resume-native"
    )
    run_case(
        echo_port, "unsafe cres0 sres0", "unsafe", False, False, False, "no-resume-native"
    )
    run_case(
        echo_port,
        "hellogolang cres1 sres1",
        "hellogolang",
        True,
        True,
        False,
        "no-resume-native",
    )
    run_case(
        echo_port, "chrome cres1 sres1", "chrome", True, True, False, "no-resume-profile"
    )
    # ECH: PSK offer lives in the inner hello only.
    run_case(echo_port, "ech unsafe cres1 sres1", "unsafe", True, True, True, "ech-resume")
    run_case(
        echo_port, "ech unsafe cres0 sres1", "unsafe", False, True, True, "ech-no-resume"
    )
    run_case(
        echo_port, "ech chrome cres1 sres1", "chrome", True, True, True, "ech-no-resume"
    )
    # Known deviation: Go hellogolang+ECH fails the handshake
    # (bad record MAC, uTLS HelloGolang inner transcript);
    # xray-rs completes it. Recorded, not mimicked.
    for client_bin, server_bin, combo in COMBOS:
        echoes, _hellos, _records = scenario(
            client_bin, server_bin, echo_port, "hellogolang", True, True, True
        )
        if client_bin == GO:
            check(f"ech hellogolang go-client-bug {combo}", echoes == [False, False])
        else:
            check(f"ech hellogolang {combo}", echoes == [True, True])
    # TLS 1.2 session tickets.
    run_case(
        echo_port,
        "tls12 unsafe cres1 sres1",
        "unsafe",
        True,
        True,
        False,
        "tls12-resume",
        tls12=True,
    )
    run_case(
        echo_port,
        "tls12 unsafe cres0 sres0",
        "unsafe",
        False,
        False,
        False,
        "tls12-no-resume",
        tls12=True,
    )
    print(f"{'FAILURES: ' + str(FAILURES) if FAILURES else 'ALL PASS'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
