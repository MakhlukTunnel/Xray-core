#!/usr/bin/env python3
"""MASQUE quicParams plumbing probe (increment 237).

Go masque dialer/hub consume streamSettings.finalmask
.quicParams natively (no ChromeParrot): windows/idle land in
client transport parameters, congestion ""/bbr/brutal is BBR,
force-brutal is Brutal, reno leaves the default sender, and
unknown congestion is rejected by the server before bind
while the client dials first, closes H3_NO_ERROR, then
errors. This probe MITMs UDP, decrypts Initials, and
compares client TP + CONNECT-IP traffic of both binaries.
Server TP travels in EncryptedExtensions (not decryptable),
so server values are unit-tested; wire evidence is traffic
plus the unknown-congestion timing.

Needs UDP + python3-cryptography; run on the VPS:
  XRAY_GO_BIN=/tmp/xray-go XRAY_RS_BIN=target/debug/xray \
    python3 testing/interop/masque-quic-params/masque_quic_params.py
"""

import os
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "quic-chrome-parrot"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "quic-resumption"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech-quic"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from chrome_parrot import first_hello, normalize_hello, run_pair  # noqa: E402
from quic_resumption import UdpProxy  # noqa: E402
from client_hello import (FAILURES, GO, RS, check, free_port,  # noqa: E402
                          run_binary, stop, wait_port)
from ech_quic import echo_server_all, masque_pair, primary_ip, socks_inbound  # noqa: E402

CUSTOM = {
    "initStreamReceiveWindow": 1048576,
    "maxStreamReceiveWindow": 4194304,
    "initConnectionReceiveWindow": 2097152,
    "maxConnectionReceiveWindow": 8388608,
    "maxIdleTimeout": 45,
    "keepAlivePeriod": 5,
}
TP_KEYS = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x20]
COMBOS = [("go-go", GO, GO), ("rs-rs", RS, RS),
          ("rs-go", RS, GO), ("go-rs", GO, RS)]
HOST = primary_ip()


def client_params(params):
    def pair(server_port):
        server, outbound = masque_pair(
            server_port, ["h3"], ech_list=None, ech_keys=None)
        if params is not None:
            outbound["streamSettings"]["finalmask"] = {"quicParams": params}
        return server, outbound
    return pair


def server_params(params):
    def pair(server_port):
        server, outbound = masque_pair(
            server_port, ["h3"], ech_list=None, ech_keys=None)
        if params is not None:
            server["inbounds"][0]["streamSettings"]["finalmask"] = {
                "quicParams": params}
        return server, outbound
    return pair


def client_tp(captured):
    body, _ = first_hello(captured)
    if body is None:
        return None, {}
    _, _, norm = normalize_hello(body)
    return norm, norm.get(0x0039, {})


def run_unknown(client_bin, server_bin, pair, echo_port):
    """Start both ends without asserting socks: unknown
    congestion makes the masque client fail its eager dial
    at startup (Go and Rust), and the server exit at
    listen. Returns (client_started, server_packets)."""
    server_port = free_port()
    server_cfg, outbound = pair(server_port)
    proxy = UdpProxy(server_port)
    proxy.start()
    outbound["settings"]["port"] = proxy.port
    socks_port = free_port()
    client_cfg = {"log": {"loglevel": "warning"},
                  "inbounds": [socks_inbound(socks_port)],
                  "outbounds": [outbound]}
    server = run_binary(server_bin, server_cfg)
    client = run_binary(client_bin, client_cfg)
    try:
        started = wait_port(socks_port, timeout=5)
        traffic_ok = False
        if started:
            try:
                from client_hello import socks_connect
                conn = socks_connect(socks_port, HOST, echo_port)
                conn.settimeout(5)
                conn.sendall(b"x" * 100)
                traffic_ok = conn.recv(100) == b"x" * 100
                conn.close()
            except Exception:
                traffic_ok = False
        time.sleep(1)
        return traffic_ok, len(proxy.captured["server"])
    finally:
        stop(client)
        stop(server)
        proxy.close()


def main():
    echo_port = echo_server_all()

    # Default (no quicParams): native hello, quic-go TP
    # defaults, BBR standard congestion; TP identical go/rs.
    tps = {}
    for label, client_bin, server_bin in COMBOS:
        ok, captured = run_pair(client_bin, server_bin,
                                client_params(None), echo_port,
                                echo_host=HOST)
        check(f"masque-default {label} traffic", ok)
        norm, tp = client_tp(captured)
        print(f"  {label} default client tp={tp}")
        check(f"masque-default {label} hello", norm is not None)
        if norm is None:
            continue
        tps[label] = tp
        check(f"masque-default {label} no parrot tp",
              0x3128 not in tp and 0x44CD not in norm and 0xCA34 not in norm,
              f"{tp}")
        check(f"masque-default {label} idle 30s",
              tp.get(0x01) == 30000, f"{tp.get(0x01)}")
        check(f"masque-default {label} bidi streams 0",
              tp.get(0x08, 0) == 0, f"{tp.get(0x08)}")
        check(f"masque-default {label} uni streams 100",
              tp.get(0x09) == 100, f"{tp.get(0x09)}")
        check(f"masque-default {label} default windows",
              tp.get(0x05) == 2097152 and tp.get(0x04) == 3145728,
              f"{tp}")
        check(f"masque-default {label} datagram tp",
              tp.get(0x20) == 16383, f"{tp.get(0x20)}")
    if "go-go" in tps and "rs-rs" in tps:
        for key in TP_KEYS:
            check(f"masque-default tp {hex(key)} go==rs",
                  tps["go-go"].get(key, 0) == tps["rs-rs"].get(key, 0),
                  f"go={tps['go-go'].get(key)} rs={tps['rs-rs'].get(key)}")

    # Custom windows/idle land in client TP.
    for label, client_bin, server_bin in COMBOS:
        ok, captured = run_pair(client_bin, server_bin,
                                client_params(dict(CUSTOM)), echo_port,
                                echo_host=HOST)
        check(f"masque-custom {label} traffic", ok)
        _, tp = client_tp(captured)
        print(f"  {label} custom client tp={tp}")
        check(f"masque-custom {label} idle 45s",
              tp.get(0x01) == 45000, f"{tp.get(0x01)}")
        check(f"masque-custom {label} stream window",
              tp.get(0x05) == 1048576, f"{tp}")
        check(f"masque-custom {label} conn window",
              tp.get(0x04) == 2097152, f"{tp}")

    # disableChromeParrot has no effect on masque (native
    # either way), exactly like Go.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, captured = run_pair(
            client_bin, server_bin,
            client_params({"disableChromeParrot": True}), echo_port,
            echo_host=HOST)
        check(f"masque-noparrot-flag {label} traffic", ok)
        _, tp = client_tp(captured)
        check(f"masque-noparrot-flag {label} tp default",
              tp.get(0x01) == 30000 and 0x3128 not in tp, f"{tp}")

    # Congestion selections that must carry traffic, client
    # side: ""/reno/bbr/brutal(BBR)/force-brutal.
    for congestion, extra in [("", {}), ("reno", {}), ("bbr", {}),
                              ("brutal", {"brutalUp": "10 mbps"}),
                              ("force-brutal", {"brutalUp": "10 mbps"})]:
        for label, client_bin, server_bin in [("go-go", GO, GO),
                                              ("rs-rs", RS, RS)]:
            params = dict(extra, congestion=congestion)
            ok, _ = run_pair(client_bin, server_bin,
                             client_params(params), echo_port,
                             echo_host=HOST)
            check(f"masque-client-congestion-{congestion or 'empty'} "
                  f"{label} traffic", ok)

    # Unknown congestion via JSON: Go infra/conf validates
    # quicParams at config build (valid values reno, bbr,
    # brutal, force-brutal), so both binaries reject before
    # any packet; the transport-level timing (client dials
    # first, server rejects before bind) is only reachable
    # via the builder API and is implemented in the dialer/
    # hub.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        traffic_ok, server_packets = run_unknown(
            client_bin, server_bin,
            client_params({"congestion": "cubic"}), echo_port)
        check(f"masque-client-unknown {label} traffic fails",
              not traffic_ok)
        check(f"masque-client-unknown {label} rejected at build",
              server_packets == 0,
              f"server packets={server_packets}")

    # Server-side params + congestion values carry traffic.
    for label, client_bin, server_bin in COMBOS:
        ok, _ = run_pair(client_bin, server_bin,
                         server_params(dict(CUSTOM, maxIncomingStreams=16,
                                            disableStatelessReset=True)),
                         echo_port, echo_host=HOST)
        check(f"masque-server-custom {label} traffic", ok)
    for congestion, extra in [("", {}), ("reno", {}), ("bbr", {}),
                              ("brutal", {"brutalUp": "10 mbps"}),
                              ("force-brutal", {"brutalUp": "10 mbps"})]:
        for label, client_bin, server_bin in [("go-go", GO, GO),
                                              ("rs-rs", RS, RS)]:
            params = dict(extra, congestion=congestion)
            ok, _ = run_pair(client_bin, server_bin,
                             server_params(params), echo_port,
                             echo_host=HOST)
            check(f"masque-server-congestion-{congestion or 'empty'} "
                  f"{label} traffic", ok)

    # Unknown server congestion: same config-build
    # rejection, no server packets at all.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        traffic_ok, server_packets = run_unknown(
            client_bin, server_bin,
            server_params({"congestion": "cubic"}), echo_port)
        check(f"masque-server-unknown {label} traffic fails",
              not traffic_ok)
        check(f"masque-server-unknown {label} rejected before bind",
              server_packets == 0,
              f"server packets={server_packets}")

    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
