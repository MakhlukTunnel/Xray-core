#!/usr/bin/env python3
"""Randomized fingerprint distribution probe (increment 234).

Go uTLS generateRandomizedSpec with DefaultWeights, plus Xray's
init changes: the `randomized`/`randomizednoalpn` presets get a
seed fixed once per process and TLS 1.3 forced, so every dial in
one process carries the same spec; `hellorandomized*` IDs carry
no seed, so each connection generates a fresh spec (TLS 1.3 on
a 0.4 coin). The MLKEM key share is prepended on its own 0.5
coin, independent of the supported_groups coins; padding is
always present for TLS 1.3; sigalgs come only from the uTLS
pool; there is never an ECH extension slot, so randomized+ECH
fails before sending on both binaries.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
    python3 testing/interop/tls-randomized/randomized.py
"""

import os
import socket
import struct
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    capture,
    check,
    client_config,
    free_port,
    parse_hello,
    run_binary,
    socks_connect,
    stop,
    tls_stream,
    u16s,
    wait_port,
)
from ech import ECH_LIST  # noqa: E402

SIGALG_POOL = {
    0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601,
    0x0203, 0x0603, 0x0804, 0x0805, 0x0806,
}
MODERN_CIPHERS = {
    0xCCA8, 0xCCA9, 0xC02F, 0xC02B, 0xC030, 0xC02C,
    0xC027, 0xC023, 0x009C, 0x009D, 0x003C,
}
OBSOLETE_CIPHERS = {
    0xC013, 0xC009, 0xC014, 0xC00A, 0x002F, 0x0035,
    0xC012, 0x000A, 0x0005, 0xC011, 0xC007,
}


def spec_of(data):
    """Normalized spec identity of one ClientHello."""
    hello = parse_hello(data)
    exts = []
    for etype, value in hello["exts"]:
        if etype == 0x0033:  # key_share: groups only
            groups = []
            pos = 2
            while pos < len(value):
                group, slen = struct.unpack(">HH", value[pos:pos + 4])
                groups.append(group)
                pos += 4 + slen
            exts.append((etype, tuple(groups)))
        elif etype == 0x0015:  # padding: presence only
            exts.append((etype, None))
        else:
            exts.append((etype, value))
    return (tuple(hello["ciphers"]), tuple(exts))


def capture_many(binary, stream, count, timeout=30):
    """Capture `count` ClientHellos from one client process."""
    cap_port = free_port()
    socks_port = free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", cap_port))
    listener.listen(16)
    listener.settimeout(timeout)
    proc = run_binary(binary, client_config(socks_port, cap_port, stream))
    hellos = []
    try:
        assert wait_port(socks_port), "socks inbound did not start"

        def trigger():
            while len(hellos) < count:
                try:
                    s = socks_connect(socks_port, "127.0.0.1", 9)
                    s.sendall(b"hello")
                    time.sleep(0.2)
                    s.close()
                except OSError:
                    time.sleep(0.2)

        threading.Thread(target=trigger, daemon=True).start()
        deadline = time.time() + timeout
        while len(hellos) < count and time.time() < deadline:
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                break
            conn.settimeout(5)
            data = b""
            try:
                while len(data) < 65536:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) >= 5 and data[0] == 0x16:
                        record_len = struct.unpack(">H", data[3:5])[0]
                        if len(data) >= 5 + record_len:
                            break
            except socket.timeout:
                pass
            conn.close()
            if data[:1] == b"\x16":
                hellos.append(data)
        return hellos
    finally:
        listener.close()
        stop(proc)


def ext_map(data):
    return dict(parse_hello(data)["exts"])


def main():
    # Per-process spec identity: presets fixed, hellorandomized
    # fresh per connection.
    for name, fixed in [
        ("randomized", True),
        ("randomizednoalpn", True),
        ("hellorandomizedalpn", False),
        ("hellorandomized", False),
    ]:
        for label, binary in [("go", GO), ("rs", RS)]:
            hellos = capture_many(binary, tls_stream(name), 10)
            check(f"{name} {label} captured", len(hellos) >= 8,
                  f"got {len(hellos)}")
            specs = {spec_of(h) for h in hellos}
            if fixed:
                check(f"{name} {label} one spec per process",
                      len(specs) == 1, f"{len(specs)} specs")
            else:
                check(f"{name} {label} fresh spec per dial",
                      len(specs) >= 4, f"{len(specs)} specs")
            if name == "randomizednoalpn":
                check(f"{name} {label} no alpn",
                      all(0x0010 not in ext_map(h) for h in hellos))
            if name in ("randomized", "hellorandomizedalpn"):
                check(f"{name} {label} alpn present",
                      all(0x0010 in ext_map(h) for h in hellos))

    # Distribution over fresh processes (preset = one spec each).
    for label, binary in [("go", GO), ("rs", RS)]:
        mlkem_share = 0
        mlkem_group = 0
        samples = 40
        ok = True
        detail = ""
        for _ in range(samples):
            data = capture(binary, tls_stream("randomized"))
            if not data or data[0] != 0x16:
                ok = False
                detail = "no hello"
                break
            hello = parse_hello(data)
            exts = dict(hello["exts"])
            # TLS 1.3 forced: versions + key_share. (Padding is
            # always in the spec, but BoringSSL padding only
            # materializes on the wire for 256..511-byte hellos.)
            if 0x002B not in exts or 0x0033 not in exts:
                ok = False
                detail = f"exts={sorted(exts)}"
                break
            versions = u16s(exts[0x002B], 1)
            if versions not in ([0x0304, 0x0303],
                                 [0x0304, 0x0303, 0x0302, 0x0301]):
                ok = False
                detail = f"versions={versions}"
                break
            sigalgs = u16s(exts[0x000D], 2)
            if not set(sigalgs) <= SIGALG_POOL or 0x0804 not in sigalgs:
                ok = False
                detail = f"sigalgs={[hex(s) for s in sigalgs]}"
                break
            if 0x4469 in exts and exts[0x4469] != bytes([0, 3, 2]) + b"h2":
                ok = False
                detail = f"alps={exts[0x4469].hex()}"
                break
            if 0xFE0D in exts:
                ok = False
                detail = "ECH slot present"
                break
            # Cipher order by class: TLS 1.3, then modern,
            # then obsolete (removeRandomCiphers may drop any
            # of them except the first); RC4 removed under
            # TLS 1.3.
            ciphers = hello["ciphers"]
            def rank(cipher):
                if cipher in (0x1301, 0x1302, 0x1303):
                    return 0
                if cipher in MODERN_CIPHERS:
                    return 1
                if cipher in OBSOLETE_CIPHERS:
                    return 2
                return -1
            ranks = [rank(c) for c in ciphers]
            if -1 in ranks or ranks != sorted(ranks):
                ok = False
                detail = f"ciphers={[hex(c) for c in ciphers]}"
                break
            if any(c in ciphers for c in (0xC007, 0xC011, 0x0005)):
                ok = False
                detail = "RC4 under TLS 1.3"
                break
            groups = u16s(exts[0x000A], 2)
            shares = []
            pos = 2
            value = exts[0x0033]
            while pos < len(value):
                group, slen = struct.unpack(">HH", value[pos:pos + 4])
                shares.append(group)
                pos += 4 + slen
            if shares[0] not in (0x11EC, 0x001D) or 0x001D not in shares:
                ok = False
                detail = f"shares={[hex(s) for s in shares]}"
                break
            mlkem_share += shares[0] == 0x11EC
            mlkem_group += 0x11EC in groups
        check(f"randomized {label} distribution invariants", ok, detail)
        check(f"randomized {label} mlkem share coin ~0.5",
              8 <= mlkem_share <= 32, f"{mlkem_share}/{samples}")
        check(f"randomized {label} mlkem group coin ~0.71",
              16 <= mlkem_group <= 38, f"{mlkem_group}/{samples}")
        print(f"  randomized {label}: mlkem share {mlkem_share}/{samples}, "
              f"group {mlkem_group}/{samples}")

    # No ECH slot: randomized + echConfigList fails before
    # sending on both binaries.
    stream = tls_stream("randomized")
    stream["tlsSettings"]["echConfigList"] = ECH_LIST
    stream["tlsSettings"]["serverName"] = "inner.example"
    for label, binary in [("go", GO), ("rs", RS)]:
        data = capture(binary, stream)
        check(f"randomized+ech {label} no hello",
              not data or data[0] != 0x16)

    print(f"\n{len(FAILURES)} failures" if FAILURES else "\nALL PASS")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
