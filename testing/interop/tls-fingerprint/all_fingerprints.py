#!/usr/bin/env python3
"""Non-Chrome uTLS fingerprint interop probe (increment 218).

Captures the ClientHello of both binaries (official Go and
xray-rs) for every fingerprint name Go's GetFingerprint knows
and compares the normalized structure: legacy version, session
id length, cipher list, extension set and bodies (SNI, ALPN,
groups, sigalgs, versions, key shares, ECH GREASE shape,
padding), extension order for fixed-order profiles, and JA3
(wire order and sorted). GREASE values are normalized.

Randomized profiles are checked structurally (TLS 1.3/ALPN
presence, pools) because both sides generate them randomly;
`random` must match one of the modern profiles.

Usage:
  XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
    python3 testing/interop/tls-fingerprint/all_fingerprints.py
"""

import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    capture,
    check,
    echo_server,
    is_grease,
    matrix_pair,
    norm_values,
    parse_hello,
    run_interop,
    tls_stream,
    u16s,
)

DETERMINISTIC = [
    "",
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "unsafe",
    "hellogolang",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellofirefox_120",
    "hellofirefox_148",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "hellochrome_115_pq",
    "hellochrome_120",
    "hellochrome_120_pq",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloios_13",
    "helloios_14",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_106",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hellosafari_26_3",
    "hello360_auto",
    "hello360_7_5",
    "hello360_11_0",
    "helloqq_auto",
    "helloqq_11_1",
]

# Profiles whose extension order uTLS shuffles per hello.
SHUFFLE = {
    "",
    "chrome",
    "hellochrome_auto",
    "hellochrome_106_shuffle",
    "hellochrome_115_pq",
    "hellochrome_120",
    "hellochrome_120_pq",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
}

EMPTY_PSK = [
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq_psk",
]

MODERN = [
    "hellofirefox_148",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "hellosafari_26_3",
]


def normalize(hello):
    ext = {}
    order = []
    for etype, value in hello["exts"]:
        key = "G" if is_grease(etype) else etype
        order.append(key)
        ext.setdefault(key, []).append(value)
    out = {
        "legacy": hello["legacy"],
        "sid_len": hello["sid_len"],
        "ciphers": norm_values(hello["ciphers"]),
        "ext_order": order,
        "ext_set": sorted(str(k) for k in ext),
        "grease_ext_bodies": sorted(len(v) for v in ext.get("G", [])),
        "record_len": hello["record_len"],
    }
    bodies = {}
    for etype, values in ext.items():
        if etype == "G":
            continue
        value = values[0]
        if etype == 0x000A:
            bodies[etype] = norm_values(u16s(value, 2))
        elif etype == 0x000D:
            bodies[etype] = norm_values(u16s(value, 2))
        elif etype == 0x002B:
            bodies[etype] = norm_values(u16s(value, 1))
        elif etype == 0x0033:
            shares = []
            pos = 2
            while pos < len(value):
                group, slen = struct.unpack(">HH", value[pos : pos + 4])
                shares.append(("G" if is_grease(group) else group, slen))
                pos += 4 + slen
            bodies[etype] = shares
        elif etype == 0xFE0D:
            bodies[etype] = {
                "type": value[0],
                "kdf": struct.unpack(">H", value[1:3])[0],
                "aead": struct.unpack(">H", value[3:5])[0],
                "enc_len": struct.unpack(">H", value[6:8])[0],
                "payload_len": len(value) - 42,
            }
        elif etype == 0x0015:
            bodies[etype] = len(value)
        elif etype == 0x0023:
            bodies[etype] = len(value)
        else:
            bodies[etype] = value.hex()
    out["bodies"] = bodies

    def ja3(ext_order):
        groups = u16s(ext[0x000A][0], 2) if 0x000A in ext else []
        points = ext[0x000B][0][1:] if 0x000B in ext else b""
        return ",".join(
            [
                str(hello["legacy"]),
                "-".join(str(c) for c in hello["ciphers"] if not is_grease(c)),
                "-".join(str(e) for e in ext_order if e != "G"),
                "-".join(str(g) for g in groups if not is_grease(g)),
                "-".join(str(b) for b in points),
            ]
        )

    out["ja3"] = ja3(order)
    out["ja3_md5"] = hashlib.md5(out["ja3"].encode()).hexdigest()
    out["ja3_sorted"] = ja3(sorted(k for k in ext if k != "G"))
    out["ja3_sorted_md5"] = hashlib.md5(out["ja3_sorted"].encode()).hexdigest()
    return out


def capture_norm(binary, stream):
    data = capture(binary, stream)
    if not data or data[0] != 0x16:
        return None
    return normalize(parse_hello(data))


def compare(name, stream, shuffle=False):
    go = capture_norm(GO, stream)
    rs = capture_norm(RS, stream)
    check(f"{name} hello present", go is not None and rs is not None,
          f"go={go is not None} rs={rs is not None}")
    if go is None or rs is None:
        return
    for key in ["legacy", "sid_len", "ciphers", "ext_set", "grease_ext_bodies",
                "bodies", "ja3_sorted", "ja3_sorted_md5"]:
        # ECH GREASE payload length/AEAD are random within a set;
        # compare shape separately below.
        go_v, rs_v = go[key], rs[key]
        if key == "bodies":
            go_v = {k: v for k, v in go_v.items() if k != 0xFE0D}
            rs_v = {k: v for k, v in rs_v.items() if k != 0xFE0D}
        # Padding extension presence depends on the random ECH
        # GREASE payload length (BoringSSL 256..512 rule), so it
        # may appear on only one side when ECH GREASE is present.
        if 0xFE0D in go["bodies"] or 0xFE0D in rs["bodies"]:
            if key == "ext_set":
                go_v = [k for k in go_v if k != "21"]
                rs_v = [k for k in rs_v if k != "21"]
            elif key == "bodies":
                go_v = {k: v for k, v in go_v.items() if k != 0x0015}
                rs_v = {k: v for k, v in rs_v.items() if k != 0x0015}
            elif key in ("ja3_sorted", "ja3_sorted_md5"):
                continue
        check(f"{name} {key}", go_v == rs_v, f"go={go_v} rs={rs_v}")
    if not shuffle:
        check(f"{name} ext_order", go["ext_order"] == rs["ext_order"],
              f"go={go['ext_order']} rs={rs['ext_order']}")
        check(f"{name} ja3", go["ja3"] == rs["ja3"],
              f"go={go['ja3']} rs={rs['ja3']}")
        check(f"{name} record_len", go["record_len"] == rs["record_len"],
              f"go={go['record_len']} rs={rs['record_len']}")
    else:
        check(f"{name} ext bracket",
              go["ext_order"][0] == rs["ext_order"][0]
              and (go["ext_order"][-1] == rs["ext_order"][-1]
                   or 0x0015 in (go["ext_order"][-1], rs["ext_order"][-1])),
              f"go={go['ext_order']} rs={rs['ext_order']}")
    for label, norm in [("go", go), ("rs", rs)]:
        ech = norm["bodies"].get(0xFE0D)
        if ech is not None:
            check(f"{name} {label} ech shape",
                  ech["type"] == 0 and ech["kdf"] == 1
                  and ech["aead"] in (1, 3) and ech["enc_len"] == 32
                  and ech["payload_len"] > 0,
                  f"ech={ech}")
    print(f"  {name or 'empty'} ja3_sorted_md5={rs['ja3_sorted_md5']}")


def reality_stream(fingerprint):
    return {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "serverName": "example.com",
            "fingerprint": fingerprint,
            "publicKey": "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0",
            "shortId": "0123456789abcdef",
        },
    }


def main():
    for name in DETERMINISTIC:
        compare(f"tls-{name or 'empty'}", tls_stream(name), shuffle=name in SHUFFLE)

    # Websocket ALPN rewrite on non-Chrome profiles.
    for name in ["firefox", "safari", "android", "360", "hellofirefox_102"]:
        compare(f"ws-tls-{name}", tls_stream(name, network="ws"))
    # TCP with manual ALPN http/1.1 also rewrites in Go.
    compare("tcp-alpn11-firefox", tls_stream("firefox", alpn=["http/1.1"]))
    # Manual ALPN otherwise does not reach the wire (profile ALPN).
    compare("tcp-alpn-h3-firefox", tls_stream("firefox", alpn=["h3"]))

    # REALITY with non-Chrome fingerprints.
    for name in ["firefox", "safari", "edge", "ios", "qq"]:
        compare(f"reality-{name}", reality_stream(name))
    # TLS 1.2-only fingerprint: REALITY cannot establish, no hello.
    for name in ["android", "hellofirefox_55"]:
        for label, binary in [("go", GO), ("rs", RS)]:
            norm = capture_norm(binary, reality_stream(name))
            check(f"reality-{name} {label} no hello", norm is None)

    # Empty-PSK Chrome betas fail before sending in Go.
    for name in EMPTY_PSK:
        for label, binary in [("go", GO), ("rs", RS)]:
            norm = capture_norm(binary, tls_stream(name))
            check(f"tls-{name} {label} no hello", norm is None)

    # random: one of the modern profiles on each side.
    modern = {}
    for name in MODERN:
        modern[name] = capture_norm(RS, tls_stream(name))
    for label, binary in [("go", GO), ("rs", RS)]:
        norm = capture_norm(binary, tls_stream("random"))
        ok = norm is not None and any(
            norm["ciphers"] == m["ciphers"]
            and norm["ext_set"] == m["ext_set"]
            and norm["ja3_sorted"] == m["ja3_sorted"]
            for m in modern.values()
        )
        check(f"random {label} is modern", ok)

    # Randomized structural checks.
    for name, want_alpn, want_tls13 in [
        ("randomized", True, True),
        ("randomizednoalpn", False, True),
        ("hellorandomizedalpn", True, None),
        ("hellorandomizednoalpn", False, None),
        ("hellorandomized", None, None),
    ]:
        for label, binary in [("go", GO), ("rs", RS)]:
            norm = capture_norm(binary, tls_stream(name))
            check(f"{name} {label} hello", norm is not None)
            if norm is None:
                continue
            has_alpn = 0x0010 in norm["bodies"]
            has_tls13 = 0x002B in norm["bodies"]
            if want_alpn is not None:
                check(f"{name} {label} alpn={want_alpn}", has_alpn == want_alpn)
            if want_tls13 is not None:
                check(f"{name} {label} tls13={want_tls13}", has_tls13 == want_tls13)
            if has_tls13:
                shares = norm["bodies"].get(0x0033, [])
                check(f"{name} {label} first share not p256",
                      bool(shares) and shares[0][0] != 0x0017,
                      f"shares={shares}")

    # Traffic both directions with non-Chrome fingerprints
    # (17000-byte echo through vless tcp tls / reality).
    # Known upstream/legacy limits, verified against Go-Go:
    # - tls-360: the 360_7_5 profile offers only CBC/RC4/3DES
    #   ciphers; rustls cannot negotiate them (Go-Go works).
    # - reality firefox/safari/edge: auth requires an
    #   X25519MLKEM768 share before the optional X25519 share.
    #   firefox/safari carry it and are accepted by both
    #   servers (the failures recorded in increment 218 were
    #   dest-flight dependent; see increment 233 and
    #   testing/interop/reality-fingerprint), edge does not
    #   and falls back in both.
    echo_port, _listener = echo_server()
    for name in ["firefox", "safari", "edge", "android", "ios",
                 "qq", "hellogolang", "unsafe", "randomized"]:
        for label, client_bin, server_bin in [
            ("go-client rs-server", GO, RS),
            ("rs-client go-server", RS, GO),
        ]:
            client, server = matrix_pair("vless-tcp-tls")
            client["outbounds"][0]["streamSettings"]["tlsSettings"][
                "fingerprint"
            ] = name
            run_interop(f"traffic tls-{name} {label}", client_bin,
                        server_bin, client, server, echo_port)
    for name, expect in [
        ("firefox", {"go-client rs-server": True,
                     "rs-client go-server": True,
                     "go-client go-server": True}),
        ("safari", {"go-client rs-server": True,
                    "rs-client go-server": True,
                    "go-client go-server": True}),
        ("edge", {"go-client rs-server": False,
                  "rs-client go-server": False,
                  "go-client go-server": False}),
    ]:
        for label, client_bin, server_bin in [
            ("go-client rs-server", GO, RS),
            ("rs-client go-server", RS, GO),
            ("go-client go-server", GO, GO),
        ]:
            client, server = matrix_pair("vless-tcp-reality")
            client["outbounds"][0]["streamSettings"]["realitySettings"][
                "fingerprint"
            ] = name
            before = len(FAILURES)
            run_interop(f"traffic reality-{name} {label} "
                        f"expect={'ok' if expect[label] else 'fail'}",
                        client_bin, server_bin, client, server, echo_port)
            # run_interop checks success; invert when failure is
            # the expected parity outcome.
            if not expect[label] and len(FAILURES) > before:
                FAILURES.pop()
                print(f"PASS traffic reality-{name} {label} failed as Go")

    print(f"\n{len(FAILURES)} failures")
    if FAILURES:
        print("FAILED:", FAILURES)
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
