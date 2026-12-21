#!/usr/bin/env python3
"""XHTTP quicParams plumbing probe (increment 236).

Go splithttp dialer/hub consume streamSettings.finalmask
.quicParams: disableChromeParrot switches the client to a
native QUIC hello, windows/idle/maxIncomingStreams land in
transport parameters (ChromeParrot pinning overrides them on
the client), congestion reno/bbr/force-brutal selects the
sender on both sides ("brutal" panics in Go), and the hub
applies windows/idle/maxIncomingStreams/disableStatelessReset
server-side. This probe MITMs UDP, decrypts Initials, and
compares client/server transport parameters + traffic of both
binaries.

Needs UDP + python3-cryptography; run on the VPS:
  XRAY_GO_BIN=/tmp/xray-go XRAY_RS_BIN=target/debug/xray \
    python3 testing/interop/xhttp-quic-params/xhttp_quic_params.py
"""

import copy
import os
import time
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "quic-chrome-parrot"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "quic-resumption"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech-quic"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from chrome_parrot import (  # noqa: E402
    PARROT_TP,
    first_hello,
    normalize_hello,
    packet_shape,
    run_pair,
)
from client_hello import (  # noqa: E402
    FAILURES,
    GO,
    RS,
    check,
    free_port,
    run_binary,
    stop,
    wait_port,
)
from ech_quic import echo_server_all, socks_inbound, xhttp_pair  # noqa: E402
from quic_resumption import UdpProxy, echo_roundtrip, handshake_messages  # noqa: E402

CUSTOM = {
    "initStreamReceiveWindow": 1048576,
    "maxStreamReceiveWindow": 4194304,
    "initConnectionReceiveWindow": 2097152,
    "maxConnectionReceiveWindow": 8388608,
    "maxIdleTimeout": 45,
    "keepAlivePeriod": 5,
    "maxIncomingStreams": 16,
}


def client_params(params):
    def pair(server_port):
        server, outbound = xhttp_pair(server_port, ech_list=None, ech_keys=None)
        outbound["streamSettings"]["finalmask"] = {"quicParams": params}
        return server, outbound
    return pair


def server_params(params):
    def pair(server_port):
        server, outbound = xhttp_pair(server_port, ech_list=None, ech_keys=None)
        server["inbounds"][0]["streamSettings"]["finalmask"] = {
            "quicParams": params}
        return server, outbound
    return pair


def download_params(params):
    def pair(server_port):
        server, outbound = xhttp_pair(server_port, ech_list=None, ech_keys=None)
        download = copy.deepcopy(outbound["streamSettings"])
        download["address"] = "127.0.0.1"
        download["port"] = server_port
        download["finalmask"] = {"quicParams": params}
        outbound["streamSettings"]["xhttpSettings"]["mode"] = "stream-up"
        outbound["streamSettings"]["xhttpSettings"]["downloadSettings"] = download
        return server, outbound
    return pair


def client_tp(captured):
    body, key_dcids = first_hello(captured)
    if body is None:
        return None, None, key_dcids
    _, _, norm = normalize_hello(body)
    return norm, norm.get(0x0039, {}), key_dcids


def server_tp(captured, key_dcids):
    import struct

    from chrome_parrot import normalize_tp
    hellos = [body for _, mtype, body in handshake_messages(
        captured["server"], "server", key_dcids) if mtype == 0x02]
    if not hellos:
        return None
    # ServerHello: version(2) random(32) sid(1+n) cipher(2)
    # compression(1) extensions(2+n).
    body = hellos[0]
    pos = 2 + 32
    pos += 1 + body[pos] + 2 + 1
    ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    end = pos + ext_len
    while pos < end:
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        if etype == 0x0039:
            return normalize_tp(body[pos + 4:pos + 4 + elen])
        pos += 4 + elen
    return {}


def all_client_tps(captured):
    _, key_dcids = first_hello(captured)
    hellos = [body for _, mtype, body in handshake_messages(
        captured["client"], "client", key_dcids) if mtype == 0x01]
    tps = []
    for body in hellos:
        _, _, norm = normalize_hello(body)
        tps.append(norm.get(0x0039, {}))
    return tps


def run_download(client_bin, server_bin, echo_port):
    server_port = free_port()
    server_cfg, outbound = download_params(
        {"disableChromeParrot": True})(server_port)
    up_proxy = UdpProxy(server_port)
    down_proxy = UdpProxy(server_port)
    up_proxy.start()
    down_proxy.start()
    outbound["settings"]["vnext"][0]["port"] = up_proxy.port
    outbound["streamSettings"]["xhttpSettings"]["downloadSettings"]["port"] = \
        down_proxy.port
    socks_port = free_port()
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [socks_inbound(socks_port)],
        "outbounds": [outbound],
    }
    server = run_binary(server_bin, server_cfg)
    client = run_binary(client_bin, client_cfg)
    try:
        assert wait_port(socks_port), "socks did not start"
        time.sleep(0.5)
        payload = os.urandom(17000)
        try:
            ok = echo_roundtrip(socks_port, echo_port, payload)
        except Exception as error:
            print(f"  traffic error: {error!r}")
            ok = False
        time.sleep(0.5)
        return ok, up_proxy.captured, down_proxy.captured
    finally:
        stop(client)
        stop(server)
        up_proxy.close()
        down_proxy.close()


def is_parrot_tp(tp):
    return tp.get(0x3128) == b"ORIG" and tp.get(0x01) == 30000


def main():
    echo_port = echo_server_all()
    combos = [("go-go", GO, GO), ("rs-rs", RS, RS),
              ("go-rs", GO, RS), ("rs-go", RS, GO)]

    # disableChromeParrot: native hello + Go default TP.
    # Client defaults (dialer.go): idle ConnIdleTimeout 300s,
    # MaxIncomingStreams -1 (no bidi), quic-go window defaults.
    for label, client_bin, server_bin in combos:
        ok, captured = run_pair(
            client_bin, server_bin,
            client_params({"disableChromeParrot": True}), echo_port)
        check(f"xhttp-native {label} traffic", ok)
        norm, tp, key_dcids = client_tp(captured)
        print(f"  {label} client tp={tp}")
        check(f"xhttp-native {label} hello", norm is not None)
        if norm is None:
            continue
        check(f"xhttp-native {label} no google tp",
              0x3128 not in tp and 0x11 not in tp, f"{tp}")
        check(f"xhttp-native {label} no alps/trust",
              0x44CD not in norm and 0xCA34 not in norm,
              f"{sorted(hex(e) for e in norm)}")
        check(f"xhttp-native {label} idle 300s",
              tp.get(0x01) == 300000, f"{tp.get(0x01)}")
        check(f"xhttp-native {label} bidi streams 0",
              tp.get(0x08, 0) == 0, f"{tp.get(0x08)}")
        # quic-go populateConfig defaults, probe-verified.
        check(f"xhttp-native {label} default windows",
              tp.get(0x05) == 2097152 and tp.get(0x06) == 2097152
              and tp.get(0x07) == 2097152 and tp.get(0x04) == 3145728,
              f"{tp}")
        check(f"xhttp-native {label} uni streams 100",
              tp.get(0x09) == 100, f"{tp.get(0x09)}")
        check(f"xhttp-native {label} no datagram tp",
              0x20 not in tp, f"{sorted(tp, key=str)}")
        shape = packet_shape(captured, key_dcids)
        check(f"xhttp-native {label} scid nonzero",
              shape["scid_len"] > 0, f"{shape}")

    # Native + custom windows/idle/maxIncomingStreams.
    for label, client_bin, server_bin in combos:
        params = dict(CUSTOM, disableChromeParrot=True, congestion="reno")
        ok, captured = run_pair(
            client_bin, server_bin, client_params(params), echo_port)
        check(f"xhttp-native-custom {label} traffic", ok)
        _, tp, _ = client_tp(captured)
        print(f"  {label} custom client tp={tp}")
        check(f"xhttp-native-custom {label} idle 45s",
              tp.get(0x01) == 45000, f"{tp.get(0x01)}")
        check(f"xhttp-native-custom {label} stream window",
              tp.get(0x05) == 1048576 and tp.get(0x06) == 1048576
              and tp.get(0x07) == 1048576, f"{tp}")
        check(f"xhttp-native-custom {label} conn window",
              tp.get(0x04) == 2097152, f"{tp.get(0x04)}")
        check(f"xhttp-native-custom {label} bidi streams 16",
              tp.get(0x08) == 16, f"{tp.get(0x08)}")

    # Parrot on + custom params: pinning overrides TP values.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, captured = run_pair(
            client_bin, server_bin, client_params(dict(CUSTOM)), echo_port)
        check(f"xhttp-parrot-custom {label} traffic", ok)
        _, tp, _ = client_tp(captured)
        check(f"xhttp-parrot-custom {label} tp pinned",
              tp.get(0x01) == PARROT_TP[0x01]
              and tp.get(0x04) == PARROT_TP[0x04]
              and tp.get(0x05) == PARROT_TP[0x05]
              and tp.get(0x08) == PARROT_TP[0x08]
              and tp.get(0x09) == PARROT_TP[0x09], f"{tp}")

    # Congestion selections that must carry traffic.
    for congestion, extra in [("reno", {}), ("bbr", {}),
                              ("force-brutal", {"brutalUp": "10 mbps"})]:
        for label, client_bin, server_bin in [("go-go", GO, GO),
                                              ("rs-rs", RS, RS),
                                              ("rs-go", RS, GO),
                                              ("go-rs", GO, RS)]:
            params = dict(extra, congestion=congestion)
            ok, _ = run_pair(client_bin, server_bin,
                             client_params(params), echo_port)
            check(f"xhttp-congestion-{congestion} {label} traffic", ok)

    # "brutal" on xhttp: Go panics in the dialer switch; the
    # traffic must not succeed in either binary.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, _ = run_pair(client_bin, server_bin,
                         client_params({"congestion": "brutal",
                                        "brutalUp": "10 mbps"}), echo_port)
        check(f"xhttp-congestion-brutal {label} traffic fails", not ok)

    # Server-side params: TP travels in EncryptedExtensions
    # (not MITM-decryptable), so wire evidence is traffic in
    # all combos; values are unit-tested in the transport
    # config builder.
    for label, client_bin, server_bin in combos:
        ok, _ = run_pair(client_bin, server_bin,
                         server_params(dict(CUSTOM)), echo_port)
        check(f"xhttp-server-custom {label} traffic", ok)
    for label, client_bin, server_bin in combos:
        ok, _ = run_pair(
            client_bin, server_bin,
            server_params({"disableStatelessReset": True}), echo_port)
        check(f"xhttp-server-noreset {label} traffic", ok)

    # Server congestion force-brutal / reno carry traffic.
    for congestion, extra in [("reno", {}),
                              ("force-brutal", {"brutalUp": "10 mbps"})]:
        for label, client_bin, server_bin in [("go-go", GO, GO),
                                              ("rs-rs", RS, RS)]:
            params = dict(extra, congestion=congestion)
            ok, _ = run_pair(client_bin, server_bin,
                             server_params(params), echo_port)
            check(f"xhttp-server-congestion-{congestion} {label} traffic", ok)

    # Server "brutal" also panics in Go QListener.Accept;
    # traffic must fail in both binaries.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, _ = run_pair(client_bin, server_bin,
                         server_params({"congestion": "brutal",
                                        "brutalUp": "10 mbps"}), echo_port)
        check(f"xhttp-server-congestion-brutal {label} traffic fails",
              not ok)

    # downloadSettings quicParams: download leg native while
    # upload leg stays parrot (separate MITM proxies; Go's
    # global client cache folds same-dest legs together).
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS),
                                          ("rs-go", RS, GO),
                                          ("go-rs", GO, RS)]:
        ok, up_cap, down_cap = run_download(client_bin, server_bin, echo_port)
        check(f"xhttp-download-native {label} traffic", ok)
        _, up_tp, _ = client_tp(up_cap)
        _, down_tp, _ = client_tp(down_cap)
        print(f"  {label} up tp={up_tp} down tp={down_tp}")
        check(f"xhttp-download-native {label} upload parrot",
              is_parrot_tp(up_tp or {}), f"{up_tp}")
        check(f"xhttp-download-native {label} download native",
              down_tp is not None and not is_parrot_tp(down_tp)
              and down_tp.get(0x01) == 300000, f"{down_tp}")

    print(f"\n{len(FAILURES)} failures" if FAILURES else "\nALL PASS")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
