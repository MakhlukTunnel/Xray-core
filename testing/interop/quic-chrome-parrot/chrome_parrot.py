#!/usr/bin/env python3
"""ChromeParrot QUIC ClientHello wire probe (increment 235).

Go hysteria/xhttp QUIC defaults to ChromeParrot (apernet
quic-go): a Chrome QUIC ClientHello spec via uTLS (3 TLS 1.3
ciphers, shuffled extensions, MLKEM+X25519 shares, ALPS new
codepoint, trust_anchors, ECH GREASE), Chrome transport
parameters (pinned windows/idle/streams, max_udp 1472,
datagram 65536, version_information, google_connection_options
ORIG, large-id GREASE, shuffled order, defaults omitted),
zero-length source CID, 8-byte initial DCID, first packet
number 1, 1250-byte Initial datagrams, and chaos protection
(CRYPTO shredding + PINGs + spread padding, head/tail split,
no coalescing). disableChromeParrot and masque stay native.

This probe MITMs the UDP path, decrypts Initial packets, and
compares the normalized hello + packet shape of both binaries.

Needs UDP + python3-cryptography; run on the VPS:
  XRAY_GO_BIN=/tmp/xray-go XRAY_RS_BIN=target/debug/xray \
    python3 testing/interop/quic-chrome-parrot/chrome_parrot.py
"""

import os
import struct
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "quic-resumption"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech-quic"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from quic_resumption import (  # noqa: E402
    UdpProxy,
    crypto_frames,
    decrypt_initial,
    echo_roundtrip,
    handshake_messages,
    read_varint,
)
from ech_quic import (  # noqa: E402
    hysteria_pair,
    echo_server_all,
    masque_pair,
    primary_ip,
    socks_inbound,
    xhttp_pair,
)
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    check,
    echo_server,
    free_port,
    run_binary,
    stop,
    wait_port,
)
from ech import ECH_KEYS, ECH_LIST, INNER  # noqa: E402


def parse_hello(body):
    """(session_id_len, ciphers, [(etype, body), ...] in order)."""
    pos = 2 + 32
    sid_len = body[pos]
    pos += 1 + sid_len
    cipher_len = struct.unpack(">H", body[pos:pos + 2])[0]
    ciphers = [struct.unpack(">H", body[pos + 2 + i:pos + 4 + i])[0]
               for i in range(0, cipher_len, 2)]
    pos += 2 + cipher_len
    pos += 1 + body[pos]
    ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = []
    end = pos + ext_len
    while pos < end:
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        exts.append((etype, body[pos + 4:pos + 4 + elen]))
        pos += 4 + elen
    return sid_len, ciphers, exts


def parse_tp(body):
    params = {}
    order = []
    pos = 0
    while pos < len(body):
        pid, pos = read_varint(body, pos)
        plen, pos = read_varint(body, pos)
        params[pid] = body[pos:pos + plen]
        order.append(pid)
        pos += plen
    return params, order


def varint_value(raw):
    value, _ = read_varint(raw, 0)
    return value


def normalize_tp(body):
    params, _ = parse_tp(body)
    out = {}
    for pid, raw in params.items():
        if pid == 0x0F:  # initial_source_connection_id
            out[pid] = ("cid_len", len(raw))
        elif pid == 0x11:  # version_information
            versions = [struct.unpack(">I", raw[i:i + 4])[0]
                        for i in range(0, len(raw), 4)]
            kinds = sorted("v1" if v == 1 else
                           "grease" if v & 0x0F0F0F0F == 0x0A0A0A0A else hex(v)
                           for v in versions[1:])
            out[pid] = (versions[0], tuple(kinds))
        elif pid == 0x3128:
            out[pid] = raw
        elif pid % 31 == 27 and pid >= (1 << 30):
            out["grease"] = ("len<=15", len(raw) <= 15, "8byte_id",
                             pid >= (1 << 30))
        else:
            out[pid] = varint_value(raw) if raw else ("empty",)
    return out


def normalize_hello(body):
    sid_len, ciphers, exts = parse_hello(body)
    norm = {}
    for etype, raw in exts:
        if etype == 0x0033:  # key_share
            shares = []
            pos = 2
            while pos < len(raw):
                group, slen = struct.unpack(">HH", raw[pos:pos + 4])
                shares.append((group, slen))
                pos += 4 + slen
            norm[etype] = tuple(shares)
        elif etype == 0xFE0D:  # ECH (GREASE or real outer)
            kdf, aead = struct.unpack(">HH", raw[1:5])
            enc_len = struct.unpack(">H", raw[6:8])[0]
            payload_len = struct.unpack(
                ">H", raw[8 + enc_len:10 + enc_len])[0]
            norm[etype] = (raw[0], kdf, aead, enc_len, payload_len)
        elif etype == 0x0039:  # quic_transport_parameters
            norm[etype] = normalize_tp(raw)
        else:
            norm[etype] = raw.hex()
    return sid_len, tuple(ciphers), norm


PARROT_TP = {
    0x01: 30000,
    0x03: 1472,
    0x04: 15728640,
    0x05: 6291456,
    0x06: 6291456,
    0x07: 6291456,
    0x08: 100,
    0x09: 103,
    0x0F: ("cid_len", 0),
    0x11: (1, ("grease", "v1")),
    0x20: 65536,
    0x3128: b"ORIG",
    "grease": ("len<=15", True, "8byte_id", True),
}

PARROT_EXTS = {0x0000, 0x000A, 0x000D, 0x0010, 0x001B, 0x002B,
               0x002D, 0x0033, 0x0039, 0x44CD, 0xCA34, 0xFE0D}


def frame_types(plaintext):
    """Count frame types in an Initial payload."""
    counts = {"crypto": 0, "ping": 0, "padding_runs": 0, "ack": 0}
    pos = 0
    in_padding = False
    while pos < len(plaintext):
        ftype = plaintext[pos]
        pos += 1
        if ftype == 0x00:
            if not in_padding:
                counts["padding_runs"] += 1
                in_padding = True
            continue
        in_padding = False
        if ftype == 0x01:
            counts["ping"] += 1
        elif ftype in (0x02, 0x03):
            counts["ack"] += 1
            _, pos = read_varint(plaintext, pos)
            _, pos = read_varint(plaintext, pos)
            ranges, pos = read_varint(plaintext, pos)
            _, pos = read_varint(plaintext, pos)
            for _ in range(ranges):
                _, pos = read_varint(plaintext, pos)
                _, pos = read_varint(plaintext, pos)
            if ftype == 0x03:
                for _ in range(3):
                    _, pos = read_varint(plaintext, pos)
        elif ftype == 0x06:
            counts["crypto"] += 1
            _, pos = read_varint(plaintext, pos)
            flen, pos = read_varint(plaintext, pos)
            pos += flen
        else:
            break
    return counts


def datagram_packets(datagram):
    """Long-header packet types coalesced in one datagram."""
    types = []
    pos = 0
    while pos < len(datagram) and datagram[pos] & 0x80:
        types.append((datagram[pos] >> 4) & 0x3)
        p = pos + 5
        p += 1 + datagram[p]
        p += 1 + datagram[p]
        if types[-1] == 0:  # Initial: token
            token_len, p = read_varint(datagram, p)
            p += token_len
        length, p = read_varint(datagram, p)
        pos = p + length
    return types


def run_pair(client_bin, server_bin, pair, echo_port, echo_host="127.0.0.1"):
    """pair(server_port) -> (server_cfg, outbound); client dials
    through the MITM proxy. Returns (traffic_ok, capture)."""
    server_port = free_port()
    server_cfg, outbound = pair(server_port)
    proxy = UdpProxy(server_port)
    proxy.start()
    # Point the outbound at the proxy instead of the server.
    settings = outbound["settings"]
    if "port" in settings:
        settings["port"] = proxy.port
    if "vnext" in settings:
        settings["vnext"][0]["port"] = proxy.port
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
            ok = echo_roundtrip(socks_port, echo_port, payload) \
                if echo_host == "127.0.0.1" else _echo_host(
                    socks_port, echo_host, echo_port, payload)
        except Exception as error:
            print(f"  traffic error: {error!r}")
            ok = False
        time.sleep(0.5)
        return ok, proxy.captured
    finally:
        stop(client)
        stop(server)
        proxy.close()


def _echo_host(socks_port, host, echo_port, payload):
    from client_hello import socks_connect
    conn = socks_connect(socks_port, host, echo_port)
    conn.sendall(payload)
    received = b""
    conn.settimeout(15)
    while len(received) < len(payload):
        chunk = conn.recv(65536)
        if not chunk:
            break
        received += chunk
    conn.close()
    return received == payload


def first_hello(captured):
    key_dcids = []
    for packet in captured["client"]:
        if len(packet) >= 7 and packet[0] & 0x80:
            dcid = packet[6:6 + packet[5]]
            if dcid not in key_dcids:
                key_dcids.append(dcid)
    hellos = [body for _, mtype, body in handshake_messages(
        captured["client"], "client", key_dcids) if mtype == 0x01]
    return hellos[0] if hellos else None, key_dcids


def packet_shape(captured, key_dcids):
    first = captured["client"][0]
    dcid_len = first[5]
    scid_len = first[6 + dcid_len]
    result = decrypt_initial(first, key_dcids[0], "client")
    pn, plaintext = result if result else (None, b"")
    return {
        "size": len(first),
        "dcid_len": dcid_len,
        "scid_len": scid_len,
        "pn": pn,
        "frames": frame_types(plaintext),
        "coalesced": datagram_packets(first),
        "datagrams": [len(d) for d in captured["client"][:4]],
    }


def check_parrot(label, captured):
    body, key_dcids = first_hello(captured)
    check(f"{label} hello captured", body is not None)
    if body is None:
        return None
    sid_len, ciphers, norm = normalize_hello(body)
    check(f"{label} session_id empty", sid_len == 0, f"{sid_len}")
    check(f"{label} ciphers chrome quic",
          ciphers == (0x1301, 0x1302, 0x1303),
          f"{[hex(c) for c in ciphers]}")
    check(f"{label} ext set parrot", set(norm) == PARROT_EXTS,
          f"{sorted(hex(e) for e in norm)}")
    check(f"{label} groups", norm.get(0x000A) ==
          bytes.fromhex("000811ec001d00170018").hex(),
          f"{norm.get(0x000A)}")
    check(f"{label} shares mlkem+x25519",
          [g for g, _ in norm.get(0x0033, ())] == [0x11EC, 0x001D],
          f"{norm.get(0x0033)}")
    check(f"{label} versions tls13 only",
          norm.get(0x002B) == "020304", f"{norm.get(0x002B)}")
    check(f"{label} psk_modes dhe", norm.get(0x002D) == "0101",
          f"{norm.get(0x002D)}")
    check(f"{label} compress brotli", norm.get(0x001B) == "020002",
          f"{norm.get(0x001B)}")
    check(f"{label} alpn h3", norm.get(0x0010) == "0003026833",
          f"{norm.get(0x0010)}")
    check(f"{label} alps h3", norm.get(0x44CD) == "0003026833",
          f"{norm.get(0x44CD)}")
    check(f"{label} trust_anchors len",
          len(bytes.fromhex(norm.get(0xCA34, ""))) == 186,
          f"{len(bytes.fromhex(norm.get(0xCA34, '')))}")
    ech = norm.get(0xFE0D, ())
    check(f"{label} ech grease shape",
          len(ech) == 5 and ech[0] == 0 and ech[1] == 1 and ech[2] == 1
          and ech[3] == 32 and ech[4] in (144, 176, 208, 240),
          f"{ech}")
    check(f"{label} transport params parrot",
          norm.get(0x0039) == PARROT_TP, f"{norm.get(0x0039)}")
    shape = packet_shape(captured, key_dcids)
    check(f"{label} initial dcid 8 scid 0",
          shape["dcid_len"] == 8 and shape["scid_len"] == 0,
          f"{shape}")
    check(f"{label} first pn 1", shape["pn"] == 1, f"{shape}")
    check(f"{label} first datagram 1250", shape["size"] == 1250,
          f"{shape}")
    check(f"{label} no coalescing first datagram",
          shape["coalesced"] == [0], f"{shape}")
    check(f"{label} chaos frames",
          shape["frames"]["crypto"] >= 3 and shape["frames"]["ping"] >= 2,
          f"{shape}")
    return norm


def with_quic_params(pair_fn, params):
    def pair(server_port):
        server, outbound = pair_fn(server_port)
        outbound["streamSettings"]["finalmask"] = {"quicParams": params}
        return server, outbound
    return pair


def with_tls(pair_fn, **tls_extra):
    def pair(server_port):
        server, outbound = pair_fn(server_port)
        outbound["streamSettings"]["tlsSettings"].update(tls_extra)
        return server, outbound
    return pair


def main():
    echo_port = echo_server_all()
    combos = [("go-go", GO, GO), ("rs-rs", RS, RS),
              ("go-rs", GO, RS), ("rs-go", RS, GO)]
    norms = {}

    # Hysteria default: ChromeParrot hello both binaries.
    for label, client_bin, server_bin in combos:
        ok, captured = run_pair(
            client_bin, server_bin,
            lambda p: hysteria_pair(p, ech_list=None, ech_keys=None),
            echo_port)
        check(f"hysteria-parrot {label} traffic", ok)
        norms[label] = check_parrot(f"hysteria-parrot {label}", captured)
    if norms.get("go-go") and norms.get("rs-rs"):
        # Normalized hello identical apart from ECH GREASE
        # payload length choice and TP grease value length.
        go_norm = dict(norms["go-go"])
        rs_norm = dict(norms["rs-rs"])
        go_norm.pop(0xFE0D, None)
        rs_norm.pop(0xFE0D, None)
        go_tp = dict(go_norm[0x0039])
        rs_tp = dict(rs_norm[0x0039])
        go_tp.pop("grease", None)
        rs_tp.pop("grease", None)
        go_norm[0x0039] = go_tp
        rs_norm[0x0039] = rs_tp
        check("hysteria-parrot normalized hello go==rs",
              go_norm == rs_norm,
              f"go={go_norm}\nrs={rs_norm}")

    # Fingerprint config does not replace the parrot hello.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, captured = run_pair(
            client_bin, server_bin,
            with_tls(lambda p: hysteria_pair(p, ech_list=None,
                                             ech_keys=None),
                     fingerprint="firefox"),
            echo_port)
        check(f"hysteria-parrot-firefox {label} traffic", ok)
        check_parrot(f"hysteria-parrot-firefox {label}", captured)

    # XHTTP H3 default: ChromeParrot too.
    for label, client_bin, server_bin in combos:
        ok, captured = run_pair(
            client_bin, server_bin,
            lambda p: xhttp_pair(p, ech_list=None, ech_keys=None),
            echo_port)
        check(f"xhttp-parrot {label} traffic", ok)
        check_parrot(f"xhttp-parrot {label}", captured)

    # disableChromeParrot: native hello, no google TP, SCID set.
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS),
                                          ("rs-go", RS, GO)]:
        ok, captured = run_pair(
            client_bin, server_bin,
            with_quic_params(
                lambda p: hysteria_pair(p, ech_list=None, ech_keys=None),
                {"disableChromeParrot": True}),
            echo_port)
        check(f"hysteria-native {label} traffic", ok)
        body, key_dcids = first_hello(captured)
        check(f"hysteria-native {label} hello", body is not None)
        if body is not None:
            _, _, norm = normalize_hello(body)
            tp = norm.get(0x0039, {})
            check(f"hysteria-native {label} no google tp",
                  0x3128 not in tp and 0x11 not in tp, f"{tp}")
            check(f"hysteria-native {label} no alps/trust",
                  0x44CD not in norm and 0xCA34 not in norm,
                  f"{sorted(hex(e) for e in norm)}")
            shape = packet_shape(captured, key_dcids)
            check(f"hysteria-native {label} scid nonzero",
                  shape["scid_len"] > 0, f"{shape}")

    # Masque H3: native, unchanged by parrot work.
    masque_host = primary_ip()
    for label, client_bin, server_bin in [("go-go", GO, GO),
                                          ("rs-rs", RS, RS)]:
        ok, captured = run_pair(
            client_bin, server_bin,
            lambda p: masque_pair(p, ["h3"], ech_list=None,
                                  ech_keys=None),
            echo_port, echo_host=masque_host)
        check(f"masque-native {label} traffic", ok)
        body, key_dcids = first_hello(captured)
        check(f"masque-native {label} hello", body is not None)
        if body is not None:
            _, _, norm = normalize_hello(body)
            tp = norm.get(0x0039, {})
            check(f"masque-native {label} no google tp",
                  0x3128 not in tp and 0x11 not in tp, f"{tp}")
            shape = packet_shape(captured, key_dcids)
            check(f"masque-native {label} scid nonzero",
                  shape["scid_len"] > 0, f"{shape}")

    # Real ECH under parrot: outer hello keeps parrot shape with
    # a real ECH extension; traffic both directions.
    for label, client_bin, server_bin in combos:
        ok, captured = run_pair(
            client_bin, server_bin,
            lambda p: hysteria_pair(p, ech_list=ECH_LIST,
                                    ech_keys=ECH_KEYS),
            echo_port)
        check(f"hysteria-parrot-ech {label} traffic", ok)
        body, _ = first_hello(captured)
        check(f"hysteria-parrot-ech {label} hello", body is not None)
        if body is not None:
            _, ciphers, norm = normalize_hello(body)
            check(f"hysteria-parrot-ech {label} outer ext set",
                  set(norm) == PARROT_EXTS,
                  f"{sorted(hex(e) for e in norm)}")
            check(f"hysteria-parrot-ech {label} ciphers",
                  ciphers == (0x1301, 0x1302, 0x1303),
                  f"{[hex(c) for c in ciphers]}")
            sni = bytes.fromhex(norm.get(0x0000, ""))
            check(f"hysteria-parrot-ech {label} outer sni public",
                  b"public" in sni or INNER.encode() not in sni,
                  f"{sni!r}")

    print(f"\n{len(FAILURES)} failures" if FAILURES else "\nALL PASS")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
