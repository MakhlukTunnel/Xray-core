#!/usr/bin/env python3
"""QUIC resumption + curvePreferences wire probe (increment 234).

Go hysteria/xhttp QUIC defaults to ChromeParrot, which
replaces the native hello: curvePreferences is ignored, no
session cache is carried (no PSK on the second dial even with
enableSessionResumption on both sides), and no server sets
Allow0RTT, so no 0-RTT packets. Server curvePreferences does
apply and forces HelloRetryRequest, which the Go parrot
client cannot complete (Go bug, not mimicked). This probe MITMs the UDP path,
decrypts QUIC Initial packets (keys derive from the DCID), and
reads the ClientHello/ServerHello extensions on the wire:
PSK offer on the second dial of one client process (two
outbounds, one session cache), early_data, supported_groups /
key_share under curvePreferences, and the server's selected
group / HelloRetryRequest under server curvePreferences.

Needs UDP + python3-cryptography; run on the VPS:
  XRAY_GO_BIN=/tmp/xray-go XRAY_RS_BIN=target/debug/xray \
    python3 testing/interop/quic-resumption/quic_resumption.py
"""

import hashlib
import hmac as hmac_mod
import os
import socket
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-fingerprint"))
sys.path.insert(0, os.path.join(ROOT, "testing", "interop", "tls-ech"))
from client_hello import (  # noqa: E402
    GO,
    RS,
    FAILURES,
    check,
    echo_server,
    free_port,
    run_binary,
    socks_connect,
    stop,
    u16s,
    wait_port,
)
from ech import CERT_PEM, CERT_PIN, INNER, KEY_PEM  # noqa: E402

PASSWORD = "quic-resumption-probe-password"
INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def hkdf_extract(salt, ikm):
    return hmac_mod.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret, label, length):
    info = struct.pack(">H", length) + bytes([len(label) + 6]) \
        + b"tls13 " + label + b"\x00"
    return hmac_mod.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


def initial_keys(dcid, side):
    initial_secret = hkdf_extract(INITIAL_SALT, dcid)
    secret = hkdf_expand_label(initial_secret,
                               b"client in" if side == "client" else b"server in",
                               32)
    key = hkdf_expand_label(secret, b"quic key", 16)
    iv = hkdf_expand_label(secret, b"quic iv", 12)
    hp = hkdf_expand_label(secret, b"quic hp", 16)
    return key, iv, hp


def read_varint(data, pos):
    first = data[pos]
    length = 1 << (first >> 6)
    value = int.from_bytes(data[pos:pos + length], "big") & ((1 << (8 * length - 2)) - 1)
    return value, pos + length


def decrypt_initial(packet, dcid, side):
    """Return (packet_number, plaintext frames) or None."""
    if len(packet) < 7 or not packet[0] & 0x80:
        return None
    ptype = (packet[0] >> 4) & 0x3
    if ptype != 0:  # Initial only
        return None
    pos = 5
    dcid_len = packet[pos]
    pos += 1 + dcid_len
    scid_len = packet[pos]
    pos += 1 + scid_len
    token_len, pos = read_varint(packet, pos)
    pos += token_len
    length, pos = read_varint(packet, pos)
    pn_offset = pos
    key, iv, hp = initial_keys(dcid, side)
    sample = packet[pn_offset + 4:pn_offset + 20]
    cipher = Cipher(algorithms.AES(hp), modes.ECB())
    encryptor = cipher.encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(b ^ mask[1 + i] for i, b in enumerate(packet[pn_offset:pn_offset + pn_len]))
    pn = int.from_bytes(pn_bytes, "big")
    header = bytes([first]) + packet[1:pn_offset] + pn_bytes
    ciphertext = packet[pn_offset + pn_len:pn_offset + length]
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except Exception:
        return None
    return pn, plaintext


def crypto_frames(plaintext):
    """Yield (offset, data) from CRYPTO frames; skip others."""
    pos = 0
    while pos < len(plaintext):
        ftype = plaintext[pos]
        pos += 1
        if ftype == 0x00:  # PADDING
            continue
        if ftype == 0x01:  # PING
            continue
        if ftype == 0x02 or ftype == 0x03:  # ACK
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
            continue
        if ftype == 0x06:  # CRYPTO
            offset, pos = read_varint(plaintext, pos)
            flen, pos = read_varint(plaintext, pos)
            yield offset, plaintext[pos:pos + flen]
            pos += flen
            continue
        return  # unknown frame: stop


def handshake_messages(datagrams, side, key_dcids):
    """Reassemble CRYPTO stream per connection (by DCID).

    Initial keys derive from the client's original DCID for
    both directions, which later packets no longer carry, so
    try every client DCID seen; the AEAD tag picks the right
    one.
    """
    conns = {}
    for packet in datagrams:
        if len(packet) < 7 or not packet[0] & 0x80:
            continue
        dcid_len = packet[5]
        dcid = packet[6:6 + dcid_len]
        result = None
        used_dcid = None
        for key_dcid in key_dcids:
            result = decrypt_initial(packet, key_dcid, side)
            if result is not None:
                used_dcid = key_dcid
                break
        if result is None:
            continue
        _, plaintext = result
        # Key by original DCID: retry hellos carry the server
        # SCID as DCID but continue the same CRYPTO stream.
        buf = conns.setdefault(used_dcid, {})
        for offset, data in crypto_frames(plaintext):
            buf[offset] = data
    messages = []
    for dcid, chunks in conns.items():
        stream = b""
        offset = 0
        while offset in chunks:
            stream += chunks[offset]
            offset += len(chunks[offset])
        pos = 0
        while pos + 4 <= len(stream):
            mtype = stream[pos]
            mlen = int.from_bytes(stream[pos + 1:pos + 4], "big")
            if pos + 4 + mlen > len(stream):
                break
            messages.append((dcid, mtype, stream[pos + 4:pos + 4 + mlen]))
            pos += 4 + mlen
    return messages


def parse_client_hello(body):
    pos = 2 + 32
    pos += 1 + body[pos]
    cipher_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2 + cipher_len
    pos += 1 + body[pos]
    ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = {}
    end = pos + ext_len
    while pos < end:
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        exts[etype] = body[pos + 4:pos + 4 + elen]
        pos += 4 + elen
    return exts


def parse_server_hello(body):
    random = body[2:34]
    pos = 34
    pos += 1 + body[pos]
    pos += 2 + 1
    ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = {}
    end = pos + ext_len
    while pos < end:
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        exts[etype] = body[pos + 4:pos + 4 + elen]
        pos += 4 + elen
    return random, exts


HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


class UdpProxy:
    def __init__(self, server_port):
        self.port = free_port()
        self.server = ("127.0.0.1", server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.settimeout(0.5)
        self.client = None
        self.captured = {"client": [], "server": []}
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr == self.server:
                self.captured["server"].append(data)
                if self.client:
                    self.sock.sendto(data, self.client)
            else:
                self.client = addr
                self.captured["client"].append(data)
                self.sock.sendto(data, self.server)

    def close(self):
        self.running = False
        self.sock.close()


def tls_client(**extra):
    settings = {"serverName": INNER, "pinnedPeerCertSha256": CERT_PIN}
    settings.update(extra)
    return settings


def tls_server(**extra):
    settings = {
        "certificates": [
            {"certificate": CERT_PEM.splitlines(), "key": KEY_PEM.splitlines()}
        ]
    }
    settings.update(extra)
    return settings


def server_config(port, **tls_extra):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "users": [{"auth": PASSWORD, "email": "user@example.com"}],
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": tls_server(**tls_extra),
                "hysteriaSettings": {"version": 2},
            },
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }


def client_config(socks_ports, dest_port, **tls_extra):
    """Two socks inbounds routed to two hysteria outbounds in
    one process, so the second dial shares the session cache
    but not the pooled QUIC connection."""
    inbounds = []
    outbounds = []
    rules = []
    for i, socks_port in enumerate(socks_ports):
        inbounds.append({
            "tag": f"socks-{i}",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": False},
        })
        outbounds.append({
            "tag": f"proxy-{i}",
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": dest_port},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": tls_client(**tls_extra),
                "hysteriaSettings": {"version": 2, "auth": PASSWORD},
            },
        })
        rules.append({
            "type": "field",
            "inboundTag": [f"socks-{i}"],
            "outboundTag": f"proxy-{i}",
        })
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }


def echo_roundtrip(socks_port, echo_port, payload):
    conn = socks_connect(socks_port, "127.0.0.1", echo_port)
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


def run_scenario(client_bin, server_bin, client_tls, server_tls, echo_port):
    server_port = free_port()
    proxy = UdpProxy(server_port)
    proxy.start()
    socks_ports = [free_port(), free_port()]
    server = run_binary(server_bin, server_config(server_port, **server_tls))
    client = run_binary(client_bin,
                        client_config(socks_ports, proxy.port, **client_tls))
    try:
        assert all(wait_port(p) for p in socks_ports), "socks did not start"
        time.sleep(0.5)
        payload = os.urandom(17000)
        try:
            first = echo_roundtrip(socks_ports[0], echo_port, payload)
            # Let the session ticket arrive before the second dial.
            time.sleep(1.0)
            second = echo_roundtrip(socks_ports[1], echo_port, payload)
        except Exception as error:  # probe reports it as traffic
            print(f"  traffic error: {error!r}")
            first = second = False
        time.sleep(0.5)
        key_dcids = []
        for packet in proxy.captured["client"]:
            if len(packet) >= 7 and packet[0] & 0x80:
                dcid = packet[6:6 + packet[5]]
                if dcid not in key_dcids:
                    key_dcids.append(dcid)
        hellos = [parse_client_hello(body)
                  for _, mtype, body in handshake_messages(
                      proxy.captured["client"], "client", key_dcids)
                  if mtype == 0x01]
        server_hellos = [parse_server_hello(body)
                         for _, mtype, body in handshake_messages(
                             proxy.captured["server"], "server", key_dcids)
                         if mtype == 0x02]
        zero_rtt = sum(
            1 for packet in proxy.captured["client"]
            if packet and packet[0] & 0x80 and ((packet[0] >> 4) & 0x3) == 1)
        return first, second, hellos, server_hellos, zero_rtt
    finally:
        stop(client)
        stop(server)
        proxy.close()


def server_share_of(exts):
    """ServerHello key_share is a single entry, no list header.
    HelloRetryRequest carries the selected group as 2 bytes."""
    if 0x0033 not in exts:
        return []
    value = exts[0x0033]
    return [struct.unpack(">H", value[:2])[0]]


def groups_of(exts):
    return u16s(exts[0x000A], 2) if 0x000A in exts else []


def shares_of(exts):
    if 0x0033 not in exts:
        return []
    value = exts[0x0033]
    shares = []
    pos = 2
    while pos < len(value):
        group, slen = struct.unpack(">HH", value[pos:pos + 4])
        shares.append(group)
        pos += 4 + slen
    return shares


def main():
    echo_port, _listener = echo_server()
    combos = [("go-go", GO, GO), ("rs-rs", RS, RS),
              ("go-rs", GO, RS), ("rs-go", RS, GO)]

    # Resumption on both sides: Go hysteria QUIC is
    # ChromeParrot, which carries no session cache, and no
    # Allow0RTT exists anywhere in Go, so the second dial
    # offers no PSK, no early_data, no 0-RTT packets. Rust
    # matches (parrot gating in dial_client_config).
    for label, client_bin, server_bin in combos:
        first, second, hellos, _, zero_rtt = run_scenario(
            client_bin, server_bin,
            {"enableSessionResumption": True},
            {"enableSessionResumption": True}, echo_port)
        check(f"quic-resume {label} traffic", first and second)
        check(f"quic-resume {label} two hellos", len(hellos) >= 2,
              f"{len(hellos)} hellos")
        if len(hellos) >= 2:
            check(f"quic-resume {label} first no psk",
                  0x0029 not in hellos[0])
            check(f"quic-resume {label} second no psk (parrot)",
                  0x0029 not in hellos[1],
                  f"exts={[hex(e) for e in hellos[1]]}")
            check(f"quic-resume {label} no early_data ext",
                  all(0x002A not in h for h in hellos))
        check(f"quic-resume {label} no 0-rtt packets", zero_rtt == 0,
              f"{zero_rtt} packets")

    # Resumption off on either side: no PSK on the second dial.
    for label, client_tls, server_tls in [
        ("client-off", {}, {"enableSessionResumption": True}),
        ("server-off", {"enableSessionResumption": True}, {}),
    ]:
        for combo, client_bin, server_bin in [("go-go", GO, GO), ("rs-rs", RS, RS)]:
            first, second, hellos, _, _ = run_scenario(
                client_bin, server_bin, client_tls, server_tls, echo_port)
            check(f"quic-{label} {combo} traffic", first and second)
            check(f"quic-{label} {combo} no psk",
                  len(hellos) >= 2 and all(0x0029 not in h for h in hellos),
                  f"{len(hellos)} hellos")

    # Client curvePreferences is ignored under ChromeParrot:
    # Go groups stay MLKEM/X25519/P256/P384 and the server
    # selects MLKEM; Rust must not shape groups either.
    for label, client_bin, server_bin in combos:
        first, second, hellos, server_hellos, _ = run_scenario(
            client_bin, server_bin,
            {"curvePreferences": ["curvep256"], "fingerprint": "chrome"},
            {}, echo_port)
        check(f"quic-curve-client {label} traffic", first and second)
        if hellos:
            check(f"quic-curve-client {label} groups not p256 only",
                  groups_of(hellos[0]) != [0x0017]
                  and 0x11EC in groups_of(hellos[0]),
                  f"groups={[hex(g) for g in groups_of(hellos[0])]}")
            check(f"quic-curve-client {label} share mlkem first",
                  shares_of(hellos[0])[:1] == [0x11EC],
                  f"shares={[hex(s) for s in shares_of(hellos[0])]}")
        if server_hellos:
            selected = server_share_of(server_hellos[-1][1])
            check(f"quic-curve-client {label} server selected mlkem",
                  selected == [0x11EC], f"selected={selected}")

    # Server curvePreferences curvep384: client default shares
    # MLKEM+X25519, so the server must HelloRetryRequest, then
    # select P-384. The Go ChromeParrot client cannot complete
    # HRR (traffic fails against both servers, a Go bug Rust
    # does not mimic); the Rust client completes.
    for label, client_bin, server_bin in combos:
        first, second, hellos, server_hellos, _ = run_scenario(
            client_bin, server_bin, {},
            {"curvePreferences": ["curvep384"]}, echo_port)
        if label.startswith("go-"):
            check(f"quic-curve-server {label} go parrot hrr bug",
                  not (first and second))
        else:
            check(f"quic-curve-server {label} traffic", first and second)
        hrr = [sh for sh in server_hellos if sh[0] == HRR_RANDOM]
        check(f"quic-curve-server {label} hrr", len(hrr) >= 1,
              f"{len(server_hellos)} server hellos")
        if server_hellos:
            selected = server_share_of(server_hellos[-1][1])
            check(f"quic-curve-server {label} selected p384",
                  selected == [0x0018], f"selected={selected}")
        if label.startswith("rs-"):
            check(f"quic-curve-server {label} retry share p384",
                  any(shares_of(h) == [0x0018] for h in hellos),
                  f"shares={[shares_of(h) for h in hellos]}")

    print(f"\n{len(FAILURES)} failures" if FAILURES else "\nALL PASS")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
