#!/usr/bin/env python3
"""Loopback UDP ASSOCIATE through two independent Xray cores."""
import argparse
import socket
from contextlib import ExitStack
from pathlib import Path

from outbound_auth import (HOST, CoreProcess, free_port, outbound, receive_exact,
                           receiver_config, sender_config)


def run(left, right, label, form):
    port, ingress = free_port(), free_port()
    server = receiver_config(port)
    entry = server["inbounds"][0]
    entry.update(tag="entry", protocol="socks")
    entry["settings"].update(auth="password", udp=True, ip=HOST)
    sender = sender_config(ingress, port)
    sender["inbounds"][0]["settings"].update(udp=True, ip=HOST)
    sender["outbounds"][0].update(protocol="socks", settings=outbound(port, form))
    with ExitStack() as stack:
        for binary, config, listen in [(right, server, port), (left, sender, ingress)]:
            core = CoreProcess(binary, config, f"{label}-{listen}")
            stack.callback(core.close)
            core.wait_ready(listen)
        control = stack.enter_context(socket.create_connection((HOST, ingress), timeout=5))
        control.sendall(b"\x05\x01\x00")
        assert receive_exact(control, 2) == b"\x05\x00"
        control.sendall(b"\x05\x03\x00\x01" + bytes(6))
        reply = receive_exact(control, 10)
        assert reply[:8] == b"\x05\x00\x00\x01" + socket.inet_aton(HOST), reply
        relay = (HOST, int.from_bytes(reply[8:], "big"))
        assert relay[1]
        client, first, second = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                 for _ in range(3)]
        for sock in (client, first, second):
            sock.bind((HOST, 0))
            sock.settimeout(5)
        for index, origin in enumerate((first, second, first)):
            header = bytes(3) + b"\x01" + socket.inet_aton(HOST) + origin.getsockname()[1].to_bytes(2, "big")
            payload = bytes([index]) + bytes(range(256)) * (index * 8)
            # Go canonicalizes IP literals in domain ATYP and IPv4-mapped IPv6.
            encoded_address = (b"\x01" + socket.inet_aton(HOST),
                               b"\x03\x09" + HOST.encode(),
                               b"\x04" + socket.inet_pton(socket.AF_INET6, "::ffff:" + HOST))[index]
            client.sendto(bytes(3) + encoded_address + header[-2:] + payload, relay)
            data, source = origin.recvfrom(8192)
            assert data == payload and source != client.getsockname()
            origin.sendto(b"reply" + data, source)
            frame, peer = client.recvfrom(8192)
            assert peer == relay and frame == header + b"reply" + payload
        print(f"{label} {form} UDP passed three datagrams across two destinations", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("rust", type=Path)
    args = parser.parse_args()
    for form in ("flat", "nested"):
        run(args.rust.resolve(), args.go.resolve(), "rust-to-go", form)
        run(args.go.resolve(), args.rust.resolve(), "go-to-rust", form)
