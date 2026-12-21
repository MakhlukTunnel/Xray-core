#!/usr/bin/env python3
"""Check SOCKS outbound authentication between the two cores on loopback."""
import argparse
import select
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "http-proxy"))
from outbound_connect import (HOST, PASSWORD, USERNAME, CoreProcess, free_port,
                              open_tunnel, receive_exact, receiver_config, sender_config)


def outbound(port, form, password=PASSWORD):
    endpoint = {"address": HOST, "port": port}
    user = {"user": USERNAME, "pass": password, "level": 7, "email": "socks@example.test"}
    if form == "flat":
        # The top-level address takes precedence over this conflicting endpoint.
        return {**endpoint, **user, "servers": [{"address": HOST, "port": 1}]}
    return {"servers": [{**endpoint, "users": [user]}]}


def relay(sender, socks, origin):
    def exchange(index):
        payload = bytes((index * 31 + offset) & 255 for offset in range(65537 + index * 193))
        with open_tunnel(sender, socks, origin.getsockname()[1], payload) as client:
            assert receive_exact(client, len(payload)) == payload

    with ThreadPoolExecutor(max_workers=3) as pool:
        exchanges = [pool.submit(exchange, i) for i in range(3)]
        # Require all three connections to be established before replying.
        with ExitStack() as stack:
            peers = [stack.enter_context(origin.accept()[0]) for _ in exchanges]
            for peer in peers:
                peer.settimeout(5)
                first = receive_exact(peer, 1)
                index = first[0] // 31
                peer.sendall(first + receive_exact(peer, 65536 + index * 193))
        for result in exchanges:
            result.result()


def rejection(sender, receiver, socks, origin):
    # The local CONNECT succeeds before either core authenticates upstream.
    with open_tunnel(sender, socks, origin.getsockname()[1], b"must not reach origin") as client:
        try:
            assert client.recv(1) == b""
        except ConnectionResetError:
            pass
    assert not select.select([origin], [], [], 0.2)[0], "invalid account reached origin"
    assert sender.process.poll() is None and receiver.process.poll() is None
    # One endpoint is always official Go. Require its specific auth error.
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if ("invalid username or password" in receiver.diagnostics()
                or "server rejects account: 255" in sender.diagnostics()):
            return
        time.sleep(0.05)
    raise RuntimeError(f"missing Go rejection diagnostic: {sender.diagnostics()} {receiver.diagnostics()}")


def run(left, right, label):
    port = free_port()
    server = receiver_config(port)
    server["log"]["loglevel"] = "debug"
    server["inbounds"][0].update(tag="entry", protocol="socks")
    server["inbounds"][0]["settings"]["auth"] = "password"
    with ExitStack() as stack, socket.socket() as origin:
        origin.bind((HOST, 0))
        origin.listen(3)
        origin.settimeout(6)
        receiver = CoreProcess(right, server, label + "-receiver")
        stack.callback(receiver.close)
        receiver.wait_ready(port)
        for form, password in [("flat", PASSWORD), ("nested", PASSWORD), ("nested", "incorrect")]:
            socks = free_port()
            config = sender_config(socks, port)
            config["log"]["loglevel"] = "debug"
            config["outbounds"][0].update(tag="relay", protocol="socks",
                                          settings=outbound(port, form, password))
            sender = CoreProcess(left, config, label + "-sender")
            try:
                sender.wait_ready(socks)
                if password == PASSWORD:
                    relay(sender, socks, origin)
                    print(f"{label} {form} passed three concurrent 64 KiB streams", flush=True)
                else:
                    rejection(sender, receiver, socks, origin)
                    print(f"{label} upstream rejected invalid credentials", flush=True)
            finally:
                sender.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("rust", type=Path)
    args = parser.parse_args()
    run(args.rust.resolve(), args.go.resolve(), "rust-to-go")
    run(args.go.resolve(), args.rust.resolve(), "go-to-rust")
