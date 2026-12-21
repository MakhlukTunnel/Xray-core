#!/usr/bin/env python3
"""Cross-core SOCKS outbound HandlerService and routed TCP relay checks."""

import json
import os
import socket
import time
import sys
from contextlib import ExitStack
from pathlib import Path

from trojan import api, query, start
from outbound_connect import (CoreProcess, EchoOrigin, exchange, expect_greeting,
                              free_port, open_tunnel, receive_exact, receiver_config, sender_config)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "socks"))
from outbound_auth import outbound


def run(sender_bin: Path, receiver_bin: Path, label: str, form: str) -> None:
    proxy_port, socks_port = free_port(), free_port()
    server = receiver_config(proxy_port)
    server["inbounds"][0].update(protocol="socks", tag="entry")
    server["inbounds"][0]["settings"]["auth"] = "password"
    config = sender_config(socks_port, proxy_port)
    config["outbounds"] = [{"tag": "blocked", "protocol": "blackhole"}]
    config["routing"] = {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "relay"}]}

    with ExitStack() as stack:
        receiver = CoreProcess(receiver_bin, server, f"{label}-receiver")
        stack.callback(receiver.close)
        receiver.wait_ready(proxy_port)
        sender, api_port = start(stack, sender_bin, config, f"{label}-sender")
        sender.wait_ready(socks_port)
        detour = {"tag": "relay", "protocol": "socks", "settings": outbound(proxy_port, form)}
        config_path = sender.directory / "socks-outbound.json"
        config_path.write_text(json.dumps({"outbounds": [detour]}), encoding="utf-8")
        api(receiver_bin, api_port, "ado", config_path)

        for cli in (sender_bin, receiver_bin):
            listed = query(cli, api_port, "lso")["outbounds"]
            relay = next(item for item in listed if item.get("tag") == "relay")
            settings = relay["proxySettings"]
            assert settings["_TypedMessage_"] == "xray.proxy.socks.ClientConfig"
            assert settings["server"]["port"] == proxy_port
            user = settings["server"]["user"]
            assert user["account"]["_TypedMessage_"] == "xray.proxy.socks.Account"
            assert user["level"] == 7 and user["email"] == "socks@example.test"

        origin = EchoOrigin()
        try:
            with open_tunnel(sender, socks_port, origin.port) as client:
                expect_greeting(client)
                exchange(client)
                api(receiver_bin, api_port, "rmo", "relay")
                listed = query(sender_bin, api_port, "lso")["outbounds"]
                assert all(item.get("tag") != "relay" for item in listed)
        finally:
            origin.finish()
        print(f"{label}: {form} SOCKS outbound Add/List/Remove and TCP relay passed", flush=True)


def deadline(binary: Path, cli: Path, dynamic: bool) -> None:
    # Hold the final CONNECT reply. One deadline must cover all three exchanges.
    with ExitStack() as stack, socket.socket() as upstream:
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream.settimeout(5)
        port = upstream.getsockname()[1]
        socks = free_port()
        config = sender_config(socks, port)
        config["policy"] = {"levels": {"0": {"handshake": 7}, "7": {"handshake": 1}}}
        detour = {"tag": "relay", "protocol": "socks", "settings": outbound(port, "nested")}
        config["outbounds"] = [detour]
        if dynamic:
            config["outbounds"] = [{"tag": "blocked", "protocol": "blackhole"}]
            config["routing"] = {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "relay"}]}
        sender, api_port = start(stack, binary, config, "socks-deadline")
        sender.wait_ready(socks)
        if dynamic:
            path = sender.directory / "add.json"
            path.write_text(json.dumps({"outbounds": [detour]}))
            api(cli, api_port, "ado", path)
        with open_tunnel(sender, socks, 12345) as client, upstream.accept()[0] as remote:
            remote.settimeout(3)
            assert receive_exact(remote, 3) == b"\x05\x01\x02"
            start_time = time.monotonic()
            time.sleep(0.5)
            remote.sendall(b"\x05\x02")
            assert receive_exact(remote, 1) == b"\x01"
            for _ in range(2):
                receive_exact(remote, receive_exact(remote, 1)[0])
            remote.sendall(b"\x01\x00")
            assert receive_exact(remote, 10)[:4] == b"\x05\x01\x00\x01"
            assert remote.recv(1) == b""
            elapsed = time.monotonic() - start_time
            assert 0.75 <= elapsed < 1.4, elapsed
            client.settimeout(2)
            assert client.recv(1) == b""
            print(f"{binary.name} dynamic={dynamic} level 7 handshake expired after {elapsed:.3f}s", flush=True)


if __name__ == "__main__":
    go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    rust = Path(os.environ["XRAY_RS_BIN"]).resolve()
    for form in ("flat", "nested"):
        run(rust, go, "rust-to-go", form)
        run(go, rust, "go-to-rust", form)
    for dynamic in (False, True):
        deadline(go, rust, dynamic)
        deadline(rust, go, dynamic)
