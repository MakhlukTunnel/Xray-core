#!/usr/bin/env python3
"""Exercise xray-rs proxy outbounds over SlowDNS against Go Xray inbounds."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path

from mtbox_rust_proxy_interop import (
    ManagedProcess,
    echo_client,
    reserve_tcp_ports,
    reserve_udp_port,
    socks_echo,
    wait_tcp_ready,
)
from shadowsocks_go_client_interop import slowdns_keypair, wait_slowdns_ready

UUID = "00010203-0405-0607-0809-0a0b0c0d0e0f"
PASSWORD = "slowdns-proxy-interop-password"
PROTOCOLS = ("socks", "http", "vmess", "vless", "trojan")


def protocol_settings(
    protocol: str,
    endpoint_port: int,
    authenticated: bool = False,
    flat_auth: bool = False,
) -> tuple[dict, dict]:
    endpoint = {"address": "127.0.0.1", "port": endpoint_port}
    inbound: dict = {}
    if protocol in ("socks", "http"):
        if authenticated:
            account = {"user": "proxy-user", "pass": "proxy-password"}
            inbound["accounts"] = [account]
            if protocol == "socks":
                inbound["auth"] = "password"
            outbound = {"servers": [{**endpoint, "users": [account]}]}
            if flat_auth:
                outbound = {**endpoint, "user": account["user"], "pass": account["pass"]}
        else:
            if protocol == "socks":
                inbound["auth"] = "noauth"
            outbound = {"servers": [endpoint]}
    elif protocol == "vmess":
        inbound["clients"] = [{"id": UUID}]
        endpoint["users"] = [{"id": UUID, "security": "auto"}]
        outbound = {"vnext": [endpoint]}
    elif protocol == "vless":
        inbound.update({"clients": [{"id": UUID}], "decryption": "none"})
        endpoint["users"] = [{"id": UUID, "encryption": "none"}]
        outbound = {"vnext": [endpoint]}
    else:
        inbound["clients"] = [{"password": PASSWORD}]
        endpoint["password"] = PASSWORD
        outbound = {"servers": [endpoint]}
    return inbound, outbound


async def run_case(
    protocol: str,
    xray_rs: Path,
    xray_go: Path,
    echo_port: int,
    temp: Path,
    authenticated: bool = False,
    flat_auth: bool = False,
) -> None:
    socks_port, endpoint_port = reserve_tcp_ports(2)
    dns_port = reserve_udp_port()
    private_key, public_key = await slowdns_keypair(xray_rs)
    label = (
        f"{protocol}-flat-auth"
        if authenticated and flat_auth
        else f"{protocol}-auth"
        if authenticated
        else protocol
    )
    inbound_settings, outbound_settings = protocol_settings(
        protocol, endpoint_port, authenticated, flat_auth
    )
    go_config = {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": label,
                "protocol": protocol,
                "listen": "127.0.0.1",
                "port": dns_port,
                "settings": inbound_settings,
                "streamSettings": {
                    "network": "slowdns",
                    "security": "none",
                    "slowdnsSettings": {"domain": "t.example", "privkey": private_key},
                },
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    rust_config = {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": protocol,
                "protocol": protocol,
                "settings": outbound_settings,
                "streamSettings": {
                    "network": "slowdns",
                    "security": "none",
                    "slowdnsSettings": {
                        "domain": "t.example",
                        "publicKey": public_key,
                        "resolver": [f"udp://127.0.0.1:{dns_port}"],
                        "qtype": "TXT",
                    },
                },
            }
        ],
    }
    go_path = temp / f"go-{label}.json"
    rust_path = temp / f"rust-{label}.json"
    go_path.write_text(json.dumps(go_config), encoding="utf-8")
    rust_path.write_text(json.dumps(rust_config), encoding="utf-8")

    go_child = await asyncio.create_subprocess_exec(
        str(xray_go), "run", "-c", str(go_path),
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    go_process = ManagedProcess(go_child)
    rust_process: ManagedProcess | None = None
    try:
        await wait_slowdns_ready(go_process, f"Go Xray {label}/SlowDNS inbound", dns_port)
        rust_child = await asyncio.create_subprocess_exec(
            str(xray_rs), "run", "-c", str(rust_path),
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        rust_process = ManagedProcess(rust_child)
        await wait_tcp_ready(rust_process, f"xray-rs SOCKS ingress for {label}", socks_port)
        payloads = [
            bytes((i * 29 + j) & 0xFF for j in range(16384 + i * 257))
            for i in range(1, 4)
        ]
        await asyncio.wait_for(
            asyncio.gather(*(socks_echo(socks_port, echo_port, payload) for payload in payloads)),
            timeout=180,
        )
        print(
            f"xray-rs {label}/SlowDNS client -> Go Xray "
            "passed 3 concurrent TCP relays"
        )
    finally:
        if rust_process is not None:
            await rust_process.stop()
        await go_process.stop()


async def run() -> None:
    xray_rs = Path(os.environ["XRAY_RS_BIN"]).resolve()
    xray_go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    for label, binary in (("xray-rs", xray_rs), ("Go Xray", xray_go)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is unavailable: {binary}")
    echo_port = reserve_tcp_ports(1)[0]
    echo_server = await asyncio.start_server(echo_client, "127.0.0.1", echo_port)
    try:
        with tempfile.TemporaryDirectory(prefix="xray-rs-slowdns-proxy-interop-") as temp_name:
            temp = Path(temp_name)
            for protocol in PROTOCOLS:
                cases = (
                    ((False, False), (True, False), (True, True))
                    if protocol in ("socks", "http")
                    else ((False, False),)
                )
                for authenticated, flat_auth in cases:
                    await run_case(
                        protocol,
                        xray_rs,
                        xray_go,
                        echo_port,
                        temp,
                        authenticated,
                        flat_auth,
                    )
    finally:
        echo_server.close()
        await echo_server.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except (KeyError, RuntimeError, TimeoutError, OSError) as error:
        raise SystemExit(f"interop failed: {error}") from error
