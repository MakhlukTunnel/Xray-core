#!/usr/bin/env python3
"""Exercise the xray-rs SSH HTTP Custom client against rust_proxy SSH ingress."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "slowdns"))

from mtbox_rust_proxy_interop import (
    ManagedProcess,
    echo_client,
    reserve_tcp_ports,
    socks_echo,
    wait_tcp_ready,
)


async def run() -> None:
    xray = Path(os.environ["XRAY_RS_BIN"]).resolve()
    rust_proxy = Path(os.environ["XRAY_RUST_PROXY_BIN"]).resolve()
    for label, binary in (("xray-rs", xray), ("rust_proxy", rust_proxy)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is missing or not executable: {binary}")

    ssh_port, httpcustom_port, socks_port, echo_port = reserve_tcp_ports(4)
    echo_server = await asyncio.start_server(echo_client, "127.0.0.1", echo_port)
    server_process: ManagedProcess | None = None
    client_process: ManagedProcess | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="xray-rs-httpcustom-rust-proxy-") as name:
            temp = Path(name)
            server_config = {
                "schemaVersion": 1,
                "log": {"level": "error"},
                "api": {"enabled": False},
                "inbounds": [
                    {
                        "tag": "ssh-raw",
                        "protocol": "ssh",
                        "listen": "127.0.0.1",
                        "port": ssh_port,
                        "settings": {
                            "clients": [
                                {
                                    "username": "tester",
                                    "password": "testpass",
                                    "expiresAt": "2999-12-31 23:59:59",
                                }
                            ]
                        },
                        "streamSettings": {"network": "raw"},
                    },
                    {
                        "tag": "httpcustom-ssh",
                        "protocol": "ssh",
                        "listen": "127.0.0.1",
                        "port": httpcustom_port,
                        "settings": {"serverTag": "ssh-raw"},
                        "streamSettings": {"network": "tcp"},
                    },
                ],
                "outbounds": [{"tag": "direct", "protocol": "direct"}],
                "routing": {"defaultOutbound": "direct", "rules": []},
            }
            server_config_path = temp / "rust_proxy.json"
            server_config_path.write_text(json.dumps(server_config), encoding="utf-8")
            server_child = await asyncio.create_subprocess_exec(
                str(rust_proxy),
                "--config",
                str(server_config_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            server_process = ManagedProcess(server_child)
            await wait_tcp_ready(
                server_process, "rust_proxy HTTP Custom SSH inbound", httpcustom_port
            )

            client_config = {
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
                        "tag": "ssh-httpcustom",
                        "protocol": "ssh",
                        "settings": {
                            "address": "127.0.0.1",
                            "port": httpcustom_port,
                            "username": "tester",
                            "password": "testpass",
                            "connectTimeout": 60,
                        },
                        "streamSettings": {
                            "network": "httpcustom",
                            "security": "none",
                            "httpcustomSettings": {
                                "path": "/tunnel",
                                "host": "ssh.example",
                                "readResponse": True,
                                "rawRequest": {
                                    "template": (
                                        "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]"
                                        "[split_delay=1]PATCH [path] [protocol][crlf]"
                                        "Host: [host][crlf][crlf]"
                                    ),
                                    "responseTimeoutMs": 10000,
                                },
                            },
                        },
                    }
                ],
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [
                        {
                            "type": "field",
                            "inboundTag": ["socks-in"],
                            "outboundTag": "ssh-httpcustom",
                        }
                    ],
                },
            }
            client_config_path = temp / "xray_rs.json"
            client_config_path.write_text(json.dumps(client_config), encoding="utf-8")
            client_child = await asyncio.create_subprocess_exec(
                str(xray),
                "run",
                "-c",
                str(client_config_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            client_process = ManagedProcess(client_child)
            await wait_tcp_ready(client_process, "xray-rs SOCKS inbound", socks_port)

            payloads = [
                b"xray-rs HTTP Custom SSH channel one",
                b"xray-rs HTTP Custom SSH channel two",
                b"xray-rs HTTP Custom SSH channel three",
                b"xray-rs HTTP Custom SSH channel four",
            ]
            await asyncio.wait_for(
                asyncio.gather(
                    *(socks_echo(socks_port, echo_port, payload) for payload in payloads)
                ),
                timeout=180,
            )
            print("xray-rs SSH/HTTP Custom -> rust_proxy passed four concurrent TCP relays")
    finally:
        if client_process is not None:
            await client_process.stop()
        if server_process is not None:
            await server_process.stop()
        echo_server.close()
        await echo_server.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except (KeyError, RuntimeError, TimeoutError, OSError) as error:
        raise SystemExit(f"interop failed: {error}") from error
