#!/usr/bin/env python3
"""Verify the read-only Go Xray client over SlowDNS to an xray-rs SS inbound."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import shutil
import socket
import struct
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


async def slowdns_keypair(xray: Path) -> tuple[str, str]:
    process = await asyncio.create_subprocess_exec(
        str(xray), "x25519", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        raise RuntimeError("xray-rs X25519 failed:\n" + stderr.decode(errors="replace"))
    values: dict[str, str] = {}
    for line in stdout.decode(errors="strict").splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip() in {"Private Key", "Public Key"}:
            values[key.strip()] = value.strip()
    if set(values) != {"Private Key", "Public Key"}:
        raise RuntimeError(f"unexpected xray-rs X25519 output: {stdout!r}")

    def decode(value: str) -> str:
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded)
        if len(raw) != 32:
            raise RuntimeError("X25519 key is not 32 bytes")
        return raw.hex()

    return decode(values["Private Key"]), decode(values["Public Key"])


def readiness_query() -> tuple[int, bytes]:
    query_id = secrets.randbits(16)
    name = b"\x01t\x07example\x00"
    packet = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    packet += name + struct.pack(">HH", 16, 1)
    return query_id, packet


async def wait_slowdns_ready(process: ManagedProcess, label: str, port: int) -> None:
    deadline = asyncio.get_running_loop().time() + 30
    while asyncio.get_running_loop().time() < deadline:
        if process.process.returncode is not None:
            raise RuntimeError(
                f"{label} exited:\n" + process.diagnostic()
            )
        query_id, packet = readiness_query()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.2)
                sock.sendto(packet, ("127.0.0.1", port))
                response, _ = sock.recvfrom(2048)
            if len(response) >= 12 and response[:2] == query_id.to_bytes(2, "big"):
                return
        except OSError:
            pass
        await asyncio.sleep(0.05)
    raise TimeoutError(f"{label} UDP listener did not answer DNS")


async def run() -> None:
    xray_rs = Path(os.environ["XRAY_RS_BIN"]).resolve()
    xray_go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    for label, binary in (("xray-rs", xray_rs), ("Go Xray", xray_go)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is unavailable: {binary}")

    socks_port, echo_port = reserve_tcp_ports(2)
    dns_port = reserve_udp_port()
    echo_server = await asyncio.start_server(echo_client, "127.0.0.1", echo_port)
    server_process: ManagedProcess | None = None
    client_process: ManagedProcess | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="xray-ss-slowdns-go-interop-") as temp_name:
            temp = Path(temp_name)
            private_key, public_key = await slowdns_keypair(xray_rs)
            password = "slowdns-ss-interop-password"
            method = "aes-128-gcm"
            server_config = {
                "log": {"loglevel": "error"},
                "inbounds": [
                    {
                        "tag": "ss-slowdns",
                        "protocol": "shadowsocks",
                        "listen": "127.0.0.1",
                        "port": dns_port,
                        "settings": {
                            "clients": [{"method": method, "password": password}],
                            "network": "tcp",
                        },
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example",
                                "privateKey": private_key,
                                "mtu": 1232,
                                "maxSessions": 16,
                                "maxStreams": 64,
                                "maxStreamsPerSession": 16,
                            },
                        },
                    }
                ],
                "outbounds": [
                    {
                        "tag": "direct",
                        "protocol": "freedom",
                        "settings": {
                            "firewall": [
                                {"action": "allow", "ip": ["127.0.0.0/8", "::1/128"]}
                            ]
                        },
                    }
                ],
            }
            server_path = temp / "xray_rs_server.json"
            server_path.write_text(json.dumps(server_config), encoding="utf-8")
            server_child = await asyncio.create_subprocess_exec(
                str(xray_rs),
                "run",
                "-c",
                str(server_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            server_process = ManagedProcess(server_child)
            await wait_slowdns_ready(server_process, "xray-rs SlowDNS server", dns_port)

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
                        "tag": "ss-slowdns",
                        "protocol": "shadowsocks",
                        "settings": {
                            "servers": [
                                {
                                    "address": "127.0.0.1",
                                    "port": 443,
                                    "method": method,
                                    "password": password,
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example",
                                "pubkey": public_key,
                                "server": f"127.0.0.1:{dns_port}",
                                "qtype": "TXT",
                            },
                        },
                    }
                ],
            }
            client_path = temp / "xray_go_client.json"
            client_path.write_text(json.dumps(client_config), encoding="utf-8")
            client_child = await asyncio.create_subprocess_exec(
                str(xray_go),
                "run",
                "-c",
                str(client_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            client_process = ManagedProcess(client_child)
            await wait_tcp_ready(client_process, "Go Xray SOCKS inbound", socks_port)

            payloads = [
                bytes((index + salt) & 0xFF for index in range(8192 + salt * 17))
                for salt in range(1, 5)
            ]
            await asyncio.wait_for(
                asyncio.gather(
                    *(socks_echo(socks_port, echo_port, payload) for payload in payloads)
                ),
                timeout=180,
            )
            print(
                "Go Xray Shadowsocks/SlowDNS client -> xray-rs Shadowsocks/SlowDNS "
                "inbound passed four concurrent TCP relays"
            )

            await client_process.stop()
            client_process = None
            await server_process.stop()
            server_process = None

            # Reverse the peers while keeping the same keys and endpoint ports.
            # This exercises xray-rs as the configured SS client and the
            # independently built, read-only Go Xray as the SS/SlowDNS server.
            go_server_config = {
                "log": {"loglevel": "error"},
                "inbounds": [
                    {
                        "tag": "ss-slowdns",
                        "protocol": "shadowsocks",
                        "listen": "127.0.0.1",
                        "port": dns_port,
                        "settings": {
                            "clients": [{"method": method, "password": password}],
                            "network": "tcp",
                        },
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example",
                                "privkey": private_key,
                                "mtu": 1232,
                            },
                        },
                    }
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            }
            go_server_path = temp / "xray_go_server.json"
            go_server_path.write_text(json.dumps(go_server_config), encoding="utf-8")
            go_server_child = await asyncio.create_subprocess_exec(
                str(xray_go),
                "run",
                "-c",
                str(go_server_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            server_process = ManagedProcess(go_server_child)
            await wait_slowdns_ready(server_process, "Go Xray SlowDNS server", dns_port)

            rust_client_config = {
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
                        "tag": "ss-slowdns",
                        "protocol": "shadowsocks",
                        "settings": {
                            "servers": [
                                {
                                    "address": "127.0.0.1",
                                    "port": 443,
                                    "method": method,
                                    "password": password,
                                }
                            ]
                        },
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
            rust_client_path = temp / "xray_rs_client.json"
            rust_client_path.write_text(json.dumps(rust_client_config), encoding="utf-8")
            rust_client_child = await asyncio.create_subprocess_exec(
                str(xray_rs),
                "run",
                "-c",
                str(rust_client_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            client_process = ManagedProcess(rust_client_child)
            await wait_tcp_ready(client_process, "xray-rs SOCKS inbound", socks_port)

            await asyncio.wait_for(
                asyncio.gather(
                    *(socks_echo(socks_port, echo_port, payload) for payload in payloads)
                ),
                timeout=180,
            )
            print(
                "xray-rs Shadowsocks/SlowDNS client -> Go Xray Shadowsocks/SlowDNS "
                "inbound passed four concurrent TCP relays"
            )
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
