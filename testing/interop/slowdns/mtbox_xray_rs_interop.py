#!/usr/bin/env python3
"""Exercise the MT-Box SSH client against xray-rs SSH-over-SlowDNS inbounds."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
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


async def generate_slowdns_keypair(xray: Path) -> tuple[str, str]:
    process = await asyncio.create_subprocess_exec(
        str(xray),
        "x25519",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        raise RuntimeError(
            "xray-rs X25519 key generation failed:\n"
            + stderr.decode(errors="replace")
        )
    encoded: dict[str, str] = {}
    for line in stdout.decode(errors="strict").splitlines():
        name, separator, value = line.partition(":")
        if separator and name.strip() in {"Private Key", "Public Key"}:
            encoded[name.strip()] = value.strip()
    if set(encoded) != {"Private Key", "Public Key"}:
        raise RuntimeError(f"unexpected xray-rs X25519 output: {stdout!r}")

    def to_hex(value: str) -> str:
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded)
        if len(raw) != 32:
            raise RuntimeError("xray-rs X25519 key was not 32 bytes")
        return raw.hex()

    return to_hex(encoded["Private Key"]), to_hex(encoded["Public Key"])


async def run() -> None:
    xray = Path(os.environ["XRAY_RS_BIN"]).resolve()
    mt_box = Path(os.environ["XRAY_MT_BOX_BIN"]).resolve()
    for label, binary in (("xray-rs", xray), ("mt-box", mt_box)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is missing or not executable: {binary}")
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise RuntimeError("ssh-keygen is required to generate a temporary SSH host key")

    ssh_port, socks_port, echo_port = reserve_tcp_ports(3)
    dns_port = reserve_udp_port()
    echo_server = await asyncio.start_server(echo_client, "127.0.0.1", echo_port)
    server_process: ManagedProcess | None = None
    client_process: ManagedProcess | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="mtbox-xray-rs-interop-") as temp_name:
            temp = Path(temp_name)
            host_key_path = temp / "ssh_host_ed25519_key"
            keygen = await asyncio.create_subprocess_exec(
                ssh_keygen,
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "xray-rs-interop",
                "-f",
                str(host_key_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, keygen_stderr = await keygen.communicate()
            if keygen.returncode != 0:
                raise RuntimeError(
                    "ssh-keygen failed:\n" + keygen_stderr.decode(errors="replace")
                )
            host_key = host_key_path.read_text(encoding="ascii")
            slowdns_private, slowdns_public = await generate_slowdns_keypair(xray)

            account = {"username": "tester", "password": "testpass"}
            ssh_settings = {"hostKey": host_key, "clients": [account]}
            server_config = {
                "log": {"loglevel": "error"},
                "inbounds": [
                    {
                        "tag": "ssh-raw-ready",
                        "protocol": "ssh",
                        "listen": "127.0.0.1",
                        "port": ssh_port,
                        "settings": ssh_settings,
                        "streamSettings": {"network": "tcp", "security": "none"},
                    },
                    {
                        "tag": "ssh-slowdns",
                        "protocol": "ssh",
                        "listen": "127.0.0.1",
                        "port": dns_port,
                        "settings": ssh_settings,
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example.com",
                                "privateKey": slowdns_private,
                                "mtu": 1232,
                                "maxSessions": 16,
                                "maxStreams": 64,
                                "maxStreamsPerSession": 16,
                            },
                        },
                    },
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
                "routing": {"domainStrategy": "AsIs", "rules": []},
            }
            server_config_path = temp / "xray_rs.json"
            server_config_path.write_text(json.dumps(server_config), encoding="utf-8")
            server_child = await asyncio.create_subprocess_exec(
                str(xray),
                "run",
                "-c",
                str(server_config_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            server_process = ManagedProcess(server_child)
            await wait_tcp_ready(server_process, "xray-rs raw SSH inbound", ssh_port)

            client_config = {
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
                        "tag": "ssh-over-slowdns",
                        "protocol": "ssh",
                        "settings": {
                            "address": "127.0.0.1",
                            "port": 22,
                            "username": "tester",
                            "password": "testpass",
                            "connectTimeout": 60,
                        },
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example.com",
                                "publicKey": slowdns_public,
                                "resolver": [f"udp://127.0.0.1:{dns_port}"],
                                "qtype": "txt",
                                "udpLimit": 1232,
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
                            "outboundTag": "ssh-over-slowdns",
                        }
                    ],
                },
            }
            client_config_path = temp / "mt_box.json"
            client_config_path.write_text(json.dumps(client_config), encoding="utf-8")
            client_child = await asyncio.create_subprocess_exec(
                str(mt_box),
                "run",
                "-config",
                str(client_config_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            client_process = ManagedProcess(client_child)
            await wait_tcp_ready(client_process, "mt-box SOCKS inbound", socks_port)

            payloads = [
                b"mt-box to xray-rs SlowDNS SSH one",
                b"mt-box to xray-rs SlowDNS SSH two",
                b"mt-box to xray-rs SlowDNS SSH three",
                b"mt-box to xray-rs SlowDNS SSH four",
            ]
            await asyncio.wait_for(
                asyncio.gather(
                    *(socks_echo(socks_port, echo_port, payload) for payload in payloads)
                ),
                timeout=180,
            )
            print("MT-Box SlowDNS/SSH -> xray-rs passed four concurrent SOCKS TCP relays")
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
