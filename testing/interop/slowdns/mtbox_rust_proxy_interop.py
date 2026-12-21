#!/usr/bin/env python3
"""Exercise the read-only MT-Box SSH client against rust_proxy SlowDNS/SSH."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
from collections import deque
from pathlib import Path


class ManagedProcess:
    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process
        self.stderr_tail: deque[str] = deque(maxlen=40)
        self.stderr_task = asyncio.create_task(self._capture_stderr())

    async def _capture_stderr(self) -> None:
        streams = [stream for stream in (self.process.stdout, self.process.stderr) if stream]
        await asyncio.gather(*(self._capture_stream(stream) for stream in streams))

    async def _capture_stream(self, stream: asyncio.StreamReader) -> None:
        while line := await stream.readline():
            self.stderr_tail.append(line.decode(errors="replace").rstrip())

    def diagnostic(self) -> str:
        return "\n".join(self.stderr_tail)

    async def stop(self) -> None:
        if self.process.returncode is None:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), timeout=5)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        await self.stderr_task


def reserve_tcp_ports(count: int) -> list[int]:
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [int(sock.getsockname()[1]) for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def reserve_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def wait_tcp_ready(process: ManagedProcess, label: str, port: int) -> None:
    deadline = asyncio.get_running_loop().time() + 120
    while asyncio.get_running_loop().time() < deadline:
        if process.process.returncode is not None:
            raise RuntimeError(
                f"{label} exited with {process.process.returncode}:\n{process.diagnostic()}"
            )
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=0.25
            )
            del reader
            writer.close()
            await writer.wait_closed()
            return
        except (OSError, TimeoutError):
            await asyncio.sleep(0.05)
    raise TimeoutError(f"{label} did not bind 127.0.0.1:{port}:\n{process.diagnostic()}")


async def echo_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while payload := await reader.read(64 * 1024):
            writer.write(payload)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def socks_echo(
    proxy_port: int, echo_port: int, payload: bytes
) -> None:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", proxy_port), timeout=10
    )
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await asyncio.wait_for(reader.readexactly(2), timeout=10) != b"\x05\x00":
            raise RuntimeError("SOCKS5 no-auth negotiation failed")

        writer.write(
            b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big")
        )
        await writer.drain()
        reply = await asyncio.wait_for(reader.readexactly(4), timeout=120)
        version, status, _reserved, address_type = reply
        if version != 5 or status != 0:
            raise RuntimeError(f"MT-Box SOCKS5 CONNECT failed: {reply.hex()}")
        if address_type == 1:
            await reader.readexactly(6)
        elif address_type == 3:
            length = (await reader.readexactly(1))[0]
            await reader.readexactly(length + 2)
        elif address_type == 4:
            await reader.readexactly(18)
        else:
            raise RuntimeError(f"invalid SOCKS5 reply address type: {address_type}")

        writer.write(payload)
        await writer.drain()
        received = await asyncio.wait_for(reader.readexactly(len(payload)), timeout=45)
        if received != payload:
            raise RuntimeError("echo payload did not match")
    finally:
        writer.close()
        await writer.wait_closed()


async def run() -> None:
    rust_proxy = Path(os.environ["XRAY_RUST_PROXY_BIN"]).resolve()
    mt_box = Path(os.environ["XRAY_MT_BOX_BIN"]).resolve()
    for label, binary in (("rust_proxy", rust_proxy), ("mt-box", mt_box)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is missing or not executable: {binary}")

    ssh_port, socks_port, echo_port = reserve_tcp_ports(3)
    dns_port = reserve_udp_port()
    echo_server = await asyncio.start_server(echo_client, "127.0.0.1", echo_port)
    server_process: ManagedProcess | None = None
    client_process: ManagedProcess | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="mtbox-rust-proxy-interop-") as temp_name:
            temp = Path(temp_name)
            private_key = temp / "slowdns.key"
            public_key = temp / "slowdns.pub"
            keygen = await asyncio.create_subprocess_exec(
                str(rust_proxy),
                "--gen-key",
                "--privkey-file",
                str(private_key),
                "--pubkey-file",
                str(public_key),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            keygen_stdout, keygen_stderr = await keygen.communicate()
            if keygen.returncode != 0:
                raise RuntimeError(
                    "rust_proxy key generation failed:\n"
                    + keygen_stdout.decode(errors="replace")
                    + keygen_stderr.decode(errors="replace")
                )
            public_key_hex = public_key.read_text(encoding="ascii").strip()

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
                        "tag": "slowdns",
                        "protocol": "ssh",
                        "listen": "127.0.0.1",
                        "port": dns_port,
                        "settings": {"serverTag": "ssh-raw"},
                        "streamSettings": {
                            "network": "slowdns",
                            "slowdnsSettings": {
                                "domain": "t.example.com",
                                "privateKeyFile": str(private_key),
                                "mtu": 1232,
                            },
                        },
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
            await wait_tcp_ready(server_process, "rust_proxy SSH inbound", ssh_port)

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
                            "port": ssh_port,
                            "username": "tester",
                            "password": "testpass",
                            "connectTimeout": 60,
                        },
                        "streamSettings": {
                            "network": "slowdns",
                            "security": "none",
                            "slowdnsSettings": {
                                "domain": "t.example.com",
                                "publicKey": public_key_hex,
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
                b"mt-box SSH SlowDNS stream one",
                b"mt-box SSH SlowDNS stream two",
                b"mt-box SSH SlowDNS stream three",
                b"mt-box SSH SlowDNS stream four",
            ]
            await asyncio.wait_for(
                asyncio.gather(
                    *(socks_echo(socks_port, echo_port, payload) for payload in payloads)
                ),
                timeout=180,
            )
            print("MT-Box SlowDNS/SSH -> rust_proxy passed four concurrent SOCKS TCP relays")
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
