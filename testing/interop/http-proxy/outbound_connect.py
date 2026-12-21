#!/usr/bin/env python3
"""Exercise ordinary HTTP CONNECT outbound across the Go and Rust cores."""

from __future__ import annotations

import base64
import json
import os
import socket
import sys
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path


HOST = "127.0.0.1"
USERNAME = "interop-user"
PASSWORD = "interop-pass"
EARLY = b"first-payload"
GREETING = b"origin-ready"
PAYLOAD = b"http-connect-interoperability"
ECHO = b"echo:" + PAYLOAD
H2_OPENING = (
    "000018040000000000"  # SETTINGS
    "000200000000000400400000000500100000000600a00000"
    "00000408000000000040000000"  # connection WINDOW_UPDATE
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        return listener.getsockname()[1]


def receive_exact(stream: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise RuntimeError(f"unexpected EOF after {len(result)} of {size} bytes")
        result.extend(part)
    return bytes(result)


class CoreProcess:
    def __init__(self, binary: Path, config: dict[str, object], label: str, *, splice: str | None = None, config_flag: str = "-c") -> None:
        self.temp = tempfile.TemporaryDirectory(prefix=f"xray-http-connect-{label}-")
        self.directory = Path(self.temp.name)
        config_path = self.directory / "config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        self.log_path = self.directory / "core.log"
        self.log = self.log_path.open("w+b")
        env = os.environ.copy()
        if splice is not None:
            env.pop("xray.buf.splice", None)
            env["XRAY_BUF_SPLICE"] = splice
        self.process = subprocess.Popen(
            [str(binary), "run", config_flag, str(config_path)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )

    def wait_ready(self, port: int) -> None:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"core exited with {self.process.returncode}: {self.diagnostics()}")
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(f"core did not listen on {HOST}:{port}: {self.diagnostics()}")

    def diagnostics(self) -> str:
        self.log.flush()
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-12000:]

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()
        self.temp.cleanup()


class EchoOrigin:
    def __init__(self, connections: int = 1) -> None:
        self.connections = connections
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((HOST, 0))
        self.listener.listen(connections)
        self.listener.settimeout(15)
        self.port = self.listener.getsockname()[1]
        self.failure: list[BaseException] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def _exchange(connection: socket.socket) -> None:
        with connection:
            connection.settimeout(10)
            connection.sendall(GREETING)
            payload = receive_exact(connection, len(PAYLOAD))
            if payload != PAYLOAD:
                raise RuntimeError(f"origin received unexpected payload: {payload!r}")
            connection.sendall(ECHO)

    def _serve(self) -> None:
        try:
            with ThreadPoolExecutor(max_workers=2) as workers:
                exchanges = []
                for _ in range(self.connections):
                    connection, _ = self.listener.accept()
                    exchanges.append(workers.submit(self._exchange, connection))
                for exchange in exchanges:
                    exchange.result()
        except BaseException as error:
            self.failure.append(error)

    def finish(self) -> None:
        self.thread.join(timeout=12)
        self.listener.close()
        if self.thread.is_alive():
            raise TimeoutError("origin did not finish the exchange")
        if self.failure:
            raise RuntimeError(f"origin exchange failed: {self.failure[0]}")


def receiver_config(port: int) -> dict[str, object]:
    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": "http-in",
                "listen": HOST,
                "port": port,
                "protocol": "http",
                "settings": {
                    "accounts": [{"user": USERNAME, "pass": PASSWORD}],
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


def sender_config(
    socks_port: int, proxy_port: int, *, tls_root: Path | None = None
) -> dict[str, object]:
    config: dict[str, object] = {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": HOST,
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "http-out",
                "protocol": "http",
                "settings": {
                    "address": HOST,
                    "port": proxy_port,
                    "user": USERNAME,
                    "pass": PASSWORD,
                },
            }
        ],
    }
    if tls_root is not None:
        config["outbounds"][0]["streamSettings"] = {  # type: ignore[index]
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "localhost",
                "certificates": [
                    {"usage": "verify", "certificateFile": str(tls_root)}
                ],
            },
        }
    return config


class H2ConnectServer:
    def __init__(
        self,
        binary: Path,
        cert: Path,
        key: Path,
        origin_port: int,
        label: str,
        limit: int,
        fail: int,
        early: bytes,
        drain: bool,
        reject_second: bool,
    ) -> None:
        self.port = free_port()
        self.temp = tempfile.TemporaryDirectory(prefix=f"xray-http-h2-{label}-")
        self.log_path = Path(self.temp.name) / "h2-server.log"
        self.log = self.log_path.open("w+b")
        self.process = subprocess.Popen(
            [
                str(binary),
                "--listen",
                f"{HOST}:{self.port}",
                "--cert",
                str(cert),
                "--key",
                str(key),
                "--origin",
                f"{HOST}:{origin_port}",
                "--limit", str(limit),
                "--fail", str(fail),
                "--early", early.decode(),
                *(["--drain"] if drain else []),
                *(["--reject-second"] if reject_second else []),
                "--authorization",
                "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode(),
            ],
            stdin=subprocess.DEVNULL,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )

    def wait_ready(self) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"HTTP/2 server exited: {self.diagnostics()}")
            try:
                with socket.create_connection((HOST, self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(f"HTTP/2 server did not listen: {self.diagnostics()}")

    def diagnostics(self) -> str:
        self.log.flush()
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-8000:]

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()
        self.temp.cleanup()


@contextmanager
def open_tunnel(
    sender: CoreProcess, socks_port: int, origin_port: int, early: bytes = b"",
) -> Iterator[socket.socket]:
    with socket.create_connection((HOST, socks_port), timeout=8) as client:
        client.settimeout(10)
        client.sendall(b"\x05\x01\x00")
        if receive_exact(client, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS no-auth negotiation failed")
        request = b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + origin_port.to_bytes(2, "big")
        client.sendall(request)
        reply = receive_exact(client, 10)
        if reply[:4] != b"\x05\x00\x00\x01":
            raise RuntimeError(f"HTTP outbound tunnel failed with SOCKS reply {reply.hex()}: {sender.diagnostics()}")
        if early:
            client.sendall(early)
        yield client


def expect_greeting(client: socket.socket) -> None:
    greeting = receive_exact(client, len(GREETING))
    if greeting != GREETING:
        raise RuntimeError(f"server-first bytes were changed: {greeting!r}")


def exchange(client: socket.socket) -> None:
    client.sendall(PAYLOAD)
    response = receive_exact(client, len(ECHO))
    if response != ECHO:
        raise RuntimeError(f"tunneled payload response differs: {response!r}")


def run_direction(sender_bin: Path, receiver_bin: Path, label: str) -> None:
    http_port, socks_port = free_port(), free_port()
    origin = EchoOrigin()
    receiver = CoreProcess(receiver_bin, receiver_config(http_port), f"{label}-receiver")
    sender: CoreProcess | None = None
    try:
        receiver.wait_ready(http_port)
        sender = CoreProcess(sender_bin, sender_config(socks_port, http_port), f"{label}-sender")
        sender.wait_ready(socks_port)
        with open_tunnel(sender, socks_port, origin.port) as client:
            expect_greeting(client)
            exchange(client)
        origin.finish()
    finally:
        if sender is not None:
            sender.close()
        receiver.close()
        if origin.thread.is_alive():
            origin.listener.close()
            origin.thread.join(timeout=1)


def run_h1_responses(sender_bin: Path, label: str) -> None:
    # A malformed first line must fail while the peer is still connected.
    rejected = (
        b"HTTP/1.1 bad status\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
    )
    accepted = (
        b"HTTP/1.1   200 OK\r\nVia: local\r\n\tcontinued\n"
        + b"X-Large: " + b"a" * 20000 + b"\r\n"
        + b"X-Extra: value\r\n" * 64
        + b"Content-Length: 0\r\ncontent-length: 0\n\r\n"
    )
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(5)
        socks_port = free_port()
        sender = CoreProcess(sender_bin, sender_config(socks_port, listener.getsockname()[1]), label)
        try:
            sender.wait_ready(socks_port)
            with open_tunnel(sender, socks_port, 443, EARLY) as client:
                for attempt, reply in enumerate((*rejected, accepted), 1):
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(3)
                        request = bytearray()
                        while not request.endswith(b"\r\n\r\n"):
                            request.extend(receive_exact(peer, 1))
                        if not request.startswith(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n"):
                            raise RuntimeError(f"{label} unexpected CONNECT target")
                        if attempt <= len(rejected):
                            peer.sendall(reply)
                            if peer.recv(1):
                                raise RuntimeError(f"{label} sent data after rejection {attempt}")
                            continue
                        peer.sendall(reply + GREETING)
                        expect_greeting(client)
                        client.sendall(PAYLOAD)
                        if receive_exact(peer, len(EARLY + PAYLOAD)) != EARLY + PAYLOAD:
                            raise RuntimeError(f"{label} lost or repeated first payload")
        finally:
            sender.close()
    print(f"{label} passed four rejected heads then {len(accepted)} bytes and greeting")


def run_h2_direction(
    sender_bin: Path,
    h2_proxy_bin: Path,
    cert: Path,
    key: Path,
    trust_root: Path,
    label: str,
    *,
    limit: int = 0,
    fail: int = 0,
    early: bytes = b"",
    drain: bool = False,
    reject_second: bool = False,
) -> None:
    socks_port = free_port()
    origin = EchoOrigin(connections=0 if fail == 5 else 2)
    h2_proxy = H2ConnectServer(
        h2_proxy_bin, cert, key, origin.port, label, limit, fail, early, drain, reject_second
    )
    sender: CoreProcess | None = None
    try:
        h2_proxy.wait_ready()
        sender = CoreProcess(
            sender_bin,
            sender_config(socks_port, h2_proxy.port, tls_root=trust_root),
            f"{label}-sender",
        )
        sender.wait_ready(socks_port)
        try:
            if fail == 5:
                started = time.monotonic()
                with open_tunnel(sender, socks_port, origin.port, early) as client:
                    if client.recv(1) or time.monotonic() - started < 0.95:
                        raise RuntimeError("expected EOF after the entire retry delay")
            elif limit or drain:
                with open_tunnel(sender, socks_port, origin.port, early) as first:
                    expect_greeting(first)
                    with open_tunnel(sender, socks_port, origin.port, early) as second:
                        expect_greeting(second)
                        exchange(first)
                        exchange(second)
            else:
                for _ in range(2):
                    with open_tunnel(sender, socks_port, origin.port, early) as client:
                        expect_greeting(client)
                        exchange(client)
            log = h2_proxy.diagnostics().splitlines()
            accepted = [line.rsplit(" on ", 1)[-1] for line in log if "CONNECT accepted for " in line]
            rejected = [line.rsplit(" on ", 1)[-1] for line in log if "CONNECT rejected on " in line]
            openings = [line.split("H2 opening ")[1] for line in log if "H2 opening " in line]
            if openings != [H2_OPENING] * len(set(accepted + rejected)):
                raise RuntimeError(f"unexpected HTTP/2 SETTINGS or receive credit {openings!r}")
            if reject_second:
                if rejected != accepted[:1] or not rejected:
                    raise RuntimeError("expected the cached connection to receive the rejection")
            elif len(rejected) != fail or len(set(rejected)) != fail or set(accepted) & set(rejected):
                raise RuntimeError(f"unexpected retry connections {rejected!r}, accepted {accepted!r}")
            expected_peers = 2 if limit == 1 or drain or reject_second else 1
            if len(accepted) != origin.connections or (accepted and len(set(accepted)) != expected_peers):
                raise RuntimeError(f"unexpected accepted HTTP/2 TCP peers {accepted!r}")
            print(f"{label} passed ({len(accepted)} CONNECT, {len(set(accepted))} TCP peers, {len(rejected)} rejects)", flush=True)
        except Exception as error:
            raise RuntimeError(
                f"{label} failed: {error}; sender={sender.diagnostics()}; "
                f"h2-proxy={h2_proxy.diagnostics()}"
            ) from error
        origin.finish()
    finally:
        if sender is not None:
            sender.close()
        h2_proxy.close()
        if origin.thread.is_alive():
            origin.listener.close()
            origin.thread.join(timeout=1)


def check_idle_close(
    sender: CoreProcess, socks_port: int, label: str, *, parked: bool = False,
    uplink_stages: int = 0,
) -> None:
    with socket.socket() as origin:
        origin.bind((HOST, 0))
        origin.listen(1)
        origin.settimeout(4)
        with open_tunnel(sender, socks_port, origin.getsockname()[1], EARLY) as client:
            upstream, _ = origin.accept()
            with upstream:
                upstream.settimeout(4)
                if receive_exact(upstream, len(EARLY)) != EARLY:
                    raise RuntimeError("wrong initial policy probe payload")
                started = time.monotonic()
                upstream.sendall(GREETING)
                expect_greeting(client)
                if parked:
                    client.settimeout(2.6)
                    try:
                        client.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise RuntimeError(f"{label} did not stay idle with splice enabled")
                    client.sendall(PAYLOAD)
                    if receive_exact(upstream, len(PAYLOAD)) != PAYLOAD:
                        raise RuntimeError(f"{label} lost upload after idle")
                    upstream.sendall(ECHO)
                    if receive_exact(client, len(ECHO)) != ECHO:
                        raise RuntimeError(f"{label} lost download after idle")
                    print(f"{label} bidirectional transfer after idle passed", flush=True)
                    return
                # A sender can keep its SOCKS upload open after the receiver
                # closes. Observe the socket next to the timer being tested.
                observed = upstream if uplink_stages else client
                observed.settimeout(4)
                if observed.recv(1):
                    raise RuntimeError("unexpected data before idle close")
                elapsed = time.monotonic() - started
                # The greeting consumes the first check. The next empty interval expires.
                if not 1.7 <= elapsed <= 3.5:
                    raise RuntimeError(f"{label} unexpected idle close after {elapsed:.3f}s")
                print(f"{label} idle close after {elapsed:.3f}s", flush=True)
                if uplink_stages:
                    expected = 2 * uplink_stages
                    client.settimeout(expected + 2)
                    if client.recv(1):
                        raise RuntimeError(f"{label} unexpected data after upstream close")
                    tail = time.monotonic() - started - elapsed
                    if not expected - 0.3 <= tail <= expected + 1.5:
                        raise RuntimeError(f"{label} unexpected SOCKS EOF after {tail:.3f}s of uplinkOnly")
                    print(f"{label} SOCKS EOF after another {tail:.3f}s", flush=True)


def run_freedom_policy(binary: Path, label: str, inbound_level: int, outbound_level: int, *, splice: bool = False) -> None:
    socks_port = free_port()
    config = sender_config(socks_port, 0)
    config["inbounds"][0]["settings"]["userLevel"] = inbound_level
    config["outbounds"] = [{"protocol": "freedom", "settings": {"userLevel": outbound_level}}]
    config["policy"] = {"levels": {"0": {"connIdle": 20}, "7": {"connIdle": 1}, "8": {"connIdle": 0}}}
    sender = CoreProcess(binary, config, label, splice="enable" if splice else "disable")
    try:
        sender.wait_ready(socks_port)
        check_idle_close(sender, socks_port, label, parked=splice)
    finally:
        sender.close()


def run_policy(sender_bin: Path, receiver_bin: Path, label: str) -> None:
    http_port, socks_port = free_port(), free_port()
    config = sender_config(socks_port, http_port)
    config["policy"] = {"levels": {"0": {"connIdle": 20}, "7": {"connIdle": 1}}}
    config["outbounds"][0]["settings"] = {
        "servers": [{
            "address": HOST,
            "port": http_port,
            "users": [{"user": USERNAME, "pass": PASSWORD, "level": 7, "email": "test@example.test"}],
        }],
    }
    receiver = CoreProcess(receiver_bin, receiver_config(http_port), f"{label}-receiver")
    sender: CoreProcess | None = None
    try:
        receiver.wait_ready(http_port)
        sender = CoreProcess(sender_bin, config, f"{label}-sender")
        sender.wait_ready(socks_port)
        check_idle_close(sender, socks_port, label)
    finally:
        if sender is not None:
            sender.close()
        receiver.close()


def issue_certificates(certificate_dir: Path) -> tuple[Path, Path, Path]:
    ca_cert = certificate_dir / "ca.crt"
    ca_key = certificate_dir / "ca.key"
    cert = certificate_dir / "proxy.crt"
    key = certificate_dir / "proxy.key"
    csr = certificate_dir / "proxy.csr"
    extensions = certificate_dir / "proxy.ext"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "1",
            "-subj",
            "/CN=xray-rs-http-interoperability-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(csr),
            "-subj",
            "/CN=localhost",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(cert),
            "-days",
            "1",
            "-extfile",
            str(extensions),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    return cert, key, ca_cert


def main() -> None:
    rust_bin = Path(os.environ["XRAY_RS_BIN"]).resolve()
    go_bin = Path(os.environ["XRAY_GO_BIN"]).resolve()
    h2_proxy_bin = Path(os.environ["XRAY_H2_PROXY_BIN"]).resolve()
    for label, binary in (("xray-rs", rust_bin), ("Go Xray", go_bin)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"{label} executable is unavailable: {binary}")
    if not h2_proxy_bin.is_file() or not os.access(h2_proxy_bin, os.X_OK):
        raise RuntimeError(f"HTTP/2 proxy executable is unavailable: {h2_proxy_bin}")
    run_direction(rust_bin, go_bin, "rust-to-go")
    run_direction(go_bin, rust_bin, "go-to-rust")
    run_h1_responses(go_bin, "go-h1-responses")
    run_h1_responses(rust_bin, "rust-h1-responses")
    for name, binary in (("go", go_bin), ("rust", rust_bin)):
        run_freedom_policy(binary, f"{name}-freedom", 0, 7)
        run_freedom_policy(binary, f"{name}-freedom-short-inbound", 8, 7)
        if sys.platform == "linux":
            run_freedom_policy(binary, f"{name}-freedom-splice", 0, 7, splice=True)
    run_policy(go_bin, rust_bin, "go-policy")
    run_policy(rust_bin, go_bin, "rust-policy")
    with tempfile.TemporaryDirectory(prefix="xray-http-h2-certificate-") as temp:
        certificate_dir = Path(temp)
        cert, key, ca_cert = issue_certificates(certificate_dir)
        for name, binary in (("go", go_bin), ("rust", rust_bin)):
            args = binary, h2_proxy_bin, cert, key, ca_cert
            run_h2_direction(*args, f"{name}-sequential")
            for limit in (1, 2):
                run_h2_direction(*args, f"{name}-overlap-{limit}", limit=limit)
            run_h2_direction(*args, f"{name}-goaway", drain=True)
            run_h2_direction(*args, f"{name}-cached-retry", reject_second=True, early=EARLY)
            for fail in (4, 5):
                run_h2_direction(*args, f"{name}-early-retry-{fail}", fail=fail, early=EARLY)
    print("HTTP/1 and TLS/ALPN HTTP/2 CONNECT interop passed")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, RuntimeError, TimeoutError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"HTTP outbound interop failed: {error}") from error
