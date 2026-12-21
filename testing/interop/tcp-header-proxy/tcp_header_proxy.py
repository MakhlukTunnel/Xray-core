#!/usr/bin/env python3
"""TCP header HTTP + acceptProxyProtocol probe (increment 239).

Both binaries (Go official vs Rust):
  header http vless raw TCP echo 17000B, 4 client/server combos,
    custom request path/headers + response status/headers
  header http + TLS echo rs->go and go->rs (header inside TLS)
  client wire: fake server captures the camouflage request
  server wire: wrong URI -> 404 error response, oversized
    header -> 400 error response (both binaries)
  PROXY v1/v2 via MITM prepend: header source IP drives a
    routing source rule (blackhole vs freedom), proving the
    server sees the PROXY source address; no header rejected
  acceptProxyProtocol on ws / httpupgrade / grpc(sockopt)
    hubs: MITM-prepended PROXY works, direct rejected
  acceptProxyProtocol + TLS (PROXY outside TLS) both servers

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
CHECKS = 0
PROCS = []

HEADER = {
    "type": "http",
    "request": {
        "version": "1.1",
        "method": "GET",
        "path": ["/probe-path"],
        "headers": {"Host": ["example.org"], "X-Probe": ["yes"]},
    },
    "response": {
        "version": "1.1",
        "status": "201",
        "reason": "Created",
        "headers": {"Content-Type": ["text/plain"], "X-Resp": ["ok"]},
    },
}

# Self-signed example.com cert from the config matrix.
CERT = [
    "-----BEGIN CERTIFICATE-----",
    "MIIDJTCCAg2gAwIBAgIULoKaZ+tNXffEL7xq94mjxhX++VAwDQYJKoZIhvcNAQEL",
    "BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjYxMjE3MTIxMzQ2WhcNMzYx",
    "MjE0MTIxMzQ2WjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcN",
    "AQEBBQADggEPADCCAQoCggEBAK2Y+YyfRFEESM729+gSASiNVoDliJrMX8I71n2s",
    "Mmt+cDviiXByBAoxS2AfSwxopcduVW07INvc7WNjXzLqsJkEu23OjSEdvdmz/tNt",
    "8jxO4jv6P4g4VOG4n6dFexIMX0VHSRapZPLO6QZvF3QpF0v5Pk5UjdqctoCugMZh",
    "hg2tdvPKVy0u6Lz7MCth1EaoeVdLal/FrUShzsTH6AHfc0klXEoaXIMtjbknrVot",
    "VnPAplhGY47HQ4yDBslA3LSAqKXPbDR+mJ2GNWBR6EecS4VM7MpcFBlrIvATCp0s",
    "xO+sm701xUgR176/35ARj22xj26y1y8I4RYxVHV8PNYRkZkCAwEAAaNrMGkwHQYD",
    "VR0OBBYEFPhg7gSKggLeHpdoEtWarl3B5tXLMB8GA1UdIwQYMBaAFPhg7gSKggLe",
    "HpdoEtWarl3B5tXLMA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBs",
    "ZS5jb20wDQYJKoZIhvcNAQELBQADggEBAEn2O3KgbmwUzPsx2wSY74Vtrv398C1L",
    "8UQk+mj2vuvf3Qz24+mq89RXqO7lHwPRNn2ZyGWT7nJZKd8wuXBjkcUGvrIBRkZr",
    "koV7A2G+9clCTWq/tIJiJglCOgmEAd6cE8DDpi9aO5pwVkMabQy0+TkX3EtJiq//",
    "33/WBeoGdt8qy6tvZHvjyn6Z3XteIZq0e0jWn34jwXZ2zuChLmItc+nHEZqj4mmi",
    "AMwvM27rLVgt+atd2ASD99guHwWvv6ILRWoCrw/W6V23mkyHxUKMNT75eYSewNGF",
    "wPqSLtNsYA+wqABN5Dqh+F8PpKxHQT4h3DrbJ5yDYXyo3foq6y8W/Kk=",
    "-----END CERTIFICATE-----",
]
KEY = [
    "-----BEGIN PRIVATE KEY-----",
    "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCtmPmMn0RRBEjO",
    "9vfoEgEojVaA5YiazF/CO9Z9rDJrfnA74olwcgQKMUtgH0sMaKXHblVtOyDb3O1j",
    "Y18y6rCZBLttzo0hHb3Zs/7TbfI8TuI7+j+IOFThuJ+nRXsSDF9FR0kWqWTyzukG",
    "bxd0KRdL+T5OVI3anLaAroDGYYYNrXbzylctLui8+zArYdRGqHlXS2pfxa1Eoc7E",
    "x+gB33NJJVxKGlyDLY25J61aLVZzwKZYRmOOx0OMgwbJQNy0gKilz2w0fpidhjVg",
    "UehHnEuFTOzKXBQZayLwEwqdLMTvrJu9NcVIEde+v9+QEY9tsY9ustcvCOEWMVR1",
    "fDzWEZGZAgMBAAECggEADPRxTRH2pHAkKdPK4NX1IaxYhAJ9HQY68DEMevDui1CS",
    "ehmYBZzwmb0fgaMcM+ccVgNxGxdyRo4YZhYcnN1gQ+8TOKjVJd9FE3nH/snB7ce6",
    "QN0WQClqBjVDrtUzz78+HdqpxOfryWXxBGKmdqv5WdlWEbzkICgZQ4WiRQuymBMW",
    "J2/jd91YlrMBzze7XwJWwPcJKVlXG8K514fw8fY48OX6teJYu1WwFhS4OUqykkY9",
    "dDs+c3zjTx0Gx6IDoitlTk+q58S6PXgrbWjIPsZHgSpM5Eq39sSRhoFbJaXZ268k",
    "d7FS+hxN+FVU8/lqlSnGN/uBiV8WFMomzUga5yb4bQKBgQDYi++GCJgriZf/Mwzu",
    "AM+Ko85hg6nzEwQ3qRm+X2xE6JrcZLK4xrtsgTcdptA9ewe3jyhzU9NAg7lEvdY5",
    "MbF8nawm69PpHXxiixJJgdTQrtQcF5GIOmzTtH2H3+dDej3HsYXKGFBrKPj5hzJG",
    "9QkC37seFXnTp2AKevfsQCnQNQKBgQDNOdROHQWUTgnaa8lfaOTC7QZxfOHFoCk8",
    "6A36oo8V37oxLaY13smZqRCKXGlrJxUmgcnMpo3Y+eD3BWvACrEnd5DanFgjme1T",
    "6+pbd/tqloSkVRBiushutrCGcUS/FBmKFFx4lE5hrWGZN6KTEe2ixyxNIl9N7USL",
    "h4x73D+wVQKBgFCChoVAwMK/H2HkaxQ5/O/Aw0SCHTeghFrlZgrfk3NzP9BdKA2G",
    "5bwLtqAxmw6gpVfbw+BM9CfyUXl7UyBkl2aLgKvf1iO/sLU6m4v011jXB0mCgbsy",
    "ba+wVVOlLWhrFHkgSWu/6nZM/3RWjZzQEY+d+wXOWkMU4aJD4dVWbbVZAoGAAqIw",
    "WERFEw8hTz08202USfASuhgZKZkRjmeH7mRxo504XXMxg9V1DtS9kpj2/VoGCnV1",
    "6ntkrJkgSus148P/W/tLz5JcCzDpe782RbA3eLmvwBAbYrj0437Sqxb/A9i1LzFt",
    "slps2xIHg5jULED5pLIbnm3HfU+DJqs5oUlFQ/UCgYB1j/3ltHjXNcYTng+DN9rJ",
    "VG8kseR1ShqYcKdjv/xJb0x3Bz5ulDi5e1kA3p1H5DUQq9nWAwhHHx/HS2wxQTOg",
    "z3qLB12T8xp5inuYKeahbHpa/Qc/ZPIpHKmkZBp196fxNE4G5N0iktJlNTUh8lZh",
    "5JP5T3KN/fyLNUg3qASkeA==",
    "-----END PRIVATE KEY-----",
]


def check(cond, label, detail=""):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(f"FAIL {label}: {detail}")
    print(f"PASS {label}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(binary, tmp, name, config):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    PROCS.append(proc)
    return proc


def stop(proc):
    if proc in PROCS:
        PROCS.remove(proc)
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    return out


def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{name} port {port} never opened")


def socks_echo(socks_port, target_port, payload, timeout=15):
    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(
                b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big")
            )
            reply = s.recv(10)
            assert len(reply) == 10 and reply[1] == 0, f"reply {reply!r}"
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(65536)
                assert chunk, "closed early"
                got += chunk
            assert got == payload
        return True
    except (OSError, AssertionError):
        return False


def echo_server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def relay(conn):
        with conn:
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                pass

    def serve():
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=relay, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def server_config(port, stream, routing=None):
    cfg = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID}],
                    "decryption": "none",
                },
                "streamSettings": stream,
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            },
            {"tag": "blocked", "protocol": "blackhole"},
        ],
    }
    if routing:
        cfg["routing"] = routing
    return cfg


def client_config(socks_port, server_port, stream):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": server_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": stream,
            },
            {"tag": "direct", "protocol": "freedom"},
        ],
    }


def header_stream(tls=False):
    stream = {"network": "tcp", "tcpSettings": {"header": HEADER}}
    if tls:
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": "example.com",
            "certificates": [{"certificate": CERT, "key": KEY}],
        }
    return stream


def header_client_stream(tls=False):
    stream = {"network": "tcp", "tcpSettings": {"header": HEADER}}
    if tls:
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": "example.com",
            "pinnedPeerCertSha256": pin(),
        }
    return stream


_PIN = None


def pin():
    global _PIN
    if _PIN is None:
        import base64
        import hashlib

        der = base64.b64decode("".join(CERT[1:-1]))
        _PIN = hashlib.sha256(der).hexdigest()
    return _PIN


def mitm(prepend):
    """TCP proxy that prepends bytes toward the server."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]
    state = {"target": None}

    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def serve():
        while True:
            conn, _ = listener.accept()

            def handle(conn=conn):
                try:
                    upstream = socket.create_connection(
                        ("127.0.0.1", state["target"]), timeout=10
                    )
                except OSError:
                    conn.close()
                    return
                if prepend:
                    upstream.sendall(prepend)
                threading.Thread(
                    target=pump, args=(conn, upstream), daemon=True
                ).start()
                pump(upstream, conn)
                conn.close()
                upstream.close()

            threading.Thread(target=handle, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return port, state


def proxy_v1(src_ip, src_port=12345):
    return f"PROXY TCP4 {src_ip} 127.0.0.1 {src_port} 443\r\n".encode()


def proxy_v2(src_ip, src_port=12345):
    sig = b"\r\n\r\n\x00\r\nQUIT\n"
    addr = socket.inet_aton(src_ip) + socket.inet_aton("127.0.0.1")
    addr += struct.pack("!HH", src_port, 443)
    return sig + bytes([0x21, 0x11]) + struct.pack("!H", len(addr)) + addr


def run_pair(tmp, name, client_bin, server_bin, echo_port, client_stream,
             server_stream, payload, via_port=None, routing=None):
    server_port = free_port()
    socks_port = free_port()
    server = start(server_bin, tmp, f"{name}-server",
                   server_config(server_port, server_stream, routing))
    wait_port(server_port, server, f"{name} server")
    target = via_port if via_port else server_port
    client = start(client_bin, tmp, f"{name}-client",
                   client_config(socks_port, target, client_stream))
    wait_port(socks_port, client, f"{name} client")
    ok = socks_echo(socks_port, echo_port, payload)
    stop(client)
    log = stop(server)
    return ok, log


def main():
    go_bin = os.environ["XRAY_GO_BIN"]
    rs_bin = os.environ["XRAY_RS_BIN"]
    bins = {"go": go_bin, "rs": rs_bin}
    echo_port = echo_server()
    payload = bytes(range(256)) * 67  # 17152 bytes
    payload = payload[:17000]

    with tempfile.TemporaryDirectory() as tmp:
        # 1. header http 4 combos
        for cname, cbin in bins.items():
            for sname, sbin in bins.items():
                ok, _ = run_pair(
                    tmp, f"hdr-{cname}-{sname}", cbin, sbin, echo_port,
                    header_client_stream(), header_stream(), payload,
                )
                check(ok, f"header http {cname}->{sname} echo 17000")

        # 2. header http + TLS both directions
        for cname, sname in [("rs", "go"), ("go", "rs")]:
            ok, _ = run_pair(
                tmp, f"hdrtls-{cname}-{sname}", bins[cname], bins[sname],
                echo_port, header_client_stream(tls=True),
                header_stream(tls=True), payload,
            )
            check(ok, f"header http+tls {cname}->{sname} echo")

        # 3. client wire capture + server error responses
        for name, binary in bins.items():
            captured = {}
            fake = socket.socket()
            fake.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            fake.bind(("127.0.0.1", 0))
            fake.listen(4)
            fake_port = fake.getsockname()[1]

            def fake_serve():
                conn, _ = fake.accept()
                with conn:
                    conn.settimeout(10)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    captured["head"] = data
                    conn.sendall(
                        b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\n"
                        b"X-Resp: ok\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n"
                    )
                    try:
                        captured["rest"] = conn.recv(4096)
                    except OSError:
                        captured["rest"] = b""

            thread = threading.Thread(target=fake_serve, daemon=True)
            thread.start()
            socks_port = free_port()
            client = start(binary, tmp, f"wire-{name}",
                           client_config(socks_port, fake_port,
                                         header_client_stream()))
            wait_port(socks_port, client, f"wire {name} client")
            socks_echo(socks_port, echo_port, b"hello", timeout=5)
            thread.join(timeout=10)
            stop(client)
            fake.close()
            head = captured.get("head", b"")
            check(head.startswith(b"GET /probe-path HTTP/1.1\r\n"),
                  f"client wire {name} request line", repr(head[:80]))
            check(b"Host: example.org\r\n" in head
                  and b"X-Probe: yes\r\n" in head,
                  f"client wire {name} headers", repr(head))

            # server error responses
            server_port = free_port()
            server = start(binary, tmp, f"err-{name}",
                           server_config(server_port, header_stream()))
            wait_port(server_port, server, f"err {name} server")
            with socket.create_connection(("127.0.0.1", server_port),
                                          timeout=10) as s:
                s.settimeout(10)
                s.sendall(b"GET /wrong HTTP/1.1\r\nHost: x\r\n\r\n")
                resp = b""
                try:
                    while b"\r\n\r\n" not in resp:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        resp += chunk
                except OSError:
                    pass
            check(resp.startswith(b"HTTP/1.1 404"),
                  f"server {name} mismatch 404", repr(resp[:120]))
            check(b"Date: " in resp, f"server {name} 404 has Date",
                  repr(resp[:200]))
            with socket.create_connection(("127.0.0.1", server_port),
                                          timeout=10) as s:
                s.settimeout(10)
                s.sendall(b"GET /" + b"a" * 9000)
                resp = b""
                try:
                    while b"\r\n\r\n" not in resp:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        resp += chunk
                except OSError:
                    pass
            check(resp.startswith(b"HTTP/1.1 400"),
                  f"server {name} too long 400", repr(resp[:120]))
            stop(server)

        # 4. PROXY v1/v2 source routing + no-header rejection
        routing = {
            "rules": [
                {
                    "type": "field",
                    "source": ["203.0.113.7"],
                    "outboundTag": "blocked",
                }
            ]
        }
        accept_stream = {
            "network": "tcp",
            "tcpSettings": {"acceptProxyProtocol": True},
        }
        plain_stream = {"network": "tcp"}
        for sname, sbin in bins.items():
            for version, header in [
                ("v1-blocked", proxy_v1("203.0.113.7")),
                ("v1-allowed", proxy_v1("198.51.100.9")),
                ("v2-blocked", proxy_v2("203.0.113.7")),
                ("v2-allowed", proxy_v2("198.51.100.9")),
            ]:
                mitm_port, state = mitm(header)
                # run_pair picks its own server port; point MITM at it
                # by pre-binding through a wrapper: use via_port with
                # state set after server start is racy, so instead run
                # manually here.
                server_port = free_port()
                socks_port = free_port()
                state["target"] = server_port
                server = start(sbin, tmp, f"proxy-{sname}-{version}-server",
                               server_config(server_port, accept_stream,
                                             routing))
                wait_port(server_port, server, "proxy server")
                client = start(rs_bin, tmp, f"proxy-{sname}-{version}-client",
                               client_config(socks_port, mitm_port,
                                             plain_stream))
                wait_port(socks_port, client, "proxy client")
                ok = socks_echo(socks_port, echo_port, payload, timeout=10)
                stop(client)
                log = stop(server)
                expect = version.endswith("allowed")
                check(ok == expect,
                      f"proxy {version} {sname} server source routing",
                      f"ok={ok}")
                check("accepting PROXY protocol" in log,
                      f"proxy {sname} warning log")
            # no header -> rejected
            ok, _ = run_pair(tmp, f"proxy-none-{sname}", rs_bin, sbin,
                             echo_port, plain_stream, accept_stream,
                             b"x" * 64)
            check(not ok, f"proxy no-header {sname} server rejected")

        # 5. ws / httpupgrade / grpc acceptProxyProtocol
        hub_cases = [
            ("ws",
             {"network": "ws",
              "wsSettings": {"path": "/ws", "acceptProxyProtocol": True}},
             {"network": "ws", "wsSettings": {"path": "/ws"}}),
            ("httpupgrade",
             {"network": "httpupgrade",
              "httpupgradeSettings": {"path": "/hu",
                                      "acceptProxyProtocol": True}},
             {"network": "httpupgrade",
              "httpupgradeSettings": {"path": "/hu"}}),
            ("grpc",
             {"network": "grpc",
              "grpcSettings": {"serviceName": "probe"},
              "sockopt": {"acceptProxyProtocol": True}},
             {"network": "grpc", "grpcSettings": {"serviceName": "probe"}}),
        ]
        for hub, server_stream, client_stream in hub_cases:
            for sname, sbin in bins.items():
                mitm_port, state = mitm(proxy_v1("198.51.100.9"))
                server_port = free_port()
                socks_port = free_port()
                state["target"] = server_port
                server = start(sbin, tmp, f"hub-{hub}-{sname}-server",
                               server_config(server_port, server_stream))
                wait_port(server_port, server, f"{hub} server")
                client = start(rs_bin, tmp, f"hub-{hub}-{sname}-client",
                               client_config(socks_port, mitm_port,
                                             client_stream))
                wait_port(socks_port, client, f"{hub} client")
                ok = socks_echo(socks_port, echo_port, payload, timeout=10)
                stop(client)
                stop(server)
                check(ok, f"{hub} acceptProxy {sname} server echo")
                ok, _ = run_pair(tmp, f"hub-{hub}-none-{sname}", rs_bin,
                                 sbin, echo_port, client_stream,
                                 server_stream, b"x" * 64)
                check(not ok, f"{hub} acceptProxy {sname} no-header rejected")

        # 6. acceptProxyProtocol + TLS (PROXY outside TLS)
        for sname, sbin in bins.items():
            server_stream = {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "certificates": [{"certificate": CERT, "key": KEY}],
                },
                "tcpSettings": {"acceptProxyProtocol": True},
            }
            client_stream = {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "pinnedPeerCertSha256": pin(),
                },
            }
            mitm_port, state = mitm(proxy_v1("198.51.100.9"))
            server_port = free_port()
            socks_port = free_port()
            state["target"] = server_port
            server = start(sbin, tmp, f"proxytls-{sname}-server",
                           server_config(server_port, server_stream))
            wait_port(server_port, server, "proxy tls server")
            client = start(rs_bin, tmp, f"proxytls-{sname}-client",
                           client_config(socks_port, mitm_port,
                                         client_stream))
            wait_port(socks_port, client, "proxy tls client")
            ok = socks_echo(socks_port, echo_port, payload, timeout=10)
            stop(client)
            stop(server)
            check(ok, f"acceptProxy+tls {sname} server echo")

    print(f"ALL PASS {CHECKS} checks")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for proc in list(PROCS):
            try:
                stop(proc)
            except Exception:
                pass
