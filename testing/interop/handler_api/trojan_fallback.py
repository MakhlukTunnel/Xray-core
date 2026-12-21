"""Exercise Trojan fallback with real Go and Rust listeners on loopback."""
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from trojan import HOST, CoreProcess, api, free_port, query, receive_exact, start


def listener(stack, path=None):
    sock = stack.enter_context(socket.socket(socket.AF_UNIX if path else socket.AF_INET))
    sock.bind(path or (HOST, 0))
    sock.listen(4)
    sock.settimeout(4)
    return sock


def datagram(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((HOST, 0))
    sock.settimeout(4)
    return sock


def exchange_udp(port, target, data):
    with socket.create_connection((HOST, port), timeout=4) as client:
        client.settimeout(4)
        client.sendall(data)
        packet, sender = target.recvfrom(8192)
        assert packet == data
        target.sendto(b"reply", sender)
        assert receive_exact(client, 5) == b"reply"
        client.sendall(b"second write")
        packet, sender = target.recvfrom(8192)
        assert packet == b"second write"
        target.sendto(b"reply", sender)
        assert receive_exact(client, 5) == b"reply"


def exchange(port, target, data, version=0, tls=None):
    with ExitStack() as stack:
        client = stack.enter_context(socket.create_connection((HOST, port), timeout=4))
        if tls:
            client = stack.enter_context(tls.wrap_socket(client, server_hostname="web.test.example"))
            assert client.selected_alpn_protocol() == "http/1.1"
        src = client.getsockname()[1]
        client.sendall(data)
        peer = stack.enter_context(target.accept()[0])
        peer.settimeout(4)
        prefix = b""
        if version == 1:
            prefix = f"PROXY TCP4 {HOST} {HOST} {src} {port}\r\n".encode()
        elif version == 2:
            prefix = (b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c" + socket.inet_aton(HOST) * 2
                      + struct.pack("!HH", src, port))
        assert receive_exact(peer, len(prefix + data)) == prefix + data
        peer.sendall(b"reply")
        assert receive_exact(client, 5) == b"reply"
        client.sendall(b"second write")
        assert receive_exact(peer, 12) == b"second write"


def run(binary, cli, directory, tls):
    with ExitStack() as stack:
        default, other = listener(stack), listener(stack)
        unix_path = str(directory / f"{binary.name}.sock")
        unix = listener(stack, unix_path)
        udp = datagram(stack)
        plain = default.getsockname()[1]
        address = f"{HOST}:{other.getsockname()[1]}"
        rules = [{"dest": plain}, {"path": "/api", "dest": plain},
                 {"path": "/api", "dest": address, "xver": 1},
                 {"path": "/unix", "dest": unix_path, "xver": 2},
                 {"path": "/udp", "type": "udp", "dest": f"{HOST}:{udp.getsockname()[1]}"}]
        port = free_port()
        inbound = {"protocol": "trojan", "tag": "entry", "listen": HOST, "port": port,
                   "settings": {"clients": [{"password": "local-test"}], "fallbacks": rules}}
        config = {"outbounds": [{"tag": "unused", "protocol": "blackhole"}]}
        core, rpc = start(stack, binary, config, "trojan-fallback")
        path = core.directory / "fallback.json"
        path.write_text(json.dumps({"inbounds": [inbound]}))
        api(cli, rpc, "adi", path)
        core.wait_ready(port)
        entries = query(cli, rpc, "lsi")["inbounds"]
        listed = next(item for item in entries if item.get("tag") == "entry")["proxySettings"]["fallbacks"]
        assert [(r["type"], r["dest"], int(r.get("xver", 0))) for r in listed] == [
            ("tcp", f"localhost:{plain}", 0), ("tcp", f"localhost:{plain}", 0),
            ("tcp", address, 1), ("unix", unix_path, 2),
            ("udp", f"{HOST}:{udp.getsockname()[1]}", 0)]
        exchange(port, default, b"hi")
        exchange(port, default, b"GET /other HTTP/1.1\r\n\r\n" + bytes(range(256)) * 65)
        exchange(port, other, b"GET /api?x=1 HTTP/1.1\r\n\r\n", 1)
        exchange(port, unix, b"POST /unix HTTP/1.1\r\n\r\n", 2)
        exchange_udp(port, udp, b"GET /udp HTTP/1.1\r\n\r\n")
        api(cli, rpc, "rmi", "entry")
        print(f"{binary.name} with {cli.name} CLI passed 5 raw TCP/UDP fallback cases", flush=True)

        rules.extend([{"name": "example", "dest": plain},
                      {"name": "test.example", "alpn": "http/1.1", "dest": address, "xver": 2},
                      {"name": "test.example", "path": "/site", "dest": plain, "xver": 1}])
        inbound["streamSettings"] = {"security": "tls", "tlsSettings": {
            "alpn": ["http/1.1"], "certificates": [{"certificateFile": str(directory / "cert.pem"),
                                                   "keyFile": str(directory / "key.pem")}]}}
        secure_port = free_port()
        inbound["port"] = secure_port
        secure = CoreProcess(binary, {"inbounds": [inbound], "outbounds": config["outbounds"]}, "trojan-tls")
        stack.callback(secure.close)
        secure.wait_ready(secure_port)
        exchange(secure_port, other, b"GET / HTTP/1.1\r\n\r\n", 2, tls)
        exchange(secure_port, default, b"GET /site HTTP/1.1\r\n\r\n", 1, tls)
        # The default name has no http/1.1 bucket. Its /unix route does
        # not propagate into the named site's explicit http/1.1 bucket.
        exchange(secure_port, other, b"GET /unix HTTP/1.1\r\n\r\n", 2, tls)
        secure_port = free_port()
        inbound["port"] = secure_port
        path.write_text(json.dumps({"inbounds": [inbound]}))
        api(cli, rpc, "adi", path)
        core.wait_ready(secure_port)
        exchange(secure_port, other, b"GET / HTTP/1.1\r\n\r\n", 2, tls)
        exchange(secure_port, default, b"GET /site HTTP/1.1\r\n\r\n", 1, tls)
        # The default name has no http/1.1 bucket. Its /unix route does
        # not propagate into the named site's explicit http/1.1 bucket.
        exchange(secure_port, other, b"GET /unix HTTP/1.1\r\n\r\n", 2, tls)
        api(cli, rpc, "rmi", "entry")
        print(f"{binary.name} passed 3 startup and 3 RPC TLS fallback cases", flush=True)


if __name__ == "__main__":
    go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    rust = Path(os.environ["XRAY_RS_BIN"]).resolve()
    with tempfile.TemporaryDirectory(prefix="trojan-fallback-") as temp:
        directory = Path(temp)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", "key.pem", "-out", "cert.pem", "-subj", "/CN=web.test.example",
                        "-addext", "subjectAltName=DNS:web.test.example"], cwd=temp,
                       check=True, capture_output=True)
        tls = ssl.create_default_context(cafile=str(directory / "cert.pem"))
        tls.set_alpn_protocols(["http/1.1"])
        run(go, rust, directory, tls)
        run(rust, go, directory, tls)
