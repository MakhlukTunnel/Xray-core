"""Exercise both primary HandlerService peers with real TLS detours on loopback."""
import json
import os
import socket
import ssl
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from trojan import HOST, api, free_port, open_tunnel, query, receive_exact, receiver_config, sender_config, start
from outbound_connect import issue_certificates


def settings(protocol, port):
    endpoint = {"address": HOST, "port": port}
    if protocol == "shadowsocks":
        account = {"method": "aes-128-gcm", "password": "ss-loopback-test"}
        return dict(account, network="tcp"), dict(endpoint, **account)
    if protocol == "trojan":
        user = {"password": "trojan-loopback-test"}
        return {"clients": [user]}, dict(endpoint, **user)
    if protocol == "ssh":
        user = {"username": "tester", "password": "ssh-loopback-test"}
        return {"clients": [user]}, dict(endpoint, **user)
    user = {"user": "tester", "pass": "loopback-test"}
    inbound = {"accounts": [user]}
    if protocol == "socks":
        inbound["auth"] = "password"
    return inbound, dict(endpoint, **user)


def listed(cli, port, inbound):
    cmd, key, tag, side = (("lsi", "inbounds", "entry", "receiverSettings") if inbound else
                          ("lso", "outbounds", "relay", "senderSettings"))
    item = next(i for i in query(cli, port, cmd)[key] if i.get("tag") == tag)
    stream = item[side]["streamSettings"]
    assert stream["protocolName"] == "tcp"
    assert stream["securityType"] == "xray.transport.internet.tls.Config"
    tls, = stream["securitySettings"]
    assert tls["_TypedMessage_"] == stream["securityType"]
    assert tls["nextProtocol"] == ["http/1.1"]
    if not inbound:
        assert tls["serverName"] == "localhost" and tls["disableSystemRoot"]
    return tls


def run(left, right, protocol, inline, files):
    proxy, socks = free_port(), free_port()
    server = receiver_config(proxy)
    server["inbounds"] = []
    client = sender_config(socks, proxy)
    client["outbounds"] = [{"tag": "blocked", "protocol": "blackhole"}]
    client["routing"] = {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "relay"}]}
    cert, key, ca = files
    if inline:
        identity = {"certificate": cert.read_text().splitlines(), "key": key.read_text().splitlines()}
        root = {"usage": "verify", "certificate": ca.read_text().splitlines()}
    else:
        identity = {"certificateFile": str(cert), "keyFile": str(key), "oneTimeLoading": True}
        root = {"usage": "verify", "certificateFile": str(ca)}
    inbound, outbound = settings(protocol, proxy)
    if protocol == "ssh":
        host = cert.parent / "host"
        if not host.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host)], check=True)
        inbound["hostKey"] = host.read_text()
    version = "1.2" if inline else "1.3"
    listen = {"tag": "entry", "protocol": protocol, "listen": HOST, "port": proxy, "settings": inbound,
              "streamSettings": {"security": "tls", "tlsSettings": {
                  "minVersion": version, "maxVersion": version,
                  "alpn": ["http/1.1"], "certificates": [identity]}}}
    relay = {"tag": "relay", "protocol": protocol, "settings": outbound,
             "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {
                 "serverName": "localhost", "disableSystemRoot": True, "alpn": "http/1.1",
                 "minVersion": version, "maxVersion": version,
                 "fingerprint": "HelloGolang", "certificates": [root]}}}
    with ExitStack() as stack:
        receiver, server_api = start(stack, right, server, "tls-api-server")
        sender, client_api = start(stack, left, client, "tls-api-client")
        sender.wait_ready(socks)
        path = receiver.directory / "detour.json"
        path.write_text(json.dumps({"inbounds": [listen]}))
        api(left, server_api, "adi", path)
        receiver.wait_ready(proxy)
        if protocol == "socks":
            context = ssl.create_default_context(cafile=str(ca))
            context.set_alpn_protocols(["http/1.1"])
            with socket.create_connection((HOST, proxy), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as verified:
                    assert verified.version() == "TLSv" + version
                    assert verified.selected_alpn_protocol() == "http/1.1"
            other = ssl.TLSVersion.TLSv1_3 if inline else ssl.TLSVersion.TLSv1_2
            context.minimum_version = context.maximum_version = other
            with socket.create_connection((HOST, proxy), timeout=3) as raw:
                try:
                    with context.wrap_socket(raw, server_hostname="localhost"):
                        raise AssertionError("server accepted the excluded TLS version")
                except ssl.SSLError as error:
                    assert "PROTOCOL_VERSION" in error.reason, error
        path.write_text(json.dumps({"outbounds": [relay]}))
        api(right, client_api, "ado", path)
        for inbound, port in [(True, server_api), (False, client_api)]:
            first, second = [listed(cli, port, inbound) for cli in (left, right)]
            assert first == second, (first.keys(), second.keys())
            assert first["minVersion"] == first["maxVersion"] == version
        with socket.socket() as origin:
            origin.bind((HOST, 0))
            origin.listen(1)
            origin.settimeout(5)
            data = os.urandom(32771)
            try:
                with open_tunnel(sender, socks, origin.getsockname()[1], data) as tunnel:
                    with origin.accept()[0] as remote:
                        remote.settimeout(5)
                        assert receive_exact(remote, len(data)) == data
                        remote.sendall(data[::-1])
                        assert receive_exact(tunnel, len(data)) == data[::-1]
            except Exception:
                print(sender.diagnostics(), receiver.diagnostics())
                raise
        api(right, client_api, "rmo", "relay")
        if protocol == "socks":
            tls = relay["streamSettings"]["tlsSettings"]
            if inline:
                tls["serverName"] = "wrong.example.test"
            else:
                tls["minVersion"] = tls["maxVersion"] = "1.2"
                # Primary Go copies neither version bound into uTLS, even for
                # HelloGolang. Its native TLS path (unsafe) keeps the bounds.
                path.write_text(json.dumps({"outbounds": [relay]}))
                api(right, client_api, "ado", path)
                with socket.socket() as origin:
                    origin.bind((HOST, 0))
                    origin.listen(1)
                    origin.settimeout(5)
                    with open_tunnel(sender, socks, origin.getsockname()[1], b"utls") as tunnel:
                        with origin.accept()[0] as remote:
                            remote.settimeout(3)
                            assert receive_exact(remote, 4) == b"utls"
                            remote.sendall(b"ack")
                            assert receive_exact(tunnel, 3) == b"ack"
                print(f"{left.name} HelloGolang reached a TLS 1.3-only listener", flush=True)
                api(right, client_api, "rmo", "relay")
                tls["fingerprint"] = "unsafe"
            path.write_text(json.dumps({"outbounds": [relay]}))
            api(right, client_api, "ado", path)
            with socket.socket() as origin:
                origin.bind((HOST, 0))
                origin.listen(1)
                with open_tunnel(sender, socks, origin.getsockname()[1]) as tunnel:
                    assert tunnel.recv(1) == b""
                origin.setblocking(False)
                try:
                    origin.accept()[0].close()
                    raise AssertionError("unverified TLS reached the destination")
                except BlockingIOError:
                    pass
            api(right, client_api, "rmo", "relay")
        api(left, server_api, "rmi", "entry")
        assert not query(left, server_api, "lsi").get("inbounds")
        assert all(o.get("tag") != "relay" for o in query(right, client_api, "lso").get("outbounds", []))
        print(f"{left.name} -> {right.name} {protocol} TLS RPC inline={inline} passed", flush=True)


if __name__ == "__main__":
    go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    rust = Path(os.environ["XRAY_RS_BIN"]).resolve()
    with tempfile.TemporaryDirectory(prefix="xray-handler-tls-") as tmp:
        files = issue_certificates(Path(tmp))
        for protocol in ("socks", "http", "trojan", "shadowsocks"):
            for inline in (True, False):
                run(go, rust, protocol, inline, files)
                run(rust, go, protocol, inline, files)
        for inline in (True, False):
            run(rust, rust, "ssh", inline, files)
