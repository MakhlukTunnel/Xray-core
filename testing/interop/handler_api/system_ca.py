"""Cross-core TLS trust selection through startup JSON and live HandlerService."""
import json
import os
import select
import socket
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from tls import settings
from trojan import HOST, api, free_port, open_tunnel, query, receive_exact, receiver_config, sender_config, start
from outbound_connect import CoreProcess, issue_certificates


def relay(server_port, options):
    tls = {"serverName": "localhost", "alpn": ["http/1.1"], **options}
    return {"tag": "relay", "protocol": "socks", "settings": settings("socks", server_port)[1],
            "streamSettings": {"security": "tls", "network": "tcp", "tlsSettings": tls}}


def transfer(sender, socks, accepted, early_failure=False):
    with socket.socket() as origin:
        origin.bind((HOST, 0))
        origin.listen(1)
        origin.settimeout(5)
        port = origin.getsockname()[1]
        if not accepted:
            with socket.create_connection((HOST, socks), timeout=5) as tunnel:
                tunnel.sendall(bytes.fromhex("050100"))
                assert receive_exact(tunnel, 2) == bytes.fromhex("0500")
                tunnel.sendall(bytes.fromhex("05010001") + socket.inet_aton(HOST) + port.to_bytes(2, "big"))
                # MT-Box dials before the SOCKS reply. Xray acknowledges first.
                expected = 1 if early_failure else 0
                assert receive_exact(tunnel, 10)[:4] == bytes([5, expected, 0, 1])
                assert tunnel.recv(1) == b"", sender.diagnostics()
                assert not select.select([origin], [], [], 0.1)[0], "rejected TLS reached destination"
            return
        with open_tunnel(sender, socks, port, b"test") as tunnel:
            with origin.accept()[0] as remote:
                remote.settimeout(5)
                assert receive_exact(remote, 4) == b"test"
                remote.sendall(b"ack")
                assert receive_exact(tunnel, 3) == b"ack"


def check_rpc(cli, port, options):
    rows = query(cli, port, "lso")["outbounds"]
    item = next(row for row in rows if row.get("tag") == "relay")
    tls, = item["senderSettings"]["streamSettings"]["securitySettings"]
    assert tls.get("useSystemCa", False) == options.get("useSystemCA", False), tls
    assert tls.get("disableSystemRoot", False) == options.get("disableSystemRoot", False), tls


def run(client, server, files, mt, rust):
    cert, key, ca = files
    port = free_port()
    config = receiver_config(port)
    identity = {"certificateFile": str(cert), "keyFile": str(key)}
    config["inbounds"][0].update(protocol="socks", settings=settings("socks", port)[0],
        streamSettings={"security": "tls", "tlsSettings": {"certificates": [identity], "alpn": ["http/1.1"]}})
    cases = [({}, False), ({"useSystemCA": True}, True),
             ({"useSystemCA": True, "serverName": "invalid.example"}, False),
             ({"useSystemCA": True, "disableSystemRoot": True}, False),
             ({"useSystemCA": True, "disableSystemRoot": True,
               "certificates": [{"usage": "verify", "certificateFile": str(ca)}]}, True)]
    with ExitStack() as stack:
        receiver = CoreProcess(server, config, "ca-receiver")
        stack.callback(receiver.close)
        receiver.wait_ready(port)
        stack.enter_context(patch.dict(os.environ, {"SSL_CERT_FILE": str(ca)}))
        extension = [({"allowInsecure": False}, False), ({"allowInsecure": True}, True)]
        startup = [(client, cases), (mt, extension)]
        if client == rust:
            startup.append((rust, extension))
        for binary, matrix in startup:
            for options, accepted in matrix:
                socks = free_port()
                config = sender_config(socks, port)
                config["outbounds"] = [relay(port, options)]
                sender = CoreProcess(binary, config, "ca-startup", config_flag="-config" if binary == mt else "-c")
                try:
                    sender.wait_ready(socks)
                    transfer(sender, socks, accepted, early_failure=binary == mt)
                except Exception:
                    print(binary, options, sender.diagnostics(), receiver.diagnostics())
                    raise
                finally:
                    sender.close()
            print(binary.name, '->', server.name, 'startup', len(matrix), 'passed')
        socks = free_port()
        config = sender_config(socks, port)
        config["outbounds"] = [{"protocol": "blackhole", "tag": "blocked"}]
        config["routing"] = {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "relay"}]}
        sender, rpc = start(stack, client, config, "ca-rpc")
        sender.wait_ready(socks)
        path = sender.directory / "relay.json"
        for options, accepted in cases:
            path.write_text(json.dumps({"outbounds": [relay(port, options)]}))
            api(server, rpc, "ado", path)
            for cli in (client, server):
                check_rpc(cli, rpc, options)
            transfer(sender, socks, accepted)
            api(server, rpc, "rmo", "relay")
            assert all(row.get("tag") != "relay" for row in query(server, rpc, "lso")["outbounds"])
        print(client.name, '->', server.name, 'RPC', len(cases), 'passed')


if __name__ == '__main__':
    go = Path(os.environ['XRAY_GO_BIN']).resolve()
    rust = Path(os.environ['XRAY_RS_BIN']).resolve()
    mt = Path(os.environ['XRAY_MT_BOX_BIN']).resolve()
    with tempfile.TemporaryDirectory(prefix='tls-ca-') as tmp:
        files = issue_certificates(Path(tmp))
        run(go, rust, files, mt, rust)
        run(rust, go, files, mt, rust)
