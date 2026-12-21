"""Cross-core Trojan HandlerService and live relay checks on loopback."""
import json
import os
import socket
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "http-proxy"))
from outbound_connect import (HOST, CoreProcess, free_port, open_tunnel, receive_exact,
                              receiver_config, sender_config)


def api(cli, port, command, *args):
    proc = subprocess.run([cli, "api", command, f"-s={HOST}:{port}", *args],
                          capture_output=True, text=True, timeout=10)
    if proc.returncode:
        raise RuntimeError(f"{cli.name} {command} failed {proc.stdout} {proc.stderr}")
    return proc.stdout


def query(cli, port, command, *args):
    return json.loads(api(cli, port, command, *args))


def start(stack, binary, config, label):
    port = free_port()
    config["api"] = {"tag": "api", "listen": f"{HOST}:{port}", "services": ["HandlerService"]}
    core = CoreProcess(binary, config, label)
    stack.callback(core.close)
    core.wait_ready(port)
    return core, port


def run(left, right):
    proxy, socks = free_port(), free_port()
    server_config = receiver_config(proxy)
    server_config["inbounds"] = []
    client_config = sender_config(socks, proxy)
    client_config["outbounds"] = [{"tag": "blocked", "protocol": "blackhole"}]
    client_config["routing"] = {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "relay"}]}
    with ExitStack() as stack:
        receiver, server_api = start(stack, right, server_config, "trojan-api-server")
        sender, client_api = start(stack, left, client_config, "trojan-api-client")
        inbound = {"tag": "entry", "protocol": "trojan", "listen": HOST, "port": proxy,
                   "settings": {"clients": [{"password": "anonymous"}]}}
        config_path = receiver.directory / "detour.json"
        config_path.write_text(json.dumps({"inbounds": [inbound]}))
        api(left, server_api, "adi", config_path)
        receiver.wait_ready(proxy)
        tag = "-tag=entry"
        def count():
            return int(query(left, server_api, "inboundusercount", tag).get("count", 0))
        assert count() == 0
        user = {"email": "Relay@example.test", "password": "interop-trojan", "level": 7}
        inbound["settings"] = {"users": [user]}
        config_path.write_text(json.dumps({"inbounds": [inbound]}))
        assert "Added 1 user(s)" in api(left, server_api, "adu", config_path)
        assert count() == 1
        users = query(left, server_api, "inbounduser", tag, "-email=relay@example.test")["users"]
        assert users == query(right, server_api, "inbounduser", tag)["users"]
        assert len(users) == 1 and users[0]["level"] == 7 and users[0]["email"] == user["email"]
        assert users[0]["account"]["_TypedMessage_"] == "xray.proxy.trojan.Account"
        outbound = {"tag": "relay", "protocol": "trojan", "settings": {"address": HOST, "port": proxy, **user}}
        config_path.write_text(json.dumps({"outbounds": [outbound]}))
        api(right, client_api, "ado", config_path)
        for cmd, cli, port, key, name, kind in [
            ("lsi", left, server_api, "inbounds", "entry", "ServerConfig"),
            ("lso", right, client_api, "outbounds", "relay", "ClientConfig"),
        ]:
            entries = query(cli, port, cmd)[key]
            item = next(entry for entry in entries if entry.get("tag") == name)
            assert item["proxySettings"]["_TypedMessage_"] == "xray.proxy.trojan." + kind
        with socket.socket() as origin:
            origin.bind((HOST, 0))
            origin.listen(1)
            origin.settimeout(5)
            with open_tunnel(sender, socks, origin.getsockname()[1], b"hello") as client:
                with origin.accept()[0] as remote:
                    remote.settimeout(5)
                    assert receive_exact(remote, 5) == b"hello"
                    api(left, server_api, "rmu", tag, "RELAY@example.test")
                    assert count() == 0
                    remote.sendall(b"alive")
                    assert receive_exact(client, 5) == b"alive"
        api(left, server_api, "rmi", "entry")
        api(right, client_api, "rmo", "relay")
        for cmd, cli, port, key, name in [("lsi", left, server_api, "inbounds", "entry"),
                                           ("lso", right, client_api, "outbounds", "relay")]:
            assert all(item.get("tag") != name for item in query(cli, port, cmd).get(key, []))
        print(f"{left.name} -> {right.name} Trojan RPC and relay passed", flush=True)


if __name__ == "__main__":
    go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    rust = Path(os.environ["XRAY_RS_BIN"]).resolve()
    run(go, rust)
    run(rust, go)
