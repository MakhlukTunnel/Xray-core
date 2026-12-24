#!/usr/bin/env python3
"""Protobuf config interop probe (increment 210).

For each scenario (server + client JSON pair with app sections):
  1. Go `convert pb` both configs, run them on Rust, echo via SOCKS.
  2. Rust `convert pb` both configs, run them on Go, echo via SOCKS.
Both directions must carry real traffic, not just `-test` validate.

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""

import json
import os
import socket
import subprocess
import tempfile
import threading
import time

GO = os.environ.get("XRAY_GO_BIN", "/tmp/xray-go")
RS = os.environ.get("XRAY_RS_BIN", "./target/debug/xray")
UUID = "12345678-1234-1234-1234-123456789abc"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def echo_server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def relay(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=relay, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener, listener.getsockname()[1]


def socks_echo(port, target_port, payload=b"hello-protobuf-config"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(
            b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big")
        )
        reply = s.recv(10)
        assert len(reply) == 10 and reply[1] == 0, reply
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        assert got == payload, (got, payload)


def wait_listen(port, proc, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never listened")


def app_sections():
    return {
        "log": {"loglevel": "warning"},
        "stats": {},
        "policy": {
            "levels": {"0": {"handshake": 4, "connIdle": 300}},
            "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ["127.0.0.0/8"], "outboundTag": "direct"}
            ],
        },
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIPv4"},
    }


def scenarios(server_port, client_port):
    socks_in = {
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": client_port,
        "protocol": "socks",
        "settings": {"udp": True},
    }
    freedom = {
        "tag": "direct",
        "protocol": "freedom",
        "settings": {"domainStrategy": "UseIP", "firewall": [{"action": "allow"}]},
    }
    ws = {"network": "ws", "wsSettings": {"path": "/pb-ws", "host": "example.com"}}
    result = {}

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": ws,
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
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
            "streamSettings": ws,
        }
    ]
    result["vless-ws"] = (server, client)

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "vmess-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "vmess",
            "settings": {"clients": [{"id": UUID, "alterId": 0}]},
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": "127.0.0.1",
                        "port": server_port,
                        "users": [{"id": UUID, "alterId": 0, "security": "auto"}],
                    }
                ]
            },
        }
    ]
    result["vmess-tcp"] = (server, client)

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "ss-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "shadowsocks",
            "settings": {"method": "aes-256-gcm", "password": "pb-secret", "network": "tcp"},
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": server_port,
                        "method": "aes-256-gcm",
                        "password": "pb-secret",
                    }
                ]
            },
        }
    ]
    result["shadowsocks-tcp"] = (server, client)

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "trojan-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": "pb-secret"}]},
            "streamSettings": ws,
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {"address": "127.0.0.1", "port": server_port, "password": "pb-secret"}
                ]
            },
            "streamSettings": ws,
        }
    ]
    result["trojan-ws"] = (server, client)

    # Increment 211: finalmask + kcp header/seed + freedom
    # fragment/noise (Go-known), ssh + slowdns (xray-rs extension,
    # rust-convert->rust-run only).
    frag_stream = {
        "network": "tcp",
        "finalmask": {
            "tcp": [
                {
                    "type": "fragment",
                    "settings": {"packets": "1-3", "length": "10-20", "delay": "1-2"},
                }
            ]
        },
    }
    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": frag_stream,
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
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
            "streamSettings": frag_stream,
        }
    ]
    result["vless-finalmask-fragment"] = (server, client)

    kcp_stream = {
        "network": "kcp",
        "kcpSettings": {
            "mtu": 1350,
            "tti": 50,
            "uplinkCapacity": 5,
            "downlinkCapacity": 20,
            "header": {"type": "srtp"},
            "seed": "pb-seed",
        },
    }
    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": kcp_stream,
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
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
            "streamSettings": kcp_stream,
        }
    ]
    result["vless-kcp-header-seed"] = (server, client)

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "socks",
            "settings": {"udp": True},
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": "tlshello",
                    "length": "10-20",
                    "interval": "1-2",
                },
                "noises": [{"type": "rand", "packet": "10-20", "delay": "1-2"}],
            },
        }
    ]
    result["freedom-fragment-noise"] = (server, client)

    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "ssh-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "ssh",
            "settings": {
                "clients": [{"email": "alice@example.com", "password": "pb-secret"}],
                "maxChannels": 256,
            },
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "ssh",
            "settings": {
                "address": "127.0.0.1",
                "port": server_port,
                "username": "alice@example.com",
                "password": "pb-secret",
            },
        }
    ]
    result["ssh-tcp"] = (server, client)

    slowdns_server = {
        "network": "slowdns",
        "security": "none",
        "slowdnsSettings": {
            "domain": "t.example.com",
            "privateKey": "b8e1373f5b7de4249090f75acb53a462be9cd862b447387ac027db572882396f",
            "mtu": 1232,
        },
    }
    slowdns_client = {
        "network": "slowdns",
        "security": "none",
        "slowdnsSettings": {
            "domain": "t.example.com",
            "publicKey": "a37cbb3c8e1dd213c75be7a2ec269fcb690a1c5a32c993a92a89a05afb33ca6a",
            "resolver": f"udp://127.0.0.1:{server_port}",
            "qtype": "TXT",
            "udpLimit": 1232,
        },
    }
    server = dict(app_sections())
    server["inbounds"] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "socks",
            "settings": {"udp": True},
            "streamSettings": slowdns_server,
        }
    ]
    server["outbounds"] = [freedom]
    client = dict(app_sections())
    client["inbounds"] = [socks_in]
    client["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]},
            "streamSettings": slowdns_client,
        }
    ]
    result["socks-slowdns"] = (server, client)
    return result


def run_direction(name, converter, runner, server_cfg, client_cfg, client_port, echo_port, tmp):
    paths = {}
    for label, cfg in (("server", server_cfg), ("client", client_cfg)):
        json_path = os.path.join(tmp, f"{name}-{label}.json")
        pb_path = os.path.join(tmp, f"{name}-{label}.pb")
        with open(json_path, "w") as f:
            json.dump(cfg, f)
        subprocess.run(
            [converter, "convert", "pb", "-outpbfile", pb_path, json_path],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert os.path.getsize(pb_path) > 100, pb_path
        paths[label] = pb_path
    procs = []
    try:
        for label in ("server", "client"):
            proc = subprocess.Popen(
                [runner, "run", "-c", paths[label]],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            procs.append(proc)
        wait_listen(client_port, procs[1])
        # SSH host-key generation can lag the client listener.
        server_inbound = server_cfg["inbounds"][0]
        network = server_inbound.get("streamSettings", {}).get("network", "tcp")
        if network not in ("slowdns", "kcp", "mkcp"):
            wait_listen(server_inbound["port"], procs[0], timeout=90)
        socks_echo(client_port, echo_port)
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    listener, echo_port = echo_server()
    passed = 0
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        plan = [
            (name, (("go-convert->rust-run", GO, RS), ("rust-convert->go-run", RS, GO)))
            for name in (
                "vless-ws",
                "vmess-tcp",
                "shadowsocks-tcp",
                "trojan-ws",
                "vless-finalmask-fragment",
                "vless-kcp-header-seed",
                "freedom-fragment-noise",
            )
        ] + [
            (name, (("rust-convert->rust-run", RS, RS),))
            for name in ("ssh-tcp", "socks-slowdns")
        ]
        if os.environ.get("PB_PROBE_SKIP_SLOWDNS"):
            plan = [entry for entry in plan if entry[0] != "socks-slowdns"]
        for name, directions in plan:
            for label, converter, runner in directions:
                server_port, client_port = free_port(), free_port()
                server_cfg, client_cfg = scenarios(server_port, client_port)[name]
                total += 1
                try:
                    run_direction(
                        f"{name}-{label}",
                        converter,
                        runner,
                        server_cfg,
                        client_cfg,
                        client_port,
                        echo_port,
                        tmp,
                    )
                    print(f"PASS {name} {label}")
                    passed += 1
                except Exception as error:  # noqa: BLE001 - probe reports all
                    print(f"FAIL {name} {label}: {error}")
    listener.close()
    print(f"{passed}/{total}")
    raise SystemExit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
