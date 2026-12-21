"""Check account timers against independent Go peers over TCP loopback."""
import os
from contextlib import ExitStack
from pathlib import Path

from outbound_connect import (
    HOST, PASSWORD, USERNAME, CoreProcess, check_idle_close, free_port, receiver_config, sender_config,
)

USER_ID = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64"


def run(sender_bin: Path, receiver_bin: Path, direction: str, protocol: str, timer: str) -> None:
    port, socks = free_port(), free_port()
    label = f"{direction}-{protocol}-{timer}"
    sender_cfg = sender_config(socks, port)
    receiver_cfg = receiver_config(port)
    for cfg in (sender_cfg, receiver_cfg):
        cfg["policy"] = {"levels": {"0": {"connIdle": 20, "uplinkOnly": 1}, "7": {"connIdle": 1}}}
    endpoint = {"address": HOST, "port": port}
    outbound_level = 7 if timer == "client" else 0
    inbound_level = 7 if timer == "server" else 0
    if protocol in ("vmess", "vless"):
        account = {"id": USER_ID, "level": outbound_level, "encryption": "none", "security": "auto"}
        outbound = {"vnext": [{**endpoint, "users": [account]}]}
        inbound = {"clients": [{"id": USER_ID, "level": inbound_level}]}
        if protocol == "vless":
            inbound["decryption"] = "none"
    elif protocol == "socks":
        inbound = {
            "auth": "password",
            "accounts": [{"user": USERNAME, "pass": PASSWORD}],
            "userLevel": inbound_level,
        }
        outbound = {
            "address": HOST,
            "port": port,
            "user": USERNAME,
            "pass": PASSWORD,
            "level": outbound_level,
        }
    else:
        auth = {"password": PASSWORD}
        if protocol == "shadowsocks":
            auth["method"] = "aes-128-gcm"
            inbound = {**auth, "network": "tcp", "level": inbound_level}
        else:
            key = "users" if timer == "server" else "clients"
            inbound = {key: [{**auth, "email": "test@example.test", "level": inbound_level}]}
        outbound = {"servers": [{**endpoint, **auth, "level": outbound_level}]}
    sender_cfg["outbounds"][0].update(tag=f"{protocol}-out", protocol=protocol, settings=outbound)
    receiver_cfg["inbounds"][0].update(tag=f"{protocol}-in", protocol=protocol, settings=inbound)
    if timer in ("freedom", "freedom-no-splice"):
        receiver_cfg["outbounds"][0]["settings"]["userLevel"] = 7
    with ExitStack() as stack:
        receiver = CoreProcess(receiver_bin, receiver_cfg, label + "-receiver", splice="disable" if timer == "freedom-no-splice" else "enable")
        stack.callback(receiver.close)
        receiver.wait_ready(port)
        sender = CoreProcess(sender_bin, sender_cfg, label + "-sender", splice="disable")
        stack.callback(sender.close)
        sender.wait_ready(socks)
        try:
            # Freedom EOF leaves both protocol relays running. An inbound
            # timeout leaves only the client's SOCKS upload running.
            stages = {"client": 0, "server": 1, "freedom": 2}
            if protocol == "socks":
                # SOCKS dispatches the TCP link directly to Freedom. There is no
                # separate SOCKS server copy timer. Splice parks the Freedom timer.
                check_idle_close(sender, socks, label, parked=timer in ("server", "freedom"),
                                 uplink_stages=int(timer == "freedom-no-splice"))
            else:
                check_idle_close(sender, socks, label, uplink_stages=stages[timer])
        except Exception as exc:
            raise RuntimeError(f"{label} failed. Sender {sender.diagnostics()} receiver {receiver.diagnostics()}") from exc


def main() -> None:
    rust = Path(os.environ["XRAY_RS_BIN"]).resolve()
    go = Path(os.environ["XRAY_GO_BIN"]).resolve()
    for sender, receiver, direction in ((go, rust, "go-to-rust"), (rust, go, "rust-to-go")):
        for protocol in ("trojan", "shadowsocks", "vmess", "vless", "socks"):
            run(sender, receiver, direction, protocol, "client")
        for protocol in ("trojan", "shadowsocks", "socks"):
            run(sender, receiver, direction, protocol, "server")
            run(sender, receiver, direction, protocol, "freedom")
        run(sender, receiver, direction, "socks", "freedom-no-splice")


if __name__ == "__main__":
    main()
