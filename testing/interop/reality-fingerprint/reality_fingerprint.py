#!/usr/bin/env python3
"""REALITY server fingerprint acceptance probe (increment 233).

Audit finding: the Go REALITY server does not reject
firefox/safari hellos as such. Auth requires an
X25519MLKEM768 key share before the optional X25519 share
(xtls/reality Server()); profiles without it (edge, ios, qq,
android, 360, older firefox/safari) fall back to dest
forwarding in both binaries. The firefox/safari failures
recorded in increment 218 were dest-flight dependent: the
server flight is padded to the dest flight record lengths
and fails on negative padding, and the Rust server's natural
flight was longer than Go's (EE with ALPN h2 and no
server_name ack, 37 bytes vs Go's ack-only 32; rcgen temp
cert ~350 bytes vs Go's 178-byte x509 template). Increment
233 makes the Rust EE and temp cert Go-shaped, so acceptance
matches Go for every fingerprint and dest flight length.

Checks, both binaries, scripted dest (no external network):
  - generous dest flight: every fingerprint x 4 client/server
    combinations; server acceptance identical for the same
    client, 17,000-byte echo for accepted fingerprints
  - boundary dest flights EE=32 / Certificate=213 (Go natural
    record lengths): chrome/firefox/safari accepted by both
    servers; EE=31 / Certificate=212: rejected by both
  - hellogolang/unsafe fingerprint config rejected by both

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""

import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "reality-flight"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tls-fingerprint"))
import reality_flight as rf  # noqa: E402
from client_hello import GO, RS  # noqa: E402

CHECKS = 0
FAILURES = []


def check(label, cond, detail=""):
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"PASS {label}")
    else:
        FAILURES.append(label)
        print(f"FAIL {label} {detail}")


# Expected Go-client acceptance with a generous dest flight:
# True iff the profile hello carries an X25519MLKEM768 share
# before the optional X25519 share.
EXPECTED = {
    "": True,
    "chrome": True,
    "firefox": True,
    "safari": True,
    "random": True,
    "hellofirefox_148": True,
    "hellosafari_26_3": True,
    "hellochrome_131": True,
    "edge": False,
    "android": False,
    "ios": False,
    "360": False,
    "qq": False,
    "hellofirefox_120": False,
    "hellosafari_16_0": False,
    "helloedge_106": False,
    "helloios_14": False,
    "helloqq_11_1": False,
}


def main():
    tmp = tempfile.mkdtemp()
    ca, _crt, _key = rf.make_certs(tmp)
    echo_listener, echo_port = rf.echo_server()

    def run_one(fp, client_bin, server_bin, lens):
        dest = rf.FakeDest(rf.scripted_flight(lens))
        server_port, socks_port = rf.free_port(), rf.free_port()
        scfg = rf.server_config(server_port, f"127.0.0.1:{dest.port}")
        ccfg = rf.client_config(socks_port, server_port)
        ccfg["outbounds"][0]["streamSettings"]["realitySettings"][
            "fingerprint"] = fp
        srv = rf.start(server_bin, tmp, "srv", scfg, ca)
        cli = rf.start(client_bin, tmp, "cli", ccfg, ca)
        try:
            rf.wait_port(server_port, srv, "srv")
            rf.wait_port(socks_port, cli, "cli")
            try:
                return rf.socks_echo(socks_port, echo_port,
                                     os.urandom(17000))
            except Exception:
                return False
        finally:
            cli.terminate()
            srv.terminate()
            cli.wait()
            srv.wait()
            dest.close()

    generous = [100, 5000, 500, 500, 300]
    for fp, expected in EXPECTED.items():
        results = {}
        for label, cb, sb in [("go>go", GO, GO), ("go>rs", GO, RS),
                              ("rs>go", RS, GO), ("rs>rs", RS, RS)]:
            results[label] = run_one(fp, cb, sb, generous)
        name = fp or "(empty)"
        check(f"{name} go-client accepted={expected} both servers",
              results["go>go"] == expected
              and results["go>rs"] == expected, str(results))
        check(f"{name} rs-client server parity",
              results["rs>go"] == results["rs>rs"], str(results))

    # Boundary dest flights at Go's natural record lengths:
    # EE 32 (server_name ack only, no ALPN), Certificate 213
    # (178-byte temp cert). One byte less fails both servers.
    for fp in ["chrome", "firefox", "safari"]:
        for lens, expected, tag in [
            ([32, 5000, 500, 500], True, "ee32"),
            ([31, 5000, 500, 500], False, "ee31"),
            ([100, 213, 500, 500], True, "cert213"),
            ([100, 212, 500, 500], False, "cert212"),
        ]:
            gg = run_one(fp, GO, GO, lens)
            rr = run_one(fp, RS, RS, lens)
            check(f"{fp} {tag} accepted={expected} both servers",
                  gg == expected and rr == expected,
                  f"go>go={gg} rs>rs={rr}")

    # hellogolang/unsafe are invalid REALITY fingerprints in
    # both binaries' config validation.
    for fp in ["hellogolang", "unsafe"]:
        for label, binary in [("go", GO), ("rs", RS)]:
            ccfg = rf.client_config(rf.free_port(), rf.free_port())
            ccfg["outbounds"][0]["streamSettings"]["realitySettings"][
                "fingerprint"] = fp
            path = os.path.join(tmp, "cfg.json")
            with open(path, "w") as f:
                json.dump(ccfg, f)
            rc = subprocess.run([binary, "run", "-test", "-c", path],
                                capture_output=True).returncode
            check(f"{fp} config rejected {label}", rc != 0, f"rc={rc}")

    echo_listener.close()
    print(f"\n{CHECKS} checks, {len(FAILURES)} failures")
    if FAILURES:
        print("FAILED:", FAILURES)
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
