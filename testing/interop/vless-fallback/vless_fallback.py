#!/usr/bin/env python3
"""VLESS fallback probe (increment 241).

Both binaries (Go official vs Rust), TLS vless inbound with
fallbacks [default xver1, path /ws xver2, alpn h2, name
example.com, name ample] and routing sending everything to
blackhole (fallback must direct-dial, bypassing routing):
  default / path / alpn / exact-name / longest-substring-name /
  substring-name / named-inherits-path selection, xver 1 and 2
  PROXY header bytes at the backend, 17000-byte echo, invalid
  VLESS user falls back. Plus plain servers: dest unix socket,
  dest as numeric port, named-only fallback (match works,
  non-matching SNI gets no default).

Env: XRAY_GO_BIN, XRAY_RS_BIN.
"""
import json, os, socket, ssl, subprocess, sys, tempfile, threading, time

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
CHECKS = 0
PROCS = []
RECEIVED = {}
LOCK = threading.Lock()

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
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def start(binary, tmp, name, config):
    path = f"{tmp}/{name}.json"
    with open(path, "w") as f: json.dump(config, f)
    proc = subprocess.Popen([binary, "run", "-c", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    PROCS.append(proc); return proc

def stop(proc):
    if proc in PROCS: PROCS.remove(proc)
    proc.terminate()
    try: out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill(); out, _ = proc.communicate()
    return out

def wait_port(port, proc, name):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1): return
        except OSError: time.sleep(0.05)
    raise RuntimeError(f"{name} port {port} never opened")

def backend(name, unix_path=None):
    if unix_path:
        try: os.unlink(unix_path)
        except FileNotFoundError: pass
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(unix_path)
    else:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    def relay(conn):
        with conn:
            conn.settimeout(0.6)
            data = b""
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk: break
                    data += chunk
            except OSError: pass
            with LOCK: RECEIVED.setdefault(name, []).append(data)
            try: conn.sendall(b"BACKEND:" + name.encode() + b":" + data)
            except OSError: pass
    def serve():
        while True:
            try: conn, _ = listener.accept()
            except OSError: return
            threading.Thread(target=relay, args=(conn,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1] if not unix_path else unix_path

def server_config(port, fallbacks, tls=True):
    stream = {"network": "tcp"}
    if tls:
        stream["security"] = "tls"
        stream["tlsSettings"] = {"certificates": [
            {"certificate": CERT, "key": KEY}]}
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none",
                         "fallbacks": fallbacks},
            "streamSettings": stream}],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"firewall": [{"action": "allow"}]}},
                      {"tag": "blocked", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"],
                                "outboundTag": "blocked"}]},
    }

def tls_send(port, payload, sni="other.org", alpn="http/1.1"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols([alpn])
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    sport = raw.getsockname()[1]
    with ctx.wrap_socket(raw, server_hostname=sni) as s:
        s.settimeout(5); s.sendall(payload)
        got = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk: break
                got += chunk
                if got.endswith(payload) and len(got) > len(payload): break
        except (socket.timeout, ssl.SSLError):
            pass
    return sport, got

def plain_send(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.settimeout(5); s.sendall(payload)
        got = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk: break
                got += chunk
                if got.endswith(payload) and len(got) > len(payload): break
        except socket.timeout:
            pass
    return got

def main():
    go = os.environ["XRAY_GO_BIN"]; rs = os.environ["XRAY_RS_BIN"]
    tmp = tempfile.mkdtemp(prefix="vless-fallback-")
    for label, binary in (("go", go), ("rs", rs)):
        ports = {n: backend(f"{label}-{n}") for n in
                 ("default", "path", "h2", "name", "substr")}
        fallbacks = [
            {"dest": f"127.0.0.1:{ports['default']}", "xver": 1},
            {"path": "/ws", "dest": f"127.0.0.1:{ports['path']}", "xver": 2},
            {"alpn": "h2", "dest": f"127.0.0.1:{ports['h2']}"},
            {"name": "example.com", "dest": f"127.0.0.1:{ports['name']}"},
            {"name": "ample", "dest": f"127.0.0.1:{ports['substr']}"},
        ]
        port = free_port()
        proc = start(binary, tmp, f"{label}-tls", server_config(port, fallbacks))
        try:
            wait_port(port, proc, label)
            # default + xver1 bytes (routing blackhole proves direct dial)
            payload = b"GET /other HTTP/1.1\r\nHost: x\r\n\r\nhello"
            sport, got = tls_send(port, payload)
            expect = (f"PROXY TCP4 127.0.0.1 127.0.0.1 {sport} {port}\r\n"
                      .encode() + payload)
            check(got == b"BACKEND:" + f"{label}-default".encode() + b":" + expect,
                  f"{label} default+xver1+direct", repr(got[:120]))
            # path + xver2 bytes
            payload = b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\nhello"
            sport, got = tls_send(port, payload)
            hdr = (b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c"
                   b"\x7f\x00\x00\x01\x7f\x00\x00\x01"
                   + sport.to_bytes(2, "big") + port.to_bytes(2, "big"))
            check(got == b"BACKEND:" + f"{label}-path".encode() + b":" + hdr + payload,
                  f"{label} path+xver2", repr(got[:120]))
            # alpn h2
            _, got = tls_send(port, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
                              alpn="h2")
            check(got.startswith(b"BACKEND:" + f"{label}-h2".encode() + b":"),
                  f"{label} alpn h2", repr(got[:80]))
            # exact name / longest substring / substring / inherit path
            _, got = tls_send(port, b"GET /other HTTP/1.1\r\n\r\n",
                              sni="example.com")
            check(got.startswith(b"BACKEND:" + f"{label}-name".encode() + b":"),
                  f"{label} exact name", repr(got[:80]))
            _, got = tls_send(port, b"GET /other HTTP/1.1\r\n\r\n",
                              sni="www.example.com")
            check(got.startswith(b"BACKEND:" + f"{label}-name".encode() + b":"),
                  f"{label} longest substring name", repr(got[:80]))
            _, got = tls_send(port, b"GET /other HTTP/1.1\r\n\r\n",
                              sni="x-ample.org")
            check(got.startswith(b"BACKEND:" + f"{label}-substr".encode() + b":"),
                  f"{label} substring name", repr(got[:80]))
            _, got = tls_send(port, b"GET /ws HTTP/1.1\r\n\r\n",
                              sni="example.com")
            check(got.startswith(b"BACKEND:" + f"{label}-path".encode() + b":"),
                  f"{label} named inherits path", repr(got[:80]))
            # 17000-byte echo via default
            payload = b"GET /other HTTP/1.1\r\n\r\n" + bytes(
                i % 251 for i in range(17000))
            _, got = tls_send(port, payload)
            check(got.endswith(payload) and len(got) > 17000,
                  f"{label} echo 17000", str(len(got)))
            # invalid VLESS user falls back to default
            bad = bytes([0]) + bytes(16) + bytes([0, 1, 0, 80, 1, 127, 0, 0, 1]) + b"data"
            _, got = tls_send(port, bad)
            check(got.startswith(b"BACKEND:" + f"{label}-default".encode() + b":")
                  and got.endswith(bad),
                  f"{label} invalid user fallback", repr(got[:80]))
        finally:
            out = stop(proc)
        # dest unix + numeric dest (plain)
        unix_path = f"{tmp}/{label}.sock"
        backend(f"{label}-unix", unix_path)
        num_port = backend(f"{label}-numeric")
        port = free_port()
        proc = start(binary, tmp, f"{label}-plain", server_config(port, [
            {"path": "/unix", "dest": unix_path},
            {"dest": num_port},
        ], tls=False))
        try:
            wait_port(port, proc, label)
            got = plain_send(port, b"GET /unix HTTP/1.1\r\n\r\nunixdata")
            check(got.startswith(b"BACKEND:" + f"{label}-unix".encode() + b":"),
                  f"{label} dest unix", repr(got[:80]))
            got = plain_send(port, b"GET /other HTTP/1.1\r\n\r\nnumdata")
            check(got.startswith(b"BACKEND:" + f"{label}-numeric".encode() + b":"),
                  f"{label} dest numeric port", repr(got[:80]))
        finally:
            stop(proc)
        # named-only, no default
        only_port = backend(f"{label}-only")
        port = free_port()
        proc = start(binary, tmp, f"{label}-named", server_config(port, [
            {"name": "only.com", "dest": f"127.0.0.1:{only_port}"},
        ]))
        try:
            wait_port(port, proc, label)
            _, got = tls_send(port, b"GET / HTTP/1.1\r\n\r\n", sni="only.com")
            check(got.startswith(b"BACKEND:" + f"{label}-only".encode() + b":"),
                  f"{label} named-only match", repr(got[:80]))
            try:
                _, got = tls_send(port, b"GET / HTTP/1.1\r\n\r\n",
                                  sni="other.com")
            except (OSError, ssl.SSLError):
                got = b""
            check(not got.startswith(b"BACKEND:"),
                  f"{label} named-only no default", repr(got[:80]))
        finally:
            stop(proc)
    print(f"ALL PASS {CHECKS} checks")

if __name__ == "__main__":
    try:
        main()
    finally:
        for proc in list(PROCS):
            stop(proc)
