#!/usr/bin/env python3
"""Compare GeoIP filters through real DNS outbounds with a loopback UDP upstream."""
import argparse
import json
import os
from pathlib import Path
import socket
import select
from contextlib import ExitStack
import struct
import subprocess
import tempfile
import time

HOST = '127.0.0.1'
ASSETS = Path(__file__).resolve().parents[1] / 'freedom-firewall' / 'testdata'
A, B = '10.0.0.2', '192.0.2.5'
QUESTION = b'\x07allowed\x07example\x00\x00\x01\x00\x01'
CASES = [
    ({'expectedIPs': [A], 'expectIPs': [B]}, [A]),
    ({'expectedIPs': [], 'expectIPs': B}, [B]),
    ({'expectedIPs': 'ext:fixture.dat:TEST'}, [A]),
    ({'expectedIPs': 'ext:fixture.dat:!TEST'}, [B]),
    ({'unexpectedIPs': ['ext:fixture.dat:TEST']}, [B]),
    ({'expectedIPs': '203.0.113.9,*'}, [A, B]),
    ({'unexpectedIPs': ['*', '0.0.0.0/0']}, [A, B]),
    ({'expectedIPs': [A, '*'], 'unexpectedIPs': [A]}, [B]),
    ({'expectIPs': [B, '*'], 'unexpectedIPs': [B, '*']}, [B]),
    ({'expectedIPs': ['*'], 'expectIPs': [A]}, [A, B]),
    ({'expectedIPs': [A, B], 'unexpectedIPs': [B], 'actUnprior': True}, [A]),
]
# Each server returns a different subset of the same two answers. A second
# server wins only when its domain rules take priority over the fallback.
for domains, selected in [
    ('full:other.example,domain:example', B),
    (['full:ALLOWED.example', 'keyword:allowed'], B),
    ('lowed', B),
    ('regexp:^allowed[.]example$', B),
    ('ext:routing-geosite.dat:test@ads', B),
    ('ext:routing-geosite.dat:test@ads@cn', A),
    ('domain:lowed.example', A),
]:
    CASES.append(([{'expectedIPs': A}, {'expectedIPs': B, 'domains': domains}], [selected]))
CASES.append(([{'domains': 'domain:example', 'expectedIPs': A},
               {'domains': 'full:allowed.example', 'expectedIPs': B}], [A]))
INVALID = [{'domains': 'ext:missing.dat:TEST'}, {'domains': 'regexp:['},
           {'domains': 'dotless:a.b'}, {'expectedIPs': 'bad-ip'}, {'unexpectedIPs': 'ext:missing.dat:TEST'},
           {'expectIPs': [123]}, {'expectedIPs': '10.0.0.0/33'}]


def exact(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError('short DNS read')
        data.extend(part)
    return bytes(data)


def question(qtype):
    return QUESTION[:-4] + struct.pack('!HH', qtype, 1)


def send_query(client, qtype=1):
    client.settimeout(4)
    q = struct.pack('!6H', 7, 0x100, 1, 0, 0, 0) + question(qtype)
    client.sendall(struct.pack('!H', len(q)) + q)


def answer(upstream, request, addr, ips, qtype=1):
    assert request[12:12+len(QUESTION)].lower() == question(qtype), request
    reply = request[:2] + struct.pack('!5H', 0x8180, 1, len(ips), 0, 0) + question(qtype)
    for ip in ips:
        data = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, ip)
        reply += struct.pack('!HHHIH', 0xc00c, qtype, 1, 37, len(data)) + data
    upstream.sendto(reply, addr)


def response(client, code=0, qtype=1):
    packet = exact(client, struct.unpack('!H', exact(client, 2))[0])
    ident, flags, qd, an, _, _ = struct.unpack_from('!6H', packet)
    assert (ident, flags & 15, qd) == (7, code, 1), packet
    assert packet[12:12+len(QUESTION)] == question(qtype), packet
    pos = 12 + len(QUESTION)
    result = []
    for _ in range(an):
        while 0 < packet[pos] < 64:
            pos += packet[pos] + 1
        pos += 2 if packet[pos] & 192 == 192 else 1
        typ, cls, ttl, size = struct.unpack_from('!HHIH', packet, pos)
        assert (typ, cls, size) == (qtype, 1, 4 if qtype == 1 else 16), packet
        pos += 10
        result.append((socket.inet_ntop(socket.AF_INET if typ == 1 else socket.AF_INET6, packet[pos:pos+size]), ttl))
        pos += size
    return sorted(result)


# Withhold every answer until all selected clients have sent their requests.
C = '192.0.2.6'
PARALLEL = [
    ([{}, {}], [B]),
    ([{'tag': 'one'}, {'tag': 'two'}], [A]),
    ([{'tag': 'one'}, {'tag': 'two'}, {'tag': 'one'}], [A]),
    ([{'tag': 'one'}, {'tag': ' ONE '}], [B]),
    ([{'domains': ['domain:example', 'full:other']},
      {'domains': ['full:OTHER', 'domain:example']}], [B]),
    ([{'expectedIPs': ['0.0.0.0/0']}, {'expectIPs': ['0.0.0.0/0']}], [A]),
    ([{'expectedIPs': ['203.0.113.1']}, {}, {}], [B]),
    ([{'tag': 'silent', 'timeoutMs': 350}, {}], [B]),
]


def concurrent(client, peers, rules, expected):
    messages = [peer.recvfrom(4096) for peer in peers]
    for i in reversed(range(1, len(peers))):
        answer(peers[i], *messages[i], [[A, B, C][i]])
        # Ensure the response from a later client has time to arrive first.
        if expected == [A] or len(peers) == 3 or rules[0].get('tag') == 'silent':
            assert not select.select([client], [], [], .075)[0], rules
    if expected == [A] or len(peers) == 3:
        answer(peers[0], *messages[0], [A])
    client.settimeout(1.5)


STATIC = [
    ({'allowed.example': A}, [A], 0),
    ({'domain:example': B, 'full:allowed.example': A}, [A, B], 0),
    ({'allowed.example': ['::1', B, B]}, [B, B], 0),
    ({'allowed.example': [A, 'next.example'], 'next.example': 'last.example', 'last.example': B}, [B], 0),
    ({'allowed.example': []}, [], 0),
    ({'allowed.example': '::1'}, [], 0),
    ({'allowed.example': '#0'}, [], 0),
    ({'domain:example': '#3'}, [], 3),
    ({'ext:routing-geosite.dat:test@ads': B}, [B], 0),
    ({'regexp:^allowed[.]example$': A}, [A], 0),
    ({'allowed.example': '#bad'}, None, 0),
]


def has_route(qtype):
    # A UDP connect without send only checks the local routing table.
    family, host = (socket.AF_INET, '192.33.4.12') if qtype == 1 else (socket.AF_INET6, '2001:500:2::c')
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((host, 53))
        return True
    except OSError:
        return False


def run(binary, go):
    with tempfile.TemporaryDirectory(prefix='xray-ip-filter-') as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        env = dict(os.environ, XRAY_LOCATION_ASSET=tmp)
        (Path(tmp) / 'fixture.dat').write_bytes((ASSETS / 'fixture.dat').read_bytes())
        site = ASSETS.parents[1] / 'routing_api' / 'testdata' / 'routing-geosite.dat'
        (Path(tmp) / site.name).write_bytes(site.read_bytes())
        upstream.bind((HOST, 0))
        upstream.settimeout(4)
        path = Path(tmp) / 'config.json'
        tests = [(rules, expected, False, {}, 0) for rules, expected in CASES]
        tests.extend((bad, None, False, {}, 0) for bad in INVALID)
        tests.extend((rules, expected, True, {}, 0) for rules, expected in PARALLEL)
        tests.extend(({}, expected, False, hosts, code) for hosts, expected, code in STATIC)
        tests = [(*case, 1, 'UseIPv4') for case in tests]
        for qtype, ip in [(1, A), (28, '2001:db8::a')]:
            expected = [ip] if has_route(qtype) else []
            tests.append(({}, expected, False, {'allowed.example': ip}, 0, qtype, 'UseSystem'))
            tests.append(({'queryStrategy': 'use-sys'}, expected, False, {}, 0, qtype, 'UseIP'))
        for rules, expected, parallel, hosts, code, qtype, strategy in tests:
            with socket.socket() as listener:
                listener.bind((HOST, 0))
                local = listener.getsockname()
            servers = rules if isinstance(rules, list) else [rules]
            with ExitStack() as stack:
                peers = [upstream]
                if parallel:
                    peers = []
                    for _ in servers:
                        peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        peer.bind((HOST, 0))
                        peer.settimeout(2)
                        peers.append(peer)
                path.write_text(json.dumps({
                    'log': {'loglevel': 'none'},
                    'dns': {'hosts': hosts, 'enableParallelQuery': parallel, 'disableCache': True, 'queryStrategy': strategy, 'servers': [
                        dict(server, address=f'udp+local://{HOST}:{peers[i if parallel else 0].getsockname()[1]}')
                        for i, server in enumerate(servers)]},
                    'inbounds': [{'protocol': 'dokodemo-door', 'listen': HOST, 'port': local[1],
                                  'settings': {'address': HOST, 'port': 53, 'network': 'tcp'}}],
                    'outbounds': [{'protocol': 'dns', 'tag': 'resolver'}],
                }))
                if expected is None:
                    args = ['run', '-test'] if go else ['test']
                    result = subprocess.run([binary, *args, '-c', path], env=env, capture_output=True, timeout=10)
                    assert result.returncode > 0, (binary, rules, result)
                    continue
                child = subprocess.Popen([binary, 'run', '-c', path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            client = socket.create_connection(local, timeout=.2)
                            break
                        except OSError:
                            if child.poll() is not None or time.monotonic() >= deadline:
                                raise RuntimeError((binary, rules, 'startup failed'))
                            time.sleep(.01)
                    with client:
                        send_query(client, qtype)
                        if parallel:
                            concurrent(client, peers, rules, expected)
                        elif strategy == 'UseIP':
                            if expected:
                                answer(upstream, *upstream.recvfrom(4096), expected, qtype)
                        elif not hosts:
                            answer(upstream, *upstream.recvfrom(4096), [A, B])
                        got = response(client, code, qtype)
                        ttl = 10 if hosts else 37
                        assert got == sorted((ip, ttl) for ip in expected), (binary, rules, hosts, got)
                        if hosts or not expected:
                            assert not select.select([upstream], [], [], 0)[0], hosts
                finally:
                    child.terminate()
                    try:
                        child.communicate(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate()
        print(f'{binary.name} passed {len(CASES)} serial, {len(PARALLEL)} parallel, {len(STATIC) - 1} hosts cases, 4 system route cases and {len(INVALID) + 1} invalid configurations', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    run(args.go.resolve(), True)
    run(args.rust.resolve(), False)
