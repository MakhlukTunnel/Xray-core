"""Check local DNS-over-QUIC clients against a loopback quic-go server."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

from doh_tls import certificates
from h2c import connect, ECS
from ip_filters import HOST, question, response, send_query


def event(peer, expected):
    assert select.select([peer.stdout], [], [], 5)[0], ('missing event', expected)
    line = peer.stdout.readline().decode().strip()
    assert line == expected, (line, expected)


@contextmanager
def running(binary, directory, peer_path, *, host=HOST, ecs=None, cache=False, retry=False,
            version='valid', alpn='doq', deadline=3500):
    bind = '[::1]:0' if host == '[::1]' else HOST + ':0'
    with subprocess.Popen([peer_path, directory/version, directory/'server.key', alpn,
                           'retry' if retry else 'normal', bind], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, bufsize=0) as peer:
        try:
            assert select.select([peer.stdout], [], [], 5)[0]
            ready, addr = peer.stdout.readline().decode().split()
            assert ready == 'ready'
            port = addr.rsplit(':', 1)[1]
            with socket.socket() as inbound:
                inbound.bind((HOST, 0))
                local = inbound.getsockname()
            server = {'address': f'QuIC+Local://{host}:{port}/resolver', 'tag': 'query', 'timeoutMs': deadline}
            if ecs:
                server['clientIp'] = ecs
            cfg = {'log': {'loglevel': 'warning'}, 'dns': {'disableCache': not cache, 'servers': [server]},
                   'inbounds': [{'protocol': 'dokodemo-door', 'tag': 'client', 'listen': HOST,
                                 'port': local[1], 'settings': {'address': HOST, 'port': 53, 'network': 'tcp'}}],
                   'outbounds': [{'protocol': 'blackhole', 'tag': 'drop'}, {'protocol': 'dns', 'tag': 'resolver'}],
                   'routing': {'rules': [{'type': 'field', 'inboundTag': ['client'], 'outboundTag': 'resolver'}]}}
            path = directory/'config.json'
            path.write_text(json.dumps(cfg))
            env = dict(os.environ, SSL_CERT_FILE=str(directory/'roots/loopback.pem'), SSL_CERT_DIR=str(directory/'empty'))
            with subprocess.Popen([binary, 'run', '-c', path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env) as child:
                try:
                    with connect(child, local) as client:
                        yield peer, client
                except Exception:
                    child.kill()
                    print(binary, server, version, alpn, child.communicate()[0].decode(errors='replace')[-1400:])
                    raise
                finally:
                    if child.poll() is None:
                        child.terminate()
                    child.communicate(timeout=5)
        finally:
            peer.kill()


def hello(peer, n=1, host=HOST):
    sni = ' localhost' if host == 'localhost' else ''
    event(peer, f'hello {n} http/1.1,h2,doq{sni}')


def request(peer, stream, family=1, ecs=None, connection=1):
    query = struct.pack('!6H', 0, 256, 1, 0, 0, int(bool(ecs))) + question(family)
    if ecs:
        query += bytes.fromhex('0000290546e0008000') + struct.pack('!H', len(ECS[ecs])) + ECS[ecs]
    frame = struct.pack('!H', len(query)) + query
    event(peer, f'request {connection} {stream} {frame.hex()}')


def reply(family=1):
    addr = '192.0.2.54' if family == 1 else '2001:db8::54'
    ip = socket.inet_pton(socket.AF_INET if family == 1 else socket.AF_INET6, addr)
    body = struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0) + question(family)
    body += struct.pack('!HHHIH', 0xc00c, family, 1, 37, len(ip)) + ip
    return struct.pack('!H', len(body)) + body, addr


def send(peer, command, frame):
    peer.stdin.write((command + ' ' + frame.hex() + chr(10)).encode())


def quiet(peer, client, seconds=.15):
    ready = select.select([peer.stdout, client], [], [], seconds)[0]
    assert not ready, peer.stdout.readline() if peer.stdout in ready else client.recv(512)


def check_config(binary, tmp, command):
    accepted = ['localhost', '[::1]:8853', 'localhost:853?q=x', '127.0.0.1:0',
                '', '/host', ':853', 'localhost:']
    rejected = ['localhost:65536', 'localhost:abc', 'localhost/%gg', '[::1', 'host name']
    path = tmp/'check.json'
    for suffix in accepted + rejected:
        address = 'QuIC+LoCal://' + suffix
        path.write_text(json.dumps({'dns': {'servers': [address]}, 'outbounds': [{'protocol': 'freedom'}]}))
        status = subprocess.run([binary, *command, '-c', path], capture_output=True, timeout=5)
        assert (status.returncode == 0) == (suffix in accepted), (binary, address, status)
    print(binary.name, '8 accepted and 5 rejected resolver addresses passed')


def untrusted(binary, tmp, path):
    with running(binary, tmp, path) as (peer, client):
        send_query(client)
        hello(peer)
        hello(peer, 2)
        quiet(peer, client, .35)
    print(binary.name, 'bundled roots rejected custom CA twice')


def matrix(binary, tmp, path):
    for host in (HOST, 'localhost', '[::1]'):
        for ecs in ECS:
            with running(binary, tmp, path, host=host, ecs=ecs) as (peer, client):
                for stream, family in enumerate((1, 28, 1, 28)):
                    send_query(client, family)
                    if not stream:
                        hello(peer, host=host)
                        event(peer, 'connected 1 doq')
                    request(peer, stream*4, family, ecs)
                    frame, addr = reply(family)
                    send(peer, 'reply', frame)
                    assert response(client, qtype=family) == [(addr, 37)]
    print(binary.name, '9 sessions with 36 requests passed')
    for version, alpn in [('wrong-name', 'doq'), ('expired', 'doq'), ('wrong-usage', 'doq'), ('valid', 'invalid')]:
        with running(binary, tmp, path, version=version, alpn=alpn) as (peer, client):
            send_query(client)
            hello(peer)
            hello(peer, 2)
            quiet(peer, client)
    print(binary.name, '4 handshake rejections passed')
    frame, addr = reply()
    for alpn in ['http/1.1', 'h2']:
        with running(binary, tmp, path, alpn=alpn) as (peer, client):
            send_query(client)
            hello(peer)
            event(peer, f'connected 1 {alpn}')
            request(peer, 0)
            send(peer, 'reply', frame)
            assert response(client) == [(addr, 37)]
    print(binary.name, 'two alternate negotiated protocols passed')
    with running(binary, tmp, path, retry=True, cache=True) as (peer, client):
        send_query(client)
        hello(peer)
        hello(peer, 2)
        event(peer, 'connected 1 doq')
        request(peer, 0)
        send(peer, 'reply', frame)
        assert response(client) == [(addr, 37)]
        send_query(client)
        assert response(client) == [(addr, 37)]
        quiet(peer, client)
    with running(binary, tmp, path) as (peer, client):
        for n in (1, 2):
            send_query(client)
            hello(peer, n)
            event(peer, f'connected {n} doq')
            request(peer, 0, connection=n)
            send(peer, 'reconnect' if n == 1 else 'reply', frame)
            assert response(client) == [(addr, 37)]
            if n == 1:
                event(peer, 'closed 1')
                time.sleep(.1)
    print(binary.name, 'retry, cache and reconnect passed')
    cases = [('reply', frame[:1], False), ('reply', bytes(2), False), ('reply', frame[:-8], 'empty'),
             ('reply', struct.pack('!H', 8193) + frame[2:], False), ('reset', b'', False),
             ('no-fin', frame, True), ('reply', frame + b'extra', True),
             ('reply', struct.pack('!H', len(frame)) + frame[2:], True)]
    with running(binary, tmp, path) as (peer, client):
        for i, (command, body, valid) in enumerate(cases):
            send_query(client)
            if i == 0:
                hello(peer)
                event(peer, 'connected 1 doq')
            request(peer, i*4)
            send(peer, command, body)
            if valid == 'empty':
                assert response(client) == []
            elif valid:
                assert response(client) == [(addr, 37)]
            else:
                quiet(peer, client, .25)
    print(binary.name, '8 response framing cases passed')
    with running(binary, tmp, path, deadline=300) as (peer, client):
        send_query(client)
        hello(peer)
        event(peer, 'connected 1 doq')
        request(peer, 0)
        send(peer, 'hold', b'')
        quiet(peer, client, .55)
        send_query(client)
        request(peer, 4)
        send(peer, 'reply', frame)
        assert response(client) == [(addr, 37)]
    print(binary.name, 'deadline followed by new stream passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='output of doq_build.py')
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='xray-doq-') as tmp:
        tmp = Path(tmp)
        certificates(tmp)
        peer = args.directory/'doq-peer'
        check_config(args.go.resolve(), tmp, ['run', '-test'])
        check_config(args.rust.resolve(), tmp, ['test'])
        for binary in (args.go, args.rust):
            untrusted(binary.resolve(), tmp, peer)
        for name in ('go-local-ca', 'rust-local-ca'):
            matrix(args.directory/name, tmp, peer)
