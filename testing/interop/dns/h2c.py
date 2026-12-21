#!/usr/bin/env python3
"""Exercise both Xray clients with a cleartext HTTP/2 peer (Python h2)."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded
from ip_filters import HOST, question, response, send_query


ECS = {
    None: b'',
    '192.0.2.90': bytes.fromhex('0008000700011800c00002'),
    '2001:db8:7::123': bytes.fromhex('000800100002600020010db80007000000000000'),
}


def read_post(conn, h2, expected_id):
    headers = None
    body = bytearray()
    while True:
        data = conn.recv(65536)
        assert data, 'unexpected HTTP/2 EOF'
        for event in h2.receive_data(data):
            if isinstance(event, RequestReceived):
                assert event.stream_id == expected_id, event
                headers = dict(event.headers)
            elif isinstance(event, DataReceived):
                assert event.stream_id == expected_id, event
                h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                body.extend(event.data)
            elif isinstance(event, StreamEnded):
                assert event.stream_id == expected_id, event
                return headers, bytes(body)
        conn.sendall(h2.data_to_send())


def check_post(headers, body, authority, path, family, ecs):
    for key, value in {
        ':scheme': 'https', ':method': 'POST', ':authority': authority, ':path': path,
        'content-type': 'application/dns-message', 'accept': 'application/dns-message',
        'content-length': str(len(body)), 'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'empty',
    }.items():
        assert headers.get(key) == value, (key, value, headers)
    pad = headers['x-padding']
    assert pad.isascii() and pad.isalnum() and 124 <= len(pad) <= 1248
    prefix = struct.pack('!6H', 0, 256, 1, 0, 0, 1) + question(family)
    prefix += bytes.fromhex('0000290546e0008000')
    assert body.startswith(prefix), body
    size, = struct.unpack_from('!H', body, len(prefix))
    options = body[len(prefix)+2:]
    assert len(options) == size and options.startswith(ECS[ecs]), options
    padding = options[len(ECS[ecs]):]
    kind, count = struct.unpack_from('!HH', padding)
    assert kind == 12 and 100 <= count < 300 and padding[4:] == bytes(count), padding


def connect(child, local):
    deadline = time.monotonic() + 5
    while child.poll() is None and time.monotonic() < deadline:
        try:
            return socket.create_connection(local, timeout=.25)
        except OSError:
            time.sleep(.01)
    raise RuntimeError('startup failed')


@contextmanager
def running(binary, config, scheme, ecs, path, timeout_ms=4000, *, cache=None, host=None, env=None,
            direct_stream=None):
    routed = '+' not in scheme
    with socket.socket() as upstream, socket.socket() as reserved:
        upstream.bind((HOST, 0))
        upstream.listen()
        upstream.settimeout(4)
        with socket.socket() as inbound:
            inbound.bind((HOST, 0))
            local = inbound.getsockname()
        # A routed request can only reach the peer through the tagged redirect.
        # For local mode any use of the dispatcher would hit the blackhole.
        reserved.bind((HOST, 0))
        dest = reserved.getsockname() if routed else upstream.getsockname()
        authority = f'{host or HOST}:{dest[1]}'
        server = {'address': f'{scheme}://{authority}{path}', 'tag': 'query', 'timeoutMs': timeout_ms}
        if ecs:
            server['clientIp'] = ecs
        config.write_text(json.dumps({
            'log': {'loglevel': 'warning'},
            'dns': {**({'disableCache': True} if cache is None else cache), 'servers': [server]},
            'inbounds': [{'protocol': 'dokodemo-door', 'tag': 'client', 'listen': HOST,
                          'port': local[1], 'settings': {'address': HOST, 'port': 53, 'network': 'tcp'}}],
            'outbounds': [{'protocol': 'blackhole', 'tag': 'drop'},
                          {'protocol': 'dns', 'tag': 'resolver'},
                          {'protocol': 'freedom', 'tag': 'direct',
                           **({'streamSettings': direct_stream} if direct_stream else {}), 'settings': {
                              'redirect': f'{HOST}:{upstream.getsockname()[1]}'}}],
            'routing': {'rules': [
                {'type': 'field', 'inboundTag': ['client'], 'outboundTag': 'resolver'},
                {'type': 'field', 'inboundTag': ['query'], 'protocol': ['https'],
                 'network': 'tcp', 'port': dest[1], 'outboundTag': 'direct' if routed else 'drop'},
            ]},
        }))
        child = subprocess.Popen([binary, 'run', '-c', config], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        try:
            with connect(child, local) as client:
                yield child, client, upstream, authority
        except Exception:
            print(binary, scheme, ecs, path, flush=True)
            raise
        finally:
            if child.poll() is None:
                child.kill()
            log, _ = child.communicate()
            if child.returncode > 0 and log:
                print(log.decode(errors='replace')[-1200:])


def scenario(binary, config, scheme, ecs, path):
    with running(binary, config, scheme, ecs, path) as (child, client, upstream, authority):
        send_query(client)
        with upstream.accept()[0] as conn:
            conn.settimeout(4)
            h2 = H2Connection(config=H2Configuration(client_side=False, header_encoding='ascii'))
            h2.initiate_connection()
            conn.sendall(h2.data_to_send())
            for sid, family, status in [(1, 1, 200), (3, 28, 200), (5, 1, 503), (7, 28, 200)]:
                if sid != 1:
                    send_query(client, family)
                headers, body = read_post(conn, h2, sid)
                check_post(headers, body, authority, path or '/', family, ecs)
                addr = '192.0.2.54' if family == 1 else '2001:db8::54'
                ip = socket.inet_pton(socket.AF_INET if family == 1 else socket.AF_INET6, addr)
                reply = struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0) + question(family)
                reply += struct.pack('!HHHIH', 0xc00c, family, 1, 37, len(ip)) + ip
                h2.send_headers(sid, [(':status', str(status)), ('content-type', 'application/dns-message')])
                h2.send_data(sid, reply[:10])
                h2.send_data(sid, reply[10:], end_stream=True)
                conn.sendall(h2.data_to_send())
                if status == 200:
                    assert response(client, qtype=family) == [(addr, 37)]
                else:
                    assert not select.select([client, upstream], [], [], .2)[0], 'unexpected answer or retry'
            child.terminate()
            child.wait(timeout=4)
            # Drain control frames through EOF on shutdown.
            while conn.recv(65536):
                pass


def run(binary, go):
    with tempfile.TemporaryDirectory(prefix='xray-dns-h2c-') as tmp:
        config = Path(tmp) / 'config.json'
        for scheme in ['h2c+local', 'h2c']:
            for ecs in ECS:
                scenario(binary, config, scheme if ecs else scheme.upper(), ecs, '/dns%2Fquery?key=1' if ecs else '')
            for invalid in ['127.0.0.1:abc/dns', '[::1/dns', 'localhost/%xz']:
                config.write_text(json.dumps({'dns': {'servers': [f'{scheme}://{invalid}']}}))
                args = ['run', '-test'] if go else ['test']
                result = subprocess.run([binary, *args, '-c', config], capture_output=True, timeout=5)
                assert result.returncode > 0, (invalid, result)
        print(f'{binary.name} passed 6 H2C sessions (24 POSTs) and 6 startup rejections', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    run(args.go.resolve(), True)
    run(args.rust.resolve(), False)
