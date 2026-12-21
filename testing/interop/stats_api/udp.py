#!/usr/bin/env python3
"""Exercise live UDP traffic counters with the other core's CLI."""
import argparse
import json
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from startup import query, reserve


@contextmanager
def datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(4)
        yield sock


@contextmanager
def server(core, directory, protocol, target, flags, enabled=True):
    with datagram() as udp, reserve() as tcp, reserve() as admin:
        api = admin.getsockname()
        entry = tcp.getsockname() if protocol == 'socks' else udp.getsockname()
        address = '%s:%d' % api
        settings = {
            'dokodemo-door': {'address': target[0], 'port': target[1], 'network': 'udp'},
            'socks': {'auth': 'noauth', 'udp': True, 'ip': '127.0.0.1'},
            'shadowsocks': {'method': 'aes-128-gcm', 'password': 'interop-password', 'network': 'udp'},
        }
        config = {
            'log': {'loglevel': 'none'},
            'policy': {'system': {'stats' + key: True for key in flags}},
            'api': {'listen': address, 'tag': 'api', 'services': ['StatsService']},
            'inbounds': [{'tag': 'entry', 'listen': entry[0], 'port': entry[1],
                          'protocol': protocol, 'settings': settings[protocol]}],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': {
                'firewall': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]}}],
        }
        if enabled:
            config['stats'] = {}
        path = Path(directory) / 'udp.json'
        path.write_text(json.dumps(config))
    process = subprocess.Popen([core, 'run', '-c', path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 8
        while True:
            try:
                with socket.create_connection(api, timeout=.2):
                    break
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f'{core} failed to start')
                time.sleep(.02)
        yield entry, address
    finally:
        process.terminate()
        try:
            _, errors = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            _, errors = process.communicate()
        if process.returncode not in (0, -15):
            raise RuntimeError(errors.decode(errors='replace'))


FLAGS = ('InboundUplink', 'InboundDownlink', 'OutboundUplink', 'OutboundDownlink')
NAMES = ('inbound>>>entry>>>traffic>>>uplink', 'inbound>>>entry>>>traffic>>>downlink',
         'outbound>>>direct>>>traffic>>>uplink', 'outbound>>>direct>>>traffic>>>downlink')


def check(cli, api, values, flags=FLAGS):
    expected = {key: value for key, value, flag in zip(NAMES, values, FLAGS) if flag in flags}
    actual = query(cli, api, reset=True)
    assert actual == expected, (cli, actual, expected)
    assert query(cli, api) == dict.fromkeys(expected, 0)


def dokodemo(core, cli, directory):
    for flags, enabled in [(FLAGS, True), (FLAGS[::2], True), (FLAGS[1::2], True), (FLAGS, False)]:
        with datagram() as upstream, datagram() as client, server(
            core, directory, 'dokodemo-door', upstream.getsockname(), flags, enabled
        ) as (entry, api):
            for size in [17, 1031]:
                data = b'x' * size
                client.sendto(data, entry)
                request, peer = upstream.recvfrom(8192)
                assert request == data
                upstream.sendto(b'reply', peer)
                assert client.recvfrom(8192) == (b'reply', entry)
                check(cli, api, (size, 5, size, 5), flags if enabled else ())


def socks(core, cli, directory):
    with datagram() as upstream, datagram() as client, server(
        core, directory, 'socks', upstream.getsockname(), FLAGS
    ) as (entry, api), socket.create_connection(entry, timeout=4) as control:
        control.sendall(bytes([5, 1, 0]))
        assert control.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
        # Unspecified address means pin the first source port even if the request supplies one.
        control.sendall(bytes([5, 3, 0, 1]) + bytes(4) + bytes([0, 1]))
        response = control.recv(10, socket.MSG_WAITALL)
        assert response[:4] == bytes([5, 0, 0, 1]), response
        relay = socket.inet_ntoa(response[4:8]), int.from_bytes(response[8:], 'big')
        check(cli, api, (13, 12, 0, 0))
        ip, port = upstream.getsockname()
        header = bytes([0, 0, 0, 1]) + socket.inet_aton(ip) + port.to_bytes(2, 'big')
        for data, prefix in [(b'hello', header), (b'x' * 30000, header), (b'reserved', b'ab' + header[2:])]:
            client.sendto(prefix + data, relay)
            payload, peer = upstream.recvfrom(65535)
            assert payload == data[:8182], (len(payload), len(data))
            upstream.sendto(b'answer', peer)
            assert client.recvfrom(8192) == (header + b'answer', relay)
            check(cli, api, (10 + len(payload), 16, len(payload), 6))
        with datagram() as stranger:
            stranger.sendto(header + b'other', relay)
        client.sendto(header, relay)
        client.sendto(bytes([0, 0, 1]) + header[3:] + b'fragment', relay)
        client.sendto(header + b'last', relay)
        payload, peer = upstream.recvfrom(8192)
        assert payload == b'last', payload
        upstream.sendto(b'ok', peer)
        assert client.recvfrom(8192) == (header + b'ok', relay)
        check(cli, api, (10 + 18 + 14, 12, 4, 2))
        client.sendto(header + b'big', relay)
        payload, peer = upstream.recvfrom(8192)
        assert payload == b'big'
        upstream.sendto(b'r' * 8183, peer)
        assert client.recvfrom(8192) == (b'', relay)
        check(cli, api, (13, 0, 3, 8183))
        with datagram() as second:
            other = header[:-2] + second.getsockname()[1].to_bytes(2, 'big')
            client.sendto(other + b'two', relay)
            payload, second_peer = second.recvfrom(8192)
            assert payload == b'two' and second_peer == peer, (second_peer, peer)
            second.sendto(b'other', second_peer)
            assert client.recvfrom(8192) == (other + b'other', relay)
            check(cli, api, (13, 15, 3, 5))


def shadowsocks(core, cli, directory, peer):
    with datagram() as upstream, server(
        core, directory, 'shadowsocks', upstream.getsockname(), FLAGS
    ) as (entry, api):
        with subprocess.Popen([peer, 'udpclient', 'aes-128-gcm', '%s:%d' % entry,
                               '%s:%d' % upstream.getsockname()], stdout=subprocess.PIPE) as process:
            total = 0
            for i in range(3):
                data, remote = upstream.recvfrom(8192)
                assert data == f'go udp packet {i}'.encode()
                total += len(data)
                upstream.sendto(data, remote)
            process.communicate(timeout=5)
            assert process.returncode == 0
        # IPv4 destination and port, 16-byte salt, 16-byte authentication tag.
        framed = total + 3 * (7 + 16 + 16)
        check(cli, api, (framed, framed, total, total))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', required=True)
    parser.add_argument('--rust', required=True)
    parser.add_argument('--peer', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='xray-rs-stats-udp-') as directory:
        for core, cli in [(args.go, args.rust), (args.rust, args.go)]:
            dokodemo(core, cli, directory)
            print(core, 'dokodemo UDP policy and reset passed')
            socks(core, cli, directory)
            print(core, 'SOCKS5 association, packet boundaries and reset passed')
            shadowsocks(core, cli, directory, args.peer)
            print(core, 'Shadowsocks UDP framing and reset passed')


if __name__ == '__main__':
    main()
