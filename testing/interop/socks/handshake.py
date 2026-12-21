#!/usr/bin/env python3
"""Compare live SOCKS and HTTP fallback against the primary Go executable."""
import argparse
import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path


HOST = '127.0.0.1'


def bound_socket(family=socket.AF_INET, host=HOST, avoid_ports=()):
    for _ in range(64):
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.bind((host, 0))
        if sock.getsockname()[1] not in avoid_ports:
            sock.settimeout(5)
            return sock
        sock.close()
    raise RuntimeError(f'could not allocate a distinct port for {host}')


def bound_udp6():
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(('::1', 0))
    sock.settimeout(2)
    return sock


def receive(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        assert chunk, (length, bytes(data))
        data.extend(chunk)
    return bytes(data)


def read_headers(sock):
    data = bytearray()
    while not data.endswith(b'\r\n\r\n'):
        data.extend(receive(sock, 1))
        assert len(data) < 8192
    return bytes(data)


def reply(status):
    return bytes([0, status, 0, 0, 0, 0, 0, 0])


def wait_for_listener(entry, process):
    deadline = time.monotonic() + 8
    while True:
        try:
            with socket.create_connection(entry, timeout=.2):
                return
        except OSError:
            if process.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(.02)


def verify(core, config_path):
    with bound_socket() as upstream, \
            bound_socket() as anonymous, \
            bound_socket() as password, \
            bound_socket() as noauth_accounts, \
            bound_socket() as wildcard, \
            bound_socket(socket.AF_INET6, '::1', {
                anonymous.getsockname()[1], password.getsockname()[1],
                noauth_accounts.getsockname()[1], wildcard.getsockname()[1],
            }) as upstream6, \
            bound_socket(socket.AF_INET6, '::1', {
                anonymous.getsockname()[1], password.getsockname()[1],
                noauth_accounts.getsockname()[1], wildcard.getsockname()[1],
                upstream6.getsockname()[1],
            }) as ipv6, \
            bound_udp6() as blocked_udp:
        upstream.listen()
        upstream6.listen()
        target = upstream.getsockname()[1].to_bytes(2, 'big')
        target6 = upstream6.getsockname()[1].to_bytes(2, 'big')
        entries = [
            anonymous.getsockname(), password.getsockname(),
            noauth_accounts.getsockname(), wildcard.getsockname(),
            ipv6.getsockname()[:2],
        ]
        config = {
            'log': {'loglevel': 'warning'},
            'inbounds': [
                {'listen': HOST, 'port': entries[0][1], 'protocol': 'socks',
                 'settings': {'auth': 'noauth'}},
                {'listen': HOST, 'port': entries[1][1], 'protocol': 'socks',
                 'settings': {'auth': 'password',
                              'accounts': [{'user': 'interop', 'pass': 'interop'}]}},
                {'listen': HOST, 'port': entries[2][1], 'protocol': 'socks',
                 'settings': {'auth': 'noauth',
                              'accounts': [{'user': 'interop', 'pass': 'interop'}]}},
                {'listen': '0.0.0.0', 'port': entries[3][1], 'protocol': 'socks',
                 'settings': {'auth': 'noauth'}},
                {'listen': '::1', 'port': entries[4][1], 'protocol': 'socks',
                 'settings': {'auth': 'noauth', 'udp': True}},
            ],
            'outbounds': [{'protocol': 'freedom', 'settings': {
                'domainStrategy': 'UseIPv4',
                'firewall': [{'action': 'allow', 'ip': [
                    '127.0.0.0/8', '::1/128',
                ]}],
            }}, {'tag': 'blocked', 'protocol': 'blackhole'}],
            'routing': {'rules': [
                {'type': 'field', 'domain': ['full:127.0.0.1'],
                 'outboundTag': 'blocked'},
                {'type': 'field', 'network': 'udp',
                 'port': str(blocked_udp.getsockname()[1]),
                 'outboundTag': 'blocked'},
            ]},
        }
        config_path.write_text(json.dumps(config))
        anonymous.close()
        password.close()
        noauth_accounts.close()
        wildcard.close()
        ipv6.close()
        with subprocess.Popen([core, 'run', '-c', config_path], stdout=subprocess.DEVNULL) as process:
            try:
                for entry in entries:
                    wait_for_listener(entry, process)
                for entry in entries[::2]:
                    with socket.create_connection(entry, timeout=5) as client:
                        client.sendall(b'\x05\x01\x00')
                        assert receive(client, 2) == b'\x05\x00'
                with socket.create_connection(entries[1], timeout=5) as client:
                    client.sendall(b'\x05\x02\x00\x02')
                    assert receive(client, 2) == b'\x05\x02'
                with socket.create_connection(entries[1], timeout=5) as client:
                    client.sendall(b'\x05\x01\x02')
                    assert receive(client, 2) == b'\x05\x02'
                    client.sendall(b'\x01\x01\xff\x01\xff')
                    assert receive(client, 2) == b'\x01\xff'
                with socket.create_connection(entries[1], timeout=5) as client:
                    client.sendall(b'\x05\x01\x02')
                    assert receive(client, 2) == b'\x05\x02'
                    client.sendall(b'\x05\x07interop\x07interop')
                    assert receive(client, 2) == b'\x01\x00'
                    malformed = (b'\x04\x01\xfe\x01\x7f\x00\x00\x01'
                                 + target + b'wire')
                    client.sendall(malformed)
                    response = receive(client, 10)
                    assert response[:4] == b'\x05\x00\x00\x01'
                    assert response[4:8] == socket.inet_aton(HOST)
                    assert int.from_bytes(response[8:], 'big') == entries[1][1]
                    remote, _ = upstream.accept()
                    with remote:
                        remote.settimeout(5)
                        assert receive(remote, 4) == b'wire'
                        remote.sendall(b'echo')
                        assert receive(client, 4) == b'echo'
                with socket.create_connection(entries[0], timeout=5) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert receive(client, 2) == b'\x05\x00'
                    client.sendall(b'\x05\x01\x00\x09')
                    assert client.recv(1) == b''
                for command in (0x02, 0x03, 0x7f):
                    with socket.create_connection(entries[0], timeout=5) as client:
                        client.sendall(b'\x05\x01\x00')
                        assert receive(client, 2) == b'\x05\x00'
                        client.sendall(bytes((0x05, command, 0x00)))
                        assert receive(client, 10) == b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00'
                        assert client.recv(1) == b''
                for command in (0xf0, 0xf1):
                    with socket.create_connection(entries[0], timeout=5) as client:
                        client.sendall(b'\x05\x01\x00')
                        assert receive(client, 2) == b'\x05\x00'
                        request = (bytes((0x05, command, 0x00, 0x01))
                                   + socket.inet_aton(HOST) + target + b'tor')
                        client.sendall(request)
                        response = receive(client, 10)
                        assert response == (b'\x05\x00\x00\x01' + socket.inet_aton(HOST)
                                            + entries[0][1].to_bytes(2, 'big'))
                        remote, _ = upstream.accept()
                        with remote:
                            remote.settimeout(5)
                            assert receive(remote, 3) == b'tor'
                            remote.sendall(b'resolved')
                            assert receive(client, 8) == b'resolved'
                with socket.create_connection(entries[0], timeout=5) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert receive(client, 2) == b'\x05\x00'
                    domain = b'127.0.0.1'
                    request = (b'\x05\x01\x00\x03' + bytes([len(domain)])
                               + domain + target + b'domain-ip')
                    client.sendall(request)
                    assert receive(client, 10) == (
                        b'\x05\x00\x00\x01' + socket.inet_aton(HOST)
                        + entries[0][1].to_bytes(2, 'big'))
                    remote, _ = upstream.accept()
                    with remote:
                        remote.settimeout(5)
                        assert receive(remote, len(b'domain-ip')) == b'domain-ip'
                        remote.sendall(b'echo')
                        assert receive(client, 4) == b'echo'
                with socket.create_connection(entries[0], timeout=5) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert receive(client, 2) == b'\x05\x00'
                    invalid = b'bad@name'
                    client.sendall(b'\x05\x01\x00\x03'
                                   + bytes([len(invalid)]) + invalid)
                    assert client.recv(1) == b''
                with socket.create_connection(entries[3], timeout=5) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert receive(client, 2) == b'\x05\x00'
                    request = (b'\x05\x01\x00\x01' + socket.inet_aton(HOST)
                               + target + b'wild')
                    client.sendall(request)
                    response = receive(client, 10)
                    assert response[:8] == b'\x05\x00\x00\x01\x00\x00\x00\x00'
                    assert int.from_bytes(response[8:], 'big') == entries[3][1]
                    remote, _ = upstream.accept()
                    with remote:
                        remote.settimeout(5)
                        assert receive(remote, 4) == b'wild'
                        remote.sendall(b'echo')
                        assert receive(client, 4) == b'echo'
                with socket.create_connection(entries[4], timeout=5) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert receive(client, 2) == b'\x05\x00'
                    address = socket.inet_pton(socket.AF_INET6, '::1')
                    client.sendall(b'\x05\x01\x00\x04' + address + target6 + b'v6')
                    response = receive(client, 22)
                    assert response == (b'\x05\x00\x00\x04' + address
                                        + entries[4][1].to_bytes(2, 'big'))
                    remote, _ = upstream6.accept()
                    with remote:
                        remote.settimeout(5)
                        assert receive(remote, 2) == b'v6'
                        remote.sendall(b'ok')
                        assert receive(client, 2) == b'ok'
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp_echo6, \
                        socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as control:
                    udp_echo6.bind(('::1', 0))
                    udp_echo6.settimeout(5)
                    control.settimeout(5)
                    control.connect(entries[4])
                    control.sendall(b'\x05\x01\x00')
                    assert receive(control, 2) == b'\x05\x00'
                    associate = b'\x05\x03\x00\x04' + b'\x00' * 16 + b'\x00\x00'
                    control.sendall(associate)
                    response = receive(control, 22)
                    assert response[:4] == b'\x05\x00\x00\x04'
                    relay_ip = socket.inet_ntop(socket.AF_INET6, response[4:20])
                    relay_port = int.from_bytes(response[20:22], 'big')
                    assert relay_ip == '::1' and relay_port != 0, response
                    echo_ip = socket.inet_pton(socket.AF_INET6, '::1')
                    echo_port = udp_echo6.getsockname()[1]
                    payload = b'udp6'
                    frame = (b'\x00\x00\x00\x04' + echo_ip
                             + echo_port.to_bytes(2, 'big') + payload)
                    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp_client6:
                        udp_client6.settimeout(5)
                        udp_client6.sendto(frame, (relay_ip, relay_port))
                        delivered, source = udp_echo6.recvfrom(100)
                        assert delivered == payload
                        udp_echo6.sendto(delivered, source)
                        echoed, _ = udp_client6.recvfrom(100)
                        assert echoed == (b'\x00\x00\x00\x04' + echo_ip
                                          + echo_port.to_bytes(2, 'big') + payload)
                        # The Go SOCKS handler pins route selection to the
                        # association's first destination, including when its
                        # one-minute idle ray is rebuilt. The later datagram
                        # still carries its own destination metadata.
                        time.sleep(62)
                        next_payload = b'after-idle-expiry'
                        next_port = blocked_udp.getsockname()[1]
                        next_frame = (b'\x00\x00\x00\x04' + echo_ip
                                      + next_port.to_bytes(2, 'big') + next_payload)
                        udp_client6.sendto(next_frame, (relay_ip, relay_port))
                        try:
                            unexpected, _ = blocked_udp.recvfrom(100)
                        except socket.timeout:
                            raise AssertionError(
                                'the primary reselected the outbound from a later UDP target')
                        else:
                            assert unexpected == next_payload, unexpected
                connect = b'\x04\x01' + target + socket.inet_aton(HOST)
                domain = b'\x04\x01' + target + bytes([0, 1, 2, 3])
                for header in [connect + b'user\0', connect + b'x' * 8191 + b'\0',
                               domain + b'user\0localhost\0',
                               domain + b'\0[::ffff:127.0.0.1]\0']:
                    with socket.create_connection(entries[0], timeout=5) as client:
                        client.sendall(header + b'inline')
                        assert receive(client, 8) == reply(90)
                        remote, _ = upstream.accept()
                        with remote:
                            remote.settimeout(5)
                            assert receive(remote, 6) == b'inline'
                            remote.sendall(b'reply')
                            assert receive(client, 5) == b'reply'

                with socket.create_connection(entries[0], timeout=5) as client:
                    client.sendall(b'\x04\x02' + connect[2:] + b'\0')
                    assert receive(client, 8) == reply(91)
                with socket.create_connection(entries[1], timeout=5) as client:
                    client.sendall(connect[:2])
                    assert receive(client, 8) == reply(91)
                for header in [connect + b'x' * 8192, domain + b'\0' + b'x' * 8192]:
                    with socket.create_connection(entries[0], timeout=5) as client:
                        client.sendall(header)
                        assert client.recv(1) == b''

                auth_header = b'Proxy-Authorization: Basic aW50ZXJvcDppbnRlcm9w\r\n'
                for entry, authorization, expected in [
                    (entries[1], b'', b'407 Proxy Authentication Required'),
                    (entries[1], b'Proxy-Authorization: Basic aW50ZXJvcDp3cm9uZw==\r\n', b'407 Proxy Authentication Required'),
                    (entries[1], auth_header, b'200 '),
                    (entries[2], b'', b'200 '),
                ]:
                    with socket.create_connection(entry, timeout=5) as client:
                        body = b'httpbody' if expected.startswith(b'200') else b''
                        request = (b'CONNECT 127.0.0.1:' + str(upstream.getsockname()[1]).encode()
                                   + b' HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                                   + authorization + b'\r\n' + body)
                        client.sendall(request)
                        response = read_headers(client)
                        assert expected in response.split(b'\r\n', 1)[0], response
                        if body:
                            remote, _ = upstream.accept()
                            with remote:
                                remote.settimeout(5)
                                assert receive(remote, len(body)) == body
                                remote.sendall(b'httpreply')
                                assert receive(client, len(b'httpreply')) == b'httpreply'
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('go', type=Path)
    parser.add_argument('rust', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='xray-socks-') as directory:
        for core in (args.go, args.rust):
            verify(core.resolve(), Path(directory) / 'config.json')
            print(f'{core}: SOCKS4/4a, SOCKS5 TCP/UDP IPv4/IPv6, idle UDP ray expiry and route pinning, command and domain cases, wildcard gateway, and HTTP fallback passed', flush=True)


if __name__ == '__main__':
    main()
