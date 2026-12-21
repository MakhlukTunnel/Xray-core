"""Compare removal and replacement of live HTTP inbounds on loopback."""
from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import socket
import subprocess

from trojan import api, query, start
from outbound_connect import HOST, receive_exact, receiver_config


def hold(stack, address, origin, token):
    client = stack.enter_context(socket.create_connection(address, timeout=4))
    target = f'{HOST}:{origin.getsockname()[1]}'
    client.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
    remote = stack.enter_context(origin.accept()[0])
    remote.settimeout(4)
    header = bytearray()
    while not header.endswith(b'\r\n\r\n'):
        header.extend(receive_exact(client, 1))
        assert len(header) < 4096
    assert header.split()[1] == b'200', header
    exchange(client, remote, token)
    return client, remote


def exchange(client, remote, token):
    client.sendall(token)
    assert receive_exact(remote, len(token)) == token
    remote.sendall(token[::-1])
    assert receive_exact(client, len(token)) == token[::-1]


def refused(address):
    with socket.socket(socket.AF_INET6 if address[0] == '::1' else socket.AF_INET) as probe:
        probe.settimeout(2)
        status = probe.connect_ex(address)
        assert status == errno.ECONNREFUSED, (address, status)


def port_list(binary, cli, host, dynamic):
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket())
        origin.bind((HOST, 0))
        origin.listen(8)
        origin.settimeout(4)
        family = socket.AF_INET6 if host == '::1' else socket.AF_INET
        with ExitStack() as reservations:
            sockets = [reservations.enter_context(socket.socket(family)) for _ in range(3)]
            sockets[0].bind((host, 0))
            low = sockets[0].getsockname()[1]
            sockets[1].bind((host, low + 1))
            sockets[2].bind((host, 0))
            last = sockets[2].getsockname()[1]
        ports = f'{last},{low}-{low+1},{last}'
        entry = dict(tag='group', protocol='http', listen=host, port=ports, settings={})
        config = receiver_config(low)
        config['inbounds'] = [dict(protocol='http', listen=host, port=0, settings={})]
        if not dynamic:
            config['inbounds'].append(entry)
        core, port = start(stack, binary, config, 'group')
        if dynamic:
            path = core.directory/'entry.json'
            path.write_text(json.dumps({'inbounds': [entry]}))
            api(cli, port, 'adi', path)
        items = query(cli, port, 'lsi')['inbounds']
        assert [item.get('tag', '') for item in items] == ['', 'group'], items
        addresses = [(host, p) for p in (last, low, low + 1)]
        active = [hold(stack, address, origin, b'group') for address in addresses]
        api(cli, port, 'rmi', 'group')
        for address in addresses:
            refused(address)
        for client, remote in active:
            exchange(client, remote, b'after group removal')
        print(binary.name, host, 'dynamic' if dynamic else 'startup', 'port list passed')


def scenario(binary, cli, host, dynamic, shared):
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket())
        origin.bind((HOST, 0))
        origin.listen(8)
        origin.settimeout(4)
        with socket.socket(socket.AF_INET6 if host == '::1' else socket.AF_INET) as reserve:
            reserve.bind((host, 0))
            address = reserve.getsockname()[:2]
        config = receiver_config(address[1])
        entry = dict(tag='primary', listen=host, port=address[1], protocol='http', settings={})
        config['inbounds'] = [] if dynamic else [entry]
        core, port = start(stack, binary, config, 'listener')
        path = core.directory/'entry.json'

        def add(tag):
            path.write_text(json.dumps({'inbounds': [dict(entry, tag=tag)]}))
            api(cli, port, 'adi', path)

        def tags(*expected):
            actual = [i.get('tag') for i in query(cli, port, 'lsi').get('inbounds', [])]
            assert sorted(actual) == sorted(expected), actual

        def reject(command, arg, diagnostic):
            proc = subprocess.run([cli, 'api', command, f'-s={HOST}:{port}', arg],
                                  capture_output=True, text=True, timeout=10)
            expected = 'rpc error: code = Unknown desc = ' + diagnostic
            assert proc.returncode != 0 and any(line.endswith(expected) for line in
                (proc.stdout + proc.stderr).splitlines()), proc

        if dynamic:
            add('primary')
        tags('primary')
        active = [hold(stack, address, origin, b'original')]
        path.write_text(json.dumps({'inbounds': [entry]}))
        reject('adi', path, 'app/proxyman/inbound: existing tag found: primary')
        tags('primary')
        if shared:
            add('sibling')
            tags('primary', 'sibling')
        api(cli, port, 'rmi', 'primary')
        if shared:
            active.append(hold(stack, address, origin, b'sibling'))
            tags('sibling')
            api(cli, port, 'rmi', 'sibling')
        refused(address)
        tags()
        reject('rmi', 'primary', 'common: not enough information for making a decision')
        # A bind failure must roll back registry insertion before the caller
        # attempts to reuse the same tag and address.
        with socket.socket(socket.AF_INET6 if host == '::1' else socket.AF_INET) as busy:
            busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            busy.bind(address)
            busy.listen(1)
            # A prior worker must also release its port when a later bind fails.
            with socket.socket(busy.family) as first:
                first.bind((host, 0))
                other = first.getsockname()[:2]
            ports = f'{other[1]}-{other[1]}, {address[1]}'
            path.write_text(json.dumps({'inbounds': [dict(entry, port=ports)]}))
            endpoint = f'[{host}]:{address[1]}' if host == '::1' else f'{host}:{address[1]}'
            reject('adi', path, f'app/proxyman/inbound: failed to listen TCP on {address[1]} > '
                   f'transport/internet: failed to listen on address: {endpoint} > '
                   f'transport/internet/tcp: failed to listen tcp on {endpoint} > '
                   f'listen tcp {endpoint}: bind: address already in use')
            tags()
            refused(other)
        for client, remote in active:
            exchange(client, remote, b'after removal')
        api(cli, port, 'adi', path)
        active.append(hold(stack, address, origin, b'replacement'))
        active.append(hold(stack, other, origin, b'second worker'))
        tags('primary')
        api(cli, port, 'rmi', 'primary')
        refused(address)
        refused(other)
        tags()
        for client, remote in active:
            exchange(client, remote, b'after replacement')
        print(binary.name, host, 'dynamic' if dynamic else 'startup', 'shared' if shared else 'single', 'passed')


if __name__ == '__main__':
    go = Path(os.environ['XRAY_GO_BIN']).resolve()
    rust = Path(os.environ['XRAY_RS_BIN']).resolve()
    for server, cli in [(go, rust), (rust, go)]:
        for host in (HOST, '::1'):
            for dynamic in (False, True):
                port_list(server, cli, host, dynamic)
                for shared in (False, True):
                    scenario(server, cli, host, dynamic, shared)
