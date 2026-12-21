#!/usr/bin/env python3
"""Check StatsService on real Go and Rust cores with a loopback TCP exchange."""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def query(cli, address, reset=False):
    cmd = [cli, 'api', 'statsquery', '-s=' + address]
    if reset:
        cmd.append('-reset')
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=True)
    stats = json.loads(result.stdout).get('stat', [])
    values = {s['name']: int(s.get('value', 0)) for s in stats}
    assert len(stats) == len(values), stats
    return values


def reserve():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    return sock


def scenario(core, cli, work, stats, directions, combined, splice=False):
    with reserve() as upstream, reserve() as listener, reserve() as admin:
        upstream.listen()
        upstream.settimeout(5)
        address = '127.0.0.1:' + str(admin.getsockname()[1])
        inbound = listener.getsockname()
        services = ['HandlerService', 'RoutingService', 'StatsService'] if combined else ['StatsService']
        policy = {}
        expected = {}
        sent, reply = b'hello from stats', b'reply'
        for label, tag in [('Inbound', 'entry'), ('Outbound', 'direct')]:
            for direction, data in [('Uplink', sent), ('Downlink', reply)]:
                key = label + direction
                if key in directions:
                    policy['stats' + key] = True
                    if stats.get('stats') is not None:
                        expected[f'{label.lower()}>>>{tag}>>>traffic>>>{direction.lower()}'] = len(data)
        config = {
            **stats, 'log': {'loglevel': 'none'}, 'policy': {'system': policy},
            'api': {'tag': 'api', 'listen': address, 'services': services},
            'inbounds': [{'tag': 'entry', 'listen': '127.0.0.1', 'port': inbound[1],
                          'protocol': 'dokodemo-door', 'settings': {'address': '127.0.0.1',
                          'port': upstream.getsockname()[1], 'network': 'tcp'}}],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}],
        }
        path = Path(work) / 'config.json'
        path.write_text(json.dumps(config))
        listener.close()
        admin.close()
        env = os.environ.copy()
        env['xray.buf.splice'] = 'enable' if splice else 'disable'
        process = subprocess.Popen([core, 'run', '-c', path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
        try:
            deadline = time.monotonic() + 8
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', int(address.split(':')[1])), timeout=.25):
                        break
                except OSError:
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(f'{core} failed to start')
                    time.sleep(.02)
            empty = dict.fromkeys(expected, 0)
            initial = query(cli, address)
            assert initial == empty, (core, config, initial, empty)
            with socket.create_connection(inbound, timeout=5) as client:
                client.sendall(sent)
                remote, _ = upstream.accept()
                with remote:
                    remote.settimeout(5)
                    assert remote.recv(len(sent), socket.MSG_WAITALL) == sent
                    remote.sendall(reply)
                    assert client.recv(len(reply), socket.MSG_WAITALL) == reply
                    active = expected.copy()
                    if splice:
                        for name in active:
                            if name.endswith('>>>downlink'):
                                active[name] = 0
                    before_eof = query(cli, address)
                    assert before_eof == active, (core, splice, before_eof, active)
                    remote.shutdown(socket.SHUT_WR)
                    client.shutdown(socket.SHUT_WR)
                    assert client.recv(1) == b''
            # Go's splice path adds bytes when ReadFrom returns at EOF.
            deadline = time.monotonic() + 3
            while query(cli, address) != expected and time.monotonic() < deadline:
                time.sleep(.03)
            actual = query(cli, address, reset=True)
            assert actual == expected, (core, config, actual, expected)
            assert query(cli, address) == empty
        finally:
            process.terminate()
            try:
                _, errors = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                _, errors = process.communicate()
            if process.returncode not in (0, -15):
                raise RuntimeError(errors.decode(errors='replace'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', required=True)
    parser.add_argument('--rust', required=True)
    args = parser.parse_args()
    both = ['InboundUplink', 'InboundDownlink', 'OutboundUplink', 'OutboundDownlink']
    cases = [({}, both), ({'stats': None}, both), ({'stats': {}}, []),
             ({'stats': {}}, both), ({'stats': {}}, both[::2]), ({'stats': {}}, both[1::2])]
    with tempfile.TemporaryDirectory(prefix='xray-rs-stats-api-') as work:
        for core, cli in [(args.go, args.rust), (args.rust, args.go)]:
            for i, (stats, directions) in enumerate(cases):
                scenario(core, cli, work, stats, directions, i % 2)
            print(f'{core} passed {len(cases)} startup, transfer and reset scenarios with {cli}')
            if sys.platform == 'linux':
                scenario(core, cli, work, {'stats': {}}, both, True, splice=True)
                print(f'{core} deferred both splice download counters until EOF')


if __name__ == '__main__':
    main()
