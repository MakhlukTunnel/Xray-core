"""Compare TUN DNS in fresh Linux network namespaces using a private resolvectl stub."""
import base64
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


def run(core, peer, case):
    if socket.if_nameindex() != [(1, 'lo')] or os.stat('/proc/self/ns/net').st_ino == int(os.environ['PARENT_NS']):
        raise RuntimeError('requires an isolated network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    gateways = {'v6': ['fc00::1/64'], 'dual': ['fc00::1/64', '192.168.100.1/30']}.get(case, ['192.168.100.1/30'])
    address = 'fc00::2' if case == 'v6' else '192.168.100.2'
    config = {
        'dns': {'servers': ['192.0.2.50'], 'hosts': {'tun.test': ['192.0.2.44', '2001:db8::44']}},
        'inbounds': [{'tag': 'office', 'protocol': 'tun', 'settings': {
            'name': 'xrtest0', 'gateway': gateways, 'autoSystemDnsToGateway': True}}],
        'outbounds': [{'tag': 'reject', 'protocol': 'blackhole'}, {'tag': 'answer', 'protocol': 'dns'}],
        'routing': {'rules': [{'type': 'field', 'inboundTag': ['office'], 'port': 53,
                               'network': 'udp', 'outboundTag': 'answer'}]},
    }
    if case == 'mixed':
        config['dns']['servers'].append('localhost')
    if case == 'divert':
        config['routing']['rules'].insert(0, {'type': 'field', 'sourceIP': ['192.168.100.1'], 'outboundTag': 'reject'})
    if case == 'miss':
        config['routing']['rules'] = []
    success = case in ('v4', 'v6', 'dual', 'term')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cfg = root / 'config.json'
        cfg.write_text(json.dumps(config))
        stub = root / 'resolvectl'
        stub.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
[ "$1" != "$FAIL" ]
''')
        stub.chmod(0o700)
        log = root / 'calls'
        log.touch()
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'], CALLS=str(log), FAIL=case)
        with (root / 'output').open('w+') as output:
            proc = subprocess.Popen([core, 'run', '-c', cfg], env=env, stdout=output, stderr=subprocess.STDOUT)
            try:
                if success:
                    for _ in range(200):
                        if proc.poll() is not None or 'default-route' in log.read_text():
                            break
                        time.sleep(.025)
                    assert proc.poll() is None and 'default-route' in log.read_text(), log.read_text()
                    index = str(socket.if_nametoindex('xrtest0'))
                    queries = subprocess.check_output([peer], input=b'[]', timeout=5).splitlines()
                    replies = []
                    with socket.socket(socket.AF_INET6 if case == 'v6' else socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.settimeout(4)
                        sock.connect((address, 53))
                        for line in queries:
                            sock.send(base64.b64decode(json.loads(line)))
                            replies.append(base64.b64encode(sock.recv(4096)).decode())
                    check = subprocess.check_output([peer, 'check'], input=json.dumps(replies).encode(), timeout=5)
                    assert check.strip() == b'2 verified replies'
                    proc.send_signal(signal.SIGTERM if case == 'term' else signal.SIGINT)
                code = proc.wait(timeout=6)
                assert (code == 0) == success, code
                calls = [line.split() for line in log.read_text().splitlines()]
                for cmd in calls:
                    assert cmd[1] in ('xrtest0', index if success else '2'), cmd
                    del cmd[1]
                expected = [['dns', address], ['domain', '~.'], ['default-route', 'true']]
                if success:
                    expected.append(['revert'])
                elif case in ('dns', 'domain', 'default-route'):
                    expected = expected[:1 + ('dns', 'domain', 'default-route').index(case)]
                    if case != 'dns':
                        expected.append(['revert'])
                else:
                    expected = []
                assert calls == expected, (calls, expected)
                assert 'xrtest0' not in dict(socket.if_nameindex()).values()
                print(Path(core).name, case, 'ok', calls, flush=True)
            except BaseException:
                output.seek(0)
                print(output.read()[-2500:], file=sys.stderr)
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    if sys.argv[1] == '--child':
        run(*sys.argv[2:])
    else:
        peer, *cores = sys.argv[1:]
        if not cores:
            raise SystemExit('linux.py GO_PEER XRAY [XRAY ...]')
        for binary in cores:
            for scenario in ('v4', 'v6', 'dual', 'term', 'mixed', 'divert', 'miss', 'dns', 'domain', 'default-route'):
                subprocess.run(['unshare', '--net', '--', sys.executable, '-B', __file__, '--child', binary, peer, scenario],
                               check=True, env=dict(os.environ, PARENT_NS=str(os.stat('/proc/self/ns/net').st_ino)), timeout=25)
