#!/usr/bin/env python3
"""Run the independent primary Go AddRule client against each real core."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--go', type=Path, required=True)
parser.add_argument('--rust', type=Path, required=True)
parser.add_argument('--client', type=Path, required=True)
args = parser.parse_args()

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

with tempfile.TemporaryDirectory(prefix='xray-routing-api-') as directory:
    for executable in [args.go.resolve(), args.rust.resolve()]:
        api, socks, vless, http = port(), port(), port(), port()
        config = {
            'log': {'loglevel': 'none'},
            'api': {'tag': 'api', 'listen': f'127.0.0.1:{api}', 'services': ['RoutingService', 'HandlerService']},
            'routing': {'rules': []},
            'inbounds': [
                {'tag': 'socks', 'listen': '127.0.0.1', 'port': socks, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True, 'ip': '127.0.0.1'}, 'sniffing': {'enabled': True, 'routeOnly': True}},
                {'tag': 'vless', 'listen': '127.0.0.1', 'port': vless, 'protocol': 'vless', 'settings': {'decryption': 'none', 'clients': [{'id': '90c18f00-7462-4b71-9fe0-66ca52f79cc4'}]}},
                {'tag': 'http', 'listen': '127.0.0.1', 'port': http, 'protocol': 'http'},
            ],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': {'firewall': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]}}, {'tag': 'backup', 'protocol': 'blackhole'}],
        }
        path = Path(directory) / 'config.json'
        path.write_text(json.dumps(config))
        child = subprocess.Popen([str(executable), 'run', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', api), timeout=.2):
                        break
                except OSError:
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(f'{executable} did not start')
                    time.sleep(.02)
            result = subprocess.run([str(args.client.resolve()), f'127.0.0.1:{api}', f'127.0.0.1:{socks}', f'127.0.0.1:{vless}', f'127.0.0.1:{http}'], capture_output=True, timeout=60)
            assert result.returncode == 0, (executable, result.stdout, result.stderr)
            print(executable.name + ': ' + result.stdout.decode().strip())
        finally:
            child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
