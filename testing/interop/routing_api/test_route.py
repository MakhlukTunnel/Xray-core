#!/usr/bin/env python3
"""Compare canonical TestRoute RPC behavior on both actual cores."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
for key in ['go', 'rust', 'client']:
    parser.add_argument('--' + key, type=Path, required=True)
args = parser.parse_args()

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

with tempfile.TemporaryDirectory(prefix='xray-test-route-') as directory:
    path = Path(directory) / 'config.json'
    for executable in [args.go.resolve(), args.rust.resolve()]:
        for strategy in ['AsIs', 'IPOnDemand', 'IPIfNonMatch']:
            api = port()
            config = {
                'log': {'loglevel': 'none'},
                'api': {'tag': 'api', 'listen': f'127.0.0.1:{api}', 'services': ['RoutingService']},
                'routing': {'domainStrategy': strategy, 'rules': []},
                'dns': {'hosts': {'test-route.invalid': '203.0.113.42'}},
                'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}],
            }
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
                result = subprocess.run([str(args.client.resolve()), f'127.0.0.1:{api}', 'base' if strategy == 'AsIs' else 'dns', strategy], capture_output=True, timeout=35)
                assert result.returncode == 0, (executable, strategy, result.stdout, result.stderr)
                print(executable.name + ': ' + result.stdout.decode().strip(), flush=True)
            finally:
                child.terminate()
                try:
                    child.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate()
