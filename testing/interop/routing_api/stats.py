#!/usr/bin/env python3
"""Exercise the primary injected-channel service with its own Go client."""
import argparse
import json
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--probe', required=True)
parser.add_argument('--managed', action='store_true')
args = parser.parse_args()
options = ['-limit=false'] if args.managed else []
server = subprocess.Popen([args.probe, '-mode=server', *options], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    endpoint = json.loads(server.stdout.readline())
    result = subprocess.run([args.probe, '-api=' + endpoint['api'], '-control=' + endpoint['control'], *options], capture_output=True, timeout=30)
    assert result.returncode == 0, (result.stdout, result.stderr)
    print(result.stdout.decode().strip())
finally:
    server.terminate()
    try:
        server.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
        server.communicate()
