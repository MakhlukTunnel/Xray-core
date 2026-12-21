#!/usr/bin/env python3
"""Record actual Xray UDP worker admission/expiry and activity-timer behavior."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--baseline', type=Path, default=Path('/root/Xray-core'))
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
base = args.baseline.resolve()
data = Path(__file__).resolve().parent / 'testdata'
fixture = data / 'xray_udp_worker.json'
with tempfile.TemporaryDirectory(prefix='xray-udp-worker-') as directory:
    work = Path(directory)
    output = work / 'worker.json'
    overlay = work / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {
        str(base / 'app/proxyman/inbound/xray_rust_worker_test.go'): str(data / 'generate_test.go'),
        str(base / 'proxy/shadowsocks/xray_rust_worker_test.go'): str(data / 'shadowsocks_test.go')
    }}))
    env = os.environ.copy()
    env['XRAY_UDP_WORKER_FIXTURE'] = str(output)
    reopen = work / 'reopen.json'
    env['XRAY_UDP_REOPEN_FIXTURE'] = str(reopen)
    subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay),
                    './app/proxyman/inbound', './proxy/shadowsocks', '-run', '^TestRustUDP(Worker|SourceReopen)Fixture$',
                    '-count=1', '-timeout=30s'], cwd=base, env=env, check=True)
    row = json.loads(output.read_bytes())
    row['reopen'] = json.loads(reopen.read_bytes())
    content = (json.dumps(row, indent=2) + '\n').encode()
    if args.check:
        if fixture.read_bytes() != content:
            raise SystemExit('UDP worker fixture differs from baseline')
    else:
        fixture.write_bytes(content)
    print(content.decode(), end='')
