#!/usr/bin/env python3
"""Compare HandlerService user RPC fixtures with the real Go baseline via overlay."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--check', action='store_true')
p.add_argument('--baseline', type=Path, default=Path('/root/Xray-core'))
a = p.parse_args()
base = a.baseline.resolve()
data = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix='xray-user-service-') as directory:
    task = Path(directory)
    output = task / 'users.json'
    overlay = task / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {str(base / 'app/proxyman/command/xray_rust_users_test.go'): str(data / 'users_test.go')}}))
    env = os.environ.copy()
    env['XRAY_USER_SERVICE_FIXTURE'] = str(output)
    subprocess.run(['go', 'test', '-overlay', str(overlay), './app/proxyman/command', '-run', '^TestXrayRustUserService$', '-count=1', '-timeout=60s'], cwd=base, env=env, check=True)
    content = output.read_bytes()
    fixture = data / 'users.json'
    if a.check:
        if fixture.read_bytes() != content:
            raise SystemExit('user service fixtures differ')
    else:
        fixture.write_bytes(content)
    print('User RPC cases:', len(json.loads(content)))
    print('Baseline:', subprocess.check_output(['git','rev-parse','HEAD'],cwd=base,text=True).strip())
