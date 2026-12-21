#!/usr/bin/env python3
"""Run unchanged Go ActivityTimer with a read-only test overlay and virtual time."""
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
fixture = data / 'xray_activity_timer.json'
with tempfile.TemporaryDirectory(prefix='xray-activity-timer-') as directory:
    work = Path(directory)
    output = work / 'timer.json'
    overlay = work / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {
        str(base / 'common/signal/xray_rust_timer_test.go'): str(data / 'generate_test.go')
    }}))
    env = os.environ.copy()
    env['XRAY_TIMER_FIXTURE'] = str(output)
    subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay),
                    './common/signal', '-run', '^TestRustActivityTimerFixture$',
                    '-count=1', '-timeout=30s'], cwd=base, env=env, check=True)
    content = output.read_bytes()
    if args.check:
        if fixture.read_bytes() != content:
            raise SystemExit('ActivityTimer fixture differs from baseline')
    else:
        fixture.write_bytes(content)
    print(f'{len(json.loads(content))} activity timer traces')
