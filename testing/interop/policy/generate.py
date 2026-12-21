#!/usr/bin/env python3
"""Record buffer environment, conversion and manager behavior from unchanged Go policy."""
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
with tempfile.TemporaryDirectory(prefix='xray-policy-fixture-') as directory:
    work = Path(directory)
    for package, source, test_name, output_env, fixture_name in [
        ('features/policy', 'generate_test.go', 'TestRustBufferFixture',
         'XRAY_POLICY_FIXTURE', 'xray_buffer.json'),
        ('app/policy', 'manager_generate_test.go', 'TestRustManagerFixture',
         'XRAY_POLICY_MANAGER_FIXTURE', 'xray_manager.json'),
        ('core', 'core_generate_test.go', 'TestRustCorePolicyFixture',
         'XRAY_POLICY_CORE_FIXTURE', 'xray_core.json'),
    ]:
        overlay = work / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {
            str(base / package / 'xray_rust_fixture_test.go'): str(data / source),
        }}))
        output = work / fixture_name
        env = os.environ.copy()
        env[output_env] = str(output)
        env['XRAY_POLICY_MANAGER_CASES'] = str(data / 'manager_cases.json')
        subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay),
                        './' + package, '-run', '^' + test_name + '$',
                        '-count=1', '-timeout=30s'], cwd=base, env=env, check=True)
        content = output.read_bytes()
        fixture = data / fixture_name
        if args.check:
            if fixture.read_bytes() != content:
                raise SystemExit(f'{fixture_name} differs from baseline (buffer fixture includes host architecture)')
        else:
            fixture.write_bytes(content)
        result = json.loads(content)
        if isinstance(result, dict):
            print(f"{len(result['cases'])} policy environment/cache cases on {result['goarch']}")
        else:
            print(f'{len(result)} {package} policy cases')
