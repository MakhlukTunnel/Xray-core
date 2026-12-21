#!/usr/bin/env python3
"""Probe unchanged Go Multiplex failure, idle, input and output lifecycles through a read-only overlay."""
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
fixture = data / 'xray_failures.json'
with tempfile.TemporaryDirectory(prefix='xray-vless-mux-failures-') as directory:
    work = Path(directory)
    output = work / 'failures.json'
    overlay = work / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {
        str(base / 'proxy/vless/multiplex/xray_rust_failure_test.go'): str(data / 'generate_test.go'),
        str(base / 'proxy/vless/multiplex/xray_rust_idle_test.go'): str(data / 'idle_test.go'),
        str(base / 'proxy/vless/multiplex/xray_rust_input_test.go'): str(data / 'input_test.go'),
        str(base / 'proxy/vless/multiplex/xray_rust_output_test.go'): str(data / 'output_test.go'),
    }}))
    env = os.environ.copy()
    env['XRAY_MUX_FAILURE_FIXTURE'] = str(output)
    idle_output = work / 'idle.json'
    env['XRAY_MUX_IDLE_FIXTURE'] = str(idle_output)
    input_output = work / 'input.json'
    env['XRAY_MUX_INPUT_FIXTURE'] = str(input_output)
    output_result = work / 'output.json'
    env['XRAY_MUX_OUTPUT_FIXTURE'] = str(output_result)
    subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay),
                    './proxy/vless/multiplex', '-run', '^TestRust(Failure|Idle|Input|Output)Fixture$',
                    '-count=1', '-timeout=30s'], cwd=base, env=env, check=True)
    content = output.read_bytes()
    if args.check:
        if fixture.read_bytes() != content:
            raise SystemExit('VLESS Multiplex failure fixture differs from baseline')
    else:
        fixture.write_bytes(content)
    print(content.decode(), end='')

    idle_content = idle_output.read_bytes()
    idle_fixture = data / 'xray_idle.json'
    if args.check:
        if idle_fixture.read_bytes() != idle_content:
            raise SystemExit('VLESS Multiplex idle fixture differs from baseline')
    else:
        idle_fixture.write_bytes(idle_content)
    print(f'{len(json.loads(idle_content))} virtual-time carrier idle traces')

    input_content = input_output.read_bytes()
    input_fixture = data / 'xray_input.json'
    if args.check:
        if input_fixture.read_bytes() != input_content:
            raise SystemExit('VLESS Multiplex input fixture differs from baseline')
    else:
        input_fixture.write_bytes(input_content)
    print(f'{len(json.loads(input_content))} native input queue traces')

    output_content = output_result.read_bytes()
    output_fixture = data / 'xray_output.json'
    if args.check:
        if output_fixture.read_bytes() != output_content:
            raise SystemExit('VLESS Multiplex output fixture differs from baseline')
    else:
        output_fixture.write_bytes(output_content)
    print(f'{len(json.loads(output_content))} direct TCP output observations')
