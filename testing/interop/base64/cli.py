#!/usr/bin/env python3
"""Compare real CLI byte streams, exit codes and file output with primary Go."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--go', type=Path, required=True)
parser.add_argument('--rust', type=Path)
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
peer = args.go.resolve()
payload = bytes(range(256)) + '你好\r\n'.encode() + b'\0\xff'
gzip_x = json.loads((root / 'fixture.json').read_text())['encodes'][1]['gzip']
cases = []


def add(argv, stdin=b'', data=payload):
    cases.append({'args': argv, 'stdin_hex': stdin.hex(), 'file_hex': data.hex()})


for argv in [[], ['help'], ['help', 'encode'], ['help', 'decode'], ['missing'], ['-h'], ['encode'], ['decode'], ['encode', 'a', 'b'], ['decode', 'a', 'b', 'c'], ['help', 'missing'], ['help', 'encode', 'extra']]:
    add(['base64', *argv])
for argv in [['help', 'base64'], ['help', 'base64', 'encode'], ['help', 'base64', 'decode'], ['help', 'base64', 'missing'], ['help', 'base64', 'decode', 'extra']]:
    add(argv)
for operation in ['encode', 'decode']:
    for flag in ['-h', '--help', '-bad', '-bad=value', '---gzip', '-=bad', '-gzip=', '-gzip=yes']:
        add(['base64', operation, flag, '-'])
for source in ['-', 'stdin:', 'input.bin']:
    add(['base64', 'encode', source], payload)
    add(['base64', 'encode', '-gzip', source], payload)
for flag in ['--gzip', '-gzip=true', '--gzip=1', '-gzip=False', '-gzip=0']:
    add(['base64', 'encode', flag, '-'], payload)
add(['base64', 'encode', '-gzip', '-gzip=false', '-'], payload)
add(['base64', 'encode', '--', '-gzip'], payload)
add(['base64', 'encode', 'input.bin'], data=b'')
add(['base64', 'encode', 'missing.bin'])
add(['base64', 'encode', 'outdir'])
add(['base64', 'encode', '-gzip', 'false'])
for value in ['', 'eA==', 'base64:eA==', 'eB==', 'eA', 'eA===', 'eA== x', 'base64+gzip:', gzip_x]:
    add(['base64', 'decode', value])
for value in [b'\r\nbase64:eA==\t ', '\u0085\u3000eA==\u00a0'.encode(), b'eA==\xff', b'\xffeA==', b'eA\r\n=\r\n=']:
    add(['base64', 'decode', '-'], value)
add(['base64', 'decode', 'stdin:'], base64.b64encode(payload))
add(['base64', 'decode', '-', '-'], base64.b64encode(payload))
add(['base64', 'decode', '-', 'out.bin'], base64.b64encode(payload))
add(['base64', 'decode', 'eA==', '-gzip'])
add(['base64', 'decode', 'eA==', 'outdir'])
add(['base64', 'decode', '-gzip', gzip_x.removeprefix('base64+gzip:')])
add(['base64', 'decode', '--gzip', gzip_x.replace('base64+gzip:', 'base64:')])
add(['base64', 'decode', '-gzip', gzip_x])
add(['base64', 'decode', '-gzip=false', 'eA=='])
add(['base64', 'decode', '--', 'eA=='])
add(['base64', 'decode', 'base64:eA==', 'missing/child.bin'])


def run(binary, case):
    with tempfile.TemporaryDirectory(prefix='xray-base64-cli-') as directory:
        cwd = Path(directory)
        (cwd / 'input.bin').write_bytes(bytes.fromhex(case['file_hex']))
        (cwd / 'outdir').mkdir()
        process = subprocess.run([str(binary), *case['args']], input=bytes.fromhex(case['stdin_hex']), cwd=cwd, capture_output=True, timeout=15)
        files = {p.name: p.read_bytes().hex() for p in cwd.iterdir() if p.is_file() and p.name != 'input.bin'}
        return {'code': process.returncode, 'stdout_hex': process.stdout.hex(), 'stderr_hex': process.stderr.hex(), 'files': files}


rows = [{'case': case, 'observed': run(peer, case)} for case in cases]
fixture = root / 'cli_fixture.json'
encoded = json.dumps(rows, indent=2) + '\n'
if args.check:
    if fixture.read_text() != encoded:
        raise SystemExit('CLI fixture differs from primary Go')
else:
    fixture.write_text(encoded)
if args.rust:
    rust = args.rust.resolve()
    help_result = subprocess.run([str(rust), '--help'], capture_output=True, timeout=15)
    assert help_result.returncode == 0 and b'base64' in help_result.stdout
    for row in rows:
        expected = row['observed'].copy()
        actual = run(rust, row['case'])
        go_output = bytes.fromhex(expected['stdout_hex'])
        if go_output.startswith(b'base64+gzip:'):
            # gzip's deflate bitstream need not be identical across encoders.
            # Check the canonical envelope/header, then use Go to decode Rust.
            rust_output = bytes.fromhex(actual['stdout_hex'])
            assert rust_output.startswith(b'base64+gzip:') and rust_output.endswith(b'\n'), row['case']
            wire = base64.b64decode(rust_output[len(b'base64+gzip:'):-1], validate=True)
            assert wire[:10] == bytes([31, 139, 8, 0, 0, 0, 0, 0, 2, 255]), row['case']
            decoded = subprocess.run([str(peer), 'base64', 'decode', '-'], input=rust_output, capture_output=True, timeout=15)
            expected_decoded = subprocess.run([str(peer), 'base64', 'decode', '-'], input=go_output, capture_output=True, timeout=15)
            assert decoded.returncode == 0 and not decoded.stderr and decoded.stdout == expected_decoded.stdout, row['case']
            expected['stdout_hex'] = actual['stdout_hex'] = '<gzip independently decoded by Go>'
        if actual != expected:
            raise SystemExit(f"CLI mismatch: {row['case']['args']}\nexpected={expected}\nactual={actual}")
    print(f'{len(rows)} real CLI scenarios match Go (gzip encoding compared by Go decoding)')
else:
    print(f'{len(rows)} Go CLI observations')
