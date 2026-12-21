#!/usr/bin/env python3
"""Record common/base64 results using a read-only primary Go overlay."""
import argparse
import base64
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib


def member(payload=b'x', flags=0, extra=b'', name=b'', comment=b'', checksum=True):
    header = bytes([31, 139, 8, flags]) + bytes(4) + bytes([2, 255])
    if flags & 4:
        header += struct.pack('<H', len(extra)) + extra
    if flags & 8:
        header += name + b'\0'
    if flags & 16:
        header += comment + b'\0'
    if flags & 2:
        header += struct.pack('<H', zlib.crc32(header) & 65535 if checksum else 0)
    encoder = zlib.compressobj(9, zlib.DEFLATED, -15)
    return header + encoder.compress(payload) + encoder.flush() + struct.pack('<II', zlib.crc32(payload), len(payload))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--baseline', type=Path, default=Path('/root/Xray-core'))
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
root = Path(__file__).resolve().parent
encodes = [b'', b'x', b'xy', b'xyz', '你好\r\n'.encode() + b'\0\xff', bytes(range(256)), b'a' * 32769]
decodes = [text.encode() for text in ['', 'base64:', 'eA==', 'base64:eA==', 'eB==', 'eC==', 'eD==', 'eHl=', 'eHk=', 'eHl6', 'eHl6eA==', '\r\neA\r\n=\r\n=\n', '\r\n', ' eA==', 'eA== ', '\teA==', 'eA', 'e', 'eA=', 'eA===', 'eA==x', '=A==', 'e===', '====', 'eA=A', 'eA=x', 'eA=\n', 'eA=\nx', 'eA==\nA', 'eHl', 'eHl6e', 'eHl6eA', 'eHl6eA=', 'eHl6eA=\r\n', 'eA_=', 'eA-=', 'BASE64:eA==', 'base64:base64:eA==', 'base64+gzip:', 'base64+gzip:eA==', 'base64+gzip:@@@', 'base64:eA==\u00a0']]
decodes += [b'\xffeA==', b'eA==\xff', b'e\r\n', b'eA\r\n', b'\r\neA', b'eA\r\n=']
good = member(b'Hello\0\xff')
gzip_cases = [good[:i] for i in range(len(good))]
gzip_cases += [good, good + member(b'tail'), good + bytes(10), good + b'x', member(flags=224), member(flags=4, extra=b'123'), member(flags=8, name=b'\xffname'), member(flags=16, comment=b'comment'), member(flags=30, name=b'name', comment=b'comment', extra=b'123'), member(flags=2, checksum=False), member(flags=8, name=b'a'*511), member(flags=8, name=b'a'*512)]
for index in [0, 2, -1, -8]:
    damaged = bytearray(good)
    damaged[index] ^= 1
    gzip_cases.append(bytes(damaged))
gzip_cases += [good[:10] + b'\x07' + good[-8:], good + member(b''), member(b'') + good]
decodes += [b'base64+gzip:' + base64.b64encode(data) for data in gzip_cases]
with tempfile.TemporaryDirectory(prefix='xray-base64-fixture-') as directory:
    work = Path(directory)
    cases = work / 'cases.json'
    cases.write_text(json.dumps({'encodes': [data.hex() for data in encodes], 'decodes': [data.hex() for data in decodes]}))
    output = work / 'fixture.json'
    overlay = work / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {str(args.baseline.resolve() / 'common/base64/xray_rust_fixture_test.go'): str(root / 'generate_test.go')}}))
    env = dict(os.environ, XRAY_BASE64_CASES=str(cases), XRAY_BASE64_FIXTURE=str(output))
    subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay), './common/base64', '-run', '^TestRustBase64Fixture$', '-count=1', '-timeout=30s'], cwd=args.baseline, env=env, check=True)
    fixture = root / 'fixture.json'
    if args.check:
        if output.read_bytes() != fixture.read_bytes():
            raise SystemExit('Base64 fixture differs from primary Go')
    else:
        fixture.write_bytes(output.read_bytes())
    print(f'{len(encodes)} encode and {len(decodes)} decode observations')
