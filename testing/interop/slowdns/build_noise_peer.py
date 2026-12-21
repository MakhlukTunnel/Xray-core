#!/usr/bin/env python3
"""Compile the actual Go baseline Noise layer without modifying its checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--baseline', type=Path, default=Path('/root/proyek/Xray-core'))
parser.add_argument('--output', type=Path, default=Path('target/interop/slowdns-noise-peer'))
args = parser.parse_args()
base = args.baseline.resolve()
output = args.output.resolve()
output.parent.mkdir(parents=True, exist_ok=True)
source = base / 'transport/internet/slowdns/noise.go'
raw = source.read_bytes()
with tempfile.TemporaryDirectory(prefix='xray-rs-noise-peer-') as tmp:
    directory = Path(tmp)
    # Only change the package declaration, so the private baseline functions can
    # be called from a small executable. No protocol code is rewritten.
    staged = directory / 'noise.go'
    staged.write_bytes(raw.replace(b'package slowdns', b'package main', 1))
    main = directory / 'main.go'
    main.write_bytes(Path(__file__).with_name('noise_peer.go').read_bytes())
    subprocess.run(['go', 'build', '-o', str(output), str(staged), str(main)], cwd=base, check=True)
revision = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=base, text=True, capture_output=True)
metadata = {'baseline': str(base), 'commit': revision.stdout.strip() if revision.returncode == 0 else None, 'source': str(source.relative_to(base)), 'sha256': hashlib.sha256(raw).hexdigest()}
output.with_suffix('.json').write_text(json.dumps(metadata, indent=2) + '\n')
print(json.dumps(metadata))
