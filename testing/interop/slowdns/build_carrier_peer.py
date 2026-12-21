#!/usr/bin/env python3
"""Link the read-only Go baseline's exported SlowDNS listener into an echo peer."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--baseline', type=Path, default=Path('/root/proyek/Xray-core'))
parser.add_argument('--output', type=Path, default=Path('target/interop/slowdns-carrier-peer'))
args = parser.parse_args()
base = args.baseline.resolve()
output = args.output.resolve()
output.parent.mkdir(parents=True, exist_ok=True)
subprocess.run(['go', 'build', '-mod=readonly', '-o', str(output), str(Path(__file__).with_name('carrier_peer.go').resolve())], cwd=base, check=True)
revision_result = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=base, text=True, capture_output=True)
revision = revision_result.stdout.strip() if revision_result.returncode == 0 else None
sources = {str(p.relative_to(base)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((base / 'transport/internet/slowdns').rglob('*.go')) if not p.name.endswith('_test.go')}
metadata = {'baseline': str(base), 'commit': revision, 'sources': sources}
output.with_suffix('.json').write_text(json.dumps(metadata, indent=2) + '\n')
print(f'Built {output}; source hashes: {output.with_suffix(".json")}')
