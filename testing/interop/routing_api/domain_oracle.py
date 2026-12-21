"""Collect ordered domain matches and exercise reload in the primary Go package."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent
primary = Path('/root/Xray-core')
with tempfile.TemporaryDirectory() as temporary:
    overlay = Path(temporary) / 'overlay.json'
    probe = 'domain_oracle_test.go'
    overlay.write_text(json.dumps({'Replace': {
        str(primary / 'common/geodata' / probe): str(root / probe),
    }}))
    output = Path(temporary) / 'domain_oracle.json'
    subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(overlay),
                    './common/geodata', '-run', '^TestDomainOracle$', '-count=1'],
                   check=True, cwd=primary, env=dict(os.environ,
                   XRAY_RS_SITE=str(root / 'testdata/routing-geosite.dat'),
                   XRAY_RS_OUTPUT=str(output)))
    (root / output.name).write_bytes(output.read_bytes())
