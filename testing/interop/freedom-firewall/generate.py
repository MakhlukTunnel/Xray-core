#!/usr/bin/env python3
"""Record canonical Freedom rule configs and ordered baseline match results."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'))
p.add_argument('--check',action='store_true')
a=p.parse_args();base=a.baseline.resolve();data=Path(__file__).resolve().parent/'testdata'
with tempfile.TemporaryDirectory(prefix='xray-firewall-') as directory:
 work=Path(directory);overlay=work/'overlay.json'
 overlay.write_text(json.dumps({'Replace':{str(base/'infra/conf/xray_rust_firewall_test.go'):str(data/'conf_test.go'),str(base/'proxy/freedom/xray_rust_firewall_test.go'):str(data/'freedom_test.go')}}))
 # Minimal canonical GeoIPList: TEST contains 10/8 and 2001:db8::/32.
 def varint(n):
  b=bytearray()
  while n>127:b.append((n&127)|128);n>>=7
  b.append(n);return bytes(b)
 def field(tag,b):return varint(tag*8+2)+varint(len(b))+b
 entry=field(1,b'TEST')+field(2,field(1,bytes([10,0,0,0]))+b'\x10\x08')+field(2,field(1,bytes.fromhex('20010db8000000000000000000000000'))+b'\x10\x20')
 asset=field(1,entry);(work/'fixture.dat').write_bytes(asset)
 env=os.environ.copy();env.update(XRAY_LOCATION_ASSET=str(work),XRAY_FIREWALL_CASES=str(data/'cases.json'),XRAY_FIREWALL_CONFIG=str(work/'config.json'),XRAY_FIREWALL_QUERIES=str(data/'queries.json'),XRAY_FIREWALL_OUTPUT=str(work/'result.json'))
 for package,test in [('./infra/conf','Config'),('./proxy/freedom','Runtime')]:
  subprocess.run(['go','test','-mod=readonly','-overlay',str(overlay),package,'-run',f'^TestRustFirewall{test}Fixture$','-count=1','-timeout=60s'],cwd=base,env=env,check=True)
 for path,content in [(data/'xray_firewall.json',(work/'result.json').read_bytes()),(data/'fixture.dat',asset)]:
  if a.check:
   if path.read_bytes()!=content:raise SystemExit(f'{path.name} differs from baseline')
  else:path.write_bytes(content)
 print(f'{len(json.loads((work/"result.json").read_bytes()))} config cases, {len(json.loads((data/"queries.json").read_bytes()))} queries each')
