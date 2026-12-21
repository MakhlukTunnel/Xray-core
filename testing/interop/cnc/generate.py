#!/usr/bin/env python3
"""Sample real CNC BufferedReader/pipe behavior with a read-only baseline overlay."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');p.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'));a=p.parse_args()
base=a.baseline.resolve();data=Path(__file__).resolve().parent/'testdata';target=data/'xray_cnc.json'
with tempfile.TemporaryDirectory(prefix='xray-cnc-') as directory:
 w=Path(directory);overlay=w/'overlay.json';output=w/'cnc.json'
 overlay.write_text(json.dumps({'Replace':{str(base/'common/net/cnc/xray_rust_fixture_test.go'):str(data/'generate_test.go')}}));env=os.environ.copy();env['XRAY_CNC_FIXTURE']=str(output)
 subprocess.run(['go','test','-overlay',str(overlay),'./common/net/cnc','-run','^TestXrayRustCNC$','-count=1','-timeout=30s'],cwd=base,env=env,check=True)
 content=output.read_bytes()
 if a.check:
  if content!=target.read_bytes():raise SystemExit('CNC fixtures differ from Go baseline')
 else:target.write_bytes(content)
 print(len(json.loads(content)),'CNC read/close scripts')
