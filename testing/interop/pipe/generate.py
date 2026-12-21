#!/usr/bin/env python3
"""Compare pipe state/admission against the actual Go pipe via a read-only overlay."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'));p.add_argument('--check',action='store_true');a=p.parse_args()
base=a.baseline.resolve();data=Path(__file__).resolve().parent/'testdata';fixture=data/'xray_pipe.json'
with tempfile.TemporaryDirectory(prefix='xray-pipe-') as directory:
 w=Path(directory);overlay=w/'overlay.json';output=w/'pipe.json'
 overlay.write_text(json.dumps({'Replace':{str(base/'transport/pipe/xray_rust_fixture_test.go'):str(data/'generate_test.go')}}))
 env=os.environ.copy();env['XRAY_PIPE_FIXTURE']=str(output)
 subprocess.run(['go','test','-overlay',str(overlay),'./transport/pipe','-run','^(TestXrayRustPipeFixtures|TestXrayRustPipeErrors|TestPipe.*|TestInterfaces)$','-count=1','-timeout=45s'],cwd=base,env=env,check=True)
 content=output.read_bytes()
 if a.check:
  if fixture.read_bytes()!=content:raise SystemExit('pipe fixture differs from baseline')
 else:fixture.write_bytes(content)
 rows=json.loads(content);print(len(rows),'pipe scripts',sum(len(r['steps']) for r in rows),'operations')
