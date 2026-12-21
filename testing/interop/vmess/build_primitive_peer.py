#!/usr/bin/env python3
"""Build a peer linked to the unchanged primary Xray baseline and capture vectors."""
import argparse, hashlib, json, subprocess
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'))
p.add_argument('--write-fixture',action='store_true')
a=p.parse_args()
base=a.baseline.resolve()
out=Path('target/interop/vmess-primitive-peer').resolve()
out.parent.mkdir(parents=True,exist_ok=True)
source=Path(__file__).with_name('primitive_peer.go').resolve()
subprocess.run(['go','build','-mod=readonly','-o',str(out),str(source)],cwd=base,check=True)
paths=['proxy/vmess/aead/kdf.go','proxy/vmess/aead/authid.go','proxy/vmess/aead/encrypt.go','proxy/vmess/aead/consts.go','proxy/vmess/encoding/auth.go','common/protocol/id.go']
metadata={'baseline':str(base),'sources':{s:hashlib.sha256((base/s).read_bytes()).hexdigest() for s in paths}}
if a.write_fixture:
 result=json.loads(subprocess.check_output([str(out)],text=True))
 result['reference']=metadata
 Path(__file__).with_name('primitives.json').write_text(json.dumps(result,indent=2)+'\n')
out.with_suffix('.json').write_text(json.dumps(metadata,indent=2)+'\n')
print(out)
