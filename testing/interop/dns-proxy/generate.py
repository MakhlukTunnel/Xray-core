#!/usr/bin/env python3
"""Exercise private proxy/dns functions and common DNS I/O using a read-only Go overlay."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'))
parser.add_argument('--check',action='store_true')
parser.add_argument('--without-network',action='store_true',help='Run fixtures and in-memory termination tests; skip TCP/UDP socket tunnel tests')
args=parser.parse_args()
base=args.baseline.resolve()
source=Path(__file__).resolve().parent/'testdata/generate_test.go'
fixture=source.parent/'xray_proxy_dns.json'
with tempfile.TemporaryDirectory(prefix='xray-proxy-dns-overlay-') as directory:
    workspace=Path(directory)
    overlay=workspace/'overlay.json'
    output=workspace/'fixture.json'
    overlay.write_text(json.dumps({'Replace':{
        str(base/'proxy/dns/xray_rust_fixture_test.go'):str(source),
        str(base/'proxy/dns/xray_rust_termination_test.go'):str(source.parent/'termination_test.go'),
    }}))
    env=os.environ.copy()
    env['XRAY_PROXY_DNS_FIXTURE']=str(output)
    tests=['TestXrayRustProxyDNSFixtures','TestXrayRustDNSUpstreamTermination']
    if args.without_network:
        print('Skipping socket tests: TestUDPDNSTunnel, TestTCPDNSTunnel',flush=True)
    else:
        tests+=['TestUDPDNSTunnel','TestTCPDNSTunnel']
    subprocess.run(['go','test','-overlay',str(overlay),'./proxy/dns','-run','^('+'|'.join(tests)+')$','-count=1','-timeout=60s'],cwd=base,env=env,check=True)
    content=output.read_bytes()
    if args.check:
        if fixture.read_bytes()!=content:
            raise SystemExit('DNS proxy fixture differs from baseline')
    else:
        fixture.write_bytes(content)
    data=json.loads(content)
    print({key:len(value) for key,value in data.items() if isinstance(value,list)})
    print('Baseline commit:',subprocess.check_output(['git','rev-parse','HEAD'],cwd=base,text=True).strip())
