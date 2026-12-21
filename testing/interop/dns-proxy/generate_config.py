#!/usr/bin/env python3
"""Generate DNS JSON builder/protobuf and rule matching fixtures from the actual Go baseline."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--baseline',type=Path,default=Path('/root/Xray-core'))
p.add_argument('--check',action='store_true')
a=p.parse_args();base=a.baseline.resolve();data=Path(__file__).resolve().parent/'testdata'
with tempfile.TemporaryDirectory(prefix='dns-config-overlay-') as directory:
 w=Path(directory);overlay=w/'overlay.json'
 overlay.write_text(json.dumps({'Replace':{str(base/'infra/conf/xray_rust_dns_test.go'):str(data/'config_test.go'),str(base/'proxy/dns/xray_rust_fixture_test.go'):str(data/'generate_test.go'),str(base/'proxy/dns/xray_rust_rules_test.go'):str(data/'rules_test.go')}}))
 env=os.environ.copy();env['XRAY_DNS_CONFIG_FIXTURE']=str(w/'config.json');env['XRAY_DNS_RULES_FIXTURE']=str(w/'rules.json')
 subprocess.run(['go','test','-overlay',str(overlay),'./infra/conf','./proxy/dns','-run','^(TestXrayRustDNS(Config|Rules)|TestDnsProxyConfig.*|TestUDPDNSTunnel|TestTCPDNSTunnel|TestUDP2TCPDNSTunnel|TestDNSRules)$','-count=1','-timeout=60s'],cwd=base,env=env,check=True)
 for name in ['config','rules']:
  content=(w/f'{name}.json').read_bytes();target=data/f'xray_proxy_dns_{name}.json'
  if a.check:
   if target.read_bytes()!=content:raise SystemExit(f'{name} fixtures differ')
  else:target.write_bytes(content)
  rows=json.loads(content);print(name,len(rows),'rows',sum(len(r.get('matches',[])) for r in rows),'rule matches')
