#!/usr/bin/env python3
"""Compare routing mutation CLI output and independent Go RPC captures."""
import argparse
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--go',type=Path,required=True)
parser.add_argument('--rust',type=Path,required=True)
parser.add_argument('--server',type=Path,required=True)
args=parser.parse_args()
go,rust,server=[p.resolve() for p in [args.go,args.rust,args.server]]

def call(executable, argv, stdin=b''):
    result=subprocess.run([str(executable),*argv],input=stdin,capture_output=True,timeout=12)
    return result.returncode,result.stdout,result.stderr

def deadline(result):
    code,stdout,stderr=result
    before=b'code = DeadlineExceeded desc = stream terminated by RST_STREAM with error code: CANCEL'
    after=b'code = DeadlineExceeded desc = context deadline exceeded'
    return code,stdout.replace(before,after),stderr.replace(before,after)

with tempfile.TemporaryDirectory(prefix='xray-routing-cli-') as directory:
    work=Path(directory)
    files={}
    for name,value in {
        'one':{'routing':{'domainStrategy':'IPOnDemand','rules':[{'ruleTag':'one','outboundTag':'direct','inboundTag':'socks','localPort':'1234','attrs':{'X-Route':'^one$'}}]}},
        'two':{'routing':{'rules':[{'ruleTag':'你好','outboundTag':'backup','source':'127.0.0.1,::1','protocol':['http','tls'],'network':['tcp','udp']}]}},
        'empty':{'routing':{}}, 'missing':{},'null':None,
        'fail':{'routing':{'rules':[{'ruleTag':'fail','outboundTag':'direct','network':'tcp'}]}},
        'slow':{'routing':{'rules':[{'ruleTag':'slow','outboundTag':'direct','network':'tcp'}]}},
        'invalid':{'routing':{'rules':[{'inboundTag':'socks'}]}},
        'balancer':{'routing':{'balancers':[{'tag':'pool','selector':'direct,backup','strategy':{'type':'RoundRobin'},'fallbackTag':'fallback'}],'rules':[{'balancerTag':'pool','network':'tcp'}]}},
        'script':{'routing':{'script':'return "direct"'}},
    }.items():
        path=work/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));files[name]=str(path)
    files['comment']=str(work/'comment.json')
    Path(files['comment']).write_bytes(b'# prefix\n'+Path(files['one']).read_bytes()+b' trailing text')
    # Config sources use the same local HTTP reader as the primary CLI.
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class Content(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            import gzip
            if self.path == '/redirect':
                self.send_response(302);self.send_header('Location','/one');self.end_headers();return
            if self.path == '/slow':time.sleep(.8)
            data=Path(files['one']).read_bytes()
            if self.path == '/gzip':data=gzip.compress(data)
            self.send_response(200)
            if self.path == '/gzip':self.send_header('Content-Encoding','gzip')
            self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    httpd=ThreadingHTTPServer(('127.0.0.1',0),Content)
    http_worker=threading.Thread(target=httpd.serve_forever,daemon=True);http_worker.start()
    source=f'http://127.0.0.1:{httpd.server_port}'
    log=work/'requests.log'
    process=subprocess.Popen([str(server),str(log)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        assert select.select([process.stdout],[],[],10)[0]
        address=process.stdout.readline().decode().strip()
        cases=[]
        for name in ['adrules','sib']:
            cases.append((['help','api',name],b''))
            for flags in [['-h'],['-unknown'],['-t=0'],['-json=bad']]:
                cases.append((['api',name,f'-s={address}',*flags],b''))
        for flags,stdin in [
            ([files['one']],b''),(['-append',files['one']],b''),(['--append=FALSE',files['one'],files['two']],b''),
            ([files['one'],files['two']],b''),([files['empty']],b''),([files['comment']],b''),
            ([files['balancer']],b''),([files['script']],b''),
            ([],Path(files['one']).read_bytes()),(['stdin:'],Path(files['two']).read_bytes()),
            ([files['missing']],b''),([files['null']],b''),([files['one'],files['missing']],b''),([files['one'],files['invalid']],b''),
            ([],b''),(['stdin:'],b'{'),([files['fail'],files['two']],b''),
            ([files['one'],files['fail'],files['two']],b''),(['-t=1',files['one'],files['slow'],files['two']],b''),
        ]: cases.append((['api','adrules',f'-s={address}',*flags],stdin))
        for flags in [
            ['-outbound=blocked','127.0.0.1'], ['-outbound=blocked','-inbound=socks','127.0.0.0/8','::1'],
            ['-outbound=blocked','-ruletag=你好','192.0.2.1'],['-outbound=blocked','-reset','127.0.0.1'],
            ['-outbound=blocked','-reset=false','-ruletag=','127.0.0.1'],
            ['-outbound=blocked','-reset','-ruletag=fail','127.0.0.1'],
            ['-outbound=blocked','-reset','-ruletag=slow','-t=1','127.0.0.1'],
            ['-outbound=blocked','-ruletag=fail','127.0.0.1'],
        ]: cases.append((['api','sib',f'-s={address}',*flags],b''))
        for path in ['/one','/redirect','/gzip','/slow']:
            cases.append((['api','adrules',f'-s={address}',source+path],b''))
        for argv,stdin in cases:
            offset=log.stat().st_size; expected=call(go,argv,stdin); first=log.read_bytes()[offset:]
            offset=log.stat().st_size; actual=call(rust,argv,stdin); second=log.read_bytes()[offset:]
            assert deadline(expected)==deadline(actual) and first==second,(argv,expected,actual,first,second)
        invalid_sources=[['-outbound=blocked'],['-outbound=blocked','stdin:'],['-outbound=blocked','invalid'],['127.0.0.1']]
        for flags in invalid_sources:
            offset=log.stat().st_size
            expected=call(go,['api','sib',f'-s={address}',*flags])
            actual=call(rust,['api','sib',f'-s={address}',*flags])
            assert expected[0]==actual[0]==1 and expected[1]==actual[1] and log.stat().st_size==offset,(flags,expected,actual)
        print('Four invalid sib inputs reject before mutation; exact source-IP diagnostics remain a separate gap',flush=True)
        print(f'{len(cases)} routing CLI cases match Go output/status/request captures',flush=True)
        observations=[]
        for executable in [go,rust]:
            offset=log.stat().st_size
            child=subprocess.Popen([str(executable),'api','adrules',f'-s={address}','-t=1',files['one'],files['slow'],files['two']],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            prefix=b''
            try:
                expiry=time.monotonic()+.7
                while b'{}\n\n' not in prefix:
                    remaining=expiry-time.monotonic()
                    assert remaining>0 and select.select([child.stdout],[],[],remaining)[0],(executable,'routing output buffered')
                    chunk=os.read(child.stdout.fileno(),4096)
                    assert chunk
                    prefix+=chunk
                assert child.poll() is None
                stdout,stderr=child.communicate(timeout=4)
                observations.append((*deadline((child.returncode,prefix+stdout,stderr)),log.read_bytes()[offset:]))
            finally:
                if child.poll() is None:child.kill();child.communicate()
        assert observations[0]==observations[1],observations
        print('AddRule JSON response arrives before blocked RPC; shared deadline/output/order match Go',flush=True)
    finally:
        process.terminate()
        try:process.communicate(timeout=3)
        except subprocess.TimeoutExpired:process.kill();process.communicate()
        httpd.shutdown();httpd.server_close();http_worker.join()

    def port():
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
    def exact(sock,size):
        data=b''
        while len(data)<size:
            chunk=sock.recv(size-len(data))
            if not chunk:raise EOFError()
            data+=chunk
        return data
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(.1)
    stopped=threading.Event()
    def echo():
        while not stopped.is_set():
            try:connection,_=listener.accept()
            except socket.timeout:continue
            def relay(c):
                with c:
                    c.settimeout(2)
                    try:
                        while data:=c.recv(4096):c.sendall(data)
                    except OSError:pass
            threading.Thread(target=relay,args=(connection,),daemon=True).start()
    worker=threading.Thread(target=echo,daemon=True);worker.start()
    try:
        for executable in [go,rust]:
            api,socks=port(),port()
            config={'log':{'loglevel':'none'},'api':{'tag':'api','listen':f'127.0.0.1:{api}','services':['RoutingService']},'routing':{'rules':[]},'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':socks,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'blocked','protocol':'blackhole'}]}
            path=work/'core.json';path.write_text(json.dumps(config))
            child=subprocess.Popen([str(executable),'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                expiry=time.monotonic()+10
                while True:
                    try:
                        with socket.create_connection(('127.0.0.1',api),timeout=.1):break
                    except OSError:
                        assert child.poll() is None and time.monotonic()<expiry
                        time.sleep(.02)
                def forwarded():
                    try:
                        with socket.create_connection(('127.0.0.1',socks),timeout=1) as c:
                            c.sendall(b'\x05\x01\x00');assert exact(c,2)==b'\x05\x00'
                            c.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+struct.pack('!H',listener.getsockname()[1]))
                            reply=exact(c,10)
                            if reply[1]!=0:return False
                            c.sendall(b'route-cli');return exact(c,9)==b'route-cli'
                    except (OSError,EOFError):return False
                endpoint=f'-s=127.0.0.1:{api}'
                assert forwarded()
                assert call(rust,['api','sib',endpoint,'-outbound=blocked','-inbound=socks','127.0.0.1'])==(0,b'{}\n\n',b'')
                assert not forwarded()
                assert call(rust,['api','sib',endpoint,'-outbound=blocked','-inbound=socks','-reset','192.0.2.1'])==(0,b'{}\n\n{}\n\n',b'')
                assert forwarded()
                for name,target in [('block','blocked'),('allow','direct')]:
                    path=work/(name+'-live.json');path.write_text(json.dumps({'routing':{'rules':[{'ruleTag':name,'outboundTag':target,'inboundTag':'socks'}]}}))
                assert call(rust,['api','adrules',endpoint,str(work/'block-live.json')])==(0,b'{}\n\n',b'')
                assert not forwarded()
                assert call(rust,['api','adrules',endpoint,str(work/'allow-live.json'),str(work/'block-live.json')])==(0,b'{}\n\n{}\n\n',b'')
                assert forwarded()
                listed=call(go,['api','lsrules',endpoint]); assert listed[0]==0
                assert [item['ruleTag'] for item in json.loads(listed[1])['rules']]==['allow','block'],listed
                print(f'{executable.name}: Rust adrules/sib/reset change actual routing; Go observes ordered rules',flush=True)
            finally:
                child.terminate()
                try:child.communicate(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.communicate()
    finally:
        stopped.set();worker.join(1);listener.close()
