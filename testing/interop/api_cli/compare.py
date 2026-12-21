#!/usr/bin/env python3
"""Exercise actual CLI requests against official Go gRPC services and live cores."""
import argparse
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import tempfile
import time
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--go',type=Path,required=True)
parser.add_argument('--rust',type=Path,required=True)
parser.add_argument('--server',type=Path,required=True)
args=parser.parse_args()
go,rust,server=[p.resolve() for p in [args.go,args.rust,args.server]]
cases=[]
for name in ['lsi','lso','inbounduser','inboundusercount','stats','statsquery','statssys','statsonline','statsonlineiplist','statsgetallonlineusers','restartlogger','lsrules','rmu']:
    cases.append(['help','api',name])
cases += [['api'],['help','api'],['api','help'],['api','missing'],['help','api','missing']]
for name,options in [
    ('lsi',[]),('lsi',['--isOnlyTags=true']),('lsi',['--isOnlyTags=TRUE']),('lso',[]),
    ('inbounduser',['-tag=ss','-email=你好<&>']),('inbounduser',['-tag=empty']),('inbounduser',['-tag=large']),('inbounduser',['-tag=fail']),
    ('inboundusercount',['-tag=ss']),('inboundusercount',['-tag=empty']),
    ('stats',['-name=counter','-reset']),('statsquery',['-pattern=<&>','-reset=false']),('statsquery',[]),('statssys',[]),('statsonline',['-email=one']),
    ('statsonlineiplist',['-email=one']),('statsonlineiplist',['-all','-include-traffic','-reset']),('statsonlineiplist',['-all','-email=one']),('statsonlineiplist',[]),
    ('statsgetallonlineusers',[]),('restartlogger',[]),('lsrules',[]),('rmu',['-tag=ss','one','two']),('rmu',['-tag=fail','one']),('rmu',[]),
    ('lsi',['-unknown']),('lsi',['-isOnlyTags']),('lsi',['-json=bad']),('lsi',['--timeout=bad']),('lsi',['-t=0']),('lsi',['-t=-1']),('lsi',['-t=0x3']),('lsi',['--json']),
    ('inbounduser',['-tag=ss','ignored','-email=ignored']),
]: cases.append(['api',name,'--server={server}',*options])
cases.append(['api','inbounduser','--server={server}','-t=1','-tag=slow'])
cases.append(['api','rmu','--server={server}','-tag=ss','x'*100000])
cases.append(['api','rmu','--server={server}','-t=1','-tag=slow','one','two'])
for name in ['bi','bo']:cases.append(['help','api',name])
for name,options in [
    ('bi',[]),('bi',['pool']),('bi',['-json','pool']),('bi',['empty']),('bi',['-json','empty']),
    ('bi',['pool','empty']),('bi',['pool','fail','never']),('bi',['-json','pool','fail','never']),
    ('bi',['-t=1','pool','slow','never']),('bi',['-t=0']),('bi',['-unknown']),('bi',['--','-literal']),
    ('bo',[]),('bo',['-b=','direct']),('bo',['-b=pool','direct']),('bi',['pool']),
    ('bo',['--balancer=pool','--json','你好<&>']),('bi',['-json','pool']),('bi',['pool']),
    ('bo',['-b=pool','-r']),('bi',['pool']),('bo',['-balancer=pool','--remove=true','ignored']),('bi',['-json','pool']),
    ('bo',['-b=first','-balancer=pool','direct']),('bi',['pool']),
    ('bo',['-balancer=first','-b=pool','-remove','-r=false','backup']),('bi',['-json','pool']),
    ('bo',['-b=pool','-r','-remove=false','direct']),('bo',['-b=pool','direct','-r']),
    ('bo',['-b=fail','direct']),('bo',['-b=slow','-t=1','direct']),('bo',['-b=pool','-t=0','direct']),
    ('bo',['-b']),('bo',['-b=pool','-r=bad']),('bo',['-unknown']),('bo',['-b=pool','--','-target']),('bi',['pool']),
]:cases.append(['api',name,'--server={server}',*options])


def call(binary,argv,stdin=b''):
    result=subprocess.run([str(binary),*argv],input=stdin,capture_output=True,timeout=12)
    return result.returncode,result.stdout,result.stderr


def deadline_observation(result):
    # grpc-go itself races local context cancellation against its server's
    # CANCEL RST at deadline. Preserve code/stdout/all other diagnostics;
    # equate only these two observed DeadlineExceeded descriptions.
    code,stdout,stderr=result
    before=b'code = DeadlineExceeded desc = stream terminated by RST_STREAM with error code: CANCEL'
    after=b'code = DeadlineExceeded desc = context deadline exceeded'
    stdout,stderr=stdout.replace(before,after),stderr.replace(before,after)
    return code,stdout,stderr

def adu_observation(result):
    # The official builder emits a timestamped legacy-Shadowsocks deprecation
    # warning while parsing this fixture; the Rust builder currently does not.
    code,stdout,stderr=result
    lines=stdout.splitlines(keepends=True)
    lines=[line for line in lines if b'[Warning] common/errors: The feature Shadowsocks (with no Forward Secrecy' not in line]
    return code,b''.join(lines),stderr

def handler_list_observation(result,key):
    code,stdout,stderr=result
    value=json.loads(stdout)
    value[key]=sorted(value.get(key,[]),key=lambda item:item.get('tag',''))
    return code,json.dumps(value,ensure_ascii=False,sort_keys=True).encode(),stderr


with tempfile.TemporaryDirectory(prefix='xray-api-cli-') as directory:
    work=Path(directory)
    # Construct UTF-8 explicitly; fixture paths are shared by both executables.
    config_data=json.dumps({'inbounds':[{'tag':'one'},{'tag':'你好'},{}], 'outbounds':[{'tag':'direct'},{'tag':'backup'}]},ensure_ascii=False).encode()
    config_file=work/'remove.json';config_file.write_bytes(config_data)
    comment_file=work/'comments.json';comment_file.write_bytes(b'# heading\n/* multi\nline */'+config_data+b' // tail\n ignored trailing data')
    empty_file=work/'empty.json';empty_file.write_text('{}')
    null_file=work/'null.json';null_file.write_text('null')
    truncated_file=work/'truncated.json';truncated_file.write_text('{')
    class Content(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            if self.path=='/redirect':
                self.send_response(302);self.send_header('Location','/config');self.end_headers();return
            if self.path=='/missing':
                self.send_response(404);self.end_headers();return
            data=gzip.compress(config_data) if self.path=='/gzip' else config_data
            self.send_response(200)
            if self.path=='/gzip':self.send_header('Content-Encoding','gzip')
            self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    httpd=ThreadingHTTPServer(('127.0.0.1',0),Content)
    thread=Thread(target=httpd.serve_forever,daemon=True);thread.start()
    source=f'http://127.0.0.1:{httpd.server_port}'
    removal_cases=[]
    for name in ['rmi','rmo','rmrules']:
        removal_cases.append((['help','api',name],b''))
        for flags in [['one','two'],['你好',''],['one','fail','never'],['-json','one'],['-unknown'],['-t=0','one'],[],['stdin:'],['-'],[str(config_file)],['stdin:',str(config_file)],['-t=1','slow','never'] if name=='rmi' else ['--','-literal']]:
            removal_cases.append((['api',name,'--server={server}',*flags],config_data))
    for name in ['rmi','rmo']:
        for flags,stdin in [([str(comment_file)],b''),([str(empty_file)],b''),([str(null_file)],b''),([str(truncated_file)],b''),([],b''),(['stdin:'],b'{'),([source+'/config'],b''),([source+'/redirect'],b''),([source+'/gzip'],b''),([source+'/missing'],b''),([str(work/'absent.json')],b'')]:
            removal_cases.append((['api',name,'--server={server}',*flags],stdin))
    log=work/'requests.log'
    process=subprocess.Popen([str(server),str(log)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        if not select.select([process.stdout],[],[],15)[0]: raise RuntimeError('Go server did not start')
        address=process.stdout.readline().decode().strip()
        assert address, process.stderr.read().decode()
        for case,stdin in [(case,b'') for case in cases]+removal_cases:
            argv=[arg.replace('{server}',address) for arg in case]
            offset=log.stat().st_size
            expected=call(go,argv,stdin)
            first=log.read_bytes()[offset:]
            offset=log.stat().st_size
            actual=call(rust,argv,stdin)
            second=log.read_bytes()[offset:]
            if deadline_observation(expected)!=deadline_observation(actual) or first!=second:
                raise SystemExit(f'CLI mismatch {argv}\nexpected={expected}\nactual={actual}\nGo request={first!r}\nRust request={second!r}')
        print(f'{len(cases)+len(removal_cases)} CLI cases match Go output/status and captured protobuf requests (two observed deadline-race descriptions equated)')
        observed=[]
        for executable in [go,rust]:
            offset=log.stat().st_size
            child=subprocess.Popen([str(executable),'api','rmi',f'-s={address}','-t=1','one','slow','never'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            prefix=b''
            try:
                deadline=time.monotonic()+.7
                while b'removing: slow\n' not in prefix:
                    remaining=deadline-time.monotonic()
                    assert remaining>0 and select.select([child.stdout],[],[],remaining)[0],(executable,'progress output was buffered')
                    chunk=os.read(child.stdout.fileno(),4096)
                    assert chunk,(executable,'process exited before slow RPC')
                    prefix+=chunk
                assert child.poll() is None,(executable,'slow RPC did not block')
                stdout,stderr=child.communicate(timeout=5)
                observed.append((*deadline_observation((child.returncode,prefix+stdout,stderr)),log.read_bytes()[offset:]))
            finally:
                if child.poll() is None:child.kill();child.communicate()
        assert observed[0]==observed[1],observed
        print('Removal progress is visible before blocked RPC; final error/output/request sequence match Go')
        observed=[]
        for executable in [go,rust]:
            offset=log.stat().st_size
            child=subprocess.Popen([str(executable),'api','bi',f'-s={address}','-t=1','pool','slow','never'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            prefix=b''
            try:
                deadline=time.monotonic()+.7
                while b'  - Selects:\n' not in prefix:
                    remaining=deadline-time.monotonic()
                    assert remaining>0 and select.select([child.stdout],[],[],remaining)[0],(executable,'balancer output was buffered')
                    chunk=os.read(child.stdout.fileno(),4096)
                    assert chunk,(executable,'process exited before slow RPC')
                    prefix+=chunk
                assert child.poll() is None,(executable,'slow RPC did not block')
                stdout,stderr=child.communicate(timeout=5)
                observed.append((*deadline_observation((child.returncode,prefix+stdout,stderr)),log.read_bytes()[offset:]))
            finally:
                if child.poll() is None:child.kill();child.communicate()
        assert observed[0]==observed[1],observed
        print('Balancer table arrives before blocked RPC; final error/output/request sequence match Go')
        observed=[]
        for executable in [go,rust]:
            offset=log.stat().st_size
            child=subprocess.Popen([str(executable),'api','rmu',f'-s={address}','-t=1','-tag=slow','one','two'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            prefix=b''
            try:
                deadline=time.monotonic()+.7
                while b'remove user: one\n' not in prefix:
                    remaining=deadline-time.monotonic()
                    assert remaining>0 and select.select([child.stdout],[],[],remaining)[0],(executable,'user removal output was buffered')
                    chunk=os.read(child.stdout.fileno(),4096)
                    assert chunk,(executable,'process exited before slow RPC')
                    prefix+=chunk
                assert child.poll() is None,(executable,'slow RPC did not block')
                stdout,stderr=child.communicate(timeout=5)
                observed.append((*deadline_observation((child.returncode,prefix+stdout,stderr)),log.read_bytes()[offset:]))
            finally:
                if child.poll() is None:child.kill();child.communicate()
        assert observed[0]==observed[1],observed
        print('User-removal progress arrives before blocked RPC; shared-deadline continuation and count match Go')
        # Record the remaining malformed-invocation difference explicitly.
        # Go indexes args[0] after dialing; Rust returns a bounded diagnostic.
        offset=log.stat().st_size
        argv=['api','bo',f'-s={address}','-b=pool']
        upstream=call(go,argv)
        assert upstream[0]==2 and upstream[1]==b'' and upstream[2].startswith(b'panic: runtime error: index out of range [0] with length 0'),upstream
        assert call(rust,argv)==(1,b'',b'outbound target not specified\n')
        assert log.stat().st_size==offset
        print('Known difference recorded: bo without target panics in Go; Rust reports an error, neither sends an RPC')
    finally:
        process.terminate()
        try:process.communicate(timeout=5)
        except subprocess.TimeoutExpired:process.kill();process.communicate()
        httpd.shutdown();httpd.server_close();thread.join()

    def free_port():
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
    api_port,inbound_port,vless_port=free_port(),free_port(),free_port()
    config={'log':{'loglevel':'none'},'api':{'tag':'api','listen':f'127.0.0.1:{api_port}','services':['HandlerService']},'inbounds':[{'tag':'ss','listen':'127.0.0.1','port':inbound_port,'protocol':'shadowsocks','settings':{'method':'aes-128-gcm','password':'secret','email':'one'}},{'tag':'vless','listen':'127.0.0.1','port':vless_port,'protocol':'vless','settings':{'decryption':'none','clients':[]}}],'outbounds':[{'tag':'direct','protocol':'freedom'}]}
    config_path=work/'config.json';config_path.write_text(json.dumps(config))
    add_observations=[]
    cleanup_observations=[]
    for executable in [go,rust]:
        process=subprocess.Popen([str(executable),'run','-c',str(config_path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while True:
                try:
                    with socket.create_connection(('127.0.0.1',api_port),timeout=.2):break
                except OSError:
                    if process.poll() is not None or time.monotonic()>deadline: raise RuntimeError('Core did not start')
                    time.sleep(.02)
            for command,flags in [('lsi',['--isOnlyTags=true']),('inboundusercount',['-tag=ss']),('inbounduser',['-tag=ss']),('inboundusercount',['-tag=vless'])]:
                argv=['api',command,f'-s=127.0.0.1:{api_port}',*flags]
                expected,actual=call(go,argv),call(rust,argv)
                if command=='lsi':
                    # HandlerService iterates manager-owned handlers. The Go
                    # and Rust managers do not promise a shared map order.
                    expected=handler_list_observation(expected,'inbounds')
                    actual=handler_list_observation(actual,'inbounds')
                assert expected==actual,(executable,argv,expected,actual)
            print(f'Live {executable.name} core: both CLIs agree on handler tags/users/count')
            address=f'-s=127.0.0.1:{api_port}'
            mutation_cli=go if executable==go else rust
            observer_cli=rust if mutation_cli==go else go
            # AddInbound takes the canonical JSON detour, builds Xray's
            # ReceiverConfig/TypedMessage envelope, and binds the live handler.
            dynamic_port=free_port()
            add_inbound=work/'add-http.json'
            add_inbound.write_text(json.dumps({'inbounds':[{'tag':'api-added-http','listen':'127.0.0.1','port':dynamic_port,'protocol':'http','settings':{}}]}))
            argv=['api','adi',address,str(add_inbound)]
            add_http_result=call(mutation_cli,argv)
            assert add_http_result==(0,b'adding: api-added-http\n{}\n\n',b''),(executable,add_http_result)
            listed=call(observer_cli,['api','lsi',address])
            assert handler_list_observation(listed,'inbounds')==handler_list_observation(call(mutation_cli,['api','lsi',address]),'inbounds'),listed
            assert any(item.get('tag')=='api-added-http' for item in json.loads(listed[1])['inbounds']),listed
            with socket.create_connection(('127.0.0.1',dynamic_port),timeout=1): pass
            # AddOutbound constructs the standard freedom protobuf through the
            # same HandlerService and appears in the live manager/list response.
            add_outbound=work/'add-freedom.json'
            add_outbound.write_text(json.dumps({'outbounds':[{'tag':'api-added-direct','protocol':'freedom','settings':{}}]}))
            argv=['api','ado',address,str(add_outbound)]
            add_outbound_result=call(mutation_cli,argv)
            assert add_outbound_result==(0,b'adding: api-added-direct\n{}\n\n',b''),(executable,add_outbound_result)
            listed=call(observer_cli,['api','lso',address])
            assert handler_list_observation(listed,'outbounds')==handler_list_observation(call(mutation_cli,['api','lso',address]),'outbounds'),listed
            assert any(item.get('tag')=='api-added-direct' for item in json.loads(listed[1])['outbounds']),listed
            # ADU builds standard account protobuf and mutates the existing
            # authenticated Shadowsocks UserManager in both cores.
            users_file=work/'add-ss-user.json'
            users_file.write_text(json.dumps({'inbounds':[{'tag':'ss','listen':'127.0.0.1','port':inbound_port,'protocol':'shadowsocks','settings':{'clients':[{'method':'aes-128-gcm','password':'api-added-secret','email':'api-added-user'}]}}]}))
            argv=['api','adu',address,str(users_file)]
            add_user_result=call(mutation_cli,argv)
            assert adu_observation(add_user_result)==(0,b'processing inbound: ss\nadd user: api-added-user\nresult: ok\nAdded 1 user(s) in total.\n',b''),(executable,add_user_result)
            assert call(observer_cli,['api','inbounduser',address,'-tag=ss','-email=api-added-user'])==call(mutation_cli,['api','inbounduser',address,'-tag=ss','-email=api-added-user'])
            vless_user_file=work/'add-vless-user.json'
            vless_user_file.write_text(json.dumps({'inbounds':[{'tag':'vless','listen':'127.0.0.1','port':vless_port,'protocol':'vless','settings':{'decryption':'none','flow':'xtls-rprx-vision','clients':[{'id':'66ad4540-b58c-4ad2-9926-ea63445a9b57','email':'api-added-vless','level':7}]}}]}))
            add_vless_result=call(mutation_cli,['api','adu',address,str(vless_user_file)])
            assert add_vless_result==(0,b'processing inbound: vless\nadd user: api-added-vless\nresult: ok\nAdded 1 user(s) in total.\n',b''),(executable,add_vless_result)
            for command,flags in [('inboundusercount',['-tag=vless']),('inbounduser',['-tag=vless','-email=api-added-vless'])]:
                argv=['api',command,address,*flags]
                assert call(observer_cli,argv)==call(mutation_cli,argv),(executable,argv,call(observer_cli,argv),call(mutation_cli,argv))
            add_observations.append((add_http_result,add_outbound_result,adu_observation(add_user_result),add_vless_result))
            cleanup_results=[]
            for argv in [['api','rmi',address,'api-added-http'],['api','rmo',address,'api-added-direct'],['api','rmu',address,'-tag=ss','api-added-user'],['api','rmu',address,'-tag=vless','api-added-vless']]:
                result=call(mutation_cli,argv)
                assert result[0]==0,(executable,argv,result)
                cleanup_results.append(result)
                assert handler_list_observation(call(observer_cli,['api','lsi',address,'--isOnlyTags=true']),'inbounds')==handler_list_observation(call(mutation_cli,['api','lsi',address,'--isOnlyTags=true']),'inbounds')
                assert handler_list_observation(call(observer_cli,['api','lso',address]),'outbounds')==handler_list_observation(call(mutation_cli,['api','lso',address]),'outbounds')
            assert handler_list_observation(call(observer_cli,['api','lsi',address,'--isOnlyTags=true']),'inbounds')==handler_list_observation(call(mutation_cli,['api','lsi',address,'--isOnlyTags=true']),'inbounds')
            assert handler_list_observation(call(observer_cli,['api','lso',address]),'outbounds')==handler_list_observation(call(mutation_cli,['api','lso',address]),'outbounds')
            try:
                with socket.create_connection(('127.0.0.1',dynamic_port),timeout=.2):raise AssertionError('Removed dynamic inbound still accepts connections')
            except (ConnectionRefusedError,TimeoutError):pass
            cleanup_observations.append(cleanup_results)
            print(f'Live {executable.name} core: adi/ado/adu add protobuf-backed handlers/users, list, route and remove agree')
            # Rust client mutates each independent core; Go client observes it.
            result=call(rust,['api','rmi',address,'ss'])
            assert result==(0,b'removing inbounds: [ss]\nremoving: ss\n{}\n\n',b''),result
            expected=call(go,['api','lsi',address,'--isOnlyTags=true'])
            assert handler_list_observation(expected,'inbounds')==handler_list_observation(call(rust,['api','lsi',address,'--isOnlyTags=true']),'inbounds'),expected
            assert [item.get('tag') for item in json.loads(expected[1]).get('inbounds',[])]==['vless'],expected
            try:
                with socket.create_connection(('127.0.0.1',inbound_port),timeout=.2):
                    raise AssertionError('Removed inbound still accepts connections')
            except (ConnectionRefusedError,TimeoutError):pass
            result=call(rust,['api','rmo',address,'direct'])
            assert result==(0,b'removing: direct\n{}\n\n',b''),result
            expected=call(go,['api','lso',address])
            assert expected==call(rust,['api','lso',address]),expected
            assert all(item.get('tag')!='direct' for item in json.loads(expected[1]).get('outbounds',[])),expected
            print(f'Live {executable.name} core: Rust removes inbound/outbound; Go observes state and listener closes')
        finally:
            process.terminate()
            try:process.communicate(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.communicate()
    assert len(add_observations)==2 and add_observations[0]==add_observations[1],add_observations
    assert len(cleanup_observations)==2 and cleanup_observations[0]==cleanup_observations[1],cleanup_observations

    # ListRule must expose configured rule labels in order. A balancer target
    # has an empty outbound tag, and outboundTag wins when both are present.
    rules=[
        {'type':'field','ruleTag':'sourceIpBlock','source':['192.0.2.15'],'outboundTag':'direct','balancerTag':'ignored'},
        {'type':'field','ruleTag':'你好<&>','source':['192.0.2.16'],'balancerTag':'pool'},
        {'type':'field','network':'tcp','outboundTag':'direct'},
    ]
    for services,configured_rules in [(['RoutingService'],[]),(['RoutingService'],rules),(['HandlerService','RoutingService'],rules)]:
        observations=[]
        for executable in [go,rust]:
            api_port=free_port()
            config={'log':{'loglevel':'none'},'api':{'tag':'api','listen':f'127.0.0.1:{api_port}','services':services},'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':configured_rules,'balancers':[{'tag':'pool','selector':['direct'],'strategy':{'type':'random'}}]}}
            config_path.write_text(json.dumps(config,ensure_ascii=False))
            process=subprocess.Popen([str(executable),'run','-c',str(config_path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+10
                while True:
                    try:
                        with socket.create_connection(('127.0.0.1',api_port),timeout=.2):break
                    except OSError:
                        if process.poll() is not None or time.monotonic()>deadline:raise RuntimeError(f'{executable} ListRule core did not start')
                        time.sleep(.02)
                argv=['api','lsrules',f'-s=127.0.0.1:{api_port}']
                expected,actual=call(go,argv),call(rust,argv)
                assert expected==actual and expected[0]==0,(executable,expected,actual)
                expected_rules=[] if not configured_rules else [{'tag':'direct','ruleTag':'sourceIpBlock'},{'ruleTag':'你好<&>'},{'tag':'direct'}]
                assert json.loads(actual[1]).get('rules',[])==expected_rules,(executable,actual)
                observations.append(actual)
                for label in ['direct', 'sourceIpBlock', 'sourceIpBlock', '你好<&>']:
                    argv=['api','rmrules',f'-s=127.0.0.1:{api_port}',label]
                    removed=call(rust,argv)
                    assert removed[0]==0,(executable,removed)
                    argv=['api','lsrules',f'-s=127.0.0.1:{api_port}']
                    listed=call(go,argv)
                    assert listed==call(rust,argv),(executable,listed)
                    expected_rules=[rule for rule in expected_rules if rule.get('ruleTag','')!=label]
                    assert json.loads(listed[1]).get('rules',[])==expected_rules,(executable,label,listed)
                argv=['api','rmrules',f'-s=127.0.0.1:{api_port}','']
                assert call(rust,argv)[0]==1,(executable,'empty ruleTag accepted')
            finally:
                process.terminate()
                try:process.communicate(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.communicate()
        assert observations[0]==observations[1],observations
    print('Live Go/Rust RoutingService ListRule: both CLIs match exact output, ordered labels, empty/balancer targets and standalone/combined service configuration')
    print('Live Go/Rust RemoveRule: Rust removes labels; Go observes ordered state, missing/outbound tags are harmless and empty labels fail')

    # Real primary RoutingService proves state mutation beyond fixture services.
    api_port,socks_port=free_port(),free_port()
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                data=self.request.recv(4096)
                if not data:return
                self.request.sendall(data)
    echo=socketserver.ThreadingTCPServer(('127.0.0.1',0),Echo)
    echo.daemon_threads=True
    echo_thread=Thread(target=echo.serve_forever,daemon=True);echo_thread.start()
    def through_socks():
        def exact(stream,size):
            data=b''
            while len(data)<size:
                chunk=stream.recv(size-len(data))
                if not chunk:raise EOFError('SOCKS response truncated')
                data+=chunk
            return data
        with socket.create_connection(('127.0.0.1',socks_port),timeout=2) as stream:
            stream.sendall(b'\x05\x01\x00');assert exact(stream,2)==b'\x05\x00'
            stream.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+echo.server_address[1].to_bytes(2,'big'))
            head=exact(stream,4);assert head[:2]==b'\x05\x00',head
            size={1:4,4:16}.get(head[3])
            if size is None:size=exact(stream,1)[0]
            exact(stream,size+2)
            stream.sendall(b'balancer-cli-relay')
            try:return stream.recv(4096)
            except ConnectionResetError:return b''
    for executable in [go,rust]:
        api_port,socks_port=free_port(),free_port()
        config={'log':{'loglevel':'none'},'api':{'tag':'api','listen':f'127.0.0.1:{api_port}','services':['RoutingService']},'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':socks_port,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'backup','protocol':'blackhole'}],'routing':{'rules':[{'type':'field','ruleTag':'block-source','inboundTag':['socks'],'outboundTag':'backup'}]}}
        config_path.write_text(json.dumps(config))
        child=subprocess.Popen([str(executable),'run','-c',str(config_path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while True:
                try:
                    with socket.create_connection(('127.0.0.1',api_port),timeout=.2):break
                except OSError:
                    if child.poll() is not None or time.monotonic()>deadline:raise RuntimeError('RemoveRule forwarding core did not start')
                    time.sleep(.02)
            assert through_socks()==b''
            address=f'-s=127.0.0.1:{api_port}'
            assert call(rust,['api','rmrules',address,'backup'])[0]==0
            assert through_socks()==b''
            assert call(rust,['api','rmrules',address,'block-source'])[0]==0
            assert json.loads(call(go,['api','lsrules',address])[1]).get('rules',[])==[]
            assert through_socks()==b'balancer-cli-relay'
        finally:
            child.terminate()
            try:child.communicate(timeout=5)
            except subprocess.TimeoutExpired:child.kill();child.communicate()
    print('Live Go/Rust forwarding: RemoveRule changes SOCKS routing from blackhole to real TCP echo')
    for executable in [go,rust]:
        config={'log':{'loglevel':'none'},'api':{'tag':'api','listen':f'127.0.0.1:{api_port}','services':['RoutingService','HandlerService']},'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':socks_port,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'backup','protocol':'blackhole'}],'routing':{'rules':[{'type':'field','inboundTag':['socks'],'balancerTag':'pool'}],'balancers':[{'tag':'pool','selector':['direct'],'strategy':{'type':'random'}}]}}
        config_path.write_text(json.dumps(config))
        process=subprocess.Popen([str(executable),'run','-c',str(config_path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while True:
                try:
                    with socket.create_connection(('127.0.0.1',api_port),timeout=.2):break
                except OSError:
                    if process.poll() is not None or time.monotonic()>deadline:raise RuntimeError('Go routing core did not start')
                    time.sleep(.02)
            address=f'-s=127.0.0.1:{api_port}'
            for flags in [[],['-json']]:
                argv=['api','bi',address,*flags,'pool']
                assert call(go,argv)==call(rust,argv)
            for target in ['backup','unregistered-outbound','']:
                flags=['-remove'] if target=='' else [target]
                argv=['api','bo',address,'-b=pool',*flags]
                assert call(rust,argv)==(0,b'',b'')
                argv=['api','bi',address,'-json','pool']
                expected=call(go,argv)
                assert expected==call(rust,argv),expected
                assert json.loads(expected[1])['balancer']['override'].get('target','')==target,expected
            for argv in [['api','bi',address],['api','bi',address,'missing'],['api','bo',address,'-b=missing','direct']]:
                assert call(go,argv)==call(rust,argv),argv
            # Prefix candidates must track the live outbound manager after API changes.
            dynamic_outbound=work/'balancer-dynamic-outbound.json'
            dynamic_outbound.write_text(json.dumps({'outbounds':[{'tag':'direct-z','protocol':'freedom'}]}))
            assert call(rust,['api','ado',address,str(dynamic_outbound)])[0]==0
            value=json.loads(call(go,['api','bi',address,'-json','pool'])[1])
            assert value['balancer']['principleTarget']['tag']==['direct','direct-z'],value
            assert call(rust,['api','rmo',address,'direct-z'])[0]==0
            value=json.loads(call(go,['api','bi',address,'-json','pool'])[1])
            assert value['balancer']['principleTarget']['tag']==['direct'],value
            assert through_socks()==b'balancer-cli-relay'
            assert call(rust,['api','bo',address,'-b=pool','backup'])==(0,b'',b'')
            assert through_socks()==b''
            assert call(rust,['api','bo',address,'-b=pool','-r'])==(0,b'',b'')
            assert through_socks()==b'balancer-cli-relay'
            print('Live '+executable.name+' RoutingService: Rust sets/clears override; Go reads identical state, including unregistered target and missing-tag errors')
            print('Live '+executable.name+' forwarding: Rust CLI override selects blackhole; clearing restores SOCKS TCP echo')
        finally:
            process.terminate()
            try:process.communicate(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.communicate()
    echo.shutdown();echo.server_close();echo_thread.join()
