#!/usr/bin/env python3
"""Compare actual startup routing decisions on both real cores."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--go', type=Path, required=True)
parser.add_argument('--rust', type=Path, required=True)
args = parser.parse_args()
assets = Path(__file__).resolve().parent / 'testdata'

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def exact(sock, size):
    result = b''
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise EOFError()
        result += chunk
    return result

@contextlib.contextmanager
def echo():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    stopped = threading.Event()
    def accept():
        listener.settimeout(.1)
        while not stopped.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            def relay(connection):
                with connection:
                    connection.settimeout(2)
                    try:
                        while data := connection.recv(4096):
                            connection.sendall(data)
                    except OSError:
                        pass
            threading.Thread(target=relay, args=(connection,), daemon=True).start()
    worker = threading.Thread(target=accept, daemon=True)
    worker.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stopped.set()
        worker.join(1)
        listener.close()

def relay(inbound, target, payload, vless=False):
    try:
        with socket.create_connection(('127.0.0.1', inbound), timeout=1) as sock:
            if vless:
                header = b'\x00' + bytes.fromhex('90c18f0074624b719fe066ca52f79cc4') + b'\x00\x01'
                sock.sendall(header + struct.pack('!H', target) + b'\x01\x7f\x00\x00\x01' + payload)
                assert exact(sock, 2) == b'\x00\x00'
            else:
                sock.sendall(b'\x05\x01\x00')
                assert exact(sock, 2) == b'\x05\x00'
                sock.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', target))
                reply = exact(sock, 4)
                if reply[1] != 0:
                    return False
                assert reply[3] == 1
                exact(sock, 6)
                sock.sendall(payload)
            return exact(sock, len(payload)) == payload
    except (OSError, EOFError):
        return False

cases = [
    ('local-geoip-match', lambda p: {'localIP':'ext:local.dat:LOOP'}, False, False, 'other.example'),
    ('local-geoip-reverse', lambda p: {'localIP':'ext:local.dat:!LOOP'}, True, False, 'other.example'),
    ('geosite-unrelated-damage',lambda p:{'domain':'ext:selected.dat:test@ads'},False,False,'allowed.example'),
    ('local-match', lambda p: {'localIP':'127.0.0.1', 'localPort':p}, False, False, 'other.example'),
    ('local-miss', lambda p: {'localIP':'192.0.2.1', 'localPort':p}, True, False, 'other.example'),
    ('attrs-match', lambda p: {'attrs':{':method':'^GET$', ':path':'^/route$', 'X-Route':'^blocked$'}}, False, False, 'other.example'),
    ('attrs-miss', lambda p: {'attrs':{'X-Route':'^allowed$'}}, True, False, 'other.example'),
    ('vless-match', lambda p: {'vlessRoute':'19313'}, False, True, 'other.example'),
    ('vless-miss', lambda p: {'vlessRoute':'19314'}, True, True, 'other.example'),
    ('descending-port', lambda p: {'port':'65535-1'}, True, False, 'other.example'),
    ('numeric-zero', lambda p: {'port':0}, True, False, 'other.example'),
    ('domain-match', lambda p: {'domain':'full:allowed.example'}, False, False, 'allowed.example'),
    ('full-leading-dot-parent', lambda p: {'domain':'full:.allowed.example'}, False, False, 'sub.allowed.example'),
    ('full-leading-dot-apex', lambda p: {'domain':'full:.allowed.example'}, True, False, 'allowed.example'),
    ('domain-leading-dot-parent', lambda p: {'domain':'domain:.allowed.example'}, False, False, 'sub.allowed.example'),
    ('domain-label-boundary', lambda p: {'domain':'domain:allowed.example'}, True, False, 'notallowed.example'),
    ('keyword-case', lambda p: {'domain':'keyword:ALLOW'}, False, False, 'allowed.example'),
    ('domain-trailing-dot', lambda p: {'domain':'full:allowed.example'}, True, False, 'allowed.example.'),
    ('domains-alias-wins', lambda p: {'domain':'full:other.example','domains':'full:allowed.example'}, False, False, 'allowed.example'),
    ('geosite-bool-false-key-present', lambda p: {'domain':'ext:routing-geosite.dat:test@ads'}, False, False, 'allowed.example'),
    ('geosite-and-miss', lambda p: {'domain':'ext:routing-geosite.dat:test@ads@cn'}, True, False, 'allowed.example'),
    ('geosite-and-match', lambda p: {'domain':'ext:routing-geosite.dat:test@ads@cn'}, False, False, 'a.sub.example'),
    ('geosite-empty-filter', lambda p: {'domain':'ext:routing-geosite.dat:test@absent'}, True, False, 'allowed.example'),
]
with tempfile.TemporaryDirectory(prefix='xray-routing-startup-') as directory, echo() as target:
    work = Path(directory)
    site = (assets / 'routing-geosite.dat').read_bytes()
    (work / 'routing-geosite.dat').write_bytes(site)
    # Skip unrelated malformed entries, including garbage after the selected body.
    (work / 'selected.dat').write_bytes(b'\x0a\x03\xff\xff\xff' + site + b'\xff')
    # GeoIPList entry LOOP with a single 127.0.0.0/8 prefix.
    (work / 'local.dat').write_bytes(b'\x0a\x10\x0a\x04LOOP\x12\x08\x0a\x04\x7f\x00\x00\x00\x10\x08')
    (work / 'invalid.dat').write_bytes(b'\x0a\x80\x80\x80\x80\x04\x0a\x04TEST')
    environment = dict(os.environ, XRAY_LOCATION_ASSET=directory)
    for executable in (args.go.resolve(), args.rust.resolve()):
        for name, rule, expected, vless, host in cases:
            inbound = port()
            config = {
                'log': {'loglevel':'none'},
                'inbounds':[{'listen':'127.0.0.1','port':inbound,'tag':'in','protocol':'vless' if vless else 'socks',
                    'settings':{'decryption':'none','clients':[{'id':'90c18f00-7462-4b71-9fe0-66ca52f79cc4'}]} if vless else {'auth':'noauth'},
                    'sniffing':{'enabled':True,'routeOnly':True,'destOverride':['http']}}],
                'outbounds':[{'tag':'direct','protocol':'freedom','settings':{'firewall':[{'action':'allow','ip':['127.0.0.0/8']}]}},{'tag':'blocked','protocol':'blackhole'}],
                'routing':{'rules':[dict({'outboundTag':'blocked','inboundTag':'in','network':['tcp','udp']}, **rule(inbound))]},
            }
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps(config))
            child = subprocess.Popen([str(executable),'run','-c',str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=environment)
            try:
                deadline = time.monotonic()+10
                while True:
                    try:
                        with socket.create_connection(('127.0.0.1',inbound),timeout=.1):
                            break
                    except OSError:
                        if child.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError((name, 'startup failed', child.communicate(timeout=1)))
                        time.sleep(.01)
                payload = f'GET /route HTTP/1.1\r\nHost: {host}\r\nX-Route: blocked\r\n\r\n'.encode()
                actual = relay(inbound,target,payload,vless)
                assert actual == expected, (executable,name,expected,actual)
            finally:
                child.terminate()
                try:
                    child.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate()
        validation = [
            ([{'outboundTag':'direct','domain':'ext:invalid.dat:test'}], False),
            ([{'outboundTag':'direct','domain':'ext:selected.dat:test'}], True),
            ([{'outboundTag':'direct','domain':f'ext:{work}/selected.dat:test'}], False),
            ([{'outboundTag':'direct','domain':'ext:./selected.dat:test'}], False),
            ([{'outboundTag':'direct','ip':'ext:local.dat:loop'}], True),
            ([{'outboundTag':'direct','port':0}], True),
            ([{'outboundTag':'direct','port':'0'}], True),
            ([{'outboundTag':'direct','port':65536}], True),
            ([{'outboundTag':'direct','port':'65536'}], False),
            ([{'outboundTag':'direct','port':'65535-1'}], True),
            ([{'outboundTag':'direct','port':[]}], False),
            ([{'outboundTag':'direct','domain':'dotless:has.dot'}], False),
            ([{'outboundTag':'direct','domain':'regexp:['}], False),
            ([{'outboundTag':'direct','ip':'invalid'}], False),
            ([{'outboundTag':'direct','inboundTag':'in','webhook':{'url':''}}], True),
            ([{'inboundTag':'in'}], False),
            ([{'outboundTag':'direct'}], False),
            ([{'outboundTag':'direct','inboundTag':'in','ruleTag':'dup'},{'outboundTag':'direct','inboundTag':'in','ruleTag':'dup'}], False),
            ([{'balancerTag':'absent','inboundTag':'in'}], False),
        ]
        for rules, expected in validation:
            path.write_text(json.dumps({'log':{'loglevel':'none'},'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':rules}}))
            command = [str(executable),'run','-test','-c',str(path)] if executable == args.go.resolve() else [str(executable),'test','-c',str(path)]
            result = subprocess.run(command,capture_output=True,timeout=10,env=environment)
            assert (result.returncode == 0) == expected, (executable,rules,expected,result.stdout,result.stderr)
        print(f'{executable.name}: {len(cases)} live startup rules and {len(validation)} validation cases passed',flush=True)
