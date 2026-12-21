"""Compare certificate pins and alternative verification names on loopback."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from system_ca import relay, transfer
from tls import settings
from trojan import HOST, api, free_port, query, receiver_config, sender_config, start
from outbound_connect import CoreProcess, issue_certificates, open_tunnel, receive_exact

PIN = 'pinnedPeerCertSha256'
NAMES = 'verifyPeerCertByName'
WRONG = 'other.invalid'


def digest(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).digest()


def cases(leaf, ca, present, mt):
    fp = digest(leaf)
    root = digest(ca).hex()
    bad = '00' * 32
    wrong = {'serverName': WRONG}
    yield 'leaf', {PIN: fp.hex()}, True
    yield 'leaf-priority', {**wrong, PIN: f' {bad}, ,{fp.hex(":").upper()}, ', NAMES: WRONG}, True
    yield 'bad-pin', {PIN: bad}, False
    yield 'ca', {PIN: root}, present
    yield 'ca-wrong-host', {**wrong, PIN: root}, False
    yield 'ca-alt-name', {**wrong, PIN: root, NAMES: ' invalid.test, ,localhost, '}, present
    yield 'ca-alt-wrong', {PIN: root, NAMES: WRONG}, False
    yield 'name-no-trust', {NAMES: 'localhost'}, False
    if not mt:
        trust = {'disableSystemRoot': True, 'certificates': [{'usage': 'verify', 'certificateFile': str(ca)}]}
        yield 'explicit-alt-name', {**trust, **wrong, NAMES: 'wrong.test, LOCALHOST'}, True
        yield 'explicit-wrong', {**trust, NAMES: WRONG}, False
        yield 'trusted-bad-pin', {**trust, PIN: bad, NAMES: 'localhost'}, False
        yield 'trusted-root-pin', {**trust, PIN: root}, present


def check_list(cli, port, options):
    rows = query(cli, port, 'lso')['outbounds']
    item = next(row for row in rows if row.get('tag') == 'relay')
    tls, = item['senderSettings']['streamSettings']['securitySettings']
    pins = [bytes.fromhex(s.strip().replace(':', '')) for s in options.get(PIN, '').split(',') if s.strip()]
    assert tls.get(PIN, []) == [list(pin) for pin in pins], (cli, tls)
    assert tls.get(NAMES, []) == [s.strip() for s in options.get(NAMES, '').split(',') if s.strip()], tls
    assert tls['serverName'] == options.get('serverName', 'localhost')


def check_config(binary, args, directory):
    path = directory / 'check.json'
    valid = [{PIN: None, NAMES: None}, {PIN: 'aa' * 32}, {PIN: ' , ', NAMES: ' , '}]
    invalid = [{PIN: 'ab'}, {PIN: 'x1' * 32}, {PIN: 'aa' * 32 + ',00'}, {PIN: []}, {NAMES: []},
               {PIN: 'ab' * 32, 'allowInsecure': True}, {NAMES: 'localhost', 'allowInsecure': True}]
    for options in valid + invalid:
        config = sender_config(free_port(), 443)
        config['outbounds'] = [relay(443, options)]
        path.write_text(json.dumps(config))
        result = subprocess.run([binary, *args, path], capture_output=True, timeout=10)
        assert result.returncode >= 0 and (result.returncode == 0) == (options in valid), (options, result)
    print(binary.name, 'configuration', len(valid), 'accepted and', len(invalid), 'rejected')


def freedom_rpc(client, cli, files):
    leaf, key, ca = files
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(leaf, key)
    ctx.set_alpn_protocols(['http/1.1'])
    names = []
    ctx.set_servername_callback(lambda sock, name, context: names.append(name))
    trust = {'disableSystemRoot': True, 'certificates': [{'usage': 'verify', 'certificateFile': str(ca)}]}
    matrix = [({'serverName': WRONG, PIN: digest(leaf).hex()}, True),
              ({**trust, 'serverName': WRONG, NAMES: 'localhost'}, True),
              ({**trust, PIN: '00' * 32}, False),
              ({**trust, NAMES: 'fromMitm'}, False)]
    with ExitStack() as stack, socket.socket() as origin:
        origin.bind((HOST, 0))
        origin.listen()
        origin.settimeout(5)
        port = origin.getsockname()[1]
        socks = free_port()
        config = sender_config(socks, port)
        config['outbounds'] = [{'protocol': 'blackhole', 'tag': 'blocked'}]
        config['routing'] = {'rules': [{'type': 'field', 'inboundTag': ['socks-in'], 'outboundTag': 'relay'}]}
        sender, rpc = start(stack, client, config, 'pin-freedom')
        sender.wait_ready(socks)
        path = sender.directory / 'freedom.json'
        for options, accepted in matrix:
            names.clear()
            outbound = relay(port, options)
            outbound.update(protocol='freedom', settings={'firewall': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]})
            path.write_text(json.dumps({'outbounds': [outbound]}))
            api(cli, rpc, 'ado', path)
            check_list(cli, rpc, options)
            attempts = 1 if accepted else 5
            with open_tunnel(sender, socks, port, b'hello') as tunnel:
                for _ in range(attempts):
                    with origin.accept()[0] as raw:
                        raw.settimeout(5)
                        try:
                            conn = ctx.wrap_socket(raw, server_side=True)
                        except ssl.SSLError as error:
                            assert not accepted and 'ALERT' in error.reason, (options, error)
                            continue
                        with conn:
                            assert accepted and conn.selected_alpn_protocol() == 'http/1.1'
                            assert receive_exact(conn, 5) == b'hello'
                            conn.sendall(b'world')
                            assert receive_exact(tunnel, 5) == b'world'
                if not accepted:
                    # Queued application bytes may still be unread at close.
                    try:
                        assert tunnel.recv(1) == b''
                        closed = 'EOF'
                    except ConnectionResetError:
                        closed = 'RST'
                    print(client.name, 'Freedom rejection', attempts, 'alerts', closed)
            assert names == [options.get('serverName', 'localhost')] * attempts, names
            api(cli, rpc, 'rmo', 'relay')
            assert all(row.get('tag') != 'relay' for row in query(cli, rpc, 'lso')['outbounds'])
        print(client.name, 'Freedom RPC', len(matrix), 'passed', flush=True)


def authority_checks(go, rust, files):
    # Keep the issuing public key and subject fixed, varying only the CA
    # constraints. The original leaf must remain independently pinnable.
    leaf, key, ca = files
    issuer = x509.load_pem_x509_certificate(ca.read_bytes())
    signing_key = serialization.load_pem_private_key(ca.with_suffix('.key').read_bytes(), password=None)
    now = datetime.now(timezone.utc)
    replacement = ca.with_name('authority.pem')
    for mode in ('valid', 'expired', 'future', 'signing-disabled', 'client-only'):
        usage = x509.ExtendedKeyUsageOID.CLIENT_AUTH if mode == 'client-only' else x509.ExtendedKeyUsageOID.SERVER_AUTH
        anchor = (x509.CertificateBuilder().subject_name(issuer.subject).issuer_name(issuer.subject)
                  .public_key(issuer.public_key()).serial_number(issuer.serial_number)
                  .not_valid_before(now + timedelta(hours=1 if mode == 'future' else -2))
                  .not_valid_after(now + timedelta(hours=-1 if mode == 'expired' else 2))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                  .add_extension(x509.KeyUsage(True, False, False, False, False, mode != 'signing-disabled',
                                               False, False, False), critical=True)
                  .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                  .sign(signing_key, hashes.SHA256()))
        replacement.write_bytes(anchor.public_bytes(serialization.Encoding.PEM))
        matrix = [(mode, {PIN: digest(replacement).hex()}, mode == 'valid'),
                  (mode + '-leaf', {PIN: digest(replacement).hex() + ',' + digest(leaf).hex()}, True)]
        for client, server in ((go, rust), (rust, go)):
            run(client, server, (leaf, key, replacement), True, authority=(mode, matrix))


def run(client, server, files, present, mt=False, authority=None):
    leaf, key, ca = files
    port = free_port()
    config = receiver_config(port)
    chain = leaf.read_text() + (ca.read_text() if present else '')
    identity = {'certificate': chain.splitlines(), 'key': key.read_text().splitlines()}
    version = '1.3' if present else '1.2'
    config['inbounds'][0].update(protocol='socks', settings=settings('socks', port)[0],
        streamSettings={'security': 'tls', 'tlsSettings': {'certificates': [identity], 'alpn': ['http/1.1'],
                        'minVersion': version, 'maxVersion': version}})
    label = f'{client.name} -> {server.name} TLS {version}'
    if authority:
        mode, matrix = authority
        label += ' CA ' + mode
    else:
        matrix = list(cases(leaf, ca, present, mt))
    with ExitStack() as stack:
        receiver = CoreProcess(server, config, 'pin-peer')
        stack.callback(receiver.close)
        receiver.wait_ready(port)
        for name, options, accepted in matrix:
            socks = free_port()
            config = sender_config(socks, port)
            config['outbounds'] = [relay(port, options)]
            sender = CoreProcess(client, config, 'pin', config_flag='-config' if mt else '-c')
            try:
                sender.wait_ready(socks)
                transfer(sender, socks, accepted, early_failure=mt)
            except Exception:
                print(label, 'startup', name, sender.diagnostics(), receiver.diagnostics())
                raise
            finally:
                sender.close()
        print(label, 'startup', len(matrix), 'passed', flush=True)
        if mt or authority:
            return
        socks = free_port()
        config = sender_config(socks, port)
        config['outbounds'] = [{'protocol': 'blackhole', 'tag': 'blocked'}]
        config['routing'] = {'rules': [{'type': 'field', 'inboundTag': ['socks-in'], 'outboundTag': 'relay'}]}
        sender, rpc = start(stack, client, config, 'pin-rpc')
        sender.wait_ready(socks)
        path = sender.directory / 'relay.json'
        for name, options, accepted in matrix:
            path.write_text(json.dumps({'outbounds': [relay(port, options)]}))
            try:
                api(server, rpc, 'ado', path)
                for cli in (client, server):
                    check_list(cli, rpc, options)
                transfer(sender, socks, accepted)
                api(server, rpc, 'rmo', 'relay')
                assert all(row.get('tag') != 'relay' for row in query(server, rpc, 'lso')['outbounds'])
            except Exception:
                print(label, 'RPC', name, sender.diagnostics(), receiver.diagnostics())
                raise
        print(label, 'RPC', len(matrix), 'passed', flush=True)


if __name__ == '__main__':
    go = Path(os.environ['XRAY_GO_BIN']).resolve()
    rust = Path(os.environ['XRAY_RS_BIN']).resolve()
    mt_box = Path(os.environ['XRAY_MT_BOX_BIN']).resolve()
    with tempfile.TemporaryDirectory(prefix='tls-pin-') as tmp:
        check_config(go, ['run', '-test', '-c'], Path(tmp))
        check_config(rust, ['test', '-c'], Path(tmp))
        check_config(mt_box, ['config', 'check', '-config'], Path(tmp))
        files = issue_certificates(Path(tmp))
        authority_checks(go, rust, files)
        freedom_rpc(go, rust, files)
        freedom_rpc(rust, go, files)
        for present in (True, False):
            run(rust, go, files, present)
            run(go, rust, files, present)
            run(mt_box, rust, files, present, mt=True)
