"""Check H2C routing through freedom RAW TLS with session-specific names and ALPN."""
import argparse
import hashlib
from pathlib import Path
import select
import ssl
import tempfile

from h2.config import H2Configuration
from h2.connection import H2Connection
from doh_tls import certificates
from h2c import check_post, read_post, running
from h2c_lifecycle import answer
from ip_filters import send_query


def scenario(binary, directory, mode, host, options, expected):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(directory/'wrong-name', directory/'server.key')
    ctx.set_alpn_protocols(['http/1.1'] if expected == 'alpn' else ['h2'])
    names = []
    ctx.set_servername_callback(lambda sock, name, context: names.append(name))
    settings = {'serverName': 'fromMitm', 'alpn': ['fromMitm'], 'disableSystemRoot': True,
                'certificates': [{'usage': 'verify', 'certificateFile': str(directory/'roots'/'loopback.pem')}],
                **options}
    stream = {'network': 'raw', 'security': 'tls', 'tlsSettings': settings}
    with running(binary, directory/'config.json', 'h2c', None, '/dns-query', host=host,
                 direct_stream=stream) as (_, client, upstream, authority):
        send_query(client)
        attempts = 1 if expected == 'success' else 5
        for _ in range(attempts):
            with upstream.accept()[0] as raw:
                raw.settimeout(4)
                try:
                    conn = ctx.wrap_socket(raw, server_side=True)
                except ssl.SSLError as error:
                    assert expected == 'cert' and 'ALERT' in error.reason, (mode, error)
                    continue
                with conn:
                    assert expected != 'cert', mode
                    if expected == 'alpn':
                        assert conn.selected_alpn_protocol() == 'http/1.1'
                        assert conn.recv(1) == b'', 'client sent H2C over rejected ALPN'
                        continue
                    assert conn.selected_alpn_protocol() == 'h2'
                    h2 = H2Connection(config=H2Configuration(client_side=False, header_encoding='ascii'))
                    h2.initiate_connection()
                    conn.sendall(h2.data_to_send())
                    for sid in (1, 3):
                        if sid == 3:
                            send_query(client)
                        check_post(*read_post(conn, h2, sid), authority, '/dns-query', 1, None)
                        answer(conn, h2, client, sid)
        if expected != 'success':
            assert not select.select([client, upstream], [], [], .55)[0], mode
        sni = host if settings['serverName'].lower() == 'frommitm' else settings['serverName']
        assert names == [sni] * attempts, (mode, names)
    print(binary.name, mode, attempts, expected, flush=True)


def run(binary, directory):
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((directory/'wrong-name').read_text())).hexdigest()
    names = {'verifyPeerCertByName': 'fromMitm'}
    scenario(binary, directory, 'exact', 'other.invalid', {}, 'success')
    scenario(binary, directory, 'suffix', 'one.two.other.invalid', names, 'success')
    scenario(binary, directory, 'fixed-sni', 'sub.other.invalid', {**names, 'serverName': 'fixed.invalid'}, 'success')
    scenario(binary, directory, 'fallback', 'unrelated.invalid', {'verifyPeerCertByName': 'other.invalid,fromMitm'}, 'success')
    scenario(binary, directory, 'pin', 'unrelated.invalid', {**names, 'pinnedPeerCertSha256': pin}, 'success')
    scenario(binary, directory, 'wrong-host', 'unrelated.invalid', names, 'cert')
    scenario(binary, directory, 'wrong-alpn', 'other.invalid', names, 'alpn')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='h2c-freedom-tls-') as tmp:
        certificates(Path(tmp))
        for executable in (args.go, args.rust):
            run(executable.resolve(), Path(tmp))
