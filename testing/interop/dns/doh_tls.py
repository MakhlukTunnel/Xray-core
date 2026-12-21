#!/usr/bin/env python3
"""Run trusted and rejected TLS handshakes against both DNS clients on loopback."""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
from itertools import product
import os
from pathlib import Path
import select
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from h2.config import H2Configuration
from h2.connection import H2Connection

from h2c import check_post, read_post, running
from h2c_lifecycle import answer
from ip_filters import HOST, send_query


def certificates(directory):
    now = datetime.now(timezone.utc)
    pem = serialization.Encoding.PEM
    ca = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Loopback DNS CA')])
    base = x509.CertificateBuilder().issuer_name(name).not_valid_before(now - timedelta(days=1))
    root = (base.subject_name(name).public_key(ca.public_key()).serial_number(1)
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(ca, hashes.SHA256()))
    roots = directory/'roots'
    roots.mkdir()
    (roots/'loopback.pem').write_bytes(root.public_bytes(pem))
    (directory/'empty').mkdir()
    (directory/'empty.pem').write_bytes(b'')
    key = ec.generate_private_key(ec.SECP256R1())
    (directory/'server.key').write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    for i, variant in enumerate(('valid', 'wrong-name', 'expired', 'wrong-usage'), 2):
        alt = [x509.DNSName('other.invalid')] if variant == 'wrong-name' else [
            x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address(HOST)), x509.IPAddress(ipaddress.ip_address('::1'))]
        usage = x509.ExtendedKeyUsageOID.CLIENT_AUTH if variant == 'wrong-usage' else x509.ExtendedKeyUsageOID.SERVER_AUTH
        leaf = (base.subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'localhost')]))
                .public_key(key.public_key()).serial_number(i)
                .not_valid_after(now + timedelta(hours=-1 if variant == 'expired' else 3))
                .add_extension(x509.SubjectAlternativeName(alt), critical=False)
                .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                .sign(ca, hashes.SHA256()))
        (directory/variant).write_bytes(leaf.public_bytes(pem))


def scenario(binary, directory, scheme, host, variant, trust, version):
    trusted = variant == 'valid' and trust != 'unknown'
    roots = directory/'roots'
    env = dict(os.environ, SSL_CERT_FILE=str(roots/'loopback.pem' if trust == 'file' else directory/'empty.pem'),
               SSL_CERT_DIR=str(directory/'empty'))
    if trust == 'dirs':
        env['SSL_CERT_DIR'] += os.pathsep + str(roots)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(directory/variant, directory/'server.key')
    ctx.set_alpn_protocols(['h2'])
    names = []
    ctx.set_servername_callback(lambda sock, name, context: names.append(name))
    with running(binary, directory/'config.json', scheme, None, '/dns-query', host=host, env=env) as (
            _, client, upstream, authority):
        send_query(client)
        with upstream.accept()[0] as raw:
            raw.settimeout(4)
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
            except ssl.SSLError as error:
                assert not trusted and 'ALERT' in error.reason, error
                reason = error.reason
                assert not select.select([client, upstream], [], [], .12)[0]
            else:
                with conn:
                    assert trusted, (binary, scheme, host, variant, trust, 'unexpected TLS acceptance')
                    assert conn.selected_alpn_protocol() == 'h2'
                    h2 = H2Connection(config=H2Configuration(client_side=False, header_encoding='ascii'))
                    h2.initiate_connection()
                    conn.sendall(h2.data_to_send())
                    for sid in (1, 3):
                        if sid == 3:
                            send_query(client)
                        check_post(*read_post(conn, h2, sid), authority, '/dns-query', 1, None)
                        answer(conn, h2, client, sid)
            assert names == [None if host == HOST else host], names
            return None if trusted else reason


def run(binary, directory):
    versions = (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    cases = [('valid', 'file'), ('valid', 'dirs'), ('valid', 'unknown'),
             ('wrong-name', 'file'), ('expired', 'file'), ('wrong-usage', 'file')]
    alerts = {}
    matrix = product(('https+local', 'https'), (HOST, 'localhost'), cases, versions)
    for scheme, host, (variant, trust), version in matrix:
        reason = scenario(binary, directory, scheme, host, variant, trust, version)
        if reason:
            alerts.setdefault(variant if variant != 'valid' else trust, set()).add(reason)
    print(binary.name, 'passed 16 verified sessions and 32 certificate rejections', alerts, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='doh-tls-') as tmp:
        certificates(Path(tmp))
        for executable in (args.go, args.rust):
            run(executable.resolve(), Path(tmp))
