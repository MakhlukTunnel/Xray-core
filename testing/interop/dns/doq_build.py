"""Build local DoQ test executables outside both source trees, changing only trust selection."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess


def substitute(source, output, old, new):
    text = source.read_text()
    assert text.count(old) == 1, (source, old)
    output.write_text(text.replace(old, new))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--baseline', type=Path, default=Path('/root/Xray-core'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    base = args.baseline.resolve()
    out = args.directory.resolve()
    assert not out.is_relative_to(root) and not out.is_relative_to(base)
    out.mkdir(parents=True, exist_ok=False)
    source = base/'app/dns/nameserver_quic.go'
    substitute(source, out/source.name, 'tlsConfig := tls.Config{}', 'tlsConfig := tls.Config{UseSystemCa: true}')
    overlay = out/'overlay.json'
    overlay.write_text(json.dumps({'Replace': {str(source): str(out/source.name)}}))
    subprocess.run(['go', 'build', '-mod=readonly', '-overlay', overlay, '-o', out/'go-local-ca', './main'],
                   check=True, cwd=base)
    subprocess.run(['go', 'build', '-mod=readonly', '-o', out/'doq-peer', Path(__file__).with_name('doq_peer.go').resolve()],
                   check=True, cwd=base)
    copy = out/'src'
    copy.mkdir()
    for name in ('Cargo.toml', 'Cargo.lock', 'build.rs', 'README.md'):
        shutil.copy2(root/name, copy/name)
    for name in ('src', 'main', 'app', 'common', 'core', 'features', 'infra', 'proxy', 'transport', 'vendor'):
        shutil.copytree(root/name, copy/name, ignore=shutil.ignore_patterns('target', '.git'))
    path = Path('app/dns/nameserver_quic.rs')
    substitute(root/path, copy/path, 'TrustRoots::Bundled.store()', 'TrustRoots::Dns.store()')
    # A separate artifact directory prevents Cargo from replacing the production xray.
    target = out/'target'
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--bin', 'xray', '--target-dir', target],
                   cwd=copy, check=True, env=dict(os.environ, CARGO_PROFILE_DEV_DEBUG='0'))
    shutil.copy2(target/'debug/xray', out/'rust-local-ca')
