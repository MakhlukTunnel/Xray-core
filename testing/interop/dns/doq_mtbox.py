"""Run MT-Box's DoQ exchange against the same independent quic-go peer."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile

from doq import certificates, event, question, reply, request, send


def build(source, target, driver=Path(__file__).with_suffix(".rs"),
          package="xray-transport", externs=("tokio", "rustls", "xray_transport")):
    # Use the workspace's own lockfile, toolchain and vendored patches.
    output = subprocess.check_output(['cargo', 'build', '--locked', '--offline', '-p', package,
                                      '--message-format=json', '--target-dir', target], cwd=source,
                                     env=dict(os.environ, CARGO_PROFILE_DEV_DEBUG='0'))
    libraries = {}
    dirs = set()
    for line in output.splitlines():
        artifact = json.loads(line)
        if artifact['reason'] == 'compiler-artifact':
            for path in map(Path, artifact['filenames']):
                if path.suffix in ('.rlib', '.so'):
                    dirs.add(path.parent)
                if path.suffix == '.rlib':
                    libraries[artifact['target']['name']] = path
    runner = target/driver.stem.replace('_', '-')
    cmd = ['rustc', '--edition=2021', driver.resolve(), '-o', runner]
    for directory in sorted(dirs):
        cmd.extend(['-L', f'dependency={directory}'])
    for name in externs:
        cmd.extend(['--extern', f'{name}={libraries[name]}'])
    subprocess.run(cmd, cwd=source, check=True)
    return runner


def exercise(runner, peer_path, directory):
    certificates(directory)
    root = directory/'root.der'
    root.write_bytes(ssl.PEM_cert_to_DER_cert((directory/'roots/loopback.pem').read_text()))
    with ExitStack() as stack:
        def start(*args):
            child = stack.enter_context(subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0))
            stack.callback(child.kill)
            return child
        peer = start(peer_path, directory/'valid', directory/'server.key', 'doq', 'normal', '127.0.0.1:0')
        ready, addr = peer.stdout.readline().decode().split()
        assert ready == 'ready'
        client = start(runner, addr, root)
        for index, family in enumerate((1, 28, 1, 28, 1, 28, 1)):
            if index == 4:
                client.stdin.write(b'change\n')
            query = struct.pack('!6H', 0, 256, 1, 0, 0, 0) + question(family)
            client.stdin.write(query.hex().encode() + b'\n')
            connection = 1 if index < 4 else 2
            if index in (0, 4):
                event(peer, f'hello {connection} doq localhost')
                event(peer, f'connected {connection} doq')
            request(peer, (index % 4)*4, family, connection=connection)
            frame, _ = reply(family)
            if index == 6:
                send(peer, 'reply', frame + b'extra')
                event(client, 'error Other')
            else:
                send(peer, 'reply', frame)
                event(client, 'answer ' + frame[2:].hex())
    print('MT-Box passed six A/AAAA exchanges, connection reuse, network change and trailing data rejection')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='output of doq_build.py')
    parser.add_argument('--source', type=Path, default=Path('/root/proyek/xray-rust'))
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    target = args.target.resolve()
    assert not target.is_relative_to(args.source.resolve())
    runner = build(args.source.resolve(), target)
    with tempfile.TemporaryDirectory(prefix='xray-doq-mtbox-') as tmp:
        exercise(runner, args.directory/'doq-peer', Path(tmp))
