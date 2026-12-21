"""Run the MT-Box system resolver and compare candidates with official localdns."""
import argparse
import json
from pathlib import Path
import subprocess

from doq_mtbox import build


def compare(peer, runner):
    expected = {}
    for row in subprocess.check_output([peer], text=True, timeout=20).splitlines():
        mode, host, mask, ips, ttl, error = json.loads(row)
        if mode == 0 and mask in (1, 2, 3):
            assert (ttl, error) == ((300, '<nil>') if ips else (0, 'features/dns: empty response'))
            expected[host, mask] = ips
    assert len(expected) == 15
    for row in subprocess.check_output([runner], text=True, timeout=20).splitlines():
        host, mask, answers = row.split(' ')
        actual = answers.split(',') if answers else []
        ips = expected.pop((host, int(mask)))
        assert sorted(ips) == sorted(actual), (host, mask, ips, actual)
        if ips != actual:
            print(f'Order differs for {host} mask {mask}. Go {ips}, MT-Box {actual}')
    assert not expected, expected
    print('15 address sets matched. MT-Box reports no TTL, Go returns 300 on success.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--source', type=Path, default=Path('/root/proyek/xray-rust'))
    args = parser.parse_args()
    target = args.target.resolve()
    assert not target.is_relative_to(args.source.resolve())
    compare(args.peer.resolve(), build(args.source.resolve(), target, Path(__file__).with_suffix('.rs')))
