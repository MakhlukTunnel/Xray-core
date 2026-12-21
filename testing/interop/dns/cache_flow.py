#!/usr/bin/env python3
"""Compare fresh, expired and stale DNS answers over real H2C connections."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import select
import socket
import struct
import tempfile
import time

from h2c import check_post, read_post, running
from h2c_lifecycle import accept
from ip_filters import question, response, send_query


def reply(conn, h2, sid, ip, ttl):
    payload = struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0) + question(1)
    payload += struct.pack('!HHHIH', 0xc00c, 1, 1, ttl, 4) + socket.inet_aton(ip)
    h2.send_headers(sid, [(':status', '200'), ('content-type', 'application/dns-message')])
    h2.send_data(sid, payload, end_stream=True)
    conn.sendall(h2.data_to_send())


def scenario(binary, scheme, stale, extra):
    cache = {'serveStale': stale, 'serveExpiredTTL': extra}
    old, new = '192.0.2.101', '192.0.2.102'
    with tempfile.TemporaryDirectory() as tmp, running(
            binary, Path(tmp)/'config.json', scheme, None, '/dns', 750, cache=cache
    ) as (_, client, upstream, authority):
        send_query(client)
        with accept(upstream) as (conn, h2):
            check_post(*read_post(conn, h2, 1), authority, '/dns', 1, None)
            reply(conn, h2, 1, old, 1)
            assert response(client) == [(old, 1)]
            send_query(client)
            assert response(client) == [(old, 1)]
            time.sleep(2.15)
            send_query(client)
            check_post(*read_post(conn, h2, 3), authority, '/dns', 1, None)
            if stale and extra != 1:
                # Repeated hits while the peer withholds the refresh must all
                # return immediately. The detached refresh outlives timeoutMs.
                for i in range(3):
                    if i:
                        send_query(client)
                    assert response(client) == [(old, 1)]
                time.sleep(.95)
            else:
                assert not select.select([client], [], [], .12)[0]
            reply(conn, h2, 3, new, 37)
            if stale and extra != 1:
                time.sleep(.1)
                send_query(client)
            assert response(client) == [(new, 37)]
            # The next cache miss must be AAAA on stream 5, with no duplicate A.
            send_query(client, 28)
            check_post(*read_post(conn, h2, 5), authority, '/dns', 28, None)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    args = parser.parse_args()
    with ThreadPoolExecutor(4) as pool:
        jobs = [(binary, scheme, stale, extra, pool.submit(scenario, binary.resolve(), scheme, stale, extra))
                for binary in (args.go, args.rust) for scheme in ('h2c+local', 'h2c')
                for stale, extra in [(False, 0), (True, 0), (True, 1), (True, 30)]]
        for binary, scheme, stale, extra, job in jobs:
            try:
                job.result()
            except Exception:
                print(binary, scheme, stale, extra, flush=True)
                raise
            print(binary.name, scheme, 'serveStale', stale, 'serveExpiredTTL', extra, 'passed', flush=True)
