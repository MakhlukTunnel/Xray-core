#!/usr/bin/env python3
"""Compare HTTP/2 DNS retries and real-time connection lifetimes on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import struct
import tempfile
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import PingReceived, RequestReceived
from h2.errors import ErrorCodes
from h2c import check_post, read_post, running
from ip_filters import question, response, send_query


@contextmanager
def accept(upstream):
    with upstream.accept()[0] as conn:
        conn.settimeout(4)
        h2 = H2Connection(config=H2Configuration(client_side=False, header_encoding='ascii'))
        h2.initiate_connection()
        conn.sendall(h2.data_to_send())
        yield conn, h2


def answer(conn, h2, client, sid):
    ip = '192.0.2.155'
    reply = struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0) + question(1)
    reply += struct.pack('!HHHIH', 0xc00c, 1, 1, 37, 4) + socket.inet_aton(ip)
    h2.send_headers(sid, [(':status', '200'), ('content-type', 'application/dns-message')])
    h2.send_data(sid, reply, end_stream=True)
    conn.sendall(h2.data_to_send())
    assert response(client) == [(ip, 37)]


def timer(binary, acknowledge):
    with tempfile.TemporaryDirectory() as tmp, running(
            binary, Path(tmp)/'config.json', 'h2c+local', None, '/dns') as (_, client, upstream, authority):
        send_query(client)
        with accept(upstream) as (conn, h2):
            check_post(*read_post(conn, h2, 1), authority, '/dns', 1, None)
            answer(conn, h2, client, 1)
            start = time.monotonic()
            pings = []
            conn.settimeout(52)
            while True:
                data = conn.recv(65536)
                elapsed = time.monotonic() - start
                if not data:
                    break
                assert elapsed < 307, elapsed
                for event in h2.receive_data(data):
                    assert not isinstance(event, RequestReceived), event
                    if isinstance(event, PingReceived):
                        pings.append(elapsed)
                        assert abs(elapsed - 45*len(pings)) < 4, pings
                        if acknowledge:
                            conn.sendall(h2.data_to_send())
            assert len(pings) == (6 if acknowledge else 1), pings
            expected = 300 if acknowledge else 60
            assert abs(elapsed - expected) < 4, elapsed
            print(binary.name, 'ACK' if acknowledge else 'silent', 'ping', [round(t, 2) for t in pings],
                  'EOF', round(elapsed, 2), flush=True)


def timers(binary):
    with ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(timer, binary, ack) for ack in (True, False)]
        for job in jobs:
            job.result()


def retries(binary, scheme, case):
    with tempfile.TemporaryDirectory() as tmp, running(
            binary, Path(tmp)/'config.json', scheme, None, '/dns') as (_, client, upstream, authority):
        send_query(client)
        with accept(upstream) as (conn, h2):
            sid = 1
            if case == 'later_error':
                read_post(conn, h2, sid)
                answer(conn, h2, client, sid)
                send_query(client)
                sid += 2
            headers, body = read_post(conn, h2, sid)
            check_post(headers, body, authority, '/dns', 1, None)
            if case in ('refused', 'twice'):
                for n in range(2 if case == 'twice' else 1):
                    h2.reset_stream(sid, error_code=ErrorCodes.REFUSED_STREAM)
                    start = time.monotonic()
                    conn.sendall(h2.data_to_send())
                    sid += 2
                    assert read_post(conn, h2, sid) == (headers, body)
                    delay = time.monotonic() - start
                    assert n - .05 <= delay < n + .85, (case, n, delay)
                answer(conn, h2, client, sid)
                return
            if case == 'cancel':
                h2.reset_stream(sid, error_code=ErrorCodes.CANCEL)
            elif case == 'body':
                h2.send_headers(sid, [(':status', '200')])
                h2.send_data(sid, b'partial')
                conn.sendall(h2.data_to_send())
                time.sleep(.08)
                h2.reset_stream(sid, error_code=ErrorCodes.REFUSED_STREAM)
            else:
                code = ErrorCodes.INTERNAL_ERROR if 'error' in case else ErrorCodes.NO_ERROR
                h2.close_connection(error_code=code, last_stream_id=sid if case == 'processed' else sid-1)
            conn.sendall(h2.data_to_send())
            if case in ('goaway', 'later_error'):
                with accept(upstream) as (new, next_h2):
                    assert read_post(new, next_h2, 1) == (headers, body)
                    answer(new, next_h2, client, 1)
            elif case in ('body', 'cancel'):
                # A later query must use stream 3. An illicit retry would occupy it.
                assert not select.select([client, upstream], [], [], .2)[0]
                send_query(client, 28)
                check_post(*read_post(conn, h2, 3), authority, '/dns', 28, None)
            else:
                conn.shutdown(socket.SHUT_WR)
                assert not select.select([client, upstream], [], [], .5)[0], case


def deadline(binary, scheme):
    with tempfile.TemporaryDirectory() as tmp, running(
            binary, Path(tmp)/'config.json', scheme, None, '/dns', 450) as (_, client, upstream, authority):
        send_query(client)
        with accept(upstream) as (conn, h2):
            for sid in (1, 3):
                check_post(*read_post(conn, h2, sid), authority, '/dns', 1, None)
                h2.reset_stream(sid, error_code=ErrorCodes.REFUSED_STREAM)
                conn.sendall(h2.data_to_send())
            # The second retry would arrive after one second. Check the next
            # stream's question to detect work continuing after timeoutMs.
            time.sleep(1.25)
            send_query(client, 28)
            check_post(*read_post(conn, h2, 5), authority, '/dns', 28, None)


def matrix(binary):
    cases = ['goaway', 'refused', 'twice', 'first_error', 'later_error', 'processed', 'body', 'cancel']
    for scheme in ('h2c+local', 'h2c'):
        deadline(binary, scheme)
        for case in cases:
            try:
                retries(binary, scheme, case)
            except Exception:
                print(binary, scheme, case, flush=True)
                raise
    print(binary.name, 'passed', (len(cases)+1)*2, 'retry cases', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    parser.add_argument('--timers', action='store_true', help='also run the five-minute idle checks')
    args = parser.parse_args()
    with ThreadPoolExecutor(4) as executor:
        checks = [matrix, timers] if args.timers else [matrix]
        tasks = [executor.submit(check, binary.resolve()) for binary in (args.go, args.rust) for check in checks]
        for task in tasks:
            task.result()
