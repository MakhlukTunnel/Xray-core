#!/usr/bin/env python3
"""Exercise the primary Go StatsService with the same peer used by the Rust test."""
import argparse
import json
import selectors
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--peer', required=True)
    args = parser.parse_args()
    server = subprocess.Popen([args.peer, '-mode=server'], stdout=subprocess.PIPE, text=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(server.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=10):
                raise TimeoutError('Go StatsService did not publish a listen address')
            address = json.loads(server.stdout.readline())['api']
        subprocess.run([args.peer, '-api=' + address], timeout=30, check=True)
    finally:
        server.terminate()
        try:
            server.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.communicate()


if __name__ == '__main__':
    main()
