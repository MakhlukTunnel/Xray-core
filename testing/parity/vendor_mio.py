#!/usr/bin/env python3
"""Reconstruct vendored mio exactly from its pinned archive and local patch."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tarfile
import tempfile

CHECKSUM = "20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a"
ROOT = Path(__file__).resolve().parents[2]
METADATA = {"XRAY-PATCH.diff", "XRAY-PATCH.md"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="cached mio-1.2.5.crate")
    args = parser.parse_args()
    if args.archive is None:
        candidates = list((Path.home() / ".cargo/registry/cache").glob("*/mio-1.2.5.crate"))
        if len(candidates) != 1:
            parser.error("specify --archive pointing to the checksum-pinned mio-1.2.5.crate")
        args.archive = candidates[0]
    if hashlib.sha256(args.archive.read_bytes()).hexdigest() != CHECKSUM:
        raise SystemExit("mio archive SHA256 mismatch")
    vendor = ROOT / "vendor/mio"
    with tempfile.TemporaryDirectory(prefix="xray-vendor-mio-") as temporary:
        with tarfile.open(args.archive) as archive:
            archive.extractall(temporary, filter="data")
        source = Path(temporary) / "mio-1.2.5"
        with (vendor / "XRAY-PATCH.diff").open("rb") as patch:
            result = subprocess.run(
                ["patch", "--batch", "--fuzz=0", "-p1", "-d", str(source)],
                stdin=patch, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
        if result.returncode:
            raise SystemExit(result.stdout.decode())
        def manifest(directory):
            return {p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in directory.rglob("*") if p.is_file() and p.name not in METADATA}
        original, actual = manifest(source), manifest(vendor)
        differences = sorted(name for name in original.keys() | actual.keys()
                             if original.get(name) != actual.get(name))
        if differences:
            raise SystemExit("vendored mio differs from reconstruction: " + ", ".join(differences))
        print(f"mio 1.2.5: archive SHA256 verified; patch applies with zero fuzz; {len(actual)} files match exactly")


if __name__ == "__main__":
    main()
