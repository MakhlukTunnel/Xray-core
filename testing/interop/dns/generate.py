#!/usr/bin/env python3
"""Run real private Xray DNS functions through a Go overlay; never edit baseline."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--baseline", type=Path, default=Path("/root/Xray-core"))
parser.add_argument("--check", action="store_true", help="compare fixtures without rewriting them")
args = parser.parse_args()
base = args.baseline.resolve()
source = Path(__file__).resolve().parent / "testdata" / "generate_test.go"
fixture = source.parent / "xray_wire.json"
with tempfile.TemporaryDirectory(prefix="xray-dns-overlay-") as directory:
    workspace = Path(directory)
    config = source.parent / "config.json"
    wire = subprocess.check_output([
        "go", "run", "-mod=readonly", str(source.parent / "config.go"),
    ], cwd=base)
    if args.check:
        if config.read_bytes() != wire:
            raise SystemExit("DNS config differs from the current Go baseline")
    else:
        config.write_bytes(wire)
    print(f"Verified {len(json.loads(wire))} DNS builder cases")
    overlay = workspace / "overlay.json"
    output = workspace / "wire.json"
    overlay.write_text(json.dumps({"Replace": {str(base / "app/dns/xray_rust_fixture_test.go"): str(source)}}))
    env = os.environ.copy()
    env["XRAY_DNS_FIXTURE"] = str(output)
    merged = workspace / "merge.json"
    env["XRAY_DNS_MERGE_FIXTURE"] = str(merged)
    resolution = workspace / "resolution.json"
    env["XRAY_DNS_RESOLUTION_FIXTURE"] = str(resolution)
    subprocess.run([
        "go", "test", "-mod=readonly", "-overlay", str(overlay), "./app/dns", "-run",
        "^(TestXrayRustResolutionFixtures|TestXrayRustCacheFlow|TestXrayRustDNSMergeFixtures|TestXrayRustDNSFixtures|TestXrayRustUDPFlow|Test_parseResponse|Test_buildReqMsgs|Test_genEDNS0Options)$",
        "-count=1", "-timeout=60s",
    ], cwd=base, env=env, check=True)
    if args.check:
        if output.read_bytes() != fixture.read_bytes():
            raise SystemExit("DNS fixture differs from the current Go baseline")
    else:
        fixture.write_bytes(output.read_bytes())
    merge_fixture = source.parent / "xray_merge.json"
    if args.check:
        if merged.read_bytes() != merge_fixture.read_bytes():
            raise SystemExit("DNS merge fixture differs from the current Go baseline")
    else:
        merge_fixture.write_bytes(merged.read_bytes())
    print(f"Verified {len(json.loads(merged.read_text()))} merge cases")
    resolution_fixture = source.parent / "xray_resolution.json"
    if args.check:
        if resolution.read_bytes() != resolution_fixture.read_bytes():
            raise SystemExit("DNS resolution fixture differs from the current Go baseline")
    else:
        resolution_fixture.write_bytes(resolution.read_bytes())
    print("Verified resolution cases: " + str({key: len(value) for key, value in json.loads(resolution.read_text()).items()}))
    data = json.loads(output.read_text())
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=base, text=True).strip()
    print(f"Verified {len(data['responses'])} response and {len(data['queries'])} query cases against {commit}")
