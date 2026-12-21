"""Regenerate wire fixtures from an independent Xray-core checkout.

Usage: python3 regenerate.py /path/to/Xray-core
Requires protoc on PATH; normal Rust test runs use the checked-in fixtures.
"""

import json
from pathlib import Path
import subprocess
import sys

baseline = Path(sys.argv[1]).resolve()
fixture_path = Path(__file__).with_name("xray_wire.json")
fixtures = json.loads(fixture_path.read_text())
for name, fixture in fixtures.items():
    result = subprocess.run(
        [
            "protoc",
            f"-I{baseline}",
            f"--encode=xray.app.proxyman.command.{name}",
            "app/proxyman/command/command.proto",
        ],
        input=fixture["text"].encode(),
        capture_output=True,
        check=True,
    )
    fixture["hex"] = result.stdout.hex()
fixture_path.write_text(json.dumps(fixtures, indent=2) + "\n")
