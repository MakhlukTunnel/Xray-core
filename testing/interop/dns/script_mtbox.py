"""Check the development client's handling of official DNS script settings."""
from pathlib import Path
import subprocess
import sys
from doq_mtbox import build

if __name__ == '__main__':
    runner = build(Path('/root/proyek/xray-rust'), Path(sys.argv[1]),
                   Path(__file__).with_suffix('.rs'), 'xray-config', ('xray_config',))
    subprocess.run([runner], check=True)
