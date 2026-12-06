#!/usr/bin/env python3
"""Use the Netis archive normalizer for both the Builder and the kit CLI."""

import runpy
import sys
from pathlib import Path


root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
script = root / "engine" / "netis-nx31-buildkit" / "validate-backup.py"
normalizer = runpy.run_path(str(script))
sanitize = normalizer["sanitize"]
validate = normalizer["validate"]


if __name__ == "__main__":
    normalizer["main"]()
