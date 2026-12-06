#!/usr/bin/env python3
"""Check current package releases using the same resolver as the build."""

from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent


def main():
    config = (ROOT / "versions.conf").read_text(encoding="utf-8")
    match = re.search(r"^OPENWRT_VERSION=('?)(25\.12\.[0-9]+)\1\s*$", config, re.MULTILINE)
    if not match:
        sys.exit("В versions.conf не выбрана версия OpenWrt 25.12.x.")
    return subprocess.run(
        [
            sys.executable, str(ROOT / "resolve-build-releases.py"),
            "--mode", "imagebuilder", "--version", match[2],
            "--packages", str(ROOT / "packages.txt"),
        ],
        stdout=subprocess.DEVNULL,
    ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
