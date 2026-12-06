#!/usr/bin/env python3
"""Verify that the source build matches the current AmneziaWG release module."""

import argparse
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request


def verify(apk_tool, version, asset, digest, manifest):
    expected_asset = f"kmod-amneziawg_v{version}_aarch64_cortex-a53_mediatek_filogic.apk"
    if not re.fullmatch(r"25\.12\.[0-9]+", version) or asset != expected_asset:
        raise ValueError(f"unexpected AmneziaWG release asset {asset!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"invalid published digest for {asset}")
    request = urllib.request.Request(
        f"https://github.com/2Grey/awg-openwrt/releases/download/v{version}/{asset}",
        headers={"User-Agent": "OpenWrt-Builder-Netis-NX31"},
    )
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read()
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"{asset} failed the GitHub release SHA-256 check")

    read_metadata = import_module("normalize-apk-filenames").metadata_from_adb
    with tempfile.TemporaryDirectory(prefix="nx31-awg-check-") as directory:
        path = Path(directory) / asset
        path.write_bytes(data)
        published = read_metadata(apk_tool, path)
    if published["name"] != "kmod-amneziawg" or published["arch"] != "aarch64_cortex-a53":
        raise ValueError(f"unexpected AmneziaWG package name or architecture in {asset}")

    prefix = "kmod-amneziawg - "
    installed = [
        line.removeprefix(prefix) for line in manifest.read_text(encoding="utf-8").splitlines()
        if line.startswith(prefix)
    ]
    if installed != [published["version"]]:
        actual = ", ".join(installed) or "missing"
        raise ValueError(
            f"AmneziaWG source build produced {actual}, while the released APK for "
            f"OpenWrt {version} contains {published['version']}"
        )
    print(f"Verified AmneziaWG module version against the SHA-256-checked release APK: {installed[0]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk-tool", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--asset", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    try:
        verify(args.apk_tool, args.version, args.asset, args.sha256, args.manifest)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ERROR: could not verify the AmneziaWG source package: {error}\n")


if __name__ == "__main__":
    main()
