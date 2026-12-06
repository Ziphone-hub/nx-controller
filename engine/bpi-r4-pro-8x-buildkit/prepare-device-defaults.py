#!/usr/bin/env python3
"""Stage and remove the OpenWrt defaults owned by this build."""

import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("vendor", type=Path)
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    defaults = "etc/uci-defaults"
    vendor_default = args.vendor / "feeds/bpirouter/net/bpirouter-base/files" / defaults / "99-bpirouter-defaults"
    original = vendor_default.read_text(encoding="utf-8")
    network = (
        "# ── Network ──\n"
        "uci set network.lan.ipaddr='192.168.100.1'\n"
        "uci set network.lan.netmask='255.255.255.0'\n"
        "uci commit network\n\n"
    )
    if original.count(network) != 1:
        parser.error("Unexpected Banana Pi LAN defaults in the pinned source.")

    overlay = args.source.resolve() / "files"
    # The board config generates a LAN address only on a fresh config.
    # LuCI and UCI own mwan3. Start with the vendor's fwmark mask and preserve user rules.
    files = {
        overlay / defaults / vendor_default.name: (original.replace(network, ""), 0o755),
        overlay / defaults / "11-bpirouter-mwan3-canonical": ("#!/bin/sh\nexit 0\n", 0o755),
        overlay / "etc/config/mwan3": ("config globals 'globals'\n\toption mmx_mask '0x3F00'\n", 0o644),
    }
    for path, (content, _) in files.items():
        if path.resolve() != path or (path.exists() and
                (not path.is_file() or path.read_bytes() != content.encode("utf-8"))):
            parser.error(f"Refusing to overwrite an unrelated overlay file: {path}")
    for path, (content, mode) in files.items():
        if args.cleanup:
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            path.chmod(mode)


if __name__ == "__main__":
    main()
