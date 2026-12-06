#!/usr/bin/env python3
"""Use the verified release's kernel config in the tagged OpenWrt tree."""

from pathlib import Path
import sys


path = Path(sys.argv[1])
original = "\t$(call Kernel/SetNoInitramfs)\n"
override = (
    '\t$(if $(OPENWRT_BUILDER_KERNEL_CONFIG),'
    'cp "$(OPENWRT_BUILDER_KERNEL_CONFIG)" "$(LINUX_DIR)/.config.set")\n'
)
contents = path.read_text(encoding="utf-8")
if contents.count(override + original) != 1:
    if contents.count(original) != 1 or override in contents:
        sys.exit(f"ERROR: unexpected OpenWrt kernel configuration recipe: {path}")
    path.write_text(contents.replace(original, override + original), encoding="utf-8")
