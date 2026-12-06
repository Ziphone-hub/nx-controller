#!/usr/bin/env python3
"""Install or restore the signed-package hook in a tagged OpenWrt build tree."""

import argparse
from pathlib import Path
import re
import subprocess


def with_package_hook(text: str) -> str:
    first = '\t$(call apk,$(TARGET_DIR)) add --no-cache --initdb --no-scripts --arch $(ARCH_PACKAGES) \\\n'
    last = '\n\n\trm -rf $(TARGET_DIR)/run'
    if text.count(first) != 1:
        raise ValueError('Could not identify the release APK install recipe')
    start = text.index(first)
    end = text.index(last, start)
    original = text[start:end]
    version_location = re.search(r'"kernel=\$\(shell cat \$\((STAGING_DIR|TMP_DIR)\)/kernel\.version\)"$', original)
    if version_location is None:
        raise ValueError('Could not identify the release kernel version file')
    versions = f'$({version_location.group(1)})'
    if f'"libc=$(shell cat {versions}/libc.version)"' not in original:
        raise ValueError('Could not identify the release libc version file')

    hook = (
        'ifneq ($(OPENWRT_BUILDER_SOURCE_INSTALL),)\n'
        '\tIPKG_INSTROOT=$(TARGET_DIR) $(FAKEROOT) bash "$$OPENWRT_BUILDER_SOURCE_INSTALL" \\\n'
        '\t\t"$(STAGING_DIR_HOST)/bin/apk" "$(TARGET_DIR)" "$(TOPDIR)" \\\n'
        '\t\t"$(PACKAGE_DIR_ALL)" "$(ARCH_PACKAGES)" "$(TMP_DIR)/apk_install_list" \\\n'
        f'\t\t"{versions}/libc.version" "{versions}/kernel.version"\n'
        'else\n'
    )
    return text[:start] + hook + original + '\nendif' + text[end:]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--restore', action='store_true')
    args = parser.parse_args()

    try:
        path = args.source / 'package/Makefile'
        original = subprocess.check_output(
            ['git', '-C', str(args.source), 'show', 'HEAD:package/Makefile']
        )
        patched = with_package_hook(original.decode('utf-8')).encode('utf-8')
        current = path.read_bytes()
        if current not in (original, patched):
            raise ValueError('Unexpected local changes in the source package recipe')
        desired = original if args.restore else patched
        if current != desired:
            path.write_bytes(desired)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'ERROR: {error}\n')


if __name__ == '__main__':
    main()
