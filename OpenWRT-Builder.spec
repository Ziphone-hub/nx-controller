# -*- mode: python ; coding: utf-8 -*-

import re
from datetime import datetime, timezone
from pathlib import Path
from runpy import run_path

root = Path(SPECPATH)
netis = Path('engine/netis-nx31-buildkit')
bpi = Path('engine/bpi-r4-pro-8x-buildkit')
wireless_defaults = Path('overlay/etc/config/wireless')
datas = []


def add_file(relative):
    source = root / relative
    if not source.is_file() or source.is_symlink():
        raise ValueError(f'Builder input is not a regular file: {relative}')
    datas.append((str(source), relative.parent.as_posix()))


def add_tree(relative):
    for source in sorted((root / relative).rglob('*')):
        if source.is_file():
            add_file(source.relative_to(root))


template = (root / netis / wireless_defaults).read_text(encoding='utf-8')
if (re.search(r"^[ \t]*(?:option|list)\s+['\"]?(?:key|sae_password|wpa_psk_file)\b", template, re.M)
        or template.count("option disabled '1'") != 2 or template.count("option ssid 'Netis'") != 2):
    raise ValueError('The Netis template must leave both radios off until a device password is generated')
add_file(Path('catalog/devices.json'))
for name in (
    'tools/build-filogic-release.sh', 'tools/build-filogic-packages.sh', 'tools/bundle-filogic-packages.py',
    'tools/filogic-release.py', 'tools/filogic-offline.py', 'tools/install-bpi-connect.sh',
    'tools/install-nx-connect.sh', 'tools/filogic-luci.py', 'tools/filogic-luci-apk.py',
    'tools/filogic-feed.py', 'tools/install-nx-connect-feed.sh', 'tools/make-nx-connect-installer.py',
    'tools/nx-connect-personal.sh.in', 'tools/nx-connect.cmd.in', 'docs/filogic-repository-ru.md',
    'docs/filogic-packages-ru.md', 'docs/filogic-luci-ru.md', 'docs/filogic-router-console-ru.md',
    'tools/prepare-router-command.py', 'tools/install-router.sh', 'app/bpi_delivery.py',
):
    add_file(Path(name))
add_tree(Path('tools/luci'))
add_file(Path('app/netis_wifi.py'))
# Firmware profiles are optional when distributing the standalone package builder.
wifi_input = Path('catalog/netis-wifi.psk')
if (root / wifi_input).exists():
    check_wifi = run_path(str(root / 'app/netis_wifi.py'))['read_wifi_psk']
    check_wifi(root)
    add_file(wifi_input)
verify_keys = run_path(str(root / 'tools/prepare-builder-inputs.py'))
for relative, expected in verify_keys['SIGNING_KEYS'].values():
    if (root / relative).exists():
        verify_keys['read_signing_key'](root / relative, expected)
        add_file(relative)

pairing_profile = Path('catalog/bpi-public-discovery.json')
if (root / pairing_profile).exists():
    validate_profile = run_path(str(root / netis / 'validate-enrollment-profile.py'))['validate_profile']
    validate_profile((root / pairing_profile).read_bytes(), datetime.now(timezone.utc), discovery=True)
    add_file(pairing_profile)
add_file(Path('engine/reset-and-restore.sh'))
add_file(netis / wireless_defaults)

# Only runtime sources are packaged. The board runners create their work and output folders.
for name in (
    'apply-kernel-config.py', 'apply-source-package-install.py', 'awg-feed.conf',
    'build-source-config.sh', 'build-source.sh', 'build.sh', 'check-config.sh',
    'check-firstboot.py', 'check-package-list.py', 'install-source-packages.sh',
    'menu.sh', 'netis-personal-uci.py', 'normalize-apk-filenames.py', 'organize-output.py', 'packages-default.txt',
    'packages.txt', 'patch-imagebuilder-dtb.sh', 'prepare-cronet-source.py',
    'prepare-official-kernel.sh', 'prepare-podkop-config.py', 'prepare-source-packages.py',
    'README.md', 'resolve-build-releases.py', 'run-cli-build.sh', 'run-gui-build.sh',
    'select-openwrt.py', 'SOURCES.md', 'stage-nx-agent-source.sh', 'stage-overlay.sh', 'update-awg.py',
    'update-podkop.py', 'validate-backup.py', 'validate-enrollment-profile.py', 'verify-awg-source.py',
    'verify-imagebuilder-packages.py', 'versions.conf',
    'patches/netis-nx31-ubootenv-layout.patch',
    'patches/800-crond-job-start-debug.patch',
    'overlay/etc/apk/repositories.d/customfeeds.list',
    'overlay/etc/hotplug.d/iface/99-netis-nx31-ipv4-only',
    'overlay/etc/hotplug.d/net/99-netis-nx31-ipv4-only',
    'overlay/etc/sysctl.d/99-netis-nx31-ipv4-only.conf',
    'overlay/etc/uci-defaults/99-netis-nx31-firstboot',
    'overlay/etc/uci-defaults/99-netis-nx31-wifi',
    'overlay/etc/uci-defaults/zz-netis-nx31-dnsmasq-reload',
    'overlay/etc/uci-defaults/zz-netis-nx31-luci-password-banner',
    'overlay/etc/uci-defaults/zz-netis-nx31-sing-box',
    'overlay/lib/upgrade/keep.d/netis-nx31-luci-tls',
    'overlay/usr/lib/openwrt-builder/dnsmasq-reload',
    'overlay/usr/lib/openwrt-builder/init-wifi',
    'overlay/usr/lib/openwrt-builder/restored-configs.sh',
    'overlay/usr/lib/openwrt-builder/sing-box-1.14.jq',
):
    add_file(netis / name)

for name in (
    'build-source.sh', 'check-repository-versions.sh', 'collect-artifacts.py',
    'compare-repository-versions.py', 'configure-addons.sh', 'INSTALLATION.md',
    'packages-default.txt', 'packages-vendor-optional.txt',
    'packages.txt', 'prepare-board.sh', 'prepare-device-defaults.py',
    'run-gui-build.sh', 'stage-pairing-profile.sh', 'stage-uboot-mmc-timeout.sh', 'uboot-mmc-timeout.patch',
    'stage-uboot-bpi-led-off.sh', 'uboot-bpi-r4-pro-8x-led-off.patch',
    'verify-source-packages.py', 'defaults/85-nx-lan-service-route', 'defaults/86-nx-bpi-wan-mac',
    'defaults/nx-bpi-led-off', 'defaults/999z-nx-bpi-led-defaults.patch',
    'defaults/999z-nx-bpi-vproc.patch',
    'defaults/nx-bpi-ipv4-only', 'defaults/99-nx-bpi-ipv4-only', 'defaults/99-nx-bpi-ipv4-only.conf',
    'defaults/fstab', 'defaults/10-nx-bpi-fstab', 'defaults/001-optional-extroot-fstab.patch',
    'defaults/12-nx-bpi-emmc-gpt',
):
    add_file(bpi / name)

for kit, packages in (
    (netis, ('nx-agent', 'luci-app-nx-agent', 'nx-wireguard-openwrt', 'nx-bpi-connect')),
    (bpi, ('nx-controller', 'luci-app-nx-controller', 'nx-backup')),
):
    for package in packages:
        source = kit / 'package' / package
        add_file(source / 'Makefile')
        for directory in ('files', 'htdocs', 'root', 'po'):
            add_tree(source / directory)

go_module = Path('nx-controller')
for name in ('go.mod', 'go.sum'):
    add_file(go_module / name)
for directory in ('cmd', 'internal'):
    for source in sorted((root / go_module / directory).rglob('*.go')):
        if not source.name.endswith('_test.go'):
            add_file(source.relative_to(root))
add_tree(go_module / 'internal/adminpanel/ui')

a = Analysis(
    ['app/main.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=['argparse', 'gzip', 'tarfile', 'tempfile'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='OpenWRT-Builder',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='OpenWRT-Builder',
)
