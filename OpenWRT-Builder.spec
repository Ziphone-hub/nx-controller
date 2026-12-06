# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

root = Path(SPECPATH)
netis = Path('engine/netis-nx31-buildkit')
bpi = Path('engine/bpi-r4-pro-8x-buildkit')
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


add_file(Path('catalog/devices.json'))

# Only runtime sources are packaged. The board runners create their work and output folders.
for name in (
    'apply-kernel-config.py', 'apply-source-package-install.py', 'awg-feed.conf',
    'build-source-config.sh', 'build-source.sh', 'build.sh', 'check-config.sh',
    'check-firstboot.py', 'check-package-list.py', 'install-source-packages.sh',
    'menu.sh', 'normalize-apk-filenames.py', 'organize-output.py', 'packages-default.txt',
    'packages.txt', 'patch-imagebuilder-dtb.sh', 'prepare-cronet-source.py',
    'prepare-official-kernel.sh', 'prepare-podkop-config.py', 'prepare-source-packages.py',
    'README.md', 'resolve-build-releases.py', 'run-cli-build.sh', 'run-gui-build.sh',
    'select-openwrt.py', 'SOURCES.md', 'stage-nx-agent-source.sh', 'stage-overlay.sh', 'update-awg.py',
    'update-podkop.py', 'validate-backup.py', 'verify-awg-source.py',
    'verify-imagebuilder-packages.py', 'versions.conf',
    'patches/netis-nx31-ubootenv-layout.patch',
    'overlay/etc/apk/repositories.d/customfeeds.list',
    'overlay/etc/hotplug.d/iface/99-netis-nx31-ipv4-only',
    'overlay/etc/hotplug.d/net/99-netis-nx31-ipv4-only',
    'overlay/etc/sysctl.d/99-netis-nx31-ipv4-only.conf',
    'overlay/etc/uci-defaults/99-netis-nx31-firstboot',
    'overlay/etc/uci-defaults/zz-netis-nx31-dnsmasq-reload',
    'overlay/etc/uci-defaults/zz-netis-nx31-luci-password-banner',
    'overlay/etc/uci-defaults/zz-netis-nx31-sing-box',
    'overlay/usr/lib/openwrt-builder/dnsmasq-reload',
    'overlay/usr/lib/openwrt-builder/sing-box-1.14.jq',
):
    relative = Path(name)
    add_file(netis / relative)

for name in (
    'build-source.sh', 'check-repository-versions.sh', 'collect-artifacts.py',
    'compare-repository-versions.py', 'configure-addons.sh', 'INSTALLATION.md',
    'packages-default.txt', 'packages-vendor-optional.txt',
    'packages.txt', 'prepare-board.sh', 'prepare-device-defaults.py',
    'run-gui-build.sh', 'stage-uboot-mmc-timeout.sh', 'uboot-mmc-timeout.patch',
    'verify-source-packages.py',
):
    add_file(bpi / name)

for kit, packages in (
    (netis, ('nx-agent', 'luci-app-nx-agent', 'nx-wireguard-openwrt')),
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
