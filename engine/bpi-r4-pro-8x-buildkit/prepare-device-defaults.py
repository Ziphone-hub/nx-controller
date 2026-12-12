#!/usr/bin/env python3
"""Stage and remove the OpenWrt defaults owned by this build."""

import argparse
import os
import re
from pathlib import Path


WAN_MAC_MARKER = "@NX_BPI_WAN_MAC@"
MAC_PATTERN = r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}"


def render_wan_mac(template, value):
    if template.count(WAN_MAC_MARKER) != 1:
        raise ValueError("Invalid BPI WAN MAC template.")
    if value and (not re.fullmatch(MAC_PATTERN, value)
                  or int(value[:2], 16) & 1 or int(value.replace(":", ""), 16) == 0):
        raise ValueError("NX_BPI_WAN_MAC must be a nonzero unicast MAC address with colon separators.")
    return template.replace(WAN_MAC_MARKER, value.upper())


def is_previous_wan_mac_script(template, contents):
    # A terminated build may have rendered the same script for another WAN.
    # Match the entire template so unrelated overlay edits remain protected.
    before, after = template.split(WAN_MAC_MARKER)
    pattern = re.escape(before) + f"(?:{MAC_PATTERN})?" + re.escape(after)
    return re.fullmatch(pattern.encode("utf-8"), contents) is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("vendor", type=Path)
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    defaults = "etc/uci-defaults"
    vendor_default = args.vendor / "feeds/bpirouter/net/bpirouter-base/files" / defaults / "99-bpirouter-defaults"
    source_defaults = Path(__file__).with_name("defaults")
    service_route_default = source_defaults / "85-nx-lan-service-route"
    wan_mac_default = source_defaults / "86-nx-bpi-wan-mac"
    wan_mac_template = wan_mac_default.read_text(encoding="utf-8")
    try:
        wan_mac_script = render_wan_mac(wan_mac_template, os.getenv("NX_BPI_WAN_MAC", ""))
    except ValueError as exc:
        parser.error(str(exc))
    fstab = source_defaults / "fstab"
    detect_fstab = source_defaults / "10-nx-bpi-fstab"
    fstools_patch = source_defaults / "001-optional-extroot-fstab.patch"
    sysctl_service = Path("etc/init.d/sysctl")
    sysctl_content = (args.source / "package/base-files/files" / sysctl_service).read_text(encoding="utf-8")
    sysctl_hook = '\t\t[ -f "$CONF" ] && sysctl -e -p "$CONF" >&-\n\tdone\n'
    if sysctl_content.count(sysctl_hook) != 1:
        parser.error("Unexpected OpenWrt sysctl service in the pinned source.")
    sysctl_content = sysctl_content.replace(sysctl_hook, sysctl_hook + "\t/usr/libexec/nx-bpi-ipv4-only --config\n")
    ipv4_conf = source_defaults / "99-nx-bpi-ipv4-only.conf"
    ipv4_hotplug = source_defaults / "99-nx-bpi-ipv4-only"
    ipv4_helper = source_defaults / "nx-bpi-ipv4-only"
    led_off = source_defaults / "nx-bpi-led-off"
    led_patch = source_defaults / "999z-nx-bpi-led-defaults.patch"
    vproc_patch = source_defaults / "999z-nx-bpi-vproc.patch"
    led_service = Path("etc/init.d/led")
    led_service_content = (args.source / "package/base-files/files" / led_service).read_text(encoding="utf-8")
    led_guard = (
        "\tif [ \"$(board_name)\" = 'bananapi,bpi-r4-pro-8x' ]; then\n"
        "\t\t/usr/libexec/nx-bpi-led-off\n"
        "\t\treturn $?\n"
        "\tfi\n"
    )
    for action in ("boot", "start", "turnoff", "turnon", "blink"):
        hook = f"\n{action}() {{\n"
        if led_service_content.count(hook) != 1:
            parser.error(f"Unexpected Banana Pi LED service action: {action}")
        led_service_content = led_service_content.replace(hook, hook + led_guard)
    original = vendor_default.read_text(encoding="utf-8")
    vendor_timezone = (
        "uci set system.@system[0].timezone='CST-8'\n"
        "uci set system.@system[0].zonename='Asia/Shanghai'\n"
    )
    project_timezone = (
        "uci set system.@system[0].timezone='MSK-3'\n"
        "uci set system.@system[0].zonename='Europe/Moscow'\n"
    )
    network = (
        "# ── Network ──\n"
        "uci set network.lan.ipaddr='192.168.100.1'\n"
        "uci set network.lan.netmask='255.255.255.0'\n"
        "uci commit network\n\n"
    )
    if original.count(network) != 1:
        parser.error("Unexpected Banana Pi LAN defaults in the pinned source.")
    if original.count(vendor_timezone) != 1:
        parser.error("Unexpected Banana Pi timezone defaults in the pinned source.")

    overlay = args.source.resolve() / "files"
    # The board config generates a LAN address only on a fresh config.
    # LuCI and UCI own mwan3. Start with the vendor's fwmark mask and preserve user rules.
    files = {
        overlay / defaults / vendor_default.name: (
            original.replace(network, "").replace(vendor_timezone, project_timezone), 0o755
        ),
        overlay / defaults / "11-bpirouter-mwan3-canonical": ("#!/bin/sh\nexit 0\n", 0o755),
        overlay / defaults / "12-nx-bpi-emmc-gpt": ((source_defaults / "12-nx-bpi-emmc-gpt").read_text(encoding="utf-8"), 0o755),
        overlay / defaults / service_route_default.name: (service_route_default.read_text(encoding="utf-8"), 0o755),
        overlay / defaults / wan_mac_default.name: (wan_mac_script, 0o755),
        overlay / "etc/config/fstab": (fstab.read_text(encoding="utf-8"), 0o600),
        overlay / defaults / "10-fstab": (detect_fstab.read_text(encoding="utf-8"), 0o755),
        overlay.parent / "package/system/fstools/patches" / fstools_patch.name: (
            fstools_patch.read_text(encoding="utf-8"), 0o644
        ),
        overlay / sysctl_service: (sysctl_content, 0o755),
        overlay / "etc/sysctl.d" / ipv4_conf.name: (ipv4_conf.read_text(encoding="utf-8"), 0o644),
        overlay / "etc/hotplug.d/net" / ipv4_hotplug.name: (ipv4_hotplug.read_text(encoding="utf-8"), 0o755),
        overlay / "etc/hotplug.d/iface" / ipv4_hotplug.name: (ipv4_hotplug.read_text(encoding="utf-8"), 0o755),
        overlay / "usr/libexec" / ipv4_helper.name: (ipv4_helper.read_text(encoding="utf-8"), 0o755),
        overlay / led_service: (led_service_content, 0o755),
        overlay / "usr/libexec" / led_off.name: (led_off.read_text(encoding="utf-8"), 0o755),
        overlay.parent / "target/linux/mediatek/patches-6.12" / led_patch.name: (
            led_patch.read_text(encoding="utf-8"), 0o644
        ),
        overlay.parent / "target/linux/mediatek/patches-6.12" / vproc_patch.name: (
            vproc_patch.read_text(encoding="utf-8"), 0o644
        ),
        overlay / "etc/config/mwan3": ("config globals 'globals'\n\toption mmx_mask '0x3F00'\n", 0o644),
    }
    selected = (args.source / ".config").read_text(encoding="utf-8").splitlines()
    if any(f"CONFIG_PACKAGE_{name}=y" in selected for name in ("dnsmasq", "dnsmasq-dhcpv6", "dnsmasq-full")):
        init = (args.source / "package/network/services/dnsmasq/files/dnsmasq.init").read_text(encoding="utf-8")
        original_reload = 'reload_service() {\n\trc_procd start_service "$@"\n\tprocd_send_signal dnsmasq "$@"\n}'
        guarded_reload = (
            'reload_service() {\n\trc_procd start_service "$@" || return\n'
            '\t/bin/sh /usr/lib/openwrt-builder/dnsmasq-reload "$@"\n}'
        )
        if init.count(original_reload) != 1:
            parser.error("Unexpected dnsmasq reload implementation in the pinned source.")
        files[overlay / "etc/init.d/dnsmasq"] = (init.replace(original_reload, guarded_reload), 0o755)
        helper = Path(__file__).with_name("common") / "dnsmasq-reload"
        files[overlay / "usr/lib/openwrt-builder/dnsmasq-reload"] = (helper.read_text(encoding="utf-8"), 0o755)
    wan_mac_path = overlay / defaults / wan_mac_default.name
    for path, (content, _) in files.items():
        if path.resolve() != path or (path.exists() and not path.is_file()):
            parser.error(f"Refusing to overwrite an unrelated overlay file: {path}")
        if path.is_file():
            existing = path.read_bytes()
            if existing != content.encode("utf-8") and not (
                path == wan_mac_path and is_previous_wan_mac_script(wan_mac_template, existing)
            ):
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
