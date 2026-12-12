#!/usr/bin/env python3
import sys
from pathlib import Path

firstboot = Path(sys.argv[1])
config = [line.strip() for line in firstboot.read_text(encoding="utf-8").splitlines()]

def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)

# These are deliberately exact: changing a value or removing a command must fail validation.
required_commands = {
    "uci -q set 'network.wan.sendclientid=auto'": 1,
    "uci -q set 'network.wan.metric=10'": 1,
    "uci -q set 'network.wan.multipath=off'": 1,
    "uci commit network": 1,
    "uci commit dhcp": 1,
    "uci -q set 'firewall.@defaults[0].flow_offloading=0'": 1,
    "uci -q set 'firewall.@defaults[0].flow_offloading_hw=0'": 1,
    "uci commit firewall": 1,
    "uci -q set 'system.@system[0].zonename=Europe/Moscow'": 1,
    "uci -q set 'system.@system[0].timezone=MSK-3'": 1,
    "uci commit system": 1,
    "uci -q set 'luci.main.lang=ru'": 1,
    "uci commit luci": 1,
}
for command, expected in required_commands.items():
    actual = config.count(command)
    if actual != expected:
        fail(f"expected {expected} occurrence(s) of `{command}`, found {actual}")

policy_start = "# Force the profile on every configured device, including restored bridges."
if policy_start not in config:
    fail("missing the IPv4-only profile")
network_setup = config[config.index(policy_start):]
for command in (
    'uci set "$device.ipv6=0"',
    'for name in lo eth0 eth1 lan1 lan2 lan3; do',
    'uci set "network.$device.name=$name"',
    'uci set "network.$device.ipv6=0"',
    'uci set "$interface.ipv6=0"',
    'uci set "$interface.delegate=0"',
    'uci set "$interface.disabled=1"',
    'uci set "$section.dhcpv6=disabled"',
    'uci set "$section.ra=disabled"',
    'uci set "$section.ndp=disabled"',
):
    if command not in network_setup:
        fail(f"missing an IPv4-only profile command: {command}")

etc = firstboot.parents[1]
wifi_helper = etc.parent / "usr/lib/openwrt-builder/init-wifi"
wifi_defaults = etc / "uci-defaults/99-netis-nx31-wifi"
if not wifi_helper.is_file() or not wifi_defaults.is_file() or not wifi_helper.with_name("restored-configs.sh").is_file():
    fail("missing secure Wi-Fi initialization on clean installation or upgrade")
if "exec /usr/lib/openwrt-builder/init-wifi" not in wifi_defaults.read_text(encoding="utf-8"):
    fail("Wi-Fi initializer must be a separate firstboot action")
wireless_path = etc / "config/wireless"
if not wireless_path.is_file() or wireless_path.is_symlink():
    fail("missing the factory wireless configuration")
wireless = [line.strip() for line in wireless_path.read_text(encoding="utf-8").splitlines()]
if (any(line.startswith(("option key ", "list key ")) for line in wireless)
        or wireless.count("option disabled '1'") != 2 or wireless.count("option ssid 'Netis'") != 2):
    fail("factory Wi-Fi must stay disabled until a unique device key is generated")

policy_files = {
    "sysctl.d/99-netis-nx31-ipv4-only.conf": (
        "net.ipv6.conf.default.disable_ipv6=1",
        "net.ipv6.conf.all.disable_ipv6=1",
        "net.ipv6.conf.all.forwarding=0",
    ),
    "hotplug.d/net/99-netis-nx31-ipv4-only": (
        "sysctl -qe -w net.ipv6.conf.all.disable_ipv6=1",
    ),
    "hotplug.d/iface/99-netis-nx31-ipv4-only": (
        "sysctl -qe -w net.ipv6.conf.all.disable_ipv6=1",
    ),
}
for relative_path, settings in policy_files.items():
    path = etc / relative_path
    if not path.is_file():
        fail(f"missing IPv4-only overlay file: {path}")
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    for setting in settings:
        if setting not in lines:
            fail(f"missing {setting} in {path}")

expected_leds = [
    ["uci add system led",
     "uci set system.@led[-1].sysfs='blue:wan'",
     "uci set system.@led[-1].trigger='netdev'",
     "uci set system.@led[-1].dev='eth1'",
     "uci add_list system.@led[-1].mode='link'"],
    ["uci add system led",
     "uci set system.@led[-1].sysfs='blue:status'",
     "uci set system.@led[-1].trigger='netdev'",
     "uci set system.@led[-1].dev='eth1'",
     "uci add_list system.@led[-1].mode='link'"],
    ["uci add system led",
     "uci set system.@led[-1].sysfs='blue:wlan-2ghz'",
     "uci set system.@led[-1].trigger='netdev'",
     "uci set system.@led[-1].dev='phy0-ap0'",
     "uci add_list system.@led[-1].mode='link'"],
    ["uci add system led",
     "uci set system.@led[-1].sysfs='blue:wlan-5ghz'",
     "uci set system.@led[-1].trigger='netdev'",
     "uci set system.@led[-1].dev='phy1-ap0'",
     "uci add_list system.@led[-1].mode='link'"],
]
actual_leds = []
current = None
for line in config:
    line = line.strip()
    if line == "uci add system led":
        if current is not None:
            actual_leds.append(current)
        current = [line]
    elif current is not None and line.startswith("uci "):
        if line == "uci commit system":
            actual_leds.append(current)
            current = None
        elif line.startswith("uci add system led"):
            actual_leds.append(current)
            current = [line]
        else:
            current.append(line)
if current is not None:
    actual_leds.append(current)
if actual_leds != expected_leds:
    fail("LED definitions do not exactly match the four required WAN/status/2.4GHz/5GHz sections, their order, triggers, devices and modes")

print("Firstboot validation passed: global IPv4-only settings, WAN parameters, firewall offloading, timezone, LuCI language and four LED sections.")
