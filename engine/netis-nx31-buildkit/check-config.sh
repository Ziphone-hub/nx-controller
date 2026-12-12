#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PACKAGES="$ROOT/packages.txt"
CONFIG="$ROOT/overlay/etc/uci-defaults/99-netis-nx31-firstboot"
WIRELESS="$ROOT/overlay/etc/config/wireless"
VERSIONS="$ROOT/versions.conf"
PACKAGE_CHECK="$ROOT/check-package-list.py"
MODE="${1:-imagebuilder}"
fail() { echo "ERROR: $*" >&2; exit 1; }
contains() { grep -Fq -- "$1" "$2" || fail "expected setting/package missing: $1"; }

[ -s "$CONFIG" ] || fail "missing firstboot UCI overlay"
[ -s "$WIRELESS" ] || fail "missing factory wireless configuration: $WIRELESS"
[ -s "$VERSIONS" ] || fail "missing versions.conf"
. "$VERSIONS"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    OPENWRT_VERSION="${NX_CONTROLLER_OPENWRT_VERSION:?Select a stable OpenWrt version for the NX Controller source profile.}"
fi
case "${OPENWRT_VERSION:-}" in 25.12.[0-9]*) ;; *) fail "unsupported OpenWrt version in versions.conf: ${OPENWRT_VERSION:-unset}; supported: 25.12.x" ;; esac
case "$MODE" in imagebuilder|source) ;; *) fail "unsupported build mode: $MODE" ;; esac
command -v python3 >/dev/null 2>&1 || fail "python3 is required to validate the package selection"
python3 "$PACKAGE_CHECK" "$PACKAGES"

# The factory radio definitions are installed as UCI data.
for value in \
	"config wifi-device 'radio0'" "option path 'platform/soc/18000000.wifi'" \
	"option band '2g'" "option channel '1'" "option htmode 'HE20'" \
	"config wifi-device 'radio1'" "option path 'platform/soc/18000000.wifi+1'" \
	"option band '5g'" "option channel '36'" "option htmode 'HE80'" \
	"option country 'PA'" "option disabled '1'" \
	"config wifi-iface 'default_radio0'" "config wifi-iface 'default_radio1'" \
	"option ssid 'Netis'" "option encryption 'psk2'" \
	"option ieee80211r '1'" "option ft_over_ds '0'" \
	"option ft_psk_generate_local '0'" "option pmk_r1_push '1'" \
	"option ieee80211k '1'" "option bss_transition '1'"; do
	contains "$value" "$WIRELESS"
done

# These settings are applied by the first-boot script.
for value in \
	"config device 'br_lan'" "option name 'br-lan'" "option type 'bridge'" \
	"list ports 'lan1'" "list ports 'lan2'" "list ports 'lan3'" \
	"config interface 'lan'" "option device 'br-lan'" "option proto 'static'" \
	"list ipaddr '192.168.11.1/24'" \
	"config interface 'wan'" "option device 'eth1'" "option proto 'dhcp'" \
	"option start '100'" "option limit '150'" "option leasetime '12h'" \
	"option dhcpv4 'server'" \
	"option packet_steering '1'" "option steering_flows '128'" \
	"uci -q set 'system.@system[0].zonename=Europe/Moscow'" \
	"uci -q set 'system.@system[0].timezone=MSK-3'" \
	"uci -q set 'luci.main.lang=ru'" \
	"uci set system.@led[-1].sysfs='blue:status'" \
	"uci set system.@led[-1].trigger='netdev'" \
	"uci set system.@led[-1].dev='eth1'" \
	"uci add_list system.@led[-1].mode='link'" \
	"uci -q set 'firewall.@defaults[0].flow_offloading=0'" \
	"uci -q set 'firewall.@defaults[0].flow_offloading_hw=0'"; do
	contains "$value" "$CONFIG"
done

python3 "$ROOT/check-firstboot.py" "$CONFIG"

printf 'Static kit validation passed.\n'
printf "Device: Netis NX31; OpenWrt %s; target mediatek/filogic; architecture aarch64_cortex-a53.\n" "$OPENWRT_VERSION"
printf 'LAN: 192.168.11.1/24 via br-lan ports lan1/lan2/lan3; WAN: eth1 DHCP.\n'
printf 'DHCPv4: 100-249; lease 12h. IPv6, DHCPv6 and RA are disabled.\n'
printf 'Wi-Fi: Netis SSID; country PA; 2.4GHz channel 1 HE20; 5GHz channel 36 HE80.\n'
printf '802.11r/k/v: enabled as in original script. Timezone: Europe/Moscow (MSK-3).\n'
printf 'WAN: sendclientid=auto; metric=10; multipath=off.\n'
printf 'LEDs: WAN/status blue:wan/blue:status via eth1 netdev link; Wi-Fi blue:wlan-2ghz/blue:wlan-5ghz via phy0-ap0/phy1-ap0 netdev link.\n'
printf 'Flow offloading: software=0; hardware=0 (disabled for Podkop policy routing). LuCI language: ru.\n'
case "$MODE" in
    imagebuilder) printf 'ImageBuilder make manifest will resolve the selected APKs, dependencies and kernel ABI.\n' ;;
    source) printf 'OpenWrt make defconfig will resolve the source package selection. The image build generates the installed package manifest.\n' ;;
esac
