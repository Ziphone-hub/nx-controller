#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON="$ROOT/common"
VERSION=25.12.6
BPI_LAN_IP=192.168.5.1
BPI_SLOT_MIB=3584
PACKAGE_FILE="$ROOT/packages.txt"
BPI_WORK="$HOME/OpenWrt-Builder-source/bpi-r4-pro-8x"
NX_CONTROLLER_SOURCE="${NX_CONTROLLER_SOURCE:-0}"
[[ "$NX_CONTROLLER_SOURCE" = 0 || "$NX_CONTROLLER_SOURCE" = 1 ]] || fail 'Invalid NX Controller source profile.'
[ -z "${NX_PAIRING_PROFILE:-}" ] || [ "$NX_CONTROLLER_SOURCE" = 1 ] ||
    fail 'The BPI pairing profile requires an NX Controller source build.'
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    [[ "${NX_CONTROLLER_OPENWRT_VERSION:-$VERSION}" = "$VERSION" ]] ||
        fail "The BPI board source lock supports only OpenWrt $VERSION."
    BPI_WORK+="-nx-controller"
fi
export NX_CONTROLLER_SOURCE
OUT="$ROOT/output/${1:-}"
[[ "${1:-}" =~ ^openwrt-25\.12\.6_source_[0-9a-f]{32}$ ]] || fail 'Invalid BPI source run name.'
[ "$(uname -m)" = x86_64 ] || fail 'BPI source builds require x86_64 WSL.'
[ "$(id -u)" -ne 0 ] || fail 'Run the source build as an unprivileged user.'
[ -f "$PACKAGE_FILE" ] || fail 'The BPI package list is missing.'

FREE_KIB="$(df -Pk "$HOME" | awk 'NR == 2 { print $4 }')"
[[ "$FREE_KIB" =~ ^[0-9]+$ && "$FREE_KIB" -ge 52428800 ]] ||
    fail 'At least 50 GiB free in WSL is required. Banana Pi recommends 100 GiB for a clean build.'
CPU_COUNT="$(nproc)"
MEMORY_MIB="$(awk '/MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
JOBS=$((MEMORY_MIB / 2048))
[ "$JOBS" -ge 1 ] || JOBS=1
[ "$JOBS" -le "$CPU_COUNT" ] || JOBS="$CPU_COUNT"
export JOBS
export CURL_OPTIONS="${CURL_OPTIONS:---speed-limit 1 --speed-time 45}"
printf 'BPI source build parallelism: %s job(s), %s CPU(s), %s MiB RAM.\n' "$JOBS" "$CPU_COUNT" "$MEMORY_MIB"

mkdir -p "$BPI_WORK" "$ROOT/output"
mkdir "$OUT"
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    requested_selectors="$(python3 "$COMMON/check-package-list.py" --selectors "$PACKAGE_FILE")"
    PACKAGE_FILE="$OUT/packages-nx-controller.txt"
    printf '%s\n' "$requested_selectors" > "$PACKAGE_FILE"
    for package in kmod-wireguard wireguard-tools luci-proto-wireguard nx-wireguard-openwrt nx-controller nx-backup luci-app-nx-controller; do
        if grep -Fxq -- "-$package" "$PACKAGE_FILE"; then
            fail "NX Controller requires $package, but the package selection excludes it."
        fi
        if ! grep -Fxq -- "$package" "$PACKAGE_FILE"; then
            printf '%s\n' "$package" >> "$PACKAGE_FILE"
        fi
    done
fi
exec 8>"$BPI_WORK/build.lock"
flock -n 8 || fail 'The BPI source checkout is in use.'
source "$ROOT/prepare-board.sh"
prepare_bpi_tree "$BPI_WORK"
source "$ROOT/stage-uboot-mmc-timeout.sh"
source "$ROOT/stage-uboot-bpi-led-off.sh"
source "$ROOT/stage-pairing-profile.sh"
cleanup_bpi_build() {
    local result=0
    if [ -n "${staged_cron_patch:-}" ]; then
        if cmp -s -- "$COMMON/800-crond-job-start-debug.patch" "$staged_cron_patch"; then
            rm -f -- "$staged_cron_patch" || result=1
        else
            result=1
        fi
    fi
    python3 "$COMMON/bpi_delivery.py" cleanup "$SOURCE_DIR" || result=1
    cleanup_bpi_pairing_profile || result=1
    cleanup_bpi_mmc_timeout_patch || result=1
    cleanup_bpi_uboot_led_off_patch || result=1
    python3 "$ROOT/prepare-device-defaults.py" "$SOURCE_DIR" "$BPI_VENDOR_DIR" --cleanup || result=1
    return "$result"
}
trap 'cleanup_bpi_build || exit 1' EXIT
stage_bpi_mmc_timeout_patch "$SOURCE_DIR"
stage_bpi_uboot_led_off_patch "$SOURCE_DIR"
stage_bpi_pairing_profile "$SOURCE_DIR" "${SOURCE_DIR%/*}" "$COMMON/validate-enrollment-profile.py" "${NX_PAIRING_PROFILE:-}"
if [[ -n "${NX_INSTALLATION_DIR:-}" || -n "${NX_INSTALLATION_SHA:-}" ]]; then
    [[ "$NX_CONTROLLER_SOURCE" = 1 && -n "${NX_PAIRING_PROFILE:-}" ]] || fail 'The NX installer requires a paired BPI source build.'
fi
python3 "$COMMON/bpi_delivery.py" stage "$SOURCE_DIR" "${NX_INSTALLATION_DIR:-}" "${NX_INSTALLATION_SHA:-}"
source "$ROOT/configure-addons.sh"
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    grep -Fxq 'CONFIG_SIGNED_PACKAGES=y' "$SOURCE_DIR/.config" ||
        fail 'NX Controller requires a signed local BPI source package index.'
    cron_patch="$SOURCE_DIR/package/utils/busybox/patches/800-crond-job-start-debug.patch"
    [ ! -L "$cron_patch" ] && { [ ! -e "$cron_patch" ] || cmp -s -- "$COMMON/800-crond-job-start-debug.patch" "$cron_patch"; } ||
        fail 'An unrelated BusyBox patch already exists at the requested path.'
    install -m 0644 "$COMMON/800-crond-job-start-debug.patch" "$cron_patch"
    staged_cron_patch="$cron_patch"
    cp -- "$BPI_VENDOR_DIR/RELEASE-INPUTS.lock.json" "$OUT/board-source-lock.json"
fi
python3 "$ROOT/prepare-device-defaults.py" "$SOURCE_DIR" "$BPI_VENDOR_DIR"
ARCH_PACKAGES="$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\([^"]*\)"$/\1/p' "$SOURCE_DIR/.config")"
[[ "$ARCH_PACKAGES" =~ ^[a-z0-9_][a-z0-9_-]*$ ]] || fail 'Target package architecture was not found.'
bash "$ROOT/check-repository-versions.sh" "$SOURCE_DIR" "$VERSION" "$ARCH_PACKAGES" "$OUT" "$JOBS"

if [ -s "$OUT/cronet-source.json" ]; then
    # A cached package would skip the linker and leave no evidence for this image.
    make -C "$SOURCE_DIR" package/feeds/podkopengine/podkop-engine/clean
fi
BIN_DIR="$SOURCE_DIR/bin/targets/mediatek/filogic"
shopt -s nullglob
rm -f -- "$BIN_DIR"/*"$BPI_PROFILE"*
printf '\nCompiling BPI-R4 Pro 8X (8 GB DDR4) from OpenWrt %s sources...\n' "$VERSION"
BPIR_BUILD_DIR="$BPI_VENDOR_DIR" BPIR_WORK_DIR="$SOURCE_DIR" BPIR_OPENWRT_DIR="$SOURCE_DIR" \
    bash "$BPI_VENDOR_DIR/scripts/build-full.sh" --board "$BPI_VENDOR_BOARD" --jobs "$JOBS"
verify_bpi_uboot_led_off "$SOURCE_DIR"
if [ -s "$OUT/cronet-source.json" ]; then
    [ -s "$OUT/cronet-link.json" ] || fail 'The firmware build did not confirm the source-built Cronet link.'
fi

MANIFESTS=("$BIN_DIR"/*"$BPI_PROFILE"*.manifest)
[ "${#MANIFESTS[@]}" -eq 1 ] && [ -s "${MANIFESTS[0]}" ] ||
    fail 'Expected one new BPI-R4 Pro 8X firmware package manifest.'
MANIFEST="${MANIFESTS[0]}"
ROOTFS=("$SOURCE_DIR"/build_dir/target-*/root.orig-mediatek)
[ "${#ROOTFS[@]}" -eq 1 ] && [ -d "${ROOTFS[0]}" ] || fail 'Expected one BPI rootfs package database.'
ASSEMBLED="${ROOTFS[0]%/*}/root-mediatek"
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    grep -aFq 'could not start cron job for' "$ASSEMBLED/bin/busybox" ||
        fail 'The BPI image is missing the NX cron logging fix.'
fi
PAIRING_PROFILE_SHA="$(verify_bpi_pairing_profile "$ASSEMBLED")"
python3 "$COMMON/bpi_delivery.py" verify "$ASSEMBLED" "${NX_INSTALLATION_SHA:-}"
if grep -Eq '^CONFIG_PACKAGE_dnsmasq(-full|-dhcpv6)?=y$' "$SOURCE_DIR/.config"; then
    cmp -- "$SOURCE_DIR/files/etc/init.d/dnsmasq" "$ASSEMBLED/etc/init.d/dnsmasq" &&
        cmp -- "$COMMON/dnsmasq-reload" "$ASSEMBLED/usr/lib/openwrt-builder/dnsmasq-reload" ||
        fail 'The assembled dnsmasq service is missing its instance-specific reload handler.'
fi
for block_config in etc/config/fstab etc/uci-defaults/10-fstab; do
    cmp -- "$SOURCE_DIR/files/$block_config" "$ASSEMBLED/$block_config" ||
        fail "The assembled firmware lacks its early-boot block mount configuration: $block_config."
done
grep -Fxq "pi_ip=\"$BPI_LAN_IP\"" "$ASSEMBLED/lib/preinit/00_preinit.conf" &&
    grep -Fxq "json_add_string ipaddr \"$BPI_LAN_IP\"" "$ASSEMBLED/etc/board.d/99-lan-ip" ||
    fail 'The assembled firmware is missing the requested LAN address.'
for default_script in 99-bpirouter-defaults 11-bpirouter-mwan3-canonical 85-nx-lan-service-route 86-nx-bpi-wan-mac; do
    cmp -- "$SOURCE_DIR/files/etc/uci-defaults/$default_script" "$ASSEMBLED/etc/uci-defaults/$default_script" ||
        fail 'The assembled firmware has an unexpected first-boot configuration script.'
done
for ipv4_script in etc/init.d/sysctl usr/libexec/nx-bpi-ipv4-only \
    etc/hotplug.d/net/99-nx-bpi-ipv4-only etc/hotplug.d/iface/99-nx-bpi-ipv4-only; do
    [ -x "$ASSEMBLED/$ipv4_script" ] && cmp -- "$SOURCE_DIR/files/$ipv4_script" "$ASSEMBLED/$ipv4_script" ||
        fail "The assembled firmware is missing the BPI IPv4-only policy: $ipv4_script."
done
[ -L "$ASSEMBLED/etc/rc.d/S11sysctl" ] &&
    cmp -- "$SOURCE_DIR/files/etc/sysctl.d/99-nx-bpi-ipv4-only.conf" "$ASSEMBLED/etc/sysctl.d/99-nx-bpi-ipv4-only.conf" ||
    fail 'The assembled firmware is missing the BPI IPv4-only boot defaults.'
cmp -s "$ROOT/defaults/12-nx-bpi-emmc-gpt" "$ASSEMBLED/etc/uci-defaults/12-nx-bpi-emmc-gpt" ||
    fail 'The BPI firmware is missing the verified eMMC GPT fix.'
for led_script in etc/init.d/led usr/libexec/nx-bpi-led-off; do
    [ -x "$ASSEMBLED/$led_script" ] && cmp -- "$SOURCE_DIR/files/$led_script" "$ASSEMBLED/$led_script" ||
        fail 'The assembled firmware is missing the BPI LED shutdown policy.'
done
LED_DTB="${ROOTFS[0]%/*}/linux-mediatek_filogic/image-mt7988a-bananapi-bpi-r4-pro-8x.dtb"
[ -s "$LED_DTB" ] || fail 'The assembled BPI device tree is missing.'
vproc_path="$(fdtget -t s "$LED_DTB" /__symbols__ rt5190_buck3)" ||
    fail 'The BPI device tree is missing the RT5190A VPROC regulator.'
vproc_handle="$(fdtget -t x "$LED_DTB" "$vproc_path" phandle)"
for domain in cci cpu0 cpu1 cpu2 cpu3; do
    node="$(fdtget -t s "$LED_DTB" /__symbols__ "$domain")"
    [ "$(fdtget -t x "$LED_DTB" "$node" proc-supply)" = "$vproc_handle" ] ||
        fail "The BPI device tree is missing the VPROC supply for $domain."
done
for phy in gsw_phy0 gsw_phy1 gsw_phy2 gsw_phy3; do
    node="$(fdtget -t s "$LED_DTB" /__symbols__ "$phy")" || fail "BPI device tree lacks $phy."
    [ "$(fdtget -t s "$LED_DTB" "$node" pinctrl-names)" = gbe-led ] ||
        fail "BPI device tree lacks the LED pinctrl state for $phy."
    pins="$(fdtget -t x "$LED_DTB" "$node" pinctrl-0)" || fail "Missing LED pins for $phy."
    if [ "$phy" = gsw_phy0 ]; then
        [ -n "$pins" ] || fail 'The ETH5 jack LED pin is missing.'
    else
        [ -z "$pins" ] || fail "Unexpected LED pin assignment for $phy."
    fi
done
for led in led_act led_err combo_lan_green combo_lan_yellow combo_wan_green combo_wan_yellow; do
    node="$(fdtget -t s "$LED_DTB" /__symbols__ "$led")" || fail "BPI device tree lacks LED node $led."
    if fdtget "$LED_DTB" "$node" linux,default-trigger >/dev/null 2>&1; then
        fail "BPI device tree would activate LED $led before userspace."
    fi
done
for led in led-act led-err; do
    [ "$(fdtget -t s "$LED_DTB" "/gpio-leds/$led" default-state)" = off ] ||
        fail "BPI device tree does not default $led to off."
done
for phy in switchphy0 switchphy1 switchphy2 switchphy3; do
    node="$(fdtget -t s "$LED_DTB" /__symbols__ "$phy")" || fail "BPI device tree lacks $phy."
    [ "$(fdtget -l "$LED_DTB" "$node/leds")" = $'led@0\nled@1' ] ||
        fail "BPI device tree lacks the two RJ45 LED outputs for $phy."
    for output in 0 1; do
        [ "$(fdtget -t u "$LED_DTB" "$node/leds/led@$output" reg)" = "$output" ] ||
            fail "BPI device tree has an incorrect LED output index for $phy."
    done
done
if fdtget "$LED_DTB" /aliases led-failsafe >/dev/null 2>&1; then
    fail 'BPI device tree still associates the ERR LED with failsafe.'
fi
DISTFEEDS="${ROOTFS[0]}/etc/apk/repositories.d/distfeeds.list"
OFFICIAL_BASE="https://downloads.openwrt.org/releases/$VERSION"
EXPECTED_FEEDS=("$OFFICIAL_BASE/targets/mediatek/filogic/packages/packages.adb")
for feed in base luci packages routing telephony video; do
    EXPECTED_FEEDS+=("$OFFICIAL_BASE/packages/$ARCH_PACKAGES/$feed/packages.adb")
done
diff -u <(printf '%s\n' "${EXPECTED_FEEDS[@]}" | sort) <(sort "$DISTFEEDS") ||
    fail 'The image must use only the public OpenWrt repositories for the selected release.'
cp -- "$DISTFEEDS" "$OUT/apk-repositories.txt"
HOST_BIN="$SOURCE_DIR/staging_dir/host/bin"
python3 "$ROOT/compare-repository-versions.py" "$HOST_BIN/apk" "$OUT" --manifest "$MANIFEST"
PKG_DB=("$HOST_BIN/fakeroot" "$HOST_BIN/apk" --root "${ROOTFS[0]}" \
    --repositories-file /dev/null --no-network --no-logfile)
"${PKG_DB[@]}" query --format json --fields name,version,tags --installed '*' |
    python3 "$SOURCE_DIR/scripts/make-index-json.py" -a "$ARCH_PACKAGES" -f apk --manifest - \
        > "$OUT/packages-installed-selectors.manifest"
python3 "$COMMON/check-package-list.py" --selection-against "$OUT/packages-installed-selectors.manifest" "$PACKAGE_FILE"
python3 "$COMMON/check-package-list.py" --exclusions-against "$OUT/packages-installed-selectors.manifest" "$PACKAGE_FILE"

if [ -n "${ENGINE_TAG:-}" ]; then
    grep -Fxq "$ENGINE_PACKAGE_NAME - ${ENGINE_TAG#v}" "$MANIFEST" ||
        fail 'The resulting image does not contain the resolved source-built Podkop engine.'
fi
if [ -n "${PODKOP_TAG:-}" ]; then
    podkop_version="$(awk -F ' - ' '$1 == "podkop" { print $2 }' "$MANIFEST")"
    case "$podkop_version" in
        "${PODKOP_TAG#v}"|"${PODKOP_TAG#v}"-r[0-9]*) ;;
        *) fail 'The resulting image does not contain the resolved source-built Podkop.' ;;
    esac
fi

kernel_version="$(awk -F ' - ' '$1 == "kernel" { print $2 }' "$MANIFEST")"
[[ "$kernel_version" =~ ^([0-9]+\.[0-9]+\.[0-9]+)~([0-9a-f]{32})-r[0-9]+$ ]] ||
    fail 'Invalid BPI kernel package version.'
kernel_release="${BASH_REMATCH[1]}"
kernel_abi="${BASH_REMATCH[2]}"
kernel_hashes=("$SOURCE_DIR"/build_dir/target-*/linux-mediatek_filogic/"linux-$kernel_release"/.vermagic)
[ "${#kernel_hashes[@]}" -eq 1 ] && [ "$(cat "${kernel_hashes[0]}")" = "$kernel_abi" ] ||
    fail 'Manifest does not match the BPI kernel ABI calculated during compilation.'

if grep -q '^kmod-amneziawg - ' "$MANIFEST"; then
    "${PKG_DB[@]}" query --format json --fields name,depends --installed --match name kmod-amneziawg |
        python3 -c 'import json, sys; modules = json.load(sys.stdin); expected = "kernel=" + sys.argv[1]
if len(modules) != 1 or modules[0].get("name") != "kmod-amneziawg" or expected not in modules[0].get("depends", []):
    raise SystemExit("ERROR: AmneziaWG does not match the locally built BPI kernel ABI.")' "$kernel_version"
fi
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    for package in kmod-wireguard wireguard-tools luci-proto-wireguard nx-wireguard-openwrt nx-controller nx-backup luci-app-nx-controller; do
        grep -q "^$package - " "$MANIFEST" ||
            fail "The BPI firmware manifest is missing $package."
    done
    [ -x "$ASSEMBLED/usr/sbin/nx-controller" ] && [ -x "$ASSEMBLED/etc/init.d/nx-controller" ] ||
        fail 'The BPI firmware is missing the NX Controller executable or init service.'
    [ -s "$ASSEMBLED/www/luci-static/resources/protocol/wireguard.js" ] &&
        [ -s "$ASSEMBLED/usr/share/rpcd/acl.d/luci-wireguard.json" ] ||
        fail 'The BPI firmware cannot display its WireGuard interfaces in LuCI.'
    for path in usr/sbin/nx-ssd-recover etc/init.d/nx-ssd-recover; do
        [ -x "$ASSEMBLED/$path" ] && cmp -s -- "$ROOT/package/nx-backup/files/$path" "$ASSEMBLED/$path" ||
            fail "The BPI firmware does not contain the source-built SSD recovery file: $path."
    done
    cmp -s -- "$ROOT/package/nx-controller/files/lib/upgrade/keep.d/nx-controller" \
        "$ASSEMBLED/lib/upgrade/keep.d/nx-controller" || fail 'The firmware is missing the NX Controller sysupgrade retention list.'
    for path in /etc/nx-wireguard/plan.json /etc/nx-wireguard/server.key; do
        grep -Fxq "$path" "$ASSEMBLED/lib/upgrade/keep.d/nx-wireguard-openwrt" ||
            fail "The BPI sysupgrade retention list is missing $path."
    done
    for service in 91nx-ssd-recover 92nx-wireguard 95nx-controller; do
        [ -L "$ASSEMBLED/etc/rc.d/S$service" ] && [ -x "$ASSEMBLED/etc/rc.d/S$service" ] ||
            fail "The BPI firmware is missing the NX boot service: $service."
    done
    for path in nx-controller/nx.db nx-controller/backup.key nx-controller/ca.key nx-controller/tls.key \
        nx-controller/enrollment.key nx-controller/registration.token nx-wireguard/server.key; do
        [ ! -e "$ASSEMBLED/etc/$path" ] && [ ! -L "$ASSEMBLED/etc/$path" ] ||
            fail 'The BPI firmware must not include device-specific controller state.'
    done
    "${PKG_DB[@]}" query --format json --fields name,depends --installed --match name kmod-wireguard |
        python3 -c 'import json, sys; modules = json.load(sys.stdin); expected = "kernel=" + sys.argv[1]
if len(modules) != 1 or modules[0].get("name") != "kmod-wireguard" or expected not in modules[0].get("depends", []):
    raise SystemExit("ERROR: WireGuard does not match the locally built BPI kernel ABI.")' "$kernel_version"
    python3 "$ROOT/verify-source-packages.py" "$SOURCE_DIR" "${ROOTFS[0]}" "$OUT/package-origin.tsv"
fi

cp -- "$SOURCE_DIR/.config" "$OUT/build-config.txt"
printf '%s\n' "$SELECTION" > "$OUT/packages-selected.txt"
{
    printf 'OpenWrt %s source build\nBoard: BPI-R4 Pro 8X (8 GB DDR4)\nProfile: %s\n' "$VERSION" "$BPI_PROFILE"
    printf 'Banana Pi board source: %s\nOpenWrt revision: %s\n' "$BPI_VENDOR_REVISION" "$BPI_OPENWRT_REVISION"
    printf 'Default LAN: %s/24\nSystem slot size: %s MiB each (production and production_b)\n' "$BPI_LAN_IP" "$BPI_SLOT_MIB"
    printf 'Kernel package: %s\nBPI kernel ABI: %s\n' "$kernel_version" "$kernel_abi"
    printf 'Podkop release: %s\nPodkop source: %s\n' "${PODKOP_TAG:-}" "${PODKOP_COMMIT:-}"
    printf 'Podkop engine release: %s\nPodkop engine source: %s\n' "${ENGINE_TAG:-}" "${ENGINE_COMMIT:-}"
    printf 'AmneziaWG source: %s\n' "${AWG_COMMIT:-}"
    if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
        printf 'Source profile: nx-controller\n'
        printf 'NX SSD recovery: validates and restores archived service settings when defaults remain\n'
    fi
    if [ -n "${NX_INSTALLATION_SHA:-}" ]; then printf 'NX installation seed SHA-256: %s\n' "$NX_INSTALLATION_SHA"; fi
    if [ -n "$PAIRING_PROFILE_SHA" ]; then
        printf 'NX pairing profile SHA-256: %s\n' "$PAIRING_PROFILE_SHA"
    fi
    if [ -s "$OUT/cronet-source.json" ]; then
        printf 'NaiveProxy Cronet source: cronet-source.json\nNaiveProxy Cronet link: cronet-link.json\n'
    fi
    grep -E '^(podkop|podkop-engine(-full)?|luci-app-podkop|kmod-amneziawg|amneziawg-tools|luci-proto-amneziawg) - ' "$MANIFEST" || true
} > "$OUT/build-info.txt"
cp -- "$ROOT/INSTALLATION.md" "$OUT/INSTALLATION.md"

python3 "$ROOT/collect-artifacts.py" "$BIN_DIR" "$OUT" --emmc-slot-mib "$BPI_SLOT_MIB"
printf '\nBUILD SUCCESSFUL\nOutput folder: %s\n' "$OUT"
