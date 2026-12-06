#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON="$ROOT/common"
VERSION=25.12.6
BPI_LAN_IP=192.168.11.1
BPI_SLOT_MIB=3584
PACKAGE_FILE="$ROOT/packages.txt"
BPI_WORK="$HOME/OpenWrt-Builder-source/bpi-r4-pro-8x"
NX_CONTROLLER_SOURCE="${NX_CONTROLLER_SOURCE:-0}"
[[ "$NX_CONTROLLER_SOURCE" = 0 || "$NX_CONTROLLER_SOURCE" = 1 ]] || fail 'Invalid NX Controller source profile.'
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
    for package in kmod-wireguard wireguard-tools nx-wireguard-openwrt nx-controller nx-backup luci-app-nx-controller; do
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
cleanup_bpi_build() {
    local result=0
    cleanup_bpi_mmc_timeout_patch || result=1
    python3 "$ROOT/prepare-device-defaults.py" "$SOURCE_DIR" "$BPI_VENDOR_DIR" --cleanup || result=1
    return "$result"
}
trap 'cleanup_bpi_build || exit 1' EXIT
stage_bpi_mmc_timeout_patch "$SOURCE_DIR"
source "$ROOT/configure-addons.sh"
if [ "$NX_CONTROLLER_SOURCE" = 1 ]; then
    grep -Fxq 'CONFIG_SIGNED_PACKAGES=y' "$SOURCE_DIR/.config" ||
        fail 'NX Controller requires a signed local BPI source package index.'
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
grep -Fxq "pi_ip=\"$BPI_LAN_IP\"" "$ASSEMBLED/lib/preinit/00_preinit.conf" &&
    grep -Fxq "json_add_string ipaddr \"$BPI_LAN_IP\"" "$ASSEMBLED/etc/board.d/99-lan-ip" ||
    fail 'The assembled firmware is missing the requested LAN address.'
for default_script in 99-bpirouter-defaults 11-bpirouter-mwan3-canonical; do
    cmp -- "$SOURCE_DIR/files/etc/uci-defaults/$default_script" "$ASSEMBLED/etc/uci-defaults/$default_script" ||
        fail 'The assembled firmware has an unexpected first-boot configuration script.'
done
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
    for package in kmod-wireguard wireguard-tools nx-wireguard-openwrt nx-controller nx-backup luci-app-nx-controller; do
        grep -q "^$package - " "$MANIFEST" ||
            fail "The BPI firmware manifest is missing $package."
    done
    [ -x "$ASSEMBLED/usr/sbin/nx-controller" ] && [ -x "$ASSEMBLED/etc/init.d/nx-controller" ] ||
        fail 'The BPI firmware is missing the NX Controller executable or init service.'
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
    fi
    if [ -s "$OUT/cronet-source.json" ]; then
        printf 'NaiveProxy Cronet source: cronet-source.json\nNaiveProxy Cronet link: cronet-link.json\n'
    fi
    grep -E '^(podkop|podkop-engine(-full)?|luci-app-podkop|kmod-amneziawg|amneziawg-tools|luci-proto-amneziawg) - ' "$MANIFEST" || true
} > "$OUT/build-info.txt"
cp -- "$ROOT/INSTALLATION.md" "$OUT/INSTALLATION.md"

python3 "$ROOT/collect-artifacts.py" "$BIN_DIR" "$OUT" --emmc-slot-mib "$BPI_SLOT_MIB"
printf '\nBUILD SUCCESSFUL\nOutput folder: %s\n' "$OUT"
